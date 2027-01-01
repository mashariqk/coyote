// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! OS-Keychain-sealed, profile-bound browser extension pairing registry, one-time unlocked 4-word
//! pairing tickets, persistent 64-slot sliding-window WebCrypto `HMAC-SHA256` request verification,
//! and cross-platform Chrome/Firefox Native Messaging host manifest installation.
//!
//! Security boundaries & invariants:
//! - Browser extensions never hold `Vault` SQLite caches, `DEK`s, `.key` files, or `CYQ1` seeds.
//! - Every extension pairing binds a per-pairing 256-bit `HMAC-SHA256` secret to both the exact
//!   unlocked `profile_id` and the browser-enforced caller origin (`chrome-extension://<32-a..p>`,
//!   `moz-extension://<uuid>`, or `moz-addon://<gecko-id>`).
//! - Pairing registry entries live in `<state_dir>/browser-pairings/registry.bin` (`0600`) sealed
//!   under an OS-Keychain-protected 256-bit master key cached in a page-locked [`LockedKey`],
//!   persisting monotonic 64-slot replay bitmaps across restarts and wiping non-blockingly on
//!   Emergency Distress PIN execution.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use coyote_vault_core::{
    VaultError,
    autofill::{PassphraseGeneratorSpec, generate_eff_passphrase},
    crypto::{DerivedAeadEnvelope, aead_open_with_subkey, aead_seal_with_subkey},
    memory::LockedKey,
};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    biometrics::{
        create_new_private_file_sync, create_private_directory, zero_wipe_and_remove_file,
    },
    distress::wipe_browser_pairing_artifacts,
    ipc::write_new_private_file,
    keychain::{
        KeychainProvider,
        provider_distress::{
            browser_pairing_fallback_delete, browser_pairing_fallback_load,
            browser_pairing_fallback_store,
        },
    },
    protocol::{
        BrowserPairingView, BrowserRequestAuth, BrowserSecretGeneratorKind, SensitiveString,
    },
};

/// Canonical Native Messaging host identifier shared across Chrome, Chromium, Brave, Edge, and Firefox.
pub const NATIVE_MESSAGING_HOST_NAME: &str = "com.coyotevault.nm";
/// Default Mozilla WebExtension Gecko add-on identifier for Coyote Vault.
pub const DEFAULT_FIREFOX_EXTENSION_ID: &str = "security@coyotevault.com";
/// Maximum browser extension pairings permitted per daemon `state_dir`.
pub const MAX_BROWSER_PAIRINGS: usize = 16;
/// Lifetime (`120` seconds) of a one-time 4-word browser pairing ticket minted while unlocked.
pub const PAIRING_TICKET_TTL: Duration = Duration::from_secs(120);
/// Maximum failed pairing-code submissions before an active ticket is immediately burned.
pub const MAX_PAIRING_TICKET_ATTEMPTS: u8 = 5;
/// Maximum allowed wall-clock skew (`+/- 60,000 ms`) on signed browser extension requests.
pub const MAX_BROWSER_AUTH_SKEW_MS: i64 = 60_000;
/// Maximum character byte length accepted for a canonical WebExtension origin (`moz-addon://<128>`).
const MAX_EXTENSION_ORIGIN_BYTES: usize = 140;
/// Width (`64` slots) of the persisted per-pairing sliding sequence replay bitmap.
const REPLAY_WINDOW_SLOTS: u64 = 64;
/// Maximum file size (`256 KiB`) accepted when reading `<state_dir>/browser-pairings/registry.bin`.
const MAX_PAIRING_REGISTRY_FILE_BYTES: u64 = 256 * 1024;
/// Domain-separated `HKDF-SHA384` `info` label for sealing `<state_dir>/browser-pairings/registry.bin`.
const PAIRING_REGISTRY_HKDF_INFO: &[u8] = b"coyote:v1:cnsa2:browser-pairing-registry-subkey";
/// Domain-separated `AES-256-GCM` AAD label for `<state_dir>/browser-pairings/registry.bin`.
const PAIRING_REGISTRY_AAD: &[u8] = b"coyote:v1:cnsa2:browser-pairing-registry-aad:v2";
/// Process-wide serializer guarding Native Messaging manifest directory & file updates.
static NM_MANIFEST_INSTALL_LOCK: Mutex<()> = Mutex::new(());

type HmacSha256 = Hmac<Sha256>;

/// Browser family inferred from a validated WebExtension origin scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserExtensionFamily {
    /// Chromium-family (`chrome-extension://<32 lowercase a..=p>`).
    Chromium,
    /// Mozilla Firefox (`moz-extension://<uuid>` or `moz-addon://<gecko-id>`).
    Firefox,
}

impl BrowserExtensionFamily {
    /// Returns the wire identifier (`"chromium"` or `"firefox"`) for [`BrowserExtensionFamily`].
    ///
    /// # Arguments
    /// * `self` - Browser family enum value.
    ///
    /// # Returns
    /// * Static lowercase browser family string slice.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chromium => "chromium",
            Self::Firefox => "firefox",
        }
    }
}

/// Canonical payload fields bound into a length-prefixed `coyote-browser-hmac-v2` signature.
#[derive(Clone, Copy, Default)]
pub struct BrowserHmacFields<'a> {
    /// Canonical operation tag (`"status"`, `"unlock_biometric"`, `"list_candidates"`,
    /// `"fill_credential"`, `"copy_password"`, `"copy_totp"`, `"lock"`, `"revoke_self"`,
    /// `"generate_secret"`, `"create_alias"`, or `"save_login"`).
    pub operation: &'a str,
    /// Requesting tab origin (or `""` when `None`).
    pub tab_origin: &'a str,
    /// Target item UUID string (or `""` when `None`).
    pub target_id: &'a str,
    /// Search filter string on `list_candidates` (or `""` when `None`).
    pub search_query: &'a str,
    /// Canonical generator specification on `generate_secret` (or `""` otherwise).
    pub generator_spec: &'a str,
    /// Requested alias kind (`"word"` or `"uuid"`) on `create_alias` (or `""` otherwise).
    pub alias_kind: &'a str,
    /// Submitted login title on `save_login` (or `""` otherwise).
    pub title: &'a str,
    /// Submitted login username on `save_login` (or `""` otherwise).
    pub username: &'a str,
    /// Submitted login password on `save_login` (or `""` otherwise).
    pub password: &'a str,
}

/// On-disk AEAD envelope storing `<state_dir>/browser-pairings/registry.bin`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedPairingRegistryEnvelope {
    version: u8,
    salt_base64: String,
    nonce_base64: String,
    ciphertext_base64: String,
}

/// Decrypted browser pairing registry payload persisted inside `registry.bin`.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct StoredPairingRegistry {
    entries: Vec<StoredBrowserPairing>,
}

/// Single persisted profile-bound browser extension pairing record with 64-slot replay window state.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct StoredBrowserPairing {
    #[zeroize(skip)]
    pub pairing_id: Uuid,
    #[zeroize(skip)]
    pub profile_id: Uuid,
    pub label: String,
    pub browser_family: String,
    pub extension_origin: String,
    pub hmac_secret_base64: String,
    #[zeroize(skip)]
    pub created_at_unix: i64,
    #[zeroize(skip)]
    pub last_used_at_unix: Option<i64>,
    #[zeroize(skip)]
    pub highest_seq: u64,
    #[zeroize(skip)]
    pub replay_window_bitmap: u64,
    #[zeroize(skip)]
    pub min_timestamp_ms: i64,
    #[serde(skip)]
    #[zeroize(skip)]
    pub last_flushed_seq: u64,
}

impl StoredBrowserPairing {
    /// Projects non-secret pairing metadata for UI and CLI listing responses.
    ///
    /// # Arguments
    /// * `&self` - Stored browser pairing entry.
    ///
    /// # Returns
    /// * [`BrowserPairingView`] omitting `hmac_secret_base64` and replay-window counters.
    fn to_view(&self) -> BrowserPairingView {
        BrowserPairingView {
            pairing_id: self.pairing_id,
            profile_id: self.profile_id,
            label: self.label.clone(),
            browser_family: self.browser_family.clone(),
            extension_origin: self.extension_origin.clone(),
            created_at_unix: self.created_at_unix,
            last_used_at_unix: self.last_used_at_unix,
        }
    }
}

/// Filesystem metadata stamp detecting external edits or deletion of `registry.bin`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct RegistryFileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    inode: u64,
}

impl RegistryFileStamp {
    /// Captures a comparison stamp from `fs::Metadata` for cache invalidation.
    ///
    /// # Arguments
    /// * `meta` - Filesystem metadata of `<state_dir>/browser-pairings/registry.bin`.
    ///
    /// # Returns
    /// * [`RegistryFileStamp`] recording byte length, modification timestamp, and Unix inode.
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            inode: meta.ino(),
        }
    }
}

/// Short-lock in-memory cache holding the page-locked master key and last verified registry snapshot.
#[derive(Default)]
struct BrowserRegistryCache {
    master_key: Option<LockedKey>,
    snapshot: Option<(PathBuf, RegistryFileStamp, StoredPairingRegistry)>,
    dirty: bool,
}

impl BrowserRegistryCache {
    /// Drops and zeroizes both the cached [`LockedKey`] and decrypted [`StoredPairingRegistry`].
    ///
    /// # Arguments
    /// * `&mut self` - Mutable registry cache guard.
    ///
    /// # Returns
    /// * `()`
    fn clear(&mut self) {
        self.master_key = None;
        self.snapshot = None;
        self.dirty = false;
    }
}

/// One-time unlocked pairing ticket held strictly in daemon RAM until redeemed, expired, or wiped.
#[derive(Zeroize, ZeroizeOnDrop)]
struct PendingPairingTicket {
    code_digest: [u8; 32],
    label: String,
    #[zeroize(skip)]
    profile_id: Uuid,
    #[zeroize(skip)]
    unlock_epoch: u64,
    #[zeroize(skip)]
    created_at: Instant,
    #[zeroize(skip)]
    expires_at_unix: i64,
    #[zeroize(skip)]
    failed_attempts: u8,
}

/// Thread-safe daemon coordinator managing profile-bound browser pairing tickets, keychain-cached
/// encrypted registry persistence, non-blocking Distress wipes, and 64-slot replay bitmaps.
pub struct BrowserBridgeCoordinator {
    registry_lock: Mutex<()>,
    pending_ticket: Mutex<Option<PendingPairingTicket>>,
    cache: Mutex<BrowserRegistryCache>,
    distress_wiped: AtomicBool,
    wipe_generation: AtomicU64,
}

impl Default for BrowserBridgeCoordinator {
    /// Creates an empty [`BrowserBridgeCoordinator`] with no active pairing ticket or cached keys.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Fresh [`BrowserBridgeCoordinator`].
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserBridgeCoordinator {
    /// Constructs a new [`BrowserBridgeCoordinator`].
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Fresh [`BrowserBridgeCoordinator`].
    pub fn new() -> Self {
        Self {
            registry_lock: Mutex::new(()),
            pending_ticket: Mutex::new(None),
            cache: Mutex::new(BrowserRegistryCache::default()),
            distress_wiped: AtomicBool::new(false),
            wipe_generation: AtomicU64::new(1),
        }
    }

    /// Clears any active one-time browser pairing ticket in memory (invoked on vault lock, profile
    /// switch, revocation, or Distress PIN execution), recovering cleanly from poisoned locks.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    ///
    /// # Returns
    /// * `()` after dropping and zeroizing any pending ticket.
    pub fn clear_pending_ticket(&self) {
        let mut guard = self
            .pending_ticket
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = None;
    }

    /// Re-enables pairing ticket issuance for a freshly unlocked post-Distress vault session after
    /// `ServerInner` has verified that no Distress wipe is active or paused, while preserving the
    /// bumped `wipe_generation` so pre-Distress in-flight callers remain permanently invalidated.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    ///
    /// # Returns
    /// * `()`.
    pub fn reset_distress_after_clean_unlock(&self) {
        let gen_before = self.wipe_generation.load(Ordering::SeqCst);
        self.distress_wiped.store(false, Ordering::SeqCst);
        if self.wipe_generation.load(Ordering::SeqCst) != gen_before {
            self.distress_wiped.store(true, Ordering::SeqCst);
        }
    }

    /// Re-arms `distress_wiped` if an active Distress tear-down raced with a clean session adopt.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    ///
    /// # Returns
    /// * `()`.
    pub fn rearm_distress_wiped(&self) {
        self.distress_wiped.store(true, Ordering::SeqCst);
    }

    /// Reports whether Emergency Distress PIN destruction is currently active on this coordinator.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    ///
    /// # Returns
    /// * `true` when browser pairings were wiped by Distress execution and not yet reset by a clean unlock; `false` otherwise.
    pub fn is_distress_wiped(&self) -> bool {
        self.distress_wiped.load(Ordering::SeqCst)
    }

    /// Non-destructively checks whether `pairing_id` bound to `raw_extension_origin` still exists
    /// in `<state_dir>/browser-pairings/registry.bin` without advancing sequence counters or
    /// modifying disk state.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `state_dir` - Daemon private state root directory.
    /// * `keychain` - Active [`KeychainProvider`].
    /// * `pairing_id` - Paired browser UUID to check.
    /// * `raw_extension_origin` - Browser-enforced caller origin (`chrome-extension://...`, `moz-extension://...`, or `moz-addon://...`).
    ///
    /// # Returns
    /// * `Ok(true)` if `pairing_id` is stored for `raw_extension_origin`, `Ok(false)` if absent or
    ///   revoked, or `Err(VaultError)` if Distress is active or registry decryption/I/O fails.
    pub fn has_stored_pairing(
        &self,
        state_dir: &Path,
        keychain: &dyn KeychainProvider,
        pairing_id: Uuid,
        raw_extension_origin: &str,
    ) -> Result<bool, VaultError> {
        let start_wipe_gen = self.wipe_generation.load(Ordering::SeqCst);
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
        let (canonical_caller, _) = validate_extension_origin(raw_extension_origin)?;
        let _reg_guard = self
            .registry_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
        let registry = self.load_registry_locked(state_dir, keychain, start_wipe_gen)?;
        Ok(registry.entries.iter().any(|entry| {
            entry.pairing_id == pairing_id
                && bool::from(
                    entry
                        .extension_origin
                        .as_bytes()
                        .ct_eq(canonical_caller.as_bytes()),
                )
        }))
    }

    /// Flushes any coalesced in-memory replay-window advances to `<state_dir>/browser-pairings/registry.bin`
    /// during clean daemon shutdown or `DaemonServer::stop()`.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `state_dir` - Daemon private state root directory.
    /// * `keychain` - Active [`KeychainProvider`].
    ///
    /// # Returns
    /// * `()` after best-effort persistence when `cache.dirty` is `true` and Distress is inactive.
    pub fn flush_dirty_cache(&self, state_dir: &Path, keychain: &dyn KeychainProvider) {
        let start_wipe_gen = self.wipe_generation.load(Ordering::SeqCst);
        if self.distress_wiped.load(Ordering::SeqCst) {
            return;
        }
        let _reg_guard = self
            .registry_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self
            .ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)
            .is_err()
        {
            return;
        }
        let pending = {
            let cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if cache.dirty {
                cache.snapshot.as_ref().map(|(_, _, reg)| reg.clone())
            } else {
                None
            }
        };
        if let Some(reg) = pending {
            let _ = self.save_registry_locked(state_dir, keychain, &reg, start_wipe_gen);
        }
    }

    /// Non-blockingly flags Distress destruction, zeroizes in-memory tickets, cached [`LockedKey`],
    /// and registry snapshots (even across poisoned mutexes), shreds `<state_dir>/browser-pairings/`
    /// and OS keychain / fallback keys without blocking on `registry_lock`, and re-sweeps if
    /// `registry_lock` is uncontended.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `state_dir` - Daemon private state root directory.
    /// * `keychain` - Active [`KeychainProvider`].
    ///
    /// # Returns
    /// * `()` after scrubbing all in-memory and on-disk browser pairing artifacts.
    pub fn wipe_on_distress(&self, state_dir: &Path, keychain: &dyn KeychainProvider) {
        self.distress_wiped.store(true, Ordering::SeqCst);
        self.wipe_generation.fetch_add(1, Ordering::SeqCst);
        self.clear_pending_ticket();
        {
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.clear();
        }
        wipe_browser_pairing_artifacts(state_dir, keychain);
        if let Ok(_reg_guard) = self.registry_lock.try_lock() {
            {
                let mut cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                cache.clear();
            }
            wipe_browser_pairing_artifacts(state_dir, keychain);
        }
    }

    /// Verifies before mutating state that no Distress wipe is active or raced since
    /// `start_wipe_gen`, sweeping on-disk artifacts only while `distress_wiped` remains active so a
    /// stalled pre-Distress thread cannot destroy a subsequent post-Distress vault's pairings.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `state_dir` - Daemon private state root directory.
    /// * `keychain` - Active [`KeychainProvider`].
    /// * `start_wipe_gen` - `wipe_generation` value snapshotted at operation entry.
    ///
    /// # Returns
    /// * `Ok(())` when intact, or `Err(VaultError::AuthenticationFailed)` if Distress executed.
    fn ensure_not_distress_wiped(
        &self,
        state_dir: &Path,
        keychain: &dyn KeychainProvider,
        start_wipe_gen: u64,
    ) -> Result<(), VaultError> {
        if self.distress_wiped.load(Ordering::SeqCst) {
            self.clear_pending_ticket();
            {
                let mut cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                cache.clear();
            }
            wipe_browser_pairing_artifacts(state_dir, keychain);
            return Err(VaultError::AuthenticationFailed);
        }
        if self.wipe_generation.load(Ordering::SeqCst) != start_wipe_gen {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Verifies while continuously holding `registry_lock` right after writing a keychain master
    /// key or `registry.bin` that Distress did not fire mid-write, scrubbing the newly written
    /// pre-Distress key/registry artifacts if `distress_wiped` or `wipe_generation` advanced.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `state_dir` - Daemon private state root directory.
    /// * `keychain` - Active [`KeychainProvider`].
    /// * `start_wipe_gen` - `wipe_generation` value snapshotted while holding `registry_lock`.
    ///
    /// # Returns
    /// * `Ok(())` when intact, or `Err(VaultError::AuthenticationFailed)` after scrubbing raced writes.
    fn ensure_not_distress_wiped_after_write(
        &self,
        state_dir: &Path,
        keychain: &dyn KeychainProvider,
        start_wipe_gen: u64,
    ) -> Result<(), VaultError> {
        let distress_active = self.distress_wiped.load(Ordering::SeqCst);
        if distress_active || self.wipe_generation.load(Ordering::SeqCst) != start_wipe_gen {
            if distress_active {
                self.clear_pending_ticket();
            }
            {
                let mut cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                cache.clear();
            }
            wipe_browser_pairing_artifacts(state_dir, keychain);
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Mints a fresh 4-word EFF pairing code bound to `(profile_id, unlock_epoch)` valid for `120s`
    /// and at most `5` failed verification attempts.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `raw_label` - User-visible browser label (e.g., `"Chrome on MacBook"`).
    /// * `profile_id` - Currently unlocked vault profile UUID.
    /// * `unlock_epoch` - Monotonic `Session` unlock epoch at ticket creation time.
    /// * `now` - Monotonic timestamp anchor.
    /// * `now_unix` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    /// * `Ok((SensitiveString, i64, String))` containing `(pairing_code, expires_at_unix, sanitized_label)`,
    ///   or `Err(VaultError)` if Distress is active, `raw_label` is invalid, or CSPRNG sampling fails.
    pub fn begin_pairing(
        &self,
        raw_label: &str,
        profile_id: Uuid,
        unlock_epoch: u64,
        now: Instant,
        now_unix: i64,
    ) -> Result<(SensitiveString, i64, String), VaultError> {
        let start_wipe_gen = self.wipe_generation.load(Ordering::SeqCst);
        if self.distress_wiped.load(Ordering::SeqCst) {
            return Err(VaultError::AuthenticationFailed);
        }
        let label = sanitize_pairing_label(raw_label)?;
        let spec = PassphraseGeneratorSpec {
            words: 4,
            separator: '-',
            capitalize: false,
            include_number: false,
        };
        let mut code = generate_eff_passphrase(&spec)?;
        for _ in 0..8 {
            if !code.as_str().contains("yo-yo") {
                break;
            }
            code = generate_eff_passphrase(&spec)?;
        }
        let normalized = normalize_pairing_code(code.as_str())?;
        let code_digest = hash_pairing_code(normalized.as_str());
        let ttl_secs = i64::try_from(PAIRING_TICKET_TTL.as_secs()).unwrap_or(120);
        let expires_at_unix = now_unix.saturating_add(ttl_secs);
        let mut guard = self
            .pending_ticket
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.distress_wiped.load(Ordering::SeqCst)
            || self.wipe_generation.load(Ordering::SeqCst) != start_wipe_gen
        {
            *guard = None;
            return Err(VaultError::AuthenticationFailed);
        }
        *guard = Some(PendingPairingTicket {
            code_digest,
            label: label.clone(),
            profile_id,
            unlock_epoch,
            created_at: now,
            expires_at_unix,
            failed_attempts: 0,
        });
        Ok((SensitiveString::new(code.as_str()), expires_at_unix, label))
    }

    /// Redeems an active 4-word pairing ticket from a browser extension, verifying constant-time
    /// code equality and `(current_profile_id, current_unlock_epoch)` continuity before persisting
    /// a fresh 256-bit HMAC secret bound to `(ticket.profile_id, canonical_origin)`.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `state_dir` - Daemon private state root directory.
    /// * `keychain` - Active [`KeychainProvider`].
    /// * `raw_extension_origin` - Browser-enforced caller origin (`chrome-extension://...`, `moz-extension://...`, or `moz-addon://...`).
    /// * `submitted_code` - User-entered 4-word pairing code.
    /// * `browser_label_hint` - Optional fallback browser label from the extension UI.
    /// * `current_resident_epoch` - Currently unlocked `(profile_id, unlock_epoch)` from `Session`.
    /// * `now` - Monotonic timestamp for TTL evaluation.
    /// * `now_unix` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    /// * `Ok((BrowserPairingView, SensitiveString))` containing the non-secret pairing summary and
    ///   one-time unpadded Base64 256-bit HMAC secret, or `Err(VaultError::AuthenticationFailed)`.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_pairing(
        &self,
        state_dir: &Path,
        keychain: &dyn KeychainProvider,
        raw_extension_origin: &str,
        submitted_code: &str,
        browser_label_hint: Option<&str>,
        current_resident_epoch: Option<(Uuid, u64)>,
        now: Instant,
        now_unix: i64,
    ) -> Result<(BrowserPairingView, SensitiveString), VaultError> {
        let start_wipe_gen = self.wipe_generation.load(Ordering::SeqCst);
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;

        let (canonical_origin, family) = validate_extension_origin(raw_extension_origin)?;
        let normalized_code =
            normalize_pairing_code(submitted_code).map_err(|_| VaultError::AuthenticationFailed)?;
        let candidate_digest = hash_pairing_code(normalized_code.as_str());

        let (bound_profile_id, approved_label) = {
            let mut ticket_guard = self
                .pending_ticket
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(ticket) = ticket_guard.as_mut() else {
                return Err(VaultError::AuthenticationFailed);
            };
            if now.saturating_duration_since(ticket.created_at) > PAIRING_TICKET_TTL
                || current_resident_epoch != Some((ticket.profile_id, ticket.unlock_epoch))
            {
                *ticket_guard = None;
                return Err(VaultError::AuthenticationFailed);
            }
            if !bool::from(candidate_digest.ct_eq(&ticket.code_digest)) {
                ticket.failed_attempts = ticket.failed_attempts.saturating_add(1);
                if ticket.failed_attempts >= MAX_PAIRING_TICKET_ATTEMPTS {
                    *ticket_guard = None;
                }
                return Err(VaultError::AuthenticationFailed);
            }
            let pid = ticket.profile_id;
            let label = ticket.label.clone();
            *ticket_guard = None;
            (pid, label)
        };

        let final_label = if approved_label.is_empty() {
            browser_label_hint
                .and_then(|hint| sanitize_pairing_label(hint).ok())
                .unwrap_or_else(|| match family {
                    BrowserExtensionFamily::Chromium => "Chromium Extension".to_owned(),
                    BrowserExtensionFamily::Firefox => "Firefox Extension".to_owned(),
                })
        } else {
            approved_label
        };

        let mut raw_secret = Zeroizing::new([0u8; 32]);
        getrandom::fill(raw_secret.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        let secret_base64 = Zeroizing::new(STANDARD_NO_PAD.encode(raw_secret.as_slice()));

        let _reg_guard = self
            .registry_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
        let mut registry = self.load_registry_locked(state_dir, keychain, start_wipe_gen)?;

        // Replace any older pairing for the exact same `(profile_id, extension_origin)` pair so
        // re-pairing rotates keys cleanly without evicting pairings belonging to other profiles.
        registry.entries.retain(|entry| {
            !(entry.profile_id == bound_profile_id && entry.extension_origin == canonical_origin)
        });
        if registry.entries.len() >= MAX_BROWSER_PAIRINGS {
            return Err(VaultError::Crypto(
                "maximum paired browser extensions reached; revoke an unused browser first",
            ));
        }

        let min_timestamp_ms = now_unix
            .saturating_mul(1000)
            .saturating_sub(MAX_BROWSER_AUTH_SKEW_MS);
        let entry = StoredBrowserPairing {
            pairing_id: Uuid::new_v4(),
            profile_id: bound_profile_id,
            label: final_label,
            browser_family: family.as_str().to_owned(),
            extension_origin: canonical_origin,
            hmac_secret_base64: secret_base64.as_str().to_owned(),
            created_at_unix: now_unix,
            last_used_at_unix: Some(now_unix),
            highest_seq: 0,
            replay_window_bitmap: 0,
            min_timestamp_ms,
            last_flushed_seq: 0,
        };
        let view = entry.to_view();
        registry.entries.push(entry);
        self.save_registry_locked(state_dir, keychain, &registry, start_wipe_gen)?;

        Ok((view, SensitiveString::new(secret_base64.as_str())))
    }

    /// Lists non-secret browser extension pairings strictly bound to `profile_id`.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `state_dir` - Daemon private state root directory.
    /// * `keychain` - Active [`KeychainProvider`].
    /// * `profile_id` - Unlocked vault profile UUID whose pairings should be listed.
    ///
    /// # Returns
    /// * `Ok(Vec<BrowserPairingView>)` belonging to `profile_id`, or `Err(VaultError)`.
    pub fn list_pairings(
        &self,
        state_dir: &Path,
        keychain: &dyn KeychainProvider,
        profile_id: Uuid,
    ) -> Result<Vec<BrowserPairingView>, VaultError> {
        let start_wipe_gen = self.wipe_generation.load(Ordering::SeqCst);
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
        let _reg_guard = self
            .registry_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
        let registry = self.load_registry_locked(state_dir, keychain, start_wipe_gen)?;
        Ok(registry
            .entries
            .iter()
            .filter(|entry| entry.profile_id == profile_id)
            .map(StoredBrowserPairing::to_view)
            .collect())
    }

    /// Revokes `pairing_id` from the encrypted registry strictly when it belongs to `profile_id`.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `state_dir` - Daemon private state root directory.
    /// * `keychain` - Active [`KeychainProvider`].
    /// * `profile_id` - Unlocked vault profile UUID authorized to revoke its own pairings.
    /// * `pairing_id` - Target browser pairing UUID to remove.
    ///
    /// # Returns
    /// * `Ok(())` when `pairing_id` belonged to `profile_id` and was removed, or
    ///   `Err(VaultError::ItemNotFound)` if absent or owned by another profile.
    pub fn revoke_pairing(
        &self,
        state_dir: &Path,
        keychain: &dyn KeychainProvider,
        profile_id: Uuid,
        pairing_id: Uuid,
    ) -> Result<(), VaultError> {
        let start_wipe_gen = self.wipe_generation.load(Ordering::SeqCst);
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
        self.clear_pending_ticket();
        let _reg_guard = self
            .registry_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
        let mut registry = self.load_registry_locked(state_dir, keychain, start_wipe_gen)?;
        let before = registry.entries.len();
        registry
            .entries
            .retain(|entry| !(entry.pairing_id == pairing_id && entry.profile_id == profile_id));
        if registry.entries.len() == before {
            return Err(VaultError::ItemNotFound(pairing_id));
        }
        self.save_registry_locked(state_dir, keychain, &registry, start_wipe_gen)?;
        Ok(())
    }

    /// Verifies a length-prefixed `coyote-browser-hmac-v2` request signature atomically under
    /// `registry_lock` while enforcing `+/- 60,000 ms` clock-skew bounds, monotonic timestamp
    /// floors, and the persisted 64-slot sliding sequence replay bitmap (`0` keychain subprocesses
    /// when warm).
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `state_dir` - Daemon private state root directory.
    /// * `keychain` - Active [`KeychainProvider`].
    /// * `caller_extension_origin` - Browser-enforced caller origin passed by `coyote-nm-host`.
    /// * `auth` - Signed [`BrowserRequestAuth`] envelope (`seq >= 1`).
    /// * `fields` - Full canonical [`BrowserHmacFields`] for the operation.
    /// * `now_unix_ms` - Current server Unix wall-clock time in milliseconds.
    ///
    /// # Returns
    /// * `Ok(BrowserPairingView)` (including bound `profile_id`) on valid, un-replayed signature,
    ///   or `Err(VaultError::AuthenticationFailed)` otherwise.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_authenticated_request(
        &self,
        state_dir: &Path,
        keychain: &dyn KeychainProvider,
        caller_extension_origin: &str,
        auth: &BrowserRequestAuth,
        fields: &BrowserHmacFields<'_>,
        now_unix_ms: i64,
    ) -> Result<BrowserPairingView, VaultError> {
        let start_wipe_gen = self.wipe_generation.load(Ordering::SeqCst);
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;

        if auth.seq == 0 {
            return Err(VaultError::AuthenticationFailed);
        }
        let (canonical_caller, _) = validate_extension_origin(caller_extension_origin)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let (canonical_auth_origin, _) = validate_extension_origin(&auth.extension_origin)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !bool::from(
            canonical_caller
                .as_bytes()
                .ct_eq(canonical_auth_origin.as_bytes()),
        ) {
            return Err(VaultError::AuthenticationFailed);
        }

        let skew_ms = now_unix_ms
            .checked_sub(auth.timestamp_ms)
            .and_then(i64::checked_abs)
            .ok_or(VaultError::AuthenticationFailed)?;
        if skew_ms > MAX_BROWSER_AUTH_SKEW_MS {
            return Err(VaultError::AuthenticationFailed);
        }

        let nonce_lower = validate_nonce_32_hex(&auth.nonce_hex)?;
        let provided_tag = decode_hmac_tag_base64(auth.signature_base64.as_str())?;

        let _reg_guard = self
            .registry_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
        let mut registry = self
            .load_registry_locked(state_dir, keychain, start_wipe_gen)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let Some(entry) = registry
            .entries
            .iter_mut()
            .find(|item| item.pairing_id == auth.pairing_id)
        else {
            return Err(VaultError::AuthenticationFailed);
        };

        if !bool::from(
            entry
                .extension_origin
                .as_bytes()
                .ct_eq(canonical_caller.as_bytes()),
        ) {
            return Err(VaultError::AuthenticationFailed);
        }

        let created_floor_ms = entry
            .created_at_unix
            .saturating_mul(1000)
            .saturating_sub(MAX_BROWSER_AUTH_SKEW_MS);
        if auth.timestamp_ms < created_floor_ms || auth.timestamp_ms < entry.min_timestamp_ms {
            return Err(VaultError::AuthenticationFailed);
        }

        let decoded = Zeroizing::new(
            STANDARD_NO_PAD
                .decode(entry.hmac_secret_base64.as_bytes())
                .map_err(|_| VaultError::AuthenticationFailed)?,
        );
        if decoded.len() != 32 {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut secret_bytes = Zeroizing::new([0u8; 32]);
        secret_bytes.copy_from_slice(decoded.as_slice());

        let expected_tag = Zeroizing::new(compute_browser_request_hmac(
            &secret_bytes,
            auth.pairing_id,
            entry.profile_id,
            &canonical_caller,
            auth.seq,
            auth.timestamp_ms,
            &nonce_lower,
            fields,
        )?);
        if !bool::from(provided_tag.ct_eq(expected_tag.as_slice())) {
            return Err(VaultError::AuthenticationFailed);
        }

        // Enforce 64-slot sliding sequence replay window atomically after HMAC verification.
        let (next_highest_seq, next_bitmap) = if auth.seq > entry.highest_seq {
            let shift = auth.seq - entry.highest_seq;
            let bitmap = if shift >= REPLAY_WINDOW_SLOTS {
                1u64
            } else {
                (entry.replay_window_bitmap << shift) | 1u64
            };
            (auth.seq, bitmap)
        } else {
            let delta = entry.highest_seq - auth.seq;
            if delta >= REPLAY_WINDOW_SLOTS {
                return Err(VaultError::AuthenticationFailed);
            }
            let mask = 1u64 << delta;
            if (entry.replay_window_bitmap & mask) != 0 {
                return Err(VaultError::AuthenticationFailed);
            }
            (entry.highest_seq, entry.replay_window_bitmap | mask)
        };

        entry.highest_seq = next_highest_seq;
        entry.replay_window_bitmap = next_bitmap;
        entry.min_timestamp_ms = entry
            .min_timestamp_ms
            .max(auth.timestamp_ms.saturating_sub(MAX_BROWSER_AUTH_SKEW_MS));
        entry.last_used_at_unix = Some(now_unix_ms.div_euclid(1000));
        let view = entry.to_view();
        let read_only_op = matches!(
            fields.operation,
            "status" | "list_candidates" | "list_passkey_candidates"
        );
        let should_flush =
            !read_only_op || entry.highest_seq.saturating_sub(entry.last_flushed_seq) >= 16;

        if should_flush {
            self.save_registry_locked(state_dir, keychain, &registry, start_wipe_gen)
                .map_err(|_| VaultError::AuthenticationFailed)?;
        } else {
            let updated_in_cache = {
                let mut cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some((_, _, ref mut cached_reg)) = cache.snapshot {
                    *cached_reg = registry.clone();
                    cache.dirty = true;
                    true
                } else {
                    false
                }
            };
            if !updated_in_cache {
                self.save_registry_locked(state_dir, keychain, &registry, start_wipe_gen)
                    .map_err(|_| VaultError::AuthenticationFailed)?;
            }
        }
        Ok(view)
    }

    /// Loads or initializes the 256-bit browser pairing master key into the coordinator's cached
    /// [`LockedKey`], routing `!keychain.is_available()` to `browser_pairing_fallback_*` across all
    /// providers and avoiding OS keychain subprocesses once warm.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `state_dir` - Daemon private state root directory.
    /// * `keychain` - Active [`KeychainProvider`].
    /// * `create_if_missing` - Mint and persist a fresh 32-byte master key when absent.
    /// * `start_wipe_gen` - `wipe_generation` snapshotted at operation entry.
    ///
    /// # Returns
    /// * `Ok(true)` when `self.cache.master_key` is populated, `Ok(false)` when absent and
    ///   `!create_if_missing`, or `Err(VaultError)`.
    fn ensure_cached_master_key_locked(
        &self,
        state_dir: &Path,
        keychain: &dyn KeychainProvider,
        create_if_missing: bool,
        start_wipe_gen: u64,
    ) -> Result<bool, VaultError> {
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
        {
            let cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if cache.master_key.is_some() {
                return Ok(true);
            }
        }

        let loaded = if keychain.is_available() {
            keychain
                .load_browser_pairing_key()
                .or_else(|_| browser_pairing_fallback_load(state_dir))
        } else {
            browser_pairing_fallback_load(state_dir)
        };

        let mut raw_key = match loaded {
            Ok(existing) => existing,
            Err(_) if !create_if_missing => return Ok(false),
            Err(_) => {
                let mut fresh = Zeroizing::new([0u8; 32]);
                getrandom::fill(fresh.as_mut_slice()).map_err(|_| VaultError::Rng)?;
                self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
                if keychain.is_available() {
                    keychain.store_browser_pairing_key(&fresh)?;
                } else {
                    browser_pairing_fallback_store(state_dir, &fresh)?;
                    let verify = browser_pairing_fallback_load(state_dir)?;
                    if !bool::from(verify.as_slice().ct_eq(fresh.as_slice())) {
                        return Err(VaultError::Crypto(
                            "browser pairing fallback key read-back failed",
                        ));
                    }
                }
                fresh
            }
        };

        let locked = LockedKey::from_mut_array(&mut raw_key)?;
        self.ensure_not_distress_wiped_after_write(state_dir, keychain, start_wipe_gen)?;
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.master_key = Some(locked);
        Ok(true)
    }

    /// Loads and authenticates `<state_dir>/browser-pairings/registry.bin` while holding
    /// `registry_lock`, reusing the verified in-memory snapshot whenever `RegistryFileStamp` matches.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `state_dir` - Daemon private state root directory.
    /// * `keychain` - Active [`KeychainProvider`].
    /// * `start_wipe_gen` - `wipe_generation` snapshotted at operation entry.
    ///
    /// # Returns
    /// * `Ok(StoredPairingRegistry)` (empty when `registry.bin` does not yet exist), or
    ///   `Err(VaultError)` if Distress tripped, tampered, symlinked, or missing its master key.
    fn load_registry_locked(
        &self,
        state_dir: &Path,
        keychain: &dyn KeychainProvider,
        start_wipe_gen: u64,
    ) -> Result<StoredPairingRegistry, VaultError> {
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
        let path = registry_file_path(state_dir);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                cache.snapshot = None;
                cache.dirty = false;
                return Ok(StoredPairingRegistry::default());
            }
            Err(err) => return Err(VaultError::Io(err)),
        };
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() == 0
            || meta.len() > MAX_PAIRING_REGISTRY_FILE_BYTES
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let stamp = RegistryFileStamp::from_metadata(&meta);
        {
            let cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if cache.master_key.is_some()
                && let Some((ref cached_path, cached_stamp, ref cached_reg)) = cache.snapshot
                && cached_path == &path
                && cached_stamp == stamp
            {
                let cloned = cached_reg.clone();
                drop(cache);
                self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
                return Ok(cloned);
            }
        }

        if !self.ensure_cached_master_key_locked(state_dir, keychain, false, start_wipe_gen)? {
            return Err(VaultError::AuthenticationFailed);
        }
        let raw = Zeroizing::new(fs::read(&path)?);
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;

        let envelope: SealedPairingRegistryEnvelope =
            serde_json::from_slice(&raw).map_err(|_| VaultError::AuthenticationFailed)?;
        if envelope.version != 2 {
            return Err(VaultError::AuthenticationFailed);
        }
        let salt_vec = STANDARD_NO_PAD
            .decode(envelope.salt_base64.as_bytes())
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let salt: [u8; 32] = salt_vec
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let nonce_vec = STANDARD_NO_PAD
            .decode(envelope.nonce_base64.as_bytes())
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let nonce: [u8; 12] = nonce_vec
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let ciphertext = STANDARD_NO_PAD
            .decode(envelope.ciphertext_base64.as_bytes())
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let derived_envelope = DerivedAeadEnvelope {
            salt,
            nonce,
            ciphertext,
        };

        let plaintext = {
            let cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(ref locked_key) = cache.master_key else {
                return Err(VaultError::AuthenticationFailed);
            };
            aead_open_with_subkey(
                locked_key.expose(),
                PAIRING_REGISTRY_HKDF_INFO,
                &derived_envelope,
                PAIRING_REGISTRY_AAD,
            )?
        };
        let mut decoded: StoredPairingRegistry =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
        if decoded.entries.len() > MAX_BROWSER_PAIRINGS {
            return Err(VaultError::AuthenticationFailed);
        }
        for item in &mut decoded.entries {
            item.last_flushed_seq = item.highest_seq;
        }
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
        {
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.snapshot = Some((path, stamp, decoded.clone()));
            cache.dirty = false;
        }
        Ok(decoded)
    }

    /// Seals and atomically persists `registry` to `<state_dir>/browser-pairings/registry.bin`
    /// (`0600`) while holding `registry_lock`, aborting and scrubbing artifacts if Distress raced.
    ///
    /// # Arguments
    /// * `&self` - Browser bridge coordinator.
    /// * `state_dir` - Daemon private state root directory.
    /// * `keychain` - Active [`KeychainProvider`].
    /// * `registry` - [`StoredPairingRegistry`] to persist.
    /// * `start_wipe_gen` - `wipe_generation` snapshotted at operation entry.
    ///
    /// # Returns
    /// * `Ok(())` once atomically persisted (or cleaned up when empty), or `Err(VaultError)`.
    fn save_registry_locked(
        &self,
        state_dir: &Path,
        keychain: &dyn KeychainProvider,
        registry: &StoredPairingRegistry,
        start_wipe_gen: u64,
    ) -> Result<(), VaultError> {
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;
        let path = registry_file_path(state_dir);
        if registry.entries.is_empty() {
            match zero_wipe_and_remove_file(&path) {
                Ok(()) => {}
                Err(VaultError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
            let _ = keychain.delete_browser_pairing_key();
            let _ = browser_pairing_fallback_delete(state_dir);
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.clear();
            return Ok(());
        }
        let dir = path
            .parent()
            .ok_or(VaultError::Crypto("invalid browser pairing directory"))?;
        create_private_directory(dir)?;
        if path
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(VaultError::Crypto(
                "browser pairing registry target must not be a symlink",
            ));
        }

        if !self.ensure_cached_master_key_locked(state_dir, keychain, true, start_wipe_gen)? {
            return Err(VaultError::Crypto(
                "failed to initialize browser pairing key",
            ));
        }
        let json =
            Zeroizing::new(serde_json::to_vec(registry).map_err(|_| VaultError::Serialization)?);
        let derived = {
            let cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(ref locked_key) = cache.master_key else {
                return Err(VaultError::AuthenticationFailed);
            };
            aead_seal_with_subkey(
                locked_key.expose(),
                PAIRING_REGISTRY_HKDF_INFO,
                &json,
                PAIRING_REGISTRY_AAD,
            )?
        };
        let envelope = SealedPairingRegistryEnvelope {
            version: 2,
            salt_base64: STANDARD_NO_PAD.encode(derived.salt),
            nonce_base64: STANDARD_NO_PAD.encode(derived.nonce),
            ciphertext_base64: STANDARD_NO_PAD.encode(derived.ciphertext),
        };
        let encoded = serde_json::to_vec(&envelope).map_err(|_| VaultError::Serialization)?;
        self.ensure_not_distress_wiped(state_dir, keychain, start_wipe_gen)?;

        let tmp = dir.join(format!(".registry-{}.tmp", Uuid::new_v4()));
        let res = (|| -> Result<(), VaultError> {
            write_new_private_file(&tmp, &encoded)?;
            self.ensure_not_distress_wiped_after_write(state_dir, keychain, start_wipe_gen)?;
            crate::atomic_fs::replace_file(&tmp, &path)?;
            Ok(())
        })();
        if res.is_err() {
            let _ = zero_wipe_and_remove_file(&tmp);
            return res;
        }
        self.ensure_not_distress_wiped_after_write(state_dir, keychain, start_wipe_gen)?;
        if let Ok(meta) = fs::symlink_metadata(&path) {
            let stamp = RegistryFileStamp::from_metadata(&meta);
            let mut persisted = registry.clone();
            for item in &mut persisted.entries {
                item.last_flushed_seq = item.highest_seq;
            }
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.snapshot = Some((path, stamp, persisted));
            cache.dirty = false;
        }
        Ok(())
    }
}

/// Formats [`BrowserSecretGeneratorKind`] into its canonical `coyote-browser-hmac-v2` field #12
/// representation (`"pw:<len>:<0|1_lc>:<0|1_uc>:<0|1_dig>:<0|1_sym>"` or
/// `"pp:<words>:<sep_byte_hex>:<0|1_cap>:<0|1_num>"`).
///
/// # Arguments
/// * `kind` - Requested [`BrowserSecretGeneratorKind`].
///
/// # Returns
/// * Canonical ASCII generator specification `String`.
pub fn canonical_generator_spec(kind: BrowserSecretGeneratorKind) -> String {
    match kind {
        BrowserSecretGeneratorKind::Password {
            length,
            uppercase,
            lowercase,
            digits,
            symbols,
        } => format!(
            "pw:{}:{}:{}:{}:{}",
            length,
            u8::from(lowercase),
            u8::from(uppercase),
            u8::from(digits),
            u8::from(symbols),
        ),
        BrowserSecretGeneratorKind::Passphrase {
            word_count,
            capitalize,
            include_digit,
        } => format!(
            "pp:{}:{:02x}:{}:{}",
            word_count,
            b'-',
            u8::from(capitalize),
            u8::from(include_digit),
        ),
    }
}

/// Appends one canonical little-endian length-prefixed field (`u32::to_le_bytes(len) || bytes`) into `mac`.
///
/// # Arguments
/// * `mac` - Active `HMAC-SHA256` state.
/// * `field` - UTF-8 byte slice for the current field.
///
/// # Returns
/// * `Ok(())` on valid `u32` field length, or `Err(VaultError::Serialization)` on length overflow.
fn update_hmac_len_prefixed(mac: &mut HmacSha256, field: &[u8]) -> Result<(), VaultError> {
    let len = u32::try_from(field.len()).map_err(|_| VaultError::Serialization)?;
    mac.update(&len.to_le_bytes());
    mac.update(field);
    Ok(())
}

/// Computes the canonical 16-field length-prefixed `coyote-browser-hmac-v2` `HMAC-SHA256` tag over
/// a browser extension request envelope.
///
/// # Arguments
/// * `secret` - 32-byte per-pairing HMAC secret.
/// * `pairing_id` - Paired browser UUID (formatted as lowercase hyphenated ASCII).
/// * `profile_id` - Bound vault profile UUID (formatted as lowercase hyphenated ASCII).
/// * `canonical_extension_origin` - Canonical `chrome-extension://<id>`, `moz-extension://<uuid>`, or `moz-addon://<id>`.
/// * `seq` - Monotonic request sequence number (`>= 1`).
/// * `timestamp_ms` - Signed Unix timestamp in milliseconds.
/// * `nonce_hex_lower` - 32-character lowercase hex request nonce.
/// * `fields` - Full canonical [`BrowserHmacFields`] for the operation.
///
/// # Returns
/// * `Ok([u8; 32])` containing the 32-byte `HMAC-SHA256` tag, or `Err(VaultError)`.
#[allow(clippy::too_many_arguments)]
pub fn compute_browser_request_hmac(
    secret: &[u8; 32],
    pairing_id: Uuid,
    profile_id: Uuid,
    canonical_extension_origin: &str,
    seq: u64,
    timestamp_ms: i64,
    nonce_hex_lower: &str,
    fields: &BrowserHmacFields<'_>,
) -> Result<[u8; 32], VaultError> {
    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|_| VaultError::Crypto("invalid hmac key"))?;
    let pairing_str = Zeroizing::new(pairing_id.to_string());
    let profile_str = Zeroizing::new(profile_id.to_string());
    let seq_str = Zeroizing::new(seq.to_string());
    let ts_str = Zeroizing::new(timestamp_ms.to_string());

    update_hmac_len_prefixed(&mut mac, b"coyote-browser-hmac-v2")?;
    update_hmac_len_prefixed(&mut mac, pairing_str.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, profile_str.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, canonical_extension_origin.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, seq_str.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, ts_str.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, nonce_hex_lower.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, fields.operation.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, fields.tab_origin.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, fields.target_id.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, fields.search_query.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, fields.generator_spec.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, fields.alias_kind.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, fields.title.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, fields.username.as_bytes())?;
    update_hmac_len_prefixed(&mut mac, fields.password.as_bytes())?;

    let mut digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    digest.as_mut_slice().zeroize();
    Ok(out)
}

/// Validates and canonicalizes a browser WebExtension origin (`chrome-extension://<32-a..p>`,
/// `moz-extension://<uuid>`, or `moz-addon://<gecko-id>`), stripping any single trailing slash.
///
/// # Arguments
/// * `raw_origin` - Raw origin string from browser Native Messaging `argv` or pairing payload.
///
/// # Returns
/// * `Ok((String, BrowserExtensionFamily))` containing the canonical lowercase origin without a
///   trailing slash and its browser family, or `Err(VaultError::Serialization)` if malformed.
pub fn validate_extension_origin(
    raw_origin: &str,
) -> Result<(String, BrowserExtensionFamily), VaultError> {
    let trimmed = raw_origin.trim();
    let without_slash = trimmed.strip_suffix('/').unwrap_or(trimmed);
    if without_slash.is_empty() || without_slash.len() > MAX_EXTENSION_ORIGIN_BYTES {
        return Err(VaultError::Serialization);
    }
    if let Some(chrome_id) = without_slash.strip_prefix("chrome-extension://") {
        let valid = validate_chrome_extension_id(chrome_id)?;
        return Ok((
            format!("chrome-extension://{valid}"),
            BrowserExtensionFamily::Chromium,
        ));
    }
    if let Some(moz_uuid) = without_slash.strip_prefix("moz-extension://") {
        let parsed = Uuid::try_parse(moz_uuid).map_err(|_| VaultError::Serialization)?;
        if moz_uuid.len() != 36 {
            return Err(VaultError::Serialization);
        }
        return Ok((
            format!("moz-extension://{parsed}"),
            BrowserExtensionFamily::Firefox,
        ));
    }
    if let Some(moz_addon) = without_slash.strip_prefix("moz-addon://") {
        let valid = validate_firefox_extension_id(moz_addon)?;
        return Ok((
            format!("moz-addon://{valid}"),
            BrowserExtensionFamily::Firefox,
        ));
    }
    Err(VaultError::Serialization)
}

/// Validates a 32-character Chromium WebExtension public-key-derived ID (`'a'..='p'`), performing a
/// clean two-step strip of any optional `"chrome-extension://"` prefix and trailing `'/'`.
///
/// # Arguments
/// * `raw_id` - Candidate Chrome/Chromium extension ID (or `chrome-extension://<id>[/]`).
///
/// # Returns
/// * `Ok(String)` containing the 32-character lowercase `'a'..='p'` ID, or `Err(VaultError::Serialization)`.
pub fn validate_chrome_extension_id(raw_id: &str) -> Result<String, VaultError> {
    let trimmed = raw_id.trim();
    let after_prefix = trimmed
        .strip_prefix("chrome-extension://")
        .unwrap_or(trimmed);
    let body = after_prefix.strip_suffix('/').unwrap_or(after_prefix);
    let lower = body.to_ascii_lowercase();
    if lower.len() != 32 || !lower.bytes().all(|b| matches!(b, b'a'..=b'p')) {
        return Err(VaultError::Serialization);
    }
    Ok(lower)
}

/// Validates and lowercases a Firefox Gecko add-on identifier (`{<36-char-uuid>}` or
/// `<local>@<domain>` up to `128` ASCII bytes).
///
/// # Arguments
/// * `raw_id` - Candidate Mozilla add-on ID string.
///
/// # Returns
/// * `Ok(String)` containing the canonical lowercase add-on identifier, or `Err(VaultError::Serialization)`.
pub fn validate_firefox_extension_id(raw_id: &str) -> Result<String, VaultError> {
    let trimmed = raw_id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(VaultError::Serialization);
    }
    if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        if inner.len() != 36 {
            return Err(VaultError::Serialization);
        }
        let parsed = Uuid::try_parse(inner).map_err(|_| VaultError::Serialization)?;
        return Ok(format!("{{{parsed}}}"));
    }
    let lower = trimmed.to_ascii_lowercase();
    let Some((local, domain)) = lower.split_once('@') else {
        return Err(VaultError::Serialization);
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(VaultError::Serialization);
    }
    let valid_part = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    };
    if !valid_part(local) || !valid_part(domain) {
        return Err(VaultError::Serialization);
    }
    Ok(lower)
}

/// Strips Windows `\\?\` extended-length verbatim prefixes (`\\?\UNC\server\share` ->
/// `\\server\share` and `\\?\C:\...` -> `C:\...`) so Chrome, Firefox, and `System32\reg.exe`
/// receive standard Win32 paths.
///
/// # Arguments
/// * `raw_path` - Canonicalized UTF-8 filesystem path string.
///
/// # Returns
/// * Normalized UTF-8 `String` without a leading `\\?\` verbatim prefix.
fn strip_windows_verbatim_prefix(raw_path: &str) -> String {
    if let Some(unc_tail) = raw_path
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw_path.strip_prefix(r"\\?\unc\"))
    {
        return format!(r"\\{unc_tail}");
    }
    if let Some(drive_tail) = raw_path.strip_prefix(r"\\?\") {
        return drive_tail.to_owned();
    }
    raw_path.to_owned()
}

/// Installs per-user Chrome, Chromium, Brave, Edge, Vivaldi, Arc (macOS), Firefox, and LibreWolf
/// Native Messaging host JSON manifests pointing at `coyote-nm-host` (and writes
/// `HKCU\Software\...\NativeMessagingHosts` keys on Windows), serializing concurrent callers under
/// `NM_MANIFEST_INSTALL_LOCK`.
///
/// # Arguments
/// * `chrome_extension_ids` - Validated or raw (optionally comma/whitespace-separated) 32-char Chrome extension IDs to allowlist and merge with any valid existing origins.
/// * `firefox_extension_ids` - Validated or raw Firefox add-on IDs (always defaults to [`DEFAULT_FIREFOX_EXTENSION_ID`] when empty).
/// * `explicit_host_binary` - Optional explicit path to `coyote-nm-host` (`None` resolves sibling of `current_exe()`).
/// * `override_user_home` - Optional test-only home directory override (`None` uses current user's OS profile directories).
///
/// # Returns
/// * `Ok((PathBuf, Vec<PathBuf>))` pairing the normalized `coyote-nm-host` executable path with every
///   written manifest path, or `Err(VaultError)` on invalid IDs, missing binary, or I/O failure.
pub fn install_native_messaging_manifests(
    chrome_extension_ids: &[String],
    firefox_extension_ids: &[String],
    explicit_host_binary: Option<&Path>,
    override_user_home: Option<&Path>,
) -> Result<(PathBuf, Vec<PathBuf>), VaultError> {
    let _install_guard = NM_MANIFEST_INSTALL_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let host_binary = resolve_nm_host_binary(explicit_host_binary)?;
    #[cfg(target_os = "macos")]
    if explicit_host_binary.is_none() && host_binary.starts_with(Path::new("/Volumes")) {
        return Err(VaultError::Crypto(
            "Move Coyote Vault.app to /Applications before registering browser Native Messaging manifests so the bridge stays connected after ejecting the disk image",
        ));
    }
    let raw_host_str = host_binary.to_str().ok_or(VaultError::Crypto(
        "native messaging host path must be valid UTF-8",
    ))?;
    let host_path_str = strip_windows_verbatim_prefix(raw_host_str);
    let normalized_host_binary = PathBuf::from(&host_path_str);

    let mut clean_chrome = Vec::new();
    for raw in chrome_extension_ids {
        for token in raw.split(|ch: char| ch == ',' || ch.is_ascii_whitespace()) {
            if token.is_empty() {
                continue;
            }
            let id = validate_chrome_extension_id(token).map_err(|_| {
                VaultError::Crypto("invalid Chrome extension ID (expected 32 a-p characters)")
            })?;
            let origin = format!("chrome-extension://{id}/");
            if !clean_chrome.contains(&origin) {
                clean_chrome.push(origin);
            }
        }
    }

    let mut clean_firefox = Vec::new();
    for raw in firefox_extension_ids {
        for token in raw.split(|ch: char| ch == ',' || ch.is_ascii_whitespace()) {
            if token.is_empty() {
                continue;
            }
            let id = validate_firefox_extension_id(token)
                .map_err(|_| VaultError::Crypto("invalid Firefox extension add-on ID"))?;
            if !clean_firefox.contains(&id) {
                clean_firefox.push(id);
            }
        }
    }
    if clean_firefox.is_empty() {
        clean_firefox.push(DEFAULT_FIREFOX_EXTENSION_ID.to_owned());
    }

    let firefox_json = Some(
        serde_json::to_vec_pretty(&serde_json::json!({
            "name": NATIVE_MESSAGING_HOST_NAME,
            "description": "Coyote Vault Zero-Knowledge Native Messaging Bridge",
            "path": host_path_str,
            "type": "stdio",
            "allowed_extensions": clean_firefox,
        }))
        .map_err(|_| VaultError::Serialization)?,
    );

    let written = write_platform_nm_manifests(
        &host_path_str,
        &clean_chrome,
        firefox_json.as_deref(),
        override_user_home,
    )?;
    Ok((normalized_host_binary, written))
}

/// Resolves and canonicalizes the `coyote-nm-host` executable next to `coyoted`/`coyote` (or from
/// `explicit_path`), rejecting missing targets, directories, or group/world-writable binaries (`mode & 0o022 != 0`).
///
/// # Arguments
/// * `explicit_path` - Optional caller-supplied path to `coyote-nm-host`.
///
/// # Returns
/// * `Ok(PathBuf)` canonical normalized executable path, or `Err(VaultError)` if absent or untrusted.
pub fn resolve_nm_host_binary(explicit_path: Option<&Path>) -> Result<PathBuf, VaultError> {
    let candidate = if let Some(path) = explicit_path {
        path.to_path_buf()
    } else {
        let exe = std::env::current_exe()?;
        let canonical_exe = fs::canonicalize(&exe).unwrap_or(exe);
        let dir = canonical_exe.parent().ok_or(VaultError::Crypto(
            "unable to resolve daemon executable directory",
        ))?;
        #[cfg(windows)]
        let name = "coyote-nm-host.exe";
        #[cfg(not(windows))]
        let name = "coyote-nm-host";
        dir.join(name)
    };

    let canonical = fs::canonicalize(&candidate).map_err(|_| {
        VaultError::Crypto("coyote-nm-host binary not found next to coyote/coyoted executable")
    })?;
    let meta = fs::metadata(&canonical)?;
    if !meta.is_file() {
        return Err(VaultError::Crypto(
            "coyote-nm-host path does not point to a regular executable file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(VaultError::Crypto(
                "refusing group-writable or world-writable coyote-nm-host executable",
            ));
        }
        if mode & 0o111 == 0 {
            return Err(VaultError::Crypto(
                "coyote-nm-host binary is not executable",
            ));
        }
    }
    if let Some(utf8) = canonical.to_str() {
        return Ok(PathBuf::from(strip_windows_verbatim_prefix(utf8)));
    }
    Ok(canonical)
}

/// Canonicalizes a user home or config root directory once at entry by resolving its deepest
/// existing ancestor (so Nix `home-manager` or Fedora Silverblue `/home -> /var/home` base symlinks
/// resolve to their real target directory without failing root symlink checks).
///
/// # Arguments
/// * `raw` - Candidate base directory path (`HOME`, `XDG_CONFIG_HOME`, or `LOCALAPPDATA`).
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized base directory path, or `Err(VaultError)` if no existing directory
///   ancestor can be resolved.
fn canonicalize_base_directory(raw: &Path) -> Result<PathBuf, VaultError> {
    let mut probe = raw;
    loop {
        match fs::metadata(probe) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(VaultError::Crypto(
                        "native messaging base path is not a directory",
                    ));
                }
                let canonical_ancestor = fs::canonicalize(probe)?;
                return match raw.strip_prefix(probe) {
                    Ok(suffix) if !suffix.as_os_str().is_empty() => {
                        Ok(canonical_ancestor.join(suffix))
                    }
                    _ => Ok(canonical_ancestor),
                };
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(parent) = probe.parent() else {
                    return Err(VaultError::Io(err));
                };
                if parent == probe || parent.as_os_str().is_empty() {
                    return Err(VaultError::Io(err));
                }
                probe = parent;
            }
            Err(err) => return Err(VaultError::Io(err)),
        }
    }
}

/// Serializes a Chromium-family Native Messaging host JSON manifest for `target_manifest`, merging
/// `requested_origins` with any valid `chrome-extension://<32-a..p>/` entries already present in an
/// existing regular `target_manifest` file so registering Chrome never clobbers Brave/Vivaldi/Arc.
///
/// # Arguments
/// * `host_path_str` - Normalized UTF-8 executable path to `coyote-nm-host`.
/// * `requested_origins` - Canonical `chrome-extension://<id>/` origins requested by this invocation.
/// * `target_manifest` - Destination `.json` manifest file path to inspect for existing origins.
///
/// # Returns
/// * `Ok(Vec<u8>)` pretty-printed JSON manifest bytes, or `Err(VaultError)` if `target_manifest` is
///   a symlink/directory or serialization fails.
fn build_merged_chromium_manifest_bytes(
    host_path_str: &str,
    requested_origins: &[String],
    target_manifest: &Path,
) -> Result<Vec<u8>, VaultError> {
    let mut merged: Vec<String> = Vec::with_capacity(requested_origins.len().saturating_add(4));
    for origin in requested_origins {
        if !merged.contains(origin) {
            merged.push(origin.clone());
        }
    }
    match fs::symlink_metadata(target_manifest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(VaultError::Crypto(
                    "native messaging manifest target must not be a symlink or directory",
                ));
            }
            if meta.len() > 0
                && meta.len() <= 65_536
                && let Ok(existing_bytes) = fs::read(target_manifest)
                && let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&existing_bytes)
                && let Some(arr) = parsed
                    .get("allowed_origins")
                    .and_then(serde_json::Value::as_array)
            {
                for item in arr.iter().take(64) {
                    if let Some(raw_str) = item.as_str()
                        && let Ok(valid_id) = validate_chrome_extension_id(raw_str)
                    {
                        let canonical = format!("chrome-extension://{valid_id}/");
                        if !merged.contains(&canonical) {
                            merged.push(canonical);
                        }
                    }
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(VaultError::Io(err)),
    }

    serde_json::to_vec_pretty(&serde_json::json!({
        "name": NATIVE_MESSAGING_HOST_NAME,
        "description": "Coyote Vault Zero-Knowledge Native Messaging Bridge",
        "path": host_path_str,
        "type": "stdio",
        "allowed_origins": merged,
    }))
    .map_err(|_| VaultError::Serialization)
}

/// Checks whether any existing directory component strictly beneath `canonical_anchor` along
/// `target_dir` is an unexpected symlink or non-directory file so individual symlinked optional
/// browser subfolders can be skipped without aborting installation for other browsers.
///
/// # Arguments
/// * `canonical_anchor` - Canonicalized user profile/config base directory.
/// * `target_dir` - Descendant browser `NativeMessagingHosts` directory to inspect.
///
/// # Returns
/// * `Ok(true)` if an existing descendant component under `canonical_anchor` is a symlink or
///   non-directory, `Ok(false)` when all existing components are real directories, or `Err(VaultError)`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn has_unexpected_symlink_or_nondir_under(
    canonical_anchor: &Path,
    target_dir: &Path,
) -> Result<bool, VaultError> {
    if let Ok(anchor_meta) = fs::symlink_metadata(canonical_anchor)
        && (anchor_meta.file_type().is_symlink() || !anchor_meta.is_dir())
    {
        return Err(VaultError::Crypto(
            "native messaging base directory must not be a symlink",
        ));
    }
    if let Ok(rel) = target_dir.strip_prefix(canonical_anchor) {
        let mut cursor = canonical_anchor.to_path_buf();
        for comp in rel.components() {
            cursor.push(comp);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Ok(true);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) => return Err(VaultError::Io(err)),
            }
        }
        Ok(false)
    } else {
        Ok(true)
    }
}

/// Writes Native Messaging host manifest files into per-user browser directories on macOS/Linux
/// (or `%LOCALAPPDATA%\Coyote\NativeMessaging` + `HKCU` registry entries on Windows).
///
/// # Arguments
/// * `host_path_str` - Normalized UTF-8 path to `coyote-nm-host`.
/// * `chrome_origins` - Canonical `chrome-extension://<id>/` origins to write/merge (skipped when empty).
/// * `firefox_json` - Optional serialized Firefox/LibreWolf Native Messaging JSON manifest bytes.
/// * `override_user_home` - Optional test home directory override (skips `reg.exe` when `Some` on Windows).
///
/// # Returns
/// * `Ok(Vec<PathBuf>)` listing every manifest file written atomically, or `Err(VaultError)`.
fn write_platform_nm_manifests(
    host_path_str: &str,
    chrome_origins: &[String],
    firefox_json: Option<&[u8]>,
    override_user_home: Option<&Path>,
) -> Result<Vec<PathBuf>, VaultError> {
    let mut written = Vec::new();
    let expected_any = !chrome_origins.is_empty() || firefox_json.is_some();

    #[cfg(target_os = "macos")]
    {
        let raw_home = match override_user_home {
            Some(path) => path.to_path_buf(),
            None => std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or(VaultError::Crypto("HOME environment variable is not set"))?,
        };
        let home = canonicalize_base_directory(&raw_home)?;
        let app_support = home.join("Library").join("Application Support");
        if !chrome_origins.is_empty() {
            for browser_rel in [
                "Google/Chrome/NativeMessagingHosts",
                "Chromium/NativeMessagingHosts",
                "BraveSoftware/Brave-Browser/NativeMessagingHosts",
                "Microsoft Edge/NativeMessagingHosts",
                "Vivaldi/NativeMessagingHosts",
                "Arc/User Data/NativeMessagingHosts",
            ] {
                let parent_dir = app_support.join(browser_rel);
                if has_unexpected_symlink_or_nondir_under(&home, &parent_dir)? {
                    continue;
                }
                let target = parent_dir.join(format!("{NATIVE_MESSAGING_HOST_NAME}.json"));
                let payload =
                    build_merged_chromium_manifest_bytes(host_path_str, chrome_origins, &target)?;
                write_manifest_file_atomic(&home, &target, &payload)?;
                written.push(target);
            }
        }
        if let Some(payload) = firefox_json {
            for firefox_rel in [
                "Mozilla/NativeMessagingHosts",
                "LibreWolf/NativeMessagingHosts",
            ] {
                let parent_dir = app_support.join(firefox_rel);
                if has_unexpected_symlink_or_nondir_under(&home, &parent_dir)? {
                    continue;
                }
                let target = parent_dir.join(format!("{NATIVE_MESSAGING_HOST_NAME}.json"));
                write_manifest_file_atomic(&home, &target, payload)?;
                written.push(target);
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let raw_home = match override_user_home {
            Some(path) => path.to_path_buf(),
            None => std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or(VaultError::Crypto("HOME environment variable is not set"))?,
        };
        let home = canonicalize_base_directory(&raw_home)?;
        let raw_config_root = if override_user_home.is_some() {
            home.join(".config")
        } else {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".config"))
        };
        let config_root = canonicalize_base_directory(&raw_config_root)?;
        if !chrome_origins.is_empty() {
            for browser_rel in [
                "google-chrome/NativeMessagingHosts",
                "chromium/NativeMessagingHosts",
                "BraveSoftware/Brave-Browser/NativeMessagingHosts",
                "microsoft-edge/NativeMessagingHosts",
                "vivaldi/NativeMessagingHosts",
            ] {
                let parent_dir = config_root.join(browser_rel);
                if has_unexpected_symlink_or_nondir_under(&config_root, &parent_dir)? {
                    continue;
                }
                let target = parent_dir.join(format!("{NATIVE_MESSAGING_HOST_NAME}.json"));
                let payload =
                    build_merged_chromium_manifest_bytes(host_path_str, chrome_origins, &target)?;
                write_manifest_file_atomic(&config_root, &target, &payload)?;
                written.push(target);
            }
        }
        if let Some(payload) = firefox_json {
            for firefox_rel in [
                ".mozilla/native-messaging-hosts",
                ".librewolf/native-messaging-hosts",
            ] {
                let parent_dir = home.join(firefox_rel);
                if has_unexpected_symlink_or_nondir_under(&home, &parent_dir)? {
                    continue;
                }
                let target = parent_dir.join(format!("{NATIVE_MESSAGING_HOST_NAME}.json"));
                write_manifest_file_atomic(&home, &target, payload)?;
                written.push(target);
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let raw_local_root =
            match override_user_home {
                Some(path) => path.join("AppData").join("Local"),
                None => std::env::var_os("LOCALAPPDATA").map(PathBuf::from).ok_or(
                    VaultError::Crypto("LOCALAPPDATA environment variable is not set"),
                )?,
            };
        let local_root = canonicalize_base_directory(&raw_local_root)?;
        let base_dir = local_root.join("Coyote").join("NativeMessaging");
        verify_no_symlink_ancestors_under(&local_root, &base_dir)?;
        create_private_directory(&base_dir)?;

        if !chrome_origins.is_empty() {
            let target = base_dir.join(format!("chromium.{NATIVE_MESSAGING_HOST_NAME}.json"));
            let payload =
                build_merged_chromium_manifest_bytes(host_path_str, chrome_origins, &target)?;
            write_manifest_file_atomic(&local_root, &target, &payload)?;
            if override_user_home.is_none() {
                for reg_key in [
                    r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.coyotevault.nm",
                    r"HKCU\Software\Chromium\NativeMessagingHosts\com.coyotevault.nm",
                    r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.coyotevault.nm",
                    r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.coyotevault.nm",
                    r"HKCU\Software\Vivaldi\NativeMessagingHosts\com.coyotevault.nm",
                ] {
                    register_windows_nm_registry_key(reg_key, &target)?;
                }
            }
            written.push(target);
        }
        if let Some(payload) = firefox_json {
            let target = base_dir.join(format!("firefox.{NATIVE_MESSAGING_HOST_NAME}.json"));
            write_manifest_file_atomic(&local_root, &target, payload)?;
            if override_user_home.is_none() {
                for reg_key in [
                    r"HKCU\Software\Mozilla\NativeMessagingHosts\com.coyotevault.nm",
                    r"HKCU\Software\LibreWolf\NativeMessagingHosts\com.coyotevault.nm",
                ] {
                    register_windows_nm_registry_key(reg_key, &target)?;
                }
            }
            written.push(target);
        }
    }

    if expected_any && written.is_empty() {
        return Err(VaultError::Crypto(
            "no valid non-symlink browser NativeMessagingHosts directory available",
        ));
    }

    Ok(written)
}

/// Registers a per-user Windows `HKCU` Native Messaging manifest path via `System32\reg.exe`
/// running headless under `CREATE_NO_WINDOW` (`0x0800_0000`) with `\\?\` verbatim prefixes stripped.
///
/// # Arguments
/// * `registry_key` - Target `HKCU\Software\...\com.coyotevault.nm` key path.
/// * `manifest_path` - Path to the written JSON manifest file.
///
/// # Returns
/// * `Ok(())` when `reg.exe add` succeeds, or `Err(VaultError)` on missing `reg.exe`, timeout, or failure.
#[cfg(target_os = "windows")]
fn register_windows_nm_registry_key(
    registry_key: &str,
    manifest_path: &Path,
) -> Result<(), VaultError> {
    use std::os::windows::process::CommandExt;

    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let reg_bin = sys_root.join("System32").join("reg.exe");
    if !reg_bin.is_file() {
        return Err(VaultError::Crypto("Windows System32 reg.exe not found"));
    }
    let raw_manifest_str = manifest_path
        .to_str()
        .ok_or(VaultError::Crypto("manifest path must be valid UTF-8"))?;
    let manifest_str = strip_windows_verbatim_prefix(raw_manifest_str);
    let mut cmd = std::process::Command::new(reg_bin);
    cmd.creation_flags(0x0800_0000);
    cmd.args([
        "add",
        registry_key,
        "/ve",
        "/t",
        "REG_SZ",
        "/d",
        manifest_str.as_str(),
        "/f",
    ]);
    let out = crate::subprocess::run_command_with_timeout(
        &mut cmd,
        None,
        crate::subprocess::NON_INTERACTIVE_TIMEOUT,
    )
    .map_err(VaultError::Io)?;
    if !out.status.success() {
        return Err(VaultError::Crypto(
            "failed to write Windows HKCU NativeMessagingHosts registry key",
        ));
    }
    Ok(())
}

/// Verifies that no existing directory component strictly beneath `anchor` along `target_dir` is a
/// symlink or non-directory file.
///
/// # Arguments
/// * `anchor` - Trusted base directory (`HOME`, `XDG_CONFIG_HOME`, or `LOCALAPPDATA`).
/// * `target_dir` - Target descendant directory to inspect before creation/writing.
///
/// # Returns
/// * `Ok(())` when every existing prefix below `anchor` is a real directory, or `Err(VaultError::Crypto)`.
fn verify_no_symlink_ancestors_under(anchor: &Path, target_dir: &Path) -> Result<(), VaultError> {
    if let Ok(anchor_meta) = fs::symlink_metadata(anchor)
        && (anchor_meta.file_type().is_symlink() || !anchor_meta.is_dir())
    {
        return Err(VaultError::Crypto(
            "native messaging base directory must not be a symlink",
        ));
    }
    if let Ok(rel) = target_dir.strip_prefix(anchor) {
        let mut cursor = anchor.to_path_buf();
        for comp in rel.components() {
            cursor.push(comp);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(VaultError::Crypto(
                            "native messaging manifest parent directory must not be a symlink",
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) => return Err(VaultError::Io(err)),
            }
        }
    } else if let Ok(meta) = fs::symlink_metadata(target_dir)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(VaultError::Crypto(
            "native messaging manifest parent directory must not be a symlink",
        ));
    }
    Ok(())
}

/// Writes a Native Messaging host JSON manifest file atomically via Zone-1
/// [`create_new_private_file_sync`] (`0600` / current-user NTFS DACL), rejecting symlinked parent
/// directories and symlinked manifest targets.
///
/// # Arguments
/// * `anchor` - Trusted profile root directory used for symlink-ancestor traversal checks.
/// * `destination` - Target `.json` manifest file path.
/// * `payload` - Pretty-printed JSON bytes to write.
///
/// # Returns
/// * `Ok(())` once atomically replaced into place, or `Err(VaultError)` on symlink or I/O failure.
fn write_manifest_file_atomic(
    anchor: &Path,
    destination: &Path,
    payload: &[u8],
) -> Result<(), VaultError> {
    let parent = destination
        .parent()
        .ok_or(VaultError::Crypto("invalid native messaging manifest path"))?;
    verify_no_symlink_ancestors_under(anchor, parent)?;
    create_private_directory(parent)?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(VaultError::Crypto(
            "native messaging manifest parent directory must not be a symlink",
        ));
    }
    if destination
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(VaultError::Crypto(
            "native messaging manifest target must not be a symlink or directory",
        ));
    }
    let tmp = parent.join(format!(".nm-manifest-{}.tmp", Uuid::new_v4()));
    let write_res = (|| -> Result<(), VaultError> {
        create_new_private_file_sync(&tmp, payload)?;
        crate::atomic_fs::replace_file(&tmp, destination)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

/// Validates and trims a human-readable browser pairing label (`1..=64` printable non-control chars).
///
/// # Arguments
/// * `raw` - Raw label supplied by Desktop, CLI, or extension pairing request.
///
/// # Returns
/// * `Ok(String)` sanitized label, or `Err(VaultError::Crypto)` if empty, overlong, or containing control chars.
fn sanitize_pairing_label(raw: &str) -> Result<String, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 || trimmed.chars().any(char::is_control) {
        return Err(VaultError::Crypto(
            "browser pairing label must be 1..=64 printable characters",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Normalizes a 4-word EFF Short Wordlist #2 pairing code directly into a single
/// [`Zeroizing<String>`] by lowercasing ASCII letters, coalescing the wordlist's compound entry
/// `"yo-yo"` (whether entered as `"yo-yo"`, `"yo yo"`, or `"yoyo"`), and collapsing separators
/// into single `'-'` delimiters (`4` words, pure-alphabetic entries `3..=12` chars) with zero
/// unzeroized per-word heap allocations.
///
/// # Arguments
/// * `raw` - Candidate 4-word pairing code.
///
/// # Returns
/// * `Ok(Zeroizing<String>)` canonical `"w1-w2-w3-w4"` string, or `Err(VaultError::Serialization)`.
fn normalize_pairing_code(raw: &str) -> Result<Zeroizing<String>, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return Err(VaultError::Serialization);
    }
    let mut word_count = 0usize;
    let mut out = Zeroizing::new(String::with_capacity(64));
    let mut tokens = trimmed
        .split(|ch: char| ch == '-' || ch.is_ascii_whitespace())
        .filter(|token| !token.is_empty());
    while let Some(token) = tokens.next() {
        if word_count >= 4 {
            return Err(VaultError::Serialization);
        }
        if word_count > 0 {
            out.push('-');
        }
        if token.eq_ignore_ascii_case("yo") {
            let Some(next_token) = tokens.next() else {
                return Err(VaultError::Serialization);
            };
            if !next_token.eq_ignore_ascii_case("yo") {
                return Err(VaultError::Serialization);
            }
            out.push_str("yo-yo");
        } else if token.eq_ignore_ascii_case("yoyo") {
            out.push_str("yo-yo");
        } else {
            if token.len() < 3
                || token.len() > 12
                || !token.bytes().all(|b| b.is_ascii_alphabetic())
            {
                return Err(VaultError::Serialization);
            }
            for ch in token.chars() {
                out.push(ch.to_ascii_lowercase());
            }
        }
        word_count = word_count.saturating_add(1);
    }
    if word_count != 4 {
        return Err(VaultError::Serialization);
    }
    Ok(out)
}

/// Computes a domain-separated `SHA-256` digest of a canonicalized 4-word pairing code.
///
/// # Arguments
/// * `normalized_code` - Canonical `"w1-w2-w3-w4"` pairing code string.
///
/// # Returns
/// * 32-byte digest `[u8; 32]` suitable for constant-time comparison.
fn hash_pairing_code(normalized_code: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"coyote:v1:cnsa2:browser-pairing-ticket:");
    hasher.update(normalized_code.as_bytes());
    let mut digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    digest.as_mut_slice().zeroize();
    out
}

/// Validates and lowercases an exact 32-character hexadecimal request nonce.
///
/// # Arguments
/// * `nonce_hex` - 32-character ASCII hex nonce string.
///
/// # Returns
/// * `Ok(Zeroizing<String>)` validated lowercase 32-hex string, or `Err(VaultError::AuthenticationFailed)`.
fn validate_nonce_32_hex(nonce_hex: &str) -> Result<Zeroizing<String>, VaultError> {
    if nonce_hex.len() != 32 || !nonce_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VaultError::AuthenticationFailed);
    }
    let lower = Zeroizing::new(nonce_hex.to_ascii_lowercase());
    let _ = coyote_vault_core::sync::parse_hex_array::<16>(&lower)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(lower)
}

/// Decodes a Base64 (padded or unpadded) 32-byte `HMAC-SHA256` signature tag in zeroizing memory.
///
/// # Arguments
/// * `encoded` - Base64 signature string from [`BrowserRequestAuth`].
///
/// # Returns
/// * `Ok(Zeroizing<[u8; 32]>)` decoded tag bytes, or `Err(VaultError::AuthenticationFailed)`.
fn decode_hmac_tag_base64(encoded: &str) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let trimmed = encoded.trim();
    if trimmed.len() < 43 || trimmed.len() > 48 {
        return Err(VaultError::AuthenticationFailed);
    }
    let bytes = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(trimmed.trim_end_matches('='))
            .or_else(|_| STANDARD.decode(trimmed))
            .map_err(|_| VaultError::AuthenticationFailed)?,
    );
    if bytes.len() != 32 {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut tag = Zeroizing::new([0u8; 32]);
    tag.copy_from_slice(bytes.as_slice());
    Ok(tag)
}

/// Resolves `<state_dir>/browser-pairings/registry.bin`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// * `PathBuf` pointing to `registry.bin`.
fn registry_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join("browser-pairings").join("registry.bin")
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use tempfile::TempDir;

    use super::*;
    use crate::keychain::SimulatedKeychainProvider;

    /// Keychain wrapper counting `load_browser_pairing_key` invocations and optionally simulating
    /// `!is_available()` headless environments.
    struct CountingKeychain {
        inner: SimulatedKeychainProvider,
        available: bool,
        loads: AtomicUsize,
    }

    impl CountingKeychain {
        fn new(available: bool) -> Self {
            Self {
                inner: SimulatedKeychainProvider::new(),
                available,
                loads: AtomicUsize::new(0),
            }
        }
    }

    impl KeychainProvider for CountingKeychain {
        fn is_available(&self) -> bool {
            self.available
        }

        fn backend_name(&self) -> &'static str {
            "counting-test"
        }

        fn try_has_slot_key(&self, slot_id: &Uuid) -> Result<bool, VaultError> {
            self.inner.try_has_slot_key(slot_id)
        }

        fn store_slot_key(&self, slot_id: &Uuid, keyfile_material: &str) -> Result<(), VaultError> {
            self.inner.store_slot_key(slot_id, keyfile_material)
        }

        fn load_slot_key_material(&self, slot_id: &Uuid) -> Result<Zeroizing<String>, VaultError> {
            self.inner.load_slot_key_material(slot_id)
        }

        fn delete_slot_key(&self, slot_id: &Uuid) -> Result<(), VaultError> {
            self.inner.delete_slot_key(slot_id)
        }

        fn store_relay_token(&self, token: &str) -> Result<(), VaultError> {
            self.inner.store_relay_token(token)
        }

        fn load_relay_token(&self) -> Result<Zeroizing<String>, VaultError> {
            self.inner.load_relay_token()
        }

        fn delete_relay_token(&self) -> Result<(), VaultError> {
            self.inner.delete_relay_token()
        }

        fn store_distress_pepper(
            &self,
            locator_id: &str,
            pepper: &[u8; 32],
        ) -> Result<(), VaultError> {
            self.inner.store_distress_pepper(locator_id, pepper)
        }

        fn load_distress_pepper(
            &self,
            locator_id: &str,
        ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
            self.inner.load_distress_pepper(locator_id)
        }

        fn delete_distress_pepper(&self, locator_id: &str) -> Result<(), VaultError> {
            self.inner.delete_distress_pepper(locator_id)
        }

        fn store_emergency_ceremony_key(&self, key: &[u8; 32]) -> Result<(), VaultError> {
            self.inner.store_emergency_ceremony_key(key)
        }

        fn load_emergency_ceremony_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
            self.inner.load_emergency_ceremony_key()
        }

        fn delete_emergency_ceremony_key(&self) -> Result<(), VaultError> {
            self.inner.delete_emergency_ceremony_key()
        }

        fn store_browser_pairing_key(&self, key: &[u8; 32]) -> Result<(), VaultError> {
            if !self.available {
                return Err(VaultError::Crypto("keychain unavailable"));
            }
            self.inner.store_browser_pairing_key(key)
        }

        fn load_browser_pairing_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            if !self.available {
                return Err(VaultError::Crypto("keychain unavailable"));
            }
            self.inner.load_browser_pairing_key()
        }

        fn delete_browser_pairing_key(&self) -> Result<(), VaultError> {
            let _ = self.inner.delete_browser_pairing_key();
            Ok(())
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_test_auth(
        secret: &[u8; 32],
        pairing_id: Uuid,
        profile_id: Uuid,
        origin: &str,
        seq: u64,
        ts_ms: i64,
        nonce_hex: &str,
        fields: &BrowserHmacFields<'_>,
    ) -> BrowserRequestAuth {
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
    fn browser_pairing_profile_isolation_64_slot_persistent_replay_zero_warm_keychain_and_distress()
    {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let keychain = CountingKeychain::new(true);
        let coord = BrowserBridgeCoordinator::new();
        let profile_a = Uuid::new_v4();
        let profile_b = Uuid::new_v4();
        let now = Instant::now();

        // 1. Validate Chrome two-step strip, Firefox lowercased UUID/email IDs, and 140-byte max origin.
        assert!(validate_extension_origin("https://evil.example").is_err());
        assert_eq!(
            validate_chrome_extension_id("chrome-extension://abcdefghijklmnopabcdefghijklmnop")
                .unwrap(),
            "abcdefghijklmnopabcdefghijklmnop"
        );
        assert_eq!(
            validate_firefox_extension_id("{12345678-1234-4234-8234-1234567890AB}").unwrap(),
            "{12345678-1234-4234-8234-1234567890ab}"
        );
        assert!(validate_firefox_extension_id("{not-a-uuid}").is_err());
        assert_eq!(
            validate_firefox_extension_id("Security@CoyoteVault.com").unwrap(),
            "security@coyotevault.com"
        );
        let long_addon = format!("{}@coyotevault.com", "a".repeat(95));
        let (long_origin, _) =
            validate_extension_origin(&format!("moz-addon://{long_addon}")).unwrap();
        assert!(long_origin.len() > 96 && long_origin.len() <= 140);
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Program Files\Coyote\coyote-nm-host.exe"),
            r"C:\Program Files\Coyote\coyote-nm-host.exe"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\fileserver\share\coyote-nm-host.exe"),
            r"\\fileserver\share\coyote-nm-host.exe"
        );

        let (chrome_origin, _) =
            validate_extension_origin("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
                .unwrap();
        let (moz_origin, _) =
            validate_extension_origin("moz-extension://12345678-1234-4234-8234-1234567890ab/")
                .unwrap();

        // 2. Pair Profile A and verify Profile B cannot list or revoke Profile A's pairing.
        let (code, _, _) = coord
            .begin_pairing("Brave Work", profile_a, 7, now, 1_700_000_000)
            .unwrap();
        let (view, secret_b64) = coord
            .complete_pairing(
                &state_dir,
                &keychain,
                &chrome_origin,
                code.as_str(),
                None,
                Some((profile_a, 7)),
                now,
                1_700_000_005,
            )
            .unwrap();
        assert_eq!(view.profile_id, profile_a);
        assert_eq!(
            coord
                .list_pairings(&state_dir, &keychain, profile_a)
                .unwrap()
                .len(),
            1
        );
        assert!(
            coord
                .list_pairings(&state_dir, &keychain, profile_b)
                .unwrap()
                .is_empty()
        );
        assert!(
            coord
                .revoke_pairing(&state_dir, &keychain, profile_b, view.pairing_id)
                .is_err()
        );

        let secret_vec = STANDARD_NO_PAD
            .decode(secret_b64.as_str().as_bytes())
            .unwrap();
        let secret: [u8; 32] = secret_vec.try_into().unwrap();
        let ts_ms = 1_700_000_010_000i64;
        let nonce_hex = "0102030405060708090a0b0c0d0e0f10";

        // 3. Length-prefixed full-payload HMAC rejects "\n" field-smuggling & tampering on search/save_login.
        let save_fields = BrowserHmacFields {
            operation: "save_login",
            tab_origin: "https://github.com",
            title: "GitHub\nInjected",
            username: "alice@example.com",
            password: "S3cret\nPassword!",
            ..BrowserHmacFields::default()
        };
        let loads_before_warm = keychain.loads.load(Ordering::SeqCst);
        let auth_seq_2 = sign_test_auth(
            &secret,
            view.pairing_id,
            profile_a,
            &chrome_origin,
            2,
            ts_ms,
            nonce_hex,
            &save_fields,
        );
        coord
            .verify_authenticated_request(
                &state_dir,
                &keychain,
                &chrome_origin,
                &auth_seq_2,
                &save_fields,
                ts_ms,
            )
            .unwrap();
        // Warm verification spawns 0 OS keychain loads!
        assert_eq!(keychain.loads.load(Ordering::SeqCst), loads_before_warm);

        // Tampering with `password` or `profile_id` fails HMAC verification!
        let mut tampered_fields = save_fields;
        tampered_fields.password = "DifferentPassword!";
        let auth_tampered = BrowserRequestAuth {
            pairing_id: auth_seq_2.pairing_id,
            extension_origin: auth_seq_2.extension_origin.clone(),
            seq: 3,
            timestamp_ms: auth_seq_2.timestamp_ms,
            nonce_hex: auth_seq_2.nonce_hex.clone(),
            signature_base64: auth_seq_2.signature_base64.clone(),
        };
        assert!(
            coord
                .verify_authenticated_request(
                    &state_dir,
                    &keychain,
                    &chrome_origin,
                    &auth_tampered,
                    &tampered_fields,
                    ts_ms,
                )
                .is_err()
        );
        // Out-of-order seq=1 within 64-slot window succeeds once, then rejects replay!
        let list_fields = BrowserHmacFields {
            operation: "list_candidates",
            tab_origin: "https://github.com",
            search_query: "octocat",
            ..BrowserHmacFields::default()
        };
        let auth_seq_1 = sign_test_auth(
            &secret,
            view.pairing_id,
            profile_a,
            &chrome_origin,
            1,
            ts_ms,
            nonce_hex,
            &list_fields,
        );
        coord
            .verify_authenticated_request(
                &state_dir,
                &keychain,
                &chrome_origin,
                &auth_seq_1,
                &list_fields,
                ts_ms,
            )
            .unwrap();
        assert_eq!(keychain.loads.load(Ordering::SeqCst), loads_before_warm);

        // Exact replay of seq=1 or seq=2, seq=0, and cross-origin caller are all rejected.
        assert!(
            coord
                .verify_authenticated_request(
                    &state_dir,
                    &keychain,
                    &chrome_origin,
                    &auth_seq_1,
                    &list_fields,
                    ts_ms,
                )
                .is_err()
        );
        let auth_seq_0 = sign_test_auth(
            &secret,
            view.pairing_id,
            profile_a,
            &chrome_origin,
            0,
            ts_ms,
            nonce_hex,
            &list_fields,
        );
        assert!(
            coord
                .verify_authenticated_request(
                    &state_dir,
                    &keychain,
                    &chrome_origin,
                    &auth_seq_0,
                    &list_fields,
                    ts_ms,
                )
                .is_err()
        );
        assert!(
            coord
                .verify_authenticated_request(
                    &state_dir,
                    &keychain,
                    &moz_origin,
                    &auth_seq_2,
                    &save_fields,
                    ts_ms,
                )
                .is_err()
        );

        // 4. Advance beyond 600 sequences (> old 512 FIFO limit) and simulate daemon restart:
        //    replay of seq=600 and pre-window seq=500 both fail across a fresh coordinator!
        let auth_seq_600 = sign_test_auth(
            &secret,
            view.pairing_id,
            profile_a,
            &chrome_origin,
            600,
            ts_ms,
            nonce_hex,
            &list_fields,
        );
        coord
            .verify_authenticated_request(
                &state_dir,
                &keychain,
                &chrome_origin,
                &auth_seq_600,
                &list_fields,
                ts_ms,
            )
            .unwrap();
        let restarted_coord = BrowserBridgeCoordinator::new();
        assert!(
            restarted_coord
                .verify_authenticated_request(
                    &state_dir,
                    &keychain,
                    &chrome_origin,
                    &auth_seq_600,
                    &list_fields,
                    ts_ms,
                )
                .is_err()
        );
        let auth_seq_500 = sign_test_auth(
            &secret,
            view.pairing_id,
            profile_a,
            &chrome_origin,
            500,
            ts_ms,
            nonce_hex,
            &list_fields,
        );
        assert!(
            restarted_coord
                .verify_authenticated_request(
                    &state_dir,
                    &keychain,
                    &chrome_origin,
                    &auth_seq_500,
                    &list_fields,
                    ts_ms,
                )
                .is_err()
        );

        // 5. Non-blocking Distress wipe succeeds even while `registry_lock` is held and blocks resurrection!
        let held_guard = coord.registry_lock.lock().unwrap();
        coord.wipe_on_distress(&state_dir, &keychain);
        drop(held_guard);
        assert!(!registry_file_path(&state_dir).exists());
        assert!(keychain.inner.load_browser_pairing_key().is_err());
        assert!(
            coord
                .begin_pairing("Post Distress", profile_a, 8, now, 1_700_000_100)
                .is_err()
        );

        // 6. After a clean post-Distress vault adopt resets `distress_wiped`, `list_pairings` and
        //    new pairings succeed, and a stale pre-Distress `start_wipe_gen` aborts WITHOUT wiping
        //    the new post-Distress vault's `registry.bin`!
        let profile_post = Uuid::new_v4();
        let stale_pre_distress_gen = 0u64;
        coord.reset_distress_after_clean_unlock();
        assert!(
            coord
                .list_pairings(&state_dir, &keychain, profile_post)
                .unwrap()
                .is_empty()
        );
        let (post_code, _, _) = coord
            .begin_pairing(
                "Fresh Post-Distress Vault",
                profile_post,
                1,
                now,
                1_700_000_200,
            )
            .unwrap();
        let (post_view, _) = coord
            .complete_pairing(
                &state_dir,
                &keychain,
                &chrome_origin,
                post_code.as_str(),
                None,
                Some((profile_post, 1)),
                now,
                1_700_000_202,
            )
            .unwrap();
        assert!(registry_file_path(&state_dir).exists());
        assert!(
            coord
                .ensure_not_distress_wiped(&state_dir, &keychain, stale_pre_distress_gen)
                .is_err()
        );
        assert!(
            registry_file_path(&state_dir).exists(),
            "stale pre-Distress ensure_not_distress_wiped must not wipe post-Distress registry.bin"
        );
        assert_eq!(
            coord
                .list_pairings(&state_dir, &keychain, profile_post)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(post_view.profile_id, profile_post);
    }

    #[test]
    fn headless_unavailable_keychain_routes_through_private_fallback_and_wipes_cleanly() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let headless_keychain = CountingKeychain::new(false);
        let coord = BrowserBridgeCoordinator::new();
        let profile_id = Uuid::new_v4();
        let now = Instant::now();

        let (code, _, _) = coord
            .begin_pairing("Firefox Linux Headless", profile_id, 1, now, 1_700_000_000)
            .unwrap();
        let (view, _) = coord
            .complete_pairing(
                &state_dir,
                &headless_keychain,
                "moz-addon://security@coyotevault.com",
                code.as_str(),
                None,
                Some((profile_id, 1)),
                now,
                1_700_000_002,
            )
            .unwrap();
        assert_eq!(view.profile_id, profile_id);
        assert!(
            crate::keychain::provider_distress::browser_pairing_fallback_path(&state_dir).exists()
        );
        coord.wipe_on_distress(&state_dir, &headless_keychain);
        assert!(!registry_file_path(&state_dir).exists());
        assert!(
            !crate::keychain::provider_distress::browser_pairing_fallback_path(&state_dir).exists()
        );
    }

    #[test]
    fn coalesced_read_only_flushes_has_stored_pairing_and_full_browser_manifest_install() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let keychain = CountingKeychain::new(true);
        let coord = BrowserBridgeCoordinator::new();
        let profile_id = Uuid::new_v4();
        let now = Instant::now();
        let (chrome_origin, _) =
            validate_extension_origin("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
                .unwrap();

        let (code, _, _) = coord
            .begin_pairing("Chrome Test", profile_id, 1, now, 1_700_000_000)
            .unwrap();
        let (view, secret_b64) = coord
            .complete_pairing(
                &state_dir,
                &keychain,
                &chrome_origin,
                code.as_str(),
                None,
                Some((profile_id, 1)),
                now,
                1_700_000_002,
            )
            .unwrap();
        assert!(
            coord
                .has_stored_pairing(&state_dir, &keychain, view.pairing_id, &chrome_origin)
                .unwrap()
        );
        assert!(
            !coord
                .has_stored_pairing(&state_dir, &keychain, Uuid::new_v4(), &chrome_origin)
                .unwrap()
        );

        let secret_vec = STANDARD_NO_PAD
            .decode(secret_b64.as_str().as_bytes())
            .unwrap();
        let secret: [u8; 32] = secret_vec.try_into().unwrap();
        let ts_ms = 1_700_000_010_000i64;
        let nonce_hex = "0102030405060708090a0b0c0d0e0f10";
        let status_fields = BrowserHmacFields {
            operation: "status",
            ..BrowserHmacFields::default()
        };

        let reg_path = registry_file_path(&state_dir);
        let bytes_initial = fs::read(&reg_path).unwrap();

        // 15 consecutive read-only `status` requests coalesce in RAM without rewriting `registry.bin`!
        for seq in 1..=15u64 {
            let auth = sign_test_auth(
                &secret,
                view.pairing_id,
                profile_id,
                &chrome_origin,
                seq,
                ts_ms,
                nonce_hex,
                &status_fields,
            );
            coord
                .verify_authenticated_request(
                    &state_dir,
                    &keychain,
                    &chrome_origin,
                    &auth,
                    &status_fields,
                    ts_ms,
                )
                .unwrap();
        }
        assert_eq!(
            fs::read(&reg_path).unwrap(),
            bytes_initial,
            "seqs 1..=15 on read-only status must coalesce in memory without rewriting registry.bin"
        );

        // 16th read-only sequence advance triggers checkpoint flush to disk!
        let auth_16 = sign_test_auth(
            &secret,
            view.pairing_id,
            profile_id,
            &chrome_origin,
            16,
            ts_ms,
            nonce_hex,
            &status_fields,
        );
        coord
            .verify_authenticated_request(
                &state_dir,
                &keychain,
                &chrome_origin,
                &auth_16,
                &status_fields,
                ts_ms,
            )
            .unwrap();
        let bytes_after_16 = fs::read(&reg_path).unwrap();
        assert_ne!(bytes_after_16, bytes_initial);

        // Advance seq=17 in RAM, then flush via `flush_dirty_cache` (shutdown hook) and verify
        // a restarted coordinator rejects replaying seq=17!
        let auth_17 = sign_test_auth(
            &secret,
            view.pairing_id,
            profile_id,
            &chrome_origin,
            17,
            ts_ms,
            nonce_hex,
            &status_fields,
        );
        coord
            .verify_authenticated_request(
                &state_dir,
                &keychain,
                &chrome_origin,
                &auth_17,
                &status_fields,
                ts_ms,
            )
            .unwrap();
        assert_eq!(fs::read(&reg_path).unwrap(), bytes_after_16);
        coord.flush_dirty_cache(&state_dir, &keychain);
        assert_ne!(fs::read(&reg_path).unwrap(), bytes_after_16);
        let restarted = BrowserBridgeCoordinator::new();
        assert!(
            restarted
                .verify_authenticated_request(
                    &state_dir,
                    &keychain,
                    &chrome_origin,
                    &auth_17,
                    &status_fields,
                    ts_ms,
                )
                .is_err()
        );

        // Verify `install_native_messaging_manifests`:
        // 1) Defaults Firefox + LibreWolf even when `--chrome-extension-id` is supplied,
        // 2) Splits comma/whitespace Chrome IDs and merges existing Chromium origins without clobbering,
        // 3) Accepts symlinked root `HOME` while skipping an individual symlinked optional browser subfolder.
        let fake_bin = tmp.path().join(if cfg!(windows) {
            "coyote-nm-host.exe"
        } else {
            "coyote-nm-host"
        });
        fs::write(&fake_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let real_home = tmp.path().join("real-home");
        fs::create_dir_all(&real_home).unwrap();
        #[cfg(unix)]
        let home_for_install = {
            let symlink_home = tmp.path().join("symlink-home");
            std::os::unix::fs::symlink(&real_home, &symlink_home).unwrap();
            #[cfg(target_os = "macos")]
            {
                let arc_parent = real_home.join("Library/Application Support");
                fs::create_dir_all(&arc_parent).unwrap();
                let outside = tmp.path().join("outside-arc");
                fs::create_dir_all(&outside).unwrap();
                std::os::unix::fs::symlink(&outside, arc_parent.join("Arc")).unwrap();
            }
            #[cfg(target_os = "linux")]
            {
                let cfg_parent = real_home.join(".config");
                fs::create_dir_all(&cfg_parent).unwrap();
                let outside = tmp.path().join("outside-vivaldi");
                fs::create_dir_all(&outside).unwrap();
                std::os::unix::fs::symlink(&outside, cfg_parent.join("vivaldi")).unwrap();
            }
            symlink_home
        };
        #[cfg(not(unix))]
        let home_for_install = real_home.clone();

        let id_brave = "abcdefghijklmnopabcdefghijklmnop";
        let id_chrome = "ponmlkjihgfedcbaponmlkjihgfedcba";
        let id_vivaldi = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let (_, written_first) = install_native_messaging_manifests(
            &[id_brave.to_owned()],
            &[],
            Some(&fake_bin),
            Some(&home_for_install),
        )
        .unwrap();
        // Firefox + LibreWolf manifests MUST be written even though `chrome_extension_ids` was non-empty!
        assert!(
            written_first.iter().any(|p| {
                let s = p.to_string_lossy();
                s.contains("Mozilla") || s.contains(".mozilla") || s.contains("firefox.")
            }),
            "Firefox manifest must always be written when firefox_extension_ids is empty"
        );

        let (_, written_second) = install_native_messaging_manifests(
            &[format!("{id_chrome}, {id_vivaldi}")],
            &[],
            Some(&fake_bin),
            Some(&home_for_install),
        )
        .unwrap();
        let chrome_manifest_path = written_second
            .iter()
            .find(|p| {
                let s = p.to_string_lossy();
                s.contains("Chrome") || s.contains("google-chrome") || s.contains("chromium.")
            })
            .expect("expected Chromium manifest");
        let chrome_manifest_txt = fs::read_to_string(chrome_manifest_path).unwrap();
        assert!(chrome_manifest_txt.contains(&format!("chrome-extension://{id_brave}/")));
        assert!(chrome_manifest_txt.contains(&format!("chrome-extension://{id_chrome}/")));
        assert!(chrome_manifest_txt.contains(&format!("chrome-extension://{id_vivaldi}/")));
    }

    #[test]
    fn normalize_pairing_code_accepts_every_eff_short_wordlist_entry_including_compound_yo_yo() {
        use coyote_vault_core::emergency::EFF_SHORT_WORDLIST_2;

        for chunk in EFF_SHORT_WORDLIST_2.chunks(4) {
            let joined = chunk.join("-");
            let normalized = normalize_pairing_code(&joined).unwrap();
            assert_eq!(normalized.as_str(), joined);
        }
        assert_eq!(
            normalize_pairing_code("  Acorn  Yo-Yo  Cobalt  Ember ")
                .unwrap()
                .as_str(),
            "acorn-yo-yo-cobalt-ember"
        );
        assert_eq!(
            normalize_pairing_code("acorn yo yo cobalt ember")
                .unwrap()
                .as_str(),
            "acorn-yo-yo-cobalt-ember"
        );
        assert_eq!(
            normalize_pairing_code("acorn-yoyo-cobalt-ember")
                .unwrap()
                .as_str(),
            "acorn-yo-yo-cobalt-ember"
        );
        assert_eq!(
            normalize_pairing_code("yo-yo-yo-yo-yo-yo-yo-yo")
                .unwrap()
                .as_str(),
            "yo-yo-yo-yo-yo-yo-yo-yo"
        );
        let max_len_code =
            normalize_pairing_code("abcdefghijkl-abcdefghijkl-abcdefghijkl-abcdefghijkl").unwrap();
        assert_eq!(max_len_code.len(), 51);
        assert_eq!(max_len_code.capacity(), 64);
        assert!(normalize_pairing_code("acorn-yo-cobalt-ember").is_err());
        assert!(normalize_pairing_code("acorn-brisk-cobalt-yo").is_err());

        let coord = BrowserBridgeCoordinator::new();
        let pid = Uuid::new_v4();
        let now = Instant::now();
        for _ in 0..1_024 {
            let (code, _, _) = coord
                .begin_pairing("Firefox Test", pid, 1, now, 1_700_000_000)
                .unwrap();
            assert_eq!(code.as_str().matches('-').count(), 3);
        }
    }
}
