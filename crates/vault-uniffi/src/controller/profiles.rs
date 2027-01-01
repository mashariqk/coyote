// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Mobile vault profile registry (`<state_dir>/profiles.json`, max `16` profiles),
//! epoch-bound session guards, isolated Distress screening, slot stamp synchronization,
//! and biometric enrollment helpers.
//!
//! Keeps Keystore/Keychain wipe and rollback invariants consolidated inside `controller::profiles`.

use super::*;

/// Maximum number of local vault profiles allowed in `<state_dir>/profiles.json` (`16`).
pub(super) const MAX_MOBILE_PROFILES: usize = 16;
/// Filename of the `0600` mobile profile registry under `<state_dir>/`.
const MOBILE_PROFILES_FILE: &str = "profiles.json";
/// Maximum byte length (`64 KiB`) accepted when loading `<state_dir>/profiles.json`.
const MAX_MOBILE_PROFILES_BYTES: u64 = 64 * 1024;
/// Default display name assigned when a caller creates or connects a profile without a label.
pub(super) const DEFAULT_MOBILE_PROFILE_NAME: &str = "Personal Vault";

/// Non-secret metadata entry stored inside `<state_dir>/profiles.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MobileProfileEntry {
    pub(super) profile_id: Uuid,
    pub(super) display_name: String,
    #[serde(default)]
    pub(super) blind_channel_id: Option<String>,
    pub(super) last_opened_unix: i64,
}

/// Atomic `0600` local mobile vault profile registry persisted at `<state_dir>/profiles.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MobileProfileRegistry {
    pub(super) version: u8,
    #[serde(default)]
    pub(super) active_profile_id: Option<Uuid>,
    #[serde(default)]
    pub(super) profiles: Vec<MobileProfileEntry>,
}

impl Default for MobileProfileRegistry {
    /// Returns an empty version-1 [`MobileProfileRegistry`] with no active profile.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Empty [`MobileProfileRegistry`].
    fn default() -> Self {
        Self {
            version: 1,
            active_profile_id: None,
            profiles: Vec::new(),
        }
    }
}

/// Validates and trims a mobile profile display name (`1..=64` printable non-control chars).
///
/// # Arguments
/// * `raw` - Caller-supplied profile display name.
///
/// # Returns
/// * `Ok(String)` sanitized display name, or `Err(MobileVaultError::InvalidInput)`.
pub(super) fn validate_profile_display_name(raw: &str) -> Result<String, MobileVaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > 64
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    {
        return Err(MobileVaultError::InvalidInput {
            reason: "Profile name must be 1–64 printable characters.".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

/// Loads `<state_dir>/profiles.json`, returning an empty registry if absent and rejecting
/// symlinked, oversized, malformed, or duplicate-ID registry files.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
///
/// # Returns
/// * `Ok(MobileProfileRegistry)` or `Err(MobileVaultError)`.
pub(super) fn load_mobile_profile_registry(
    state_dir: &Path,
) -> Result<MobileProfileRegistry, MobileVaultError> {
    let path = state_dir.join(MOBILE_PROFILES_FILE);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(MobileProfileRegistry::default());
        }
        Err(err) => {
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_MOBILE_PROFILES_BYTES {
        return Err(MobileVaultError::Storage {
            reason: "Invalid or oversized profiles.json.".to_owned(),
        });
    }
    let raw = fs::read(&path).map_err(|err| MobileVaultError::Storage {
        reason: err.to_string(),
    })?;
    let mut reg: MobileProfileRegistry =
        serde_json::from_slice(&raw).map_err(|_| MobileVaultError::Storage {
            reason: "Corrupt profiles.json.".to_owned(),
        })?;
    if reg.version != 1 || reg.profiles.len() > MAX_MOBILE_PROFILES {
        return Err(MobileVaultError::Storage {
            reason: "Unsupported profiles.json schema.".to_owned(),
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    for entry in &reg.profiles {
        if entry.profile_id.is_nil() || !seen.insert(entry.profile_id) {
            return Err(MobileVaultError::Storage {
                reason: "Duplicate or nil profile ID in profiles.json.".to_owned(),
            });
        }
        let _ = validate_profile_display_name(&entry.display_name)?;
    }
    if let Some(active_id) = reg.active_profile_id
        && !reg.profiles.iter().any(|e| e.profile_id == active_id)
    {
        reg.active_profile_id = reg.profiles.first().map(|e| e.profile_id);
    } else if reg.active_profile_id.is_none() {
        reg.active_profile_id = reg.profiles.first().map(|e| e.profile_id);
    }
    Ok(reg)
}

/// Atomically persists `registry` to `<state_dir>/profiles.json` (`0600`).
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `registry` - Validated [`MobileProfileRegistry`] to write.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
pub(super) fn save_mobile_profile_registry(
    state_dir: &Path,
    registry: &MobileProfileRegistry,
) -> Result<(), MobileVaultError> {
    let encoded = serde_json::to_vec_pretty(registry).map_err(|_| VaultError::Serialization)?;
    write_private_file_atomic(&state_dir.join(MOBILE_PROFILES_FILE), &encoded)
}

/// Projects `entry` into an FFI-safe [`MobileProfileSummary`].
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `entry` - Stored [`MobileProfileEntry`].
/// * `active_id` - Currently active profile UUID, if any.
///
/// # Returns
/// * [`MobileProfileSummary`].
pub(super) fn profile_entry_to_summary(
    state_dir: &Path,
    entry: &MobileProfileEntry,
    active_id: Option<Uuid>,
) -> MobileProfileSummary {
    let vpath = profile_vault_path(state_dir, entry.profile_id);
    MobileProfileSummary {
        profile_id: entry.profile_id.to_string(),
        display_name: entry.display_name.clone(),
        blind_channel_id: entry.blind_channel_id.clone(),
        last_opened_unix: entry.last_opened_unix,
        vault_exists: is_nonempty_regular_file(&vpath),
        harvest_locked: has_harvest_lock_flag(state_dir, entry.profile_id),
        is_active: active_id == Some(entry.profile_id),
    }
}

/// Reloads `<state_dir>/profiles.json` when `guard.unlocked.is_none()` so the Main App and AutoFill
/// Extension observe profile switches, additions, renames, and deletions performed across the
/// shared App Group `<state_dir>`.
///
/// # Arguments
/// * `guard` - Mutable mutex guard over [`MobileControllerInner`].
///
/// # Returns
/// * `Ok(())` once `guard` matches disk, or `Err(MobileVaultError)`.
pub(super) fn sync_registry_from_disk_if_locked(
    guard: &mut MobileControllerInner,
) -> Result<(), MobileVaultError> {
    if guard.unlocked.is_some() {
        return Ok(());
    }
    let reg = load_mobile_profile_registry(&guard.state_dir)?;
    guard.active_profile_id = reg.active_profile_id;
    guard.registry = reg;
    guard.vault_path = active_or_nil_vault_path(&guard.state_dir, guard.active_profile_id);
    guard.locked_by_harvest_guard = guard
        .active_profile_id
        .is_some_and(|pid| has_harvest_lock_flag(&guard.state_dir, pid));
    Ok(())
}

/// Resolves the vault cache path for `profile_id`, returning a deterministic non-existent nil path
/// when `profile_id` is `None`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Optional active profile UUID.
///
/// # Returns
/// * `<state_dir>/vaults/<id>.vault`.
pub(super) fn active_or_nil_vault_path(state_dir: &Path, profile_id: Option<Uuid>) -> PathBuf {
    profile_vault_path(state_dir, profile_id.unwrap_or_else(Uuid::nil))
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
    pub(super) fn build_internal(
        state_dir: PathBuf,
        store: Arc<dyn MobileSecureStore>,
        use_testing_kdf: bool,
    ) -> Result<Arc<Self>, MobileVaultError> {
        create_private_dir(&state_dir)?;
        let vaults_dir = state_dir.join("vaults");
        create_private_dir(&vaults_dir)?;
        let registry = load_mobile_profile_registry(&state_dir)?;
        let active_profile_id = registry.active_profile_id;
        let vault_path = active_or_nil_vault_path(&state_dir, active_profile_id);
        let harvest_locked =
            active_profile_id.is_some_and(|pid| has_harvest_lock_flag(&state_dir, pid));
        Ok(Arc::new(Self {
            session_epoch: AtomicU64::new(1),
            sync_mutex: Mutex::new(()),
            inner: Mutex::new(MobileControllerInner {
                state_dir,
                registry,
                active_profile_id,
                vault_path,
                store,
                providers: ProviderRegistry::open_source_defaults(),
                use_testing_kdf,
                locked_by_harvest_guard: harvest_locked,
                in_process_velocity_instants: HashMap::new(),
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
    pub(super) fn bump_session_epoch(&self) {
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
    pub(super) fn ensure_session_epoch(&self, expected_epoch: u64) -> Result<(), MobileVaultError> {
        if self.session_epoch.load(AtomicOrdering::SeqCst) == expected_epoch {
            Ok(())
        } else {
            Err(MobileVaultError::AuthenticationFailed)
        }
    }

    /// Executes a short local [`Vault`] step while holding `self.inner` strictly for that step and
    /// verifying BOTH `self.session_epoch == expected_epoch` AND
    /// `guard.active_profile_id == Some(expected_profile_id)`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `expected_profile_id` - Expected active profile UUID.
    /// * `expected_epoch` - Expected `session_epoch`.
    /// * `step` - Mutable [`Vault`] closure.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub(super) fn with_epoch_bound_vault(
        &self,
        expected_profile_id: Uuid,
        expected_epoch: u64,
        step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>,
    ) -> Result<(), MobileVaultError> {
        self.ensure_session_epoch(expected_epoch)?;
        let mut guard = self.lock_inner()?;
        self.ensure_session_epoch(expected_epoch)?;
        if guard.active_profile_id != Some(expected_profile_id) {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let res = step(&mut active.vault);
        invalidate_stale_caches_pre_mutation(active);
        res
    }

    /// Flushes pending `0x01`/`0x07` capsules, unlinks retired `0x07` capsules, and quantizes
    /// `<channel_hex>` outside `self.inner` while bound to `(expected_profile_id, start_epoch)`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `expected_profile_id` - Expected active profile UUID.
    /// * `start_epoch` - Expected `session_epoch`.
    /// * `transport` - Active [`MobileBlindPoolTransport`].
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    pub(super) fn flush_capsules_preemptibly(
        &self,
        expected_profile_id: Uuid,
        start_epoch: u64,
        transport: &dyn MobileBlindPoolTransport,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let _sync_guard = self
            .sync_mutex
            .lock()
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let check_preempted = || self.ensure_session_epoch(start_epoch);
        let mut with_vault = |step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>| {
            self.with_epoch_bound_vault(expected_profile_id, start_epoch, step)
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
    pub(super) fn lock_inner(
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
pub(super) fn new_unlocked_state(
    vault: Vault,
    _unlocked_via_biometric_fast: bool,
) -> UnlockedMobileState {
    UnlockedMobileState {
        vault,
        summary_index: None,
        autofill_origin_cache: None,
        status_cache: None,
        distress_configured_cache: None,
        item_step_up_leases: std::collections::BTreeMap::new(),
    }
}

/// Checks whether `item_id` requires Step-Up auth and, if so, verifies an active `60s` monotonic
/// lease is present on `active.item_step_up_leases`.
///
/// # Arguments
/// * `active` - Mutable [`UnlockedMobileState`].
/// * `item_id` - Target item UUID.
///
/// # Returns
/// `Ok(())` if `require_step_up == false` or a valid `60s` lease exists; otherwise
/// `Err(MobileVaultError::StepUpRequired)`.
pub(super) fn ensure_mobile_item_step_up_lease(
    active: &mut UnlockedMobileState,
    item_id: &Uuid,
) -> Result<(), MobileVaultError> {
    let now = Instant::now();
    active.item_step_up_leases.retain(|_, expiry| now < *expiry);
    let requires_step_up = if let Some(ref idx) = active.summary_index
        && idx.is_fresh(&active.vault).unwrap_or(false)
    {
        match idx
            .index_by_id
            .get(item_id)
            .and_then(|&pos| idx.entries.get(pos))
        {
            Some(entry) => entry.summary.require_step_up,
            None => match active.vault.get_item_summary(item_id) {
                Ok(s) => s.require_step_up,
                Err(VaultError::ItemNotFound(_)) => false,
                Err(e) => return Err(e.into()),
            },
        }
    } else {
        match active.vault.get_item_summary(item_id) {
            Ok(s) => s.require_step_up,
            Err(VaultError::ItemNotFound(_)) => false,
            Err(e) => return Err(e.into()),
        }
    };
    if requires_step_up && !active.item_step_up_leases.contains_key(item_id) {
        return Err(MobileVaultError::StepUpRequired);
    }
    Ok(())
}

/// Seals `vault`'s primary human slot integrity stamp into `store` for `profile_id`, immediately
/// wiping any stale stamp entry if `store_secret` fails so pre-rotation stamps never misclassify
/// an intact vault as shredded.
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`].
/// * `profile_id` - Vault profile UUID.
/// * `vault` - Authenticated unlocked [`Vault`].
///
/// # Returns
/// * `()`.
pub(super) fn sync_or_wipe_authenticated_slot_stamp(
    store: &dyn MobileSecureStore,
    profile_id: Uuid,
    vault: &Vault,
) {
    if seal_authenticated_slot_stamp(store, profile_id, vault).is_err() {
        let _ = wipe_authenticated_slot_stamp(store, profile_id);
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
pub(super) fn invalidate_stale_caches_pre_mutation(active: &mut UnlockedMobileState) {
    active.status_cache = None;
    active.autofill_origin_cache = None;
    if let Some(ref idx) = active.summary_index
        && !idx.is_fresh(&active.vault).unwrap_or(false)
    {
        active.summary_index = None;
    }
}

/// Wipes local `.vault`, Keychain/Keystore, biometric, Distress, and Velocity Guard artifacts for
/// `profile_id` (without touching sibling profiles or remote cloud `data_dir`).
///
/// # Arguments
/// * `guard` - Mutable guard over [`MobileControllerInner`].
/// * `profile_id` - Target profile UUID to remove locally.
///
/// # Returns
/// * `Ok(())` once `profiles.json` is updated, or `Err(MobileVaultError)` if registry persistence fails.
pub(super) fn wipe_all_local_vault_artifacts(
    guard: &mut MobileControllerInner,
    profile_id: Uuid,
) -> Result<(), MobileVaultError> {
    let target_vault_path = profile_vault_path(&guard.state_dir, profile_id);
    if guard.active_profile_id == Some(profile_id) {
        guard.unlocked = None;
        guard.locked_by_harvest_guard = false;
        guard.verify_distress_attempts.clear();
        guard.guardian_claim_timers.clear();
    }
    guard.in_process_velocity_instants.remove(&profile_id);
    let _ = clear_mobile_distress_pin(
        &guard.state_dir,
        profile_id,
        guard.store.as_ref(),
        &target_vault_path,
    );
    wipe_biometric_directory(&guard.state_dir, profile_id, guard.store.as_ref());
    wipe_velocity_window(&guard.state_dir, profile_id, guard.store.as_ref(), true);
    let _ = clear_harvest_lock_flag(&guard.state_dir, profile_id);
    let _ = wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id);
    let _ = guard.store.delete_secret(
        MOBILE_SLOT_KEY_SERVICE.to_owned(),
        profile_device_key_account(profile_id),
    );
    remove_sqlite_and_sidecars(&target_vault_path);
    let mut updated_reg = load_mobile_profile_registry(&guard.state_dir)?;
    updated_reg.profiles.retain(|e| e.profile_id != profile_id);
    if updated_reg.active_profile_id == Some(profile_id) {
        updated_reg.active_profile_id = updated_reg.profiles.first().map(|e| e.profile_id);
    }
    if updated_reg.profiles.is_empty() {
        let _ = wipe_mobile_emergency_ceremony_artifacts(&guard.state_dir, guard.store.as_ref());
    }
    save_mobile_profile_registry(&guard.state_dir, &updated_reg)?;
    guard.registry = updated_reg;
    guard.active_profile_id = guard.registry.active_profile_id;
    guard.vault_path = active_or_nil_vault_path(&guard.state_dir, guard.active_profile_id);
    guard.locked_by_harvest_guard = guard
        .active_profile_id
        .is_some_and(|pid| has_harvest_lock_flag(&guard.state_dir, pid));
    Ok(())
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
pub(super) fn rollback_published_rotation_channel(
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
pub(super) fn screen_distress_quiescing_guard(
    guard: &mut MobileControllerInner,
    session_epoch: &AtomicU64,
    candidate_pw: &str,
) -> Result<(), MobileVaultError> {
    let Some(profile_id) = guard.active_profile_id else {
        return Ok(());
    };
    if let Some(locator) = verify_mobile_distress_candidate(
        &guard.state_dir,
        profile_id,
        guard.store.as_ref(),
        &guard.vault_path,
        candidate_pw,
    )? {
        let _ = session_epoch.fetch_add(1, AtomicOrdering::SeqCst);
        guard.unlocked = None;
        guard.locked_by_harvest_guard = false;
        guard.in_process_velocity_instants.remove(&profile_id);
        guard.guardian_claim_timers.clear();
        let state_dir = guard.state_dir.clone();
        let vault_path = guard.vault_path.clone();
        let store = Arc::clone(&guard.store);
        return Err(execute_verified_mobile_distress(
            &state_dir,
            profile_id,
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
pub(super) fn verify_human_step_up_on_guard(
    guard: &mut MobileControllerInner,
    session_epoch: &AtomicU64,
    candidate_pw: &str,
) -> Result<(SecretString, LockedKey), MobileVaultError> {
    let Some(profile_id) = guard.active_profile_id else {
        return Err(MobileVaultError::AuthenticationFailed);
    };
    if guard.unlocked.is_none() {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    screen_distress_quiescing_guard(guard, session_epoch, candidate_pw)?;
    if candidate_pw.is_empty() || candidate_pw.len() > MAX_MOBILE_PASSWORD_BYTES {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    let store = Arc::clone(&guard.store);
    let keyfile_factor =
        load_device_key_factor(store.as_ref(), &profile_device_key_account(profile_id))?;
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
pub(super) fn parse_canonical_contact_card(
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
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `current_pw` - Verified human Master Password.
/// * `current_keyfile` - Verified human 512-bit Device Key factor.
/// * `label` - Device label for the biometric slot.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn enroll_biometric_internal(
    vault: &mut Vault,
    state_dir: &Path,
    profile_id: Uuid,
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

    for prior_slot_id in enrolled_biometric_slot_ids(state_dir, profile_id) {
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
    wipe_biometric_directory(state_dir, profile_id, store);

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
        profile_id,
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
