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
    let _ = wipe_passkey_rp_tag_index(&guard.state_dir, profile_id, guard.store.as_ref(), true);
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

impl CoyoteMobileVault {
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
    pub(super) fn create_vault_impl(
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
    pub(super) fn create_vault_profile_impl(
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
        let _ = write_passkey_rp_tag_index(
            &guard.state_dir,
            profile_id,
            guard.store.as_ref(),
            &std::collections::BTreeSet::new(),
        );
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
    pub(super) fn connect_vault_with_cyq1_impl(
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
    pub(super) fn connect_vault_directory_with_cyq1_impl(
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
    pub(super) fn connect_vault_profile_with_cyq1_impl(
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
        let unlocked_state = new_unlocked_state(vault, false);
        let _ = sync_passkey_rp_tag_index_from_state(
            &guard.state_dir,
            profile_id,
            guard.store.as_ref(),
            &unlocked_state,
        );
        guard.registry = updated_reg;
        guard.active_profile_id = Some(profile_id);
        guard.vault_path = target_vault_path;
        guard.in_process_velocity_instants.remove(&profile_id);
        guard.guardian_claim_timers.clear();
        guard.locked_by_harvest_guard = false;
        guard.unlocked = Some(unlocked_state);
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
    pub(super) fn delete_local_profile_impl(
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
    pub(super) fn reset_local_vault_impl(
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
    pub(super) fn reset_shredded_local_vault_impl(&self) -> Result<(), MobileVaultError> {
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
    pub(super) fn unlock_with_password_impl(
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
        let unlocked_state = new_unlocked_state(vault, false);
        if !profile_passkey_rp_tags_path(&guard.state_dir, profile_id).is_file() {
            let _ = sync_passkey_rp_tag_index_from_state(
                &guard.state_dir,
                profile_id,
                guard.store.as_ref(),
                &unlocked_state,
            );
        }
        guard.in_process_velocity_instants.remove(&profile_id);
        guard.locked_by_harvest_guard = false;
        guard.unlocked = Some(unlocked_state);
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
    pub(super) fn enroll_biometric_autofill_impl(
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
    pub(super) fn revoke_biometric_autofill_impl(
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
    pub(super) fn unlock_with_biometric_fast_impl(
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

    /// Enrolls an Emergency Distress PIN after re-verifying the current Master Password + Device Key.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `distress_pin` - New Emergency Distress PIN (`>= 8` chars, distinct from Master Password).
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub(super) fn set_distress_pin_impl(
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
    pub(super) fn verify_distress_pin_impl(
        &self,
        candidate_pin: String,
    ) -> Result<bool, MobileVaultError> {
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
    pub(super) fn clear_distress_pin_impl(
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
}
