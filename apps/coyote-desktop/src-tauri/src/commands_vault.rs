// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Tauri bridge commands for bootstrap, profile registry, unlock/lock, item/file/folder CRUD,
//! `.1pux`/`.kdbx` imports, and `CYQ1` recovery rotation.
//!
//! Delegates all cryptography and SQLite state strictly to `coyoted` over local AEAD IPC.

use super::*;

impl DesktopInner {
    /// Returns the currently selected Vault Profile [`Uuid`], if one is active in desktop state.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopInner`] state.
    ///
    /// # Returns
    /// * `Ok(Option<Uuid>)` containing the active profile ID, or `Err(String)` if poisoned.
    pub(super) fn active_profile_id(&self) -> Result<Option<Uuid>, String> {
        self.active_profile_id
            .lock()
            .map(|id| *id)
            .map_err(|_| "active profile ID is unavailable".into())
    }

    /// Returns the local private `.vault` SQLite cache path associated with the active profile, if
    /// known, for path-collision protection.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopInner`] state.
    ///
    /// # Returns
    /// * `Ok(Option<PathBuf>)` containing the cached `.vault` path, or `Err(String)` if poisoned.
    pub(super) fn active_vault_path(&self) -> Result<Option<PathBuf>, String> {
        self.active_vault_path
            .lock()
            .map(|path| path.clone())
            .map_err(|_| "active vault path is unavailable".into())
    }

    /// Returns the in-memory `data_dir` path for the currently inspected or unlocked profile.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopInner`] state.
    ///
    /// # Returns
    /// * `Some(PathBuf)` when an active `data_dir` is recorded; `None` otherwise.
    pub(super) fn active_data_dir(&self) -> Option<PathBuf> {
        self.active_data_dir.lock().ok().and_then(|dir| dir.clone())
    }

    /// Collects all Vault Data Folders from `profiles.json` plus any in-memory active profile so
    /// path-isolation checks fail closed if `profiles.json` is unreadable or corrupted.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopInner`] holding `state_dir` and `active_data_dir`.
    ///
    /// # Returns
    /// * `Ok(Vec<PathBuf>)` listing every registered and active `data_dir`, or `Err(String)` if
    ///   `profiles.json` fails to parse.
    pub(super) fn known_data_dirs(&self) -> Result<Vec<PathBuf>, String> {
        let registry = VaultProfileRegistry::load(&self.state_dir).map_err(|error| {
            format!("unable to verify Vault Data Folder boundaries from profiles.json: {error}")
        })?;
        let mut dirs = registry
            .profiles
            .into_iter()
            .map(|entry| entry.data_dir)
            .collect::<Vec<_>>();
        if let Some(active) = self.active_data_dir() {
            dirs.push(active);
        }
        Ok(dirs)
    }

    /// Records a user-created or user-saved artifact path inside the bounded `approved_reveal_paths`
    /// allowlist (`<= 256` entries) so subsequent [`reveal_in_folder`] calls can highlight it.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopInner`] state.
    /// * `target` - Newly created or saved file/folder path to authorize for reveal.
    ///
    /// # Returns
    /// * `()` after canonicalizing and recording `target`.
    pub(super) fn approve_reveal_path(&self, target: &Path) {
        let resolved = std::fs::canonicalize(target)
            .ok()
            .or_else(|| coyote_vault_daemon::profiles::resolve_with_existing_ancestor(target).ok());
        let Some(resolved) = resolved else {
            return;
        };
        let mut guard = self
            .approved_reveal_paths
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard
            .iter()
            .any(|existing| paths_equal(existing, &resolved))
        {
            return;
        }
        if guard.len() >= MAX_APPROVED_REVEAL_PATHS {
            guard.pop_front();
        }
        guard.push_back(resolved);
    }

    /// Revokes all session-scoped artifact paths in `approved_reveal_paths` upon vault lock,
    /// profile switch, Harvest Guard trip, Distress wipe, or daemon exit.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopInner`] state owning `approved_reveal_paths`.
    ///
    /// # Returns
    /// * `()` after clearing every session-approved reveal path.
    pub(crate) fn clear_approved_reveal_paths(&self) {
        self.approved_reveal_paths
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    /// Zeroizes and clears all cached secret values from a locked-screen `open_coyote_drop`
    /// payload and increments `locked_drop_epoch` so in-flight opens cannot repopulate stale
    /// secrets and subsequent locked `copy_secret` requests fail closed.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopInner`] state owning `locked_drop_secrets` and `locked_drop_epoch`.
    ///
    /// # Returns
    /// * `()` after advancing `locked_drop_epoch` and clearing `locked_drop_secrets`.
    pub(crate) fn clear_locked_drop_secrets(&self) {
        let mut guard = self
            .locked_drop_secrets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.locked_drop_epoch.fetch_add(1, Ordering::SeqCst);
        guard.clear();
    }

    /// Tracks `coyoted` unlock-state transitions so steady-state `locked -> locked` status polls
    /// preserve an active locked-screen Coyote Drop secret allowlist while `locked -> unlocked`
    /// and `unlocked -> locked` transitions immediately clear `locked_drop_secrets`.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopInner`] state tracking `last_known_unlocked`.
    /// * `unlocked` - Latest `coyoted` session state (`true` when `SessionState::Unlocked`).
    ///
    /// # Returns
    /// * `()` after updating `last_known_unlocked` and clearing `locked_drop_secrets` on any
    ///   unlocked state or `unlocked -> locked` edge.
    pub(crate) fn note_daemon_unlocked_state(&self, unlocked: bool) {
        let was_unlocked = self.last_known_unlocked.swap(unlocked, Ordering::SeqCst);
        if unlocked || was_unlocked {
            self.clear_locked_drop_secrets();
        }
    }

    /// Records only the secret fields present in a locked-screen `CoyoteDropPayload` when
    /// `locked_drop_epoch` still equals `expected_epoch` and the daemon is not unlocked, so
    /// [`copy_secret`] with `allow_locked_drop == Some(true)` can copy decrypted drop secrets
    /// while preventing an in-flight open from repopulating secrets after modal close or hide.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopInner`] state owning `locked_drop_secrets` and `locked_drop_epoch`.
    /// * `payload` - Decrypted `CoyoteDropPayload` returned by `coyoted`.
    /// * `expected_epoch` - `locked_drop_epoch` captured before initiating `OpenCoyoteDrop`.
    ///
    /// # Returns
    /// * `true` if `locked_drop_secrets` was updated; `false` if rejected due to a concurrent
    ///   epoch advance or unlock transition.
    pub(super) fn set_locked_drop_secrets_from_payload_if_epoch(
        &self,
        payload: &coyote_vault_daemon::protocol::CoyoteDropPayload,
        expected_epoch: u64,
    ) -> bool {
        let mut secrets = Vec::new();
        let mut push_non_empty = |value: &str| {
            if !value.is_empty() {
                secrets.push(SensitiveString::new(value));
            }
        };
        push_non_empty(&payload.password);
        if let Some(ref totp) = payload.totp {
            push_non_empty(totp);
        }
        if payload.item_type == ItemType::SecureNote
            && let Some(ref notes) = payload.notes
        {
            push_non_empty(notes);
        }
        if let Some(ref details) = payload.details
            && let Ok(raw_json) = serde_json::to_string(details)
        {
            let wrapped_json = SensitiveString::new(raw_json);
            if let Ok(parsed) = serde_json::from_str::<ItemDetailsInput>(wrapped_json.as_str()) {
                match parsed {
                    ItemDetailsInput::PaymentCard(ref card) => {
                        if let Some(ref v) = card.card_number {
                            push_non_empty(v.as_str());
                        }
                        if let Some(ref v) = card.cvv {
                            push_non_empty(v.as_str());
                        }
                        if let Some(ref v) = card.pin {
                            push_non_empty(v.as_str());
                        }
                    }
                    ItemDetailsInput::Identity(ref id) => {
                        if let Some(ref v) = id.id_number {
                            push_non_empty(v.as_str());
                        }
                    }
                    ItemDetailsInput::SshKey(ref ssh) => {
                        if let Some(ref v) = ssh.private_key {
                            push_non_empty(v.as_str());
                        }
                    }
                    ItemDetailsInput::ApiCredential(_) => {}
                }
            }
        }
        for cf in &payload.custom_fields {
            if cf.kind == coyote_vault_daemon::protocol::CustomFieldKind::Hidden {
                push_non_empty(&cf.value);
            }
        }
        let mut guard = self
            .locked_drop_secrets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.locked_drop_epoch.load(Ordering::SeqCst) != expected_epoch
            || self.last_known_unlocked.load(Ordering::SeqCst)
        {
            return false;
        }
        *guard = secrets;
        true
    }

    /// Checks in constant time over equal-length buffers whether `candidate` matches a secret
    /// extracted from the currently active locked-screen `CoyoteDropPayload`.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopInner`] state holding `locked_drop_secrets`.
    /// * `candidate` - Secret string submitted to [`copy_secret`] with `allow_locked_drop`.
    ///
    /// # Returns
    /// * `true` if `candidate` is non-empty and matches an active locked drop secret; `false`
    ///   otherwise.
    pub(super) fn is_authorized_locked_drop_secret(&self, candidate: &SensitiveString) -> bool {
        let needle = candidate.as_str().as_bytes();
        if needle.is_empty() {
            return false;
        }
        let guard = self
            .locked_drop_secrets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut matched = false;
        for entry in guard.iter() {
            let hay = entry.as_str().as_bytes();
            if hay.len() == needle.len() {
                let mut diff = 0u8;
                for (&a, &b) in hay.iter().zip(needle.iter()) {
                    diff |= a ^ b;
                }
                matched |= std::hint::black_box(diff) == 0;
            }
        }
        matched
    }

    /// Validates that `target_path` is a real non-symlink file or directory free of control/BiDi
    /// characters and matches either a registered/active `data_dir` or a recorded user-saved
    /// artifact path in `approved_reveal_paths`.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopInner`] state holding `profiles.json` and `approved_reveal_paths`.
    /// * `target_path` - Candidate filesystem path requested by the WebView.
    ///
    /// # Returns
    /// * `Ok(PathBuf)` canonicalized authorized target path, or `Err(String)` if missing, a symlink,
    ///   malformed, or unapproved.
    pub(super) fn authorize_reveal_target_path(
        &self,
        target_path: PathBuf,
    ) -> Result<PathBuf, String> {
        let raw_lossy = target_path.to_string_lossy();
        if raw_lossy.trim().is_empty() || contains_control_or_bidi(&raw_lossy) {
            return Err("invalid file path".into());
        }
        let target_path = path(target_path)?;
        let link_meta = std::fs::symlink_metadata(&target_path)
            .map_err(|_| "the selected path does not exist".to_owned())?;
        if link_meta.file_type().is_symlink() {
            return Err("refusing to reveal a symbolic link".into());
        }
        let resolved = std::fs::canonicalize(&target_path)
            .map_err(|_| "the selected path does not exist".to_owned())?;
        if contains_control_or_bidi(&resolved.to_string_lossy()) {
            return Err("invalid file path".into());
        }
        let matches_data_dir = self
            .known_data_dirs()?
            .into_iter()
            .filter_map(|dir| {
                std::fs::canonicalize(&dir).ok().or_else(|| {
                    coyote_vault_daemon::profiles::resolve_with_existing_ancestor(&dir).ok()
                })
            })
            .any(|dir| paths_equal(&resolved, &dir));
        let matches_approved = self
            .approved_reveal_paths
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .any(|approved| paths_equal(&resolved, approved));
        if !matches_data_dir && !matches_approved {
            return Err("refusing to reveal an unapproved filesystem path".into());
        }
        Ok(resolved)
    }

    /// Resolves the default on-disk `.key` path for `--no-keychain` profiles (such as
    /// `state_dir/keys/<profile_id>.key`) when the caller did not supply explicit `keyfile_paths`.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopInner`] holding `state_dir`, `active_keyfile_path`, and active
    ///   profile metadata.
    /// * `profile_id` - Optional target profile [`Uuid`] overriding `self.active_profile_id()`.
    /// * `keyfile_paths` - Explicit `.key` paths provided by the user; non-empty disables fallback
    ///   resolution.
    ///
    /// # Returns
    /// * `Some(PathBuf)` pointing to an existing regular `.key` file distinct from the `.vault`
    ///   cache, or `None` when explicit paths were given or no fallback `.key` exists on disk.
    pub(super) fn default_keyfile_path(
        &self,
        profile_id: Option<Uuid>,
        keyfile_paths: &[PathBuf],
    ) -> Option<PathBuf> {
        if !keyfile_paths.is_empty() {
            return None;
        }
        let active = self
            .active_keyfile_path
            .lock()
            .ok()
            .and_then(|active| active.clone());
        let profile_key = profile_id
            .or_else(|| self.active_profile_id().ok().flatten())
            .map(|id| self.state_dir.join("keys").join(format!("{id}.key")));
        let vault_path = self.active_vault_path().ok().flatten();
        let sibling = vault_path
            .as_deref()
            .and_then(|vault| vault.parent())
            .map(|parent| parent.join("coyote.key"));
        [
            active,
            profile_key,
            vault_path
                .as_deref()
                .map(|vault| vault.with_extension("key")),
            sibling,
            Some(self.state_dir.join("coyote.key")),
        ]
        .into_iter()
        .flatten()
        .find(|candidate| vault_path.as_deref() != Some(candidate.as_path()) && candidate.is_file())
    }
}

/// JSON payload returned to the WebView during initial startup bootstrap.
pub(super) type DesktopBootstrap = serde_json::Value;

/// Produces the initial WebView bootstrap snapshot containing platform capabilities, cold-launch
/// verified daemon posture, registered Vault Profiles, OS system chimes, and non-secret
/// [`DesktopPreferences`].
///
/// Enforces [`DesktopState::status_with_cold_launch_guard`] on the first invocation in a new
/// desktop process so a surviving unlocked `coyoted` session from a prior crash or CLI run is
/// cold-locked before the UI renders.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing preferences, profile context, and daemon IPC.
///
/// # Returns
/// * `Ok(DesktopBootstrap)` JSON object describing the remembered profile, platform capabilities,
///   and preferences, or `Err(String)` if `coyoted` startup or cold-launch verification fails.
#[tauri::command]
pub(super) async fn desktop_bootstrap(
    state: State<'_, DesktopState>,
) -> Result<DesktopBootstrap, String> {
    desktop_command!(state, {
        let preferences = state.preferences_snapshot()?;
        let home_dir = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        let platform = if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else if cfg!(target_os = "linux") {
            "linux"
        } else {
            "other"
        };
        let status = state.status_with_cold_launch_guard()?;
        let (keychain_available, keychain_backend, active_profile_id) = (
            status.keychain_available,
            status.keychain_backend,
            status.active_profile_id,
        );
        let _ = state.apply_soft_lock_policy(state.biometric_enrolled.load(Ordering::SeqCst));
        let _ = state.apply_session_timeouts();
        let profiles = match send(&state, DaemonRequest::ListProfiles)? {
            DaemonResponse::Profiles { ref profiles } => profiles.clone(),
            _ => Vec::new(),
        };
        let remembered_profile_id = active_profile_id
            .or(preferences.last_profile_id)
            .filter(|id| profiles.iter().any(|entry| entry.profile_id == *id))
            .or_else(|| profiles.first().map(|entry| entry.profile_id));
        Ok(serde_json::json!({
            "remembered_profile_id": remembered_profile_id,
            "profiles": profiles,
            "default_keyfile_dir": state.state_dir.join("keys"),
            "home_dir": home_dir,
            "platform": platform,
            "keychain_available": keychain_available,
            "keychain_backend": keychain_backend,
            "tray_available": state.tray_available.load(Ordering::SeqCst),
            "system_chimes": list_system_chimes_options(),
            "preferences": preferences,
        }))
    })
}

/// Updates `DesktopState`'s in-memory active `profile_id`, local `.vault` cache path (looked up
/// from `profiles.json`), and `data_dir` boundary for subsequent path-isolation checks.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] whose active profile pointers are updated.
/// * `profile_id` - Optional active Vault Profile [`Uuid`].
/// * `data_dir` - Optional active Vault Data Folder [`PathBuf`].
///
/// # Returns
/// * `Ok(())` once all three profile context mutexes are updated, or `Err(String)` if poisoned.
pub(super) fn set_active_profile_context(
    state: &DesktopState,
    profile_id: Option<Uuid>,
    data_dir: Option<PathBuf>,
) -> Result<(), String> {
    let mut active_id = state
        .active_profile_id
        .lock()
        .map_err(|_| "active profile ID is unavailable".to_owned())?;
    let profile_changed = *active_id != profile_id;
    *active_id = profile_id;
    drop(active_id);
    if profile_changed {
        set_onboarding_backup_keyfile(state, None);
        state.clear_approved_reveal_paths();
        state.clear_locked_drop_secrets();
    }

    let cache_path = profile_id.and_then(|id| {
        VaultProfileRegistry::load(&state.state_dir)
            .ok()
            .and_then(|registry| {
                registry
                    .profiles
                    .into_iter()
                    .find(|entry| entry.profile_id == id)
                    .map(|entry| entry.cache_vault_path)
            })
    });
    let mut active_vault = state
        .active_vault_path
        .lock()
        .map_err(|_| "active vault path is unavailable".to_owned())?;
    *active_vault = cache_path;
    drop(active_vault);

    let mut active_dir = state
        .active_data_dir
        .lock()
        .map_err(|_| "active data folder is unavailable".to_owned())?;
    *active_dir = data_dir;
    Ok(())
}

/// Records `profile_id` and `data_dir` in memory and atomically persists `last_profile_id` to
/// `desktop-prefs.json` so future launches default to the most recently unlocked Vault Profile.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] holding profile context and `preferences`.
/// * `profile_id` - [`Uuid`] of the newly created, connected, or unlocked Vault Profile.
/// * `data_dir` - Optional Vault Data Folder [`PathBuf`] associated with `profile_id`.
///
/// # Returns
/// * `Ok(())` after updating memory and `desktop-prefs.json`, or `Err(String)` on lock or disk
///   failure.
pub(super) fn remember_profile(
    state: &DesktopState,
    profile_id: Uuid,
    data_dir: Option<PathBuf>,
) -> Result<(), String> {
    set_active_profile_context(state, Some(profile_id), data_dir)?;
    let mut preferences = state
        .preferences
        .lock()
        .map_err(|_| "desktop preferences are unavailable".to_owned())?;
    preferences.last_profile_id = Some(profile_id);
    write_desktop_preferences(&state.state_dir, &preferences)
}

/// Normalizes, persists, and live-applies updated [`DesktopPreferences`] across `desktop-prefs.json`,
/// daemon host preferences, the timed clipboard worker, and `coyoted` soft-lock / timeout policies.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] coordinating local preferences and daemon policy sync.
/// * `preferences` - Candidate [`DesktopPreferences`] submitted by the WebView Preferences modal.
///
/// # Returns
/// * `Ok(DesktopPreferences)` normalized snapshot now active on disk and in `coyoted`, or
///   `Err(String)` if persistence or daemon policy synchronization fails.
#[tauri::command]
pub(super) async fn save_desktop_preferences(
    state: State<'_, DesktopState>,
    preferences: DesktopPreferences,
) -> Result<DesktopPreferences, String> {
    desktop_command!(state, {
        let preferences = preferences.normalized();
        let mut current = state
            .preferences
            .lock()
            .map_err(|_| "desktop preferences are unavailable".to_owned())?;
        write_desktop_preferences(&state.state_dir, &preferences)?;
        let mut host_prefs =
            coyote_vault_daemon::integrations::load_host_preferences(&state.state_dir);
        if host_prefs.keep_in_background != preferences.keep_in_background {
            host_prefs.keep_in_background = preferences.keep_in_background;
            let _ = coyote_vault_daemon::integrations::save_host_preferences(
                &state.state_dir,
                &host_prefs,
            );
        }
        *current = preferences.clone();
        state.set_close_lock_required(preferences.lock_requires_password);
        state.clipboard_condvar.notify_all();
        drop(current);
        state.apply_soft_lock_policy(state.biometric_enrolled.load(Ordering::SeqCst))?;
        state.apply_session_timeouts()?;
        Ok(preferences)
    })
}

/// Updates or clears the one-time onboarding `.key` Device Key source path eligible for
/// [`backup_keyfile`] on [`DesktopInner`].
///
/// # Arguments
/// * `inner` - Shared [`DesktopInner`] state owning `onboarding_backup_keyfile`.
/// * `path` - `Some(PathBuf)` immediately after `--no-keychain` `create_vault`, or `None` on lock,
///   profile switch, subsequent unlock, or shutdown.
///
/// # Returns
/// * `()` after updating `onboarding_backup_keyfile`.
pub(super) fn set_onboarding_backup_keyfile_inner(inner: &DesktopInner, path: Option<PathBuf>) {
    let resolved = path.map(|candidate| std::fs::canonicalize(&candidate).unwrap_or(candidate));
    if let Some(ref kp) = resolved {
        inner.approve_reveal_path(kp);
    }
    *inner
        .onboarding_backup_keyfile
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = resolved;
}

/// Updates or clears the one-time onboarding `.key` Device Key source path eligible for
/// [`backup_keyfile`].
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] owning `onboarding_backup_keyfile`.
/// * `path` - `Some(PathBuf)` immediately after `--no-keychain` `create_vault`, or `None` on lock,
///   profile switch, subsequent unlock, or shutdown.
///
/// # Returns
/// * `()` after updating `onboarding_backup_keyfile`.
pub(crate) fn set_onboarding_backup_keyfile(state: &DesktopState, path: Option<PathBuf>) {
    set_onboarding_backup_keyfile_inner(state, path);
}

/// Updates or clears the in-memory `.key` Device Key path remembered for `--no-keychain` step-up
/// prompts during the current unlocked session.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] owning `active_keyfile_path`.
/// * `path` - `Some(PathBuf)` when unlocked with an external `.key` file, or `None` on keychain
///   unlock, lock, or exit.
///
/// # Returns
/// * `()` after updating `active_keyfile_path`.
pub(super) fn set_active_keyfile(state: &DesktopState, path: Option<PathBuf>) {
    if let Some(ref kp) = path {
        state.approve_reveal_path(kp);
    }
    *state
        .active_keyfile_path
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = path;
}

/// Lists all locally registered Vault Profiles (`profile_id`, `display_name`, and `data_dir`) from
/// `coyoted`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Profiles`), or `Err(String)` on IPC failure.
#[tauri::command]
pub(super) async fn list_profiles(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::ListProfiles) })
}

/// Inspects pre-authentication unlock capabilities (keychain Device Key presence, enrolled
/// biometrics, hardware-key factor requirements, and `data_dir` availability) for a registered
/// Vault Profile and synchronizes soft-lock posture.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] updating active profile context and biometric posture.
/// * `profile_id` - Optional target Vault Profile [`Uuid`]; `None` inspects the daemon's default
///   profile.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::VaultInspection`), or `Err(String)` on IPC failure.
#[tauri::command]
pub(super) async fn inspect_profile(
    state: State<'_, DesktopState>,
    profile_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let response = send(&state, DaemonRequest::InspectProfile { profile_id })?;
        if let DaemonResponse::VaultInspection { inspection } = &response {
            let can_adopt_context = match send(&state, DaemonRequest::Status) {
                Ok(DaemonResponse::Status { ref status }) => {
                    status.state == coyote_vault_daemon::protocol::SessionState::ColdLocked
                        || status.active_profile_id == inspection.profile_id
                }
                _ => false,
            };
            if can_adopt_context {
                set_active_profile_context(
                    &state,
                    inspection.profile_id,
                    inspection.data_dir.clone(),
                )?;
                let required = state
                    .preferences
                    .lock()
                    .map(|preferences| preferences.lock_requires_password)
                    .unwrap_or(true);
                state
                    .biometric_enrolled
                    .store(inspection.biometric_enrolled, Ordering::SeqCst);
                state
                    .hard_lock_on_close
                    .store(!inspection.biometric_enrolled || required, Ordering::SeqCst);
                state.apply_soft_lock_policy(inspection.biometric_enrolled)?;
            }
        }
        Ok(response)
    })
}

/// Checks via `symlink_metadata` whether `target_path` currently exists on disk as a regular
/// non-symlink file.
///
/// # Arguments
/// * `target_path` - Candidate filesystem [`PathBuf`] inspected on a blocking worker thread.
///
/// # Returns
/// * `Ok(true)` if `target_path` exists and is a regular non-symlink file, `Ok(false)` otherwise,
///   or `Err(String)` if `target_path` is empty or contains control characters.
#[tauri::command]
pub(super) async fn path_is_regular_file(target_path: PathBuf) -> Result<bool, String> {
    run_blocking(move || {
        let target_path = path(target_path)?;
        Ok(target_path
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink()))
    })
    .await
}

/// Verifies that `coyoted` is running (spawning it on demand if necessary) and returns its current
/// authenticated `DaemonResponse::Status`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] owning daemon discovery and AEAD client caching.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Status`), or `Err(String)` if `coyoted` cannot be
///   started or reached.
#[tauri::command]
pub(super) async fn ensure_daemon(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let response = send(&state, DaemonRequest::Status)?;
        if let DaemonResponse::Status { ref status } = response {
            let is_unlocked = status.state == coyote_vault_daemon::protocol::SessionState::Unlocked;
            if !is_unlocked {
                set_onboarding_backup_keyfile(&state, None);
                state.clear_approved_reveal_paths();
            }
            state.note_daemon_unlocked_state(is_unlocked);
        }
        Ok(response)
    })
}

/// Builds validated [`FactorCredentials`] for step-up re-authentication against the currently
/// active Vault Profile, automatically supplying any remembered `--no-keychain` default `.key`
/// path when explicit `keyfile_paths` are omitted.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] holding active profile and `.key` context.
/// * `current_password` - Current Master Password (or Distress PIN candidate).
/// * `keyfile_paths` - Explicit `.key` Device Key paths supplied by the user.
/// * `use_yubikey` - Whether YubiKey hardware authentication is enabled for this request.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for `hmac-secret` verification.
///
/// # Returns
/// * `Ok(FactorCredentials)` ready for `coyoted` step-up verification, or `Err(String)` on
///   boundary or `data_dir` path-isolation failure.
#[allow(clippy::too_many_arguments)]
pub(super) fn active_credentials(
    state: &DesktopState,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<FactorCredentials, String> {
    let profile_id = state.active_profile_id()?;
    let default_keyfile_path = state.default_keyfile_path(profile_id, &keyfile_paths);
    credentials(
        state,
        current_password,
        keyfile_paths,
        default_keyfile_path,
        use_yubikey,
        yubikey_serial,
        fido2_pin,
    )
}

/// Queries `coyoted`'s live `DaemonResponse::Status` and synchronizes `DesktopState`'s active
/// profile context when an active profile is reported.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Status`), or `Err(String)` on IPC failure.
#[tauri::command]
pub(super) async fn daemon_status(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let response = send(&state, DaemonRequest::Status)?;
        if let DaemonResponse::Status { ref status } = response {
            let is_unlocked = status.state == coyote_vault_daemon::protocol::SessionState::Unlocked;
            if !is_unlocked {
                set_onboarding_backup_keyfile(&state, None);
                state.clear_approved_reveal_paths();
            }
            state.note_daemon_unlocked_state(is_unlocked);
            if status.active_profile_id.is_some() {
                let _ = set_active_profile_context(
                    &state,
                    status.active_profile_id,
                    status.data_dir.clone(),
                );
            }
        }
        Ok(response)
    })
}

/// Creates a brand-new Vault Profile backed by a mandatory `512 KiB` blind-pool Vault Data Folder
/// (`data_dir`), a permanent 512-bit Device Key, an immutable 37-byte `CYQ1` Recovery Kit, and a
/// private local SQLite cache in `state_dir/vaults/<profile_id>.vault`.
///
/// Rejects any manual `.key` destination inside `data_dir` or registered Vault Data Folders,
/// remembers the newly created profile on success, and applies configured cadence and soft-lock
/// policies.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing path isolation and daemon IPC.
/// * `display_name` - Optional human-readable profile name (`<= 64` chars; defaults to folder name).
/// * `data_dir` - Mandatory user-selected Vault Data Folder path.
/// * `master_password` - Non-empty Master Password for the primary human unlock slot.
/// * `label` - Human-readable label (`<= 64` chars) for the initial unlock slot.
/// * `keyfile_path` - Optional external `.key` destination when `remember_in_keychain` is `false`.
/// * `remember_in_keychain` - When `true`, stores the 512-bit Device Key in the OS Keychain / DPAPI / Secret Service.
/// * `enroll_biometric` - When `true`, enrolls an OS biometric split-secret slot alongside creation.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::VaultCreated` including the one-time `CYQ1` kit), or
///   `Err(String)` on validation, path-overlap, or daemon creation failure.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn create_vault(
    state: State<'_, DesktopState>,
    display_name: Option<String>,
    data_dir: PathBuf,
    master_password: SensitiveString,
    label: String,
    keyfile_path: Option<PathBuf>,
    remember_in_keychain: bool,
    enroll_biometric: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let data_dir = path(data_dir)?;
        let display_name = match display_name {
            Some(value) if !value.trim().is_empty() => {
                required_text(value.trim().to_owned(), "profile name", 64)?
            }
            _ => data_dir
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.trim().is_empty())
                .map(|name| name.chars().take(64).collect::<String>())
                .unwrap_or_else(|| "Personal Vault".into()),
        };
        let keyfile_path = if remember_in_keychain {
            None
        } else {
            let candidate = keyfile_path.map(path).transpose()?;
            if let Some(ref key_path) = candidate {
                reject_path_inside_data_dirs(
                    &state,
                    key_path,
                    Some(data_dir.as_path()),
                    "Device Key (.key)",
                )?;
            }
            candidate
        };
        let response = send(
            &state,
            DaemonRequest::CreateVault {
                display_name,
                data_dir,
                master_password: secret(master_password, false)?,
                label: required_text(label, "slot label", 64)?,
                keyfile_path,
                remember_in_keychain,
                enroll_biometric,
            },
        )?;
        if let DaemonResponse::VaultCreated {
            profile,
            keyfile_path,
            biometric_enrolled,
            ..
        } = &response
        {
            let cadence_secs = state
                .preferences
                .lock()
                .map(|prefs| prefs.master_password_cadence_seconds)
                .unwrap_or(30 * 86_400);
            if cadence_secs == 7 * 86_400 {
                let _ = send(
                    &state,
                    DaemonRequest::SetMasterPasswordCadence {
                        cadence_secs,
                        current: None,
                    },
                );
            }
            state.clear_approved_reveal_paths();
            state.note_daemon_unlocked_state(true);
            remember_profile(&state, profile.profile_id, Some(profile.data_dir.clone()))?;
            set_active_keyfile(&state, keyfile_path.clone());
            set_onboarding_backup_keyfile(&state, keyfile_path.clone());
            state.apply_soft_lock_policy(*biometric_enrolled)?;
        }
        Ok(response)
    })
}

/// Connects an existing Vault Data Folder (`data_dir`) on a new device or performs same-device
/// disaster recovery using the immutable 37-byte `CYQ1` Recovery Kit + current Master Password.
///
/// Enforces `data_dir` path isolation on any manual `.key` path, provisions a fresh local 512-bit
/// Device Key on `coyoted`, remembers the connected profile, and synchronizes soft-lock posture.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing path isolation and daemon IPC.
/// * `display_name` - Optional profile display name (`<= 64` chars).
/// * `data_dir` - Existing Vault Data Folder containing the `512 KiB` `.bin` blind pool.
/// * `recovery_qr_code` - Compact or grouped `CYQ1` Recovery Kit string.
/// * `master_password` - Current Master Password opening the blind pool's Setup Capsule.
/// * `remember_in_keychain` - Whether to store the newly minted 512-bit Device Key in the OS Keychain.
/// * `keyfile_path` - Optional manual `.key` output path when `remember_in_keychain` is `false`.
/// * `enroll_biometric` - Whether to enroll an OS biometric split-secret slot immediately.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::VaultConnected`), or `Err(String)` on invalid `CYQ1`
///   kit, wrong password, path overlap, or sync failure.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_vault_data_folder(
    state: State<'_, DesktopState>,
    display_name: Option<String>,
    data_dir: PathBuf,
    recovery_qr_code: SensitiveString,
    master_password: SensitiveString,
    remember_in_keychain: bool,
    keyfile_path: Option<PathBuf>,
    enroll_biometric: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let data_dir = path(data_dir)?;
        let display_name = match display_name {
            Some(value) if !value.trim().is_empty() => {
                Some(required_text(value.trim().to_owned(), "profile name", 64)?)
            }
            _ => None,
        };
        let keyfile_path = if remember_in_keychain {
            None
        } else {
            let candidate = keyfile_path.map(path).transpose()?;
            if let Some(ref key_path) = candidate {
                reject_path_inside_data_dirs(
                    &state,
                    key_path,
                    Some(data_dir.as_path()),
                    "Device Key (.key)",
                )?;
            }
            candidate
        };
        let response = match send(
            &state,
            DaemonRequest::ConnectVaultDataFolder {
                display_name,
                data_dir,
                recovery_qr_code: secret(recovery_qr_code, false)?,
                master_password: secret(master_password, false)?,
                remember_in_keychain,
                keyfile_path,
                enroll_biometric,
            },
        ) {
            Ok(response) => response,
            Err(error) => {
                scrub_if_session_ended(&state);
                return Err(error);
            }
        };
        if let DaemonResponse::VaultConnected {
            profile,
            biometric_enrolled,
            keyfile_path,
            ..
        } = &response
        {
            let cadence_secs = state
                .preferences
                .lock()
                .map(|prefs| prefs.master_password_cadence_seconds)
                .unwrap_or(30 * 86_400);
            if cadence_secs == 7 * 86_400 {
                let _ = send(
                    &state,
                    DaemonRequest::SetMasterPasswordCadence {
                        cadence_secs,
                        current: None,
                    },
                );
            }
            state.clear_approved_reveal_paths();
            state.note_daemon_unlocked_state(true);
            remember_profile(&state, profile.profile_id, Some(profile.data_dir.clone()))?;
            set_active_keyfile(&state, keyfile_path.clone());
            set_onboarding_backup_keyfile(&state, None);
            state.apply_soft_lock_policy(*biometric_enrolled)?;
        }
        Ok(response)
    })
}

/// Unlocks a registered Vault Profile with `Master Password + 512-bit Device Key` (+ optional
/// additive YubiKey hardware factor).
///
/// Unconditionally scrubs any active clipboard secret on failure so an Emergency Distress PIN
/// entered at the unlock prompt leaves zero residual secrets in the OS pasteboard while returning
/// the exact same opaque error as a mistyped password.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing daemon IPC, `.key` fallback, and clipboard scrub.
/// * `profile_id` - Optional target Vault Profile [`Uuid`]; defaults to the active profile.
/// * `master_password` - Master Password (or Emergency Distress PIN candidate).
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths when not stored in the OS Keychain.
/// * `use_yubikey` - Whether additive YubiKey challenge-response / FIDO2 verification is enabled.
/// * `yubikey_serial` - Optional USB serial number selecting a specific YubiKey.
/// * `fido2_pin` - Optional FIDO2 PIN for `hmac-secret` unlock slots.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Unlocked`), or `Err(String)` with an opaque
///   authentication error after scrubbing any active clipboard secret.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn unlock_vault(
    state: State<'_, DesktopState>,
    profile_id: Option<Uuid>,
    master_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let target_profile_id = profile_id.or(state.active_profile_id()?);
        let default_keyfile_path = state.default_keyfile_path(target_profile_id, &keyfile_paths);
        let active_keyfile = keyfile_paths
            .first()
            .cloned()
            .or_else(|| default_keyfile_path.clone());
        let credentials = credentials(
            &state,
            master_password,
            keyfile_paths,
            default_keyfile_path,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let response = match send(
            &state,
            DaemonRequest::UnlockWithFactors {
                profile_id: target_profile_id,
                credentials,
                target_slot_id: None,
            },
        ) {
            Ok(response) => response,
            Err(error) => {
                state.scrub_active_clipboard();
                set_active_keyfile(&state, None);
                set_onboarding_backup_keyfile(&state, None);
                state.clear_approved_reveal_paths();
                return Err(error);
            }
        };
        if let DaemonResponse::Unlocked {
            profile,
            used_keychain,
            ..
        } = &response
        {
            state.clear_approved_reveal_paths();
            state.note_daemon_unlocked_state(true);
            remember_profile(&state, profile.profile_id, Some(profile.data_dir.clone()))?;
            set_active_keyfile(&state, if *used_keychain { None } else { active_keyfile });
            set_onboarding_backup_keyfile(&state, None);
            let enrolled = match send(
                &state,
                DaemonRequest::InspectProfile {
                    profile_id: Some(profile.profile_id),
                },
            ) {
                Ok(DaemonResponse::VaultInspection { ref inspection }) => {
                    inspection.biometric_enrolled
                }
                _ => state.biometric_enrolled.load(Ordering::SeqCst),
            };
            state.apply_soft_lock_policy(enrolled)?;
        }
        Ok(response)
    })
}

/// Unlocks a registered Vault Profile using OS biometrics (macOS Touch ID, Windows Hello, or Linux
/// Polkit + Secret Service split-secret) and synchronizes the session soft-lock policy.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing daemon IPC and profile persistence.
/// * `profile_id` - Optional target Vault Profile [`Uuid`]; defaults to the active profile.
/// * `slot_id` - Optional specific biometric slot [`Uuid`] to unlock.
/// * `yubikey_serial` - Optional YubiKey serial when the biometric slot is paired with hardware auth.
/// * `fido2_pin` - Optional FIDO2 PIN when paired with a FIDO2 `hmac-secret` hardware key.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Unlocked`), or `Err(String)` if biometric verification
///   is cancelled, unavailable, or disallowed by cadence/deep-lock policy.
#[tauri::command]
pub(super) async fn unlock_biometric(
    state: State<'_, DesktopState>,
    profile_id: Option<Uuid>,
    slot_id: Option<Uuid>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let target_profile_id = profile_id.or(state.active_profile_id()?);
        let response = send(
            &state,
            DaemonRequest::UnlockWithBiometric {
                profile_id: target_profile_id,
                slot_id,
                yubikey_serial,
                fido2_pin: fido2_pin.map(|pin| secret(pin, true)).transpose()?,
            },
        )?;
        if let DaemonResponse::Unlocked { ref profile, .. } = response {
            state.clear_approved_reveal_paths();
            state.note_daemon_unlocked_state(true);
            remember_profile(&state, profile.profile_id, Some(profile.data_dir.clone()))?;
            set_active_keyfile(&state, None);
            set_onboarding_backup_keyfile(&state, None);
            state.apply_soft_lock_policy(true)?;
        }
        Ok(response)
    })
}

/// Locks the active vault session in `coyoted` (either quick/soft lock, cold lock, or deep
/// `LockRequireMasterPassword` lock), scrubs any active clipboard secret and remembered `.key`
/// path, hides auxiliary floating windows, and broadcasts `coyote-tray-locked`.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] used to hide auxiliary windows and emit lock events.
/// * `state` - Managed [`DesktopState`] coordinating lock epochs, IPC, and pasteboard scrubbing.
/// * `hard` - When `true`, forces `ColdLocked` memory zeroization even if soft-lock is enabled.
/// * `require_master_password` - When `Some(true)`, issues `DaemonRequest::LockRequireMasterPassword`
///   so biometric unlock stays disabled until the next human password unlock.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming the locked session state, or `Err(String)` on IPC failure
///   (still scrubbing local clipboard and keyfile state unconditionally).
#[tauri::command]
pub(super) async fn lock_vault(
    app_handle: tauri::AppHandle,
    state: State<'_, DesktopState>,
    hard: bool,
    require_master_password: Option<bool>,
) -> Result<DaemonResponse, String> {
    let force_password = require_master_password.unwrap_or(false);
    let response = desktop_command!(state, {
        state.clipboard_lock_epoch.fetch_add(1, Ordering::SeqCst);
        let req = if force_password {
            DaemonRequest::LockRequireMasterPassword
        } else {
            DaemonRequest::Lock { hard }
        };
        let response = send(&state, req);
        set_active_keyfile(&state, None);
        set_onboarding_backup_keyfile(&state, None);
        state.clear_approved_reveal_paths();
        state.scrub_active_clipboard();
        response
    })?;
    hide_auxiliary_windows(&app_handle, true);
    let _ = app_handle.emit("coyote-tray-locked", ());
    Ok(response)
}

/// Re-verifies the user's human `Master Password + Device Key` (+ active YubiKey) on an unlocked
/// session to refresh the `7`- or `30`-day periodic Master Password cadence timer early.
///
/// Runs [`scrub_if_session_ended`] on error so entering an Emergency Distress PIN during cadence
/// re-verification immediately scrubs local clipboards and hides auxiliary windows.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active credentials and daemon IPC.
/// * `current_password` - Current Master Password to re-verify.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for `hmac-secret` hardware verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` with refreshed cadence timestamps, or `Err(String)` on failed
///   re-verification.
#[tauri::command]
pub(super) async fn reverify_master_password(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::ReverifyMasterPassword {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Updates the periodic Master Password re-verification cadence (`7` or `30` days) in `coyoted`
/// and persists the new interval in `desktop-prefs.json`, requiring human step-up credentials when
/// relaxing a stricter cadence.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] coordinating daemon IPC and local preference persistence.
/// * `cadence_secs` - Target cadence duration in seconds (`7 * 86_400` or `30 * 86_400`).
/// * `current_password` - Optional Master Password required when extending the cadence window.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths for step-up verification.
/// * `use_yubikey` - Optional flag enabling YubiKey step-up verification.
/// * `yubikey_serial` - Optional YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key step-up verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming the updated cadence, or `Err(String)` if step-up fails or
///   `cadence_secs` is unsupported.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn set_master_password_cadence(
    state: State<'_, DesktopState>,
    cadence_secs: u64,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let current = match current_password {
            Some(password) if !password.as_str().is_empty() => Some(active_credentials(
                &state,
                password,
                keyfile_paths.unwrap_or_default(),
                use_yubikey.unwrap_or(false),
                yubikey_serial,
                fido2_pin,
            )?),
            _ => None,
        };
        let result = send(
            &state,
            DaemonRequest::SetMasterPasswordCadence {
                cadence_secs,
                current,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        } else if let Ok(mut prefs) = state.preferences.lock() {
            prefs.master_password_cadence_seconds = cadence_secs;
            let _ = write_desktop_preferences(&state.state_dir, &prefs);
        }
        result
    })
}

/// Exports a human-step-up-verified `0600` `.key` backup copy of the active 512-bit Device Key to
/// a brand-new external file outside all Vault Data Folders (`data_dir`) and `state_dir`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing external `.key` write-path isolation and IPC.
/// * `current_password` - Current Master Password for mandatory non-biometric human step-up.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
/// * `out_path` - Requested destination `.key` path outside `data_dir` and `state_dir`.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming the exported `.key` backup, or `Err(String)` on path overlap,
///   existing-file collision, or failed step-up authentication.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn export_device_key_backup(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    out_path: PathBuf,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let out_path = validate_external_write_path(
            &state,
            ensure_expected_extension(path(out_path)?, Some("coyote-backup.key")),
            true,
        )?;
        let result = send(
            &state,
            DaemonRequest::ExportDeviceKeyBackup {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
                out_path: out_path.clone(),
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        } else {
            state.approve_reveal_path(&out_path);
        }
        result
    })
}

/// Lists non-secret item summaries for the unlocked vault (or a specific shared folder) when the
/// vault is below `PAGED_VAULT_THRESHOLD`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `folder_id` - Optional shared folder [`Uuid`] filter; `None` lists all items across the vault.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Items` containing redacted item summaries), or
///   `Err(String)` if the vault is locked.
#[tauri::command]
pub(super) async fn list_items(
    state: State<'_, DesktopState>,
    folder_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, { list_items_impl(&state, folder_id) })
}

/// Synchronous inner helper issuing `DaemonRequest::ListItems` over AEAD IPC.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] holding the verified `coyoted` client.
/// * `folder_id` - Optional shared folder [`Uuid`] filter.
///
/// # Returns
/// * `Ok(DaemonResponse)` from `coyoted`, or `Err(String)` on locked state or IPC failure.
pub(super) fn list_items_impl(
    state: &DesktopState,
    folder_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    send(state, DaemonRequest::ListItems { folder_id })
}

/// Queries a paginated, sorted, and conjunctive-search-filtered viewport slice of non-secret item
/// summaries from `coyoted`'s in-memory `VaultRuntimeIndex` (capping `limit` at `500` items for
/// `50,000+`-item vault scalability).
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `query` - [`ItemQueryParams`] specifying scope, folder, category, search query, sort order,
///   offset, and page limit.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::QueriedItems` with slice summaries and total counts),
///   or `Err(String)` on invalid search text or locked session.
#[tauri::command]
pub(super) async fn query_items(
    state: State<'_, DesktopState>,
    mut query: ItemQueryParams,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let raw_search = std::mem::take(&mut query.search_query);
        query.search_query = single_line_text(raw_search, "search query", 4096, true)?;
        if query.limit > 500 {
            query.limit = 500;
        }
        send(
            &state,
            DaemonRequest::QueryItems {
                query: Box::new(query),
            },
        )
    })
}

/// Fetches a bounded batch (`<= 512` IDs) of non-secret item summaries by [`Uuid`] for paged-mode
/// linked-item badges and targeted list refreshes.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `ids` - Vector of item [`Uuid`]s to look up (`<= 512`).
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Items`), or `Err(String)` if `ids.len() > 512` or the
///   vault is locked.
#[tauri::command]
pub(super) async fn get_item_summaries(
    state: State<'_, DesktopState>,
    ids: Vec<Uuid>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        if ids.len() > 512 {
            return Err("item summary batch exceeds 512 IDs".into());
        }
        send(&state, DaemonRequest::GetItemSummaries { ids })
    })
}

/// Resolves bidirectional `ItemLink` related-item summaries for `id` in `O(degree)` directly from
/// `coyoted`'s runtime adjacency index without scanning the full vault.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - Target vault item [`Uuid`].
///
/// # Returns
/// * `Ok(DaemonResponse)` containing outgoing and incoming linked item summaries, or `Err(String)`
///   if locked or missing.
#[tauri::command]
pub(super) async fn get_linked_items(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::GetLinkedItems { id })
    })
}

/// Fetches a single `O(1)` non-secret item summary for point UI updates after an item edit or
/// favorite toggle without reloading the entire item list.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - Target vault item [`Uuid`].
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::ItemSummary`), or `Err(String)` if locked or not found.
#[tauri::command]
pub(super) async fn get_item_summary(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::GetItemSummary { id })
    })
}

/// Retrieves full metadata (and secret fields only when `reveal` is `true`, such as lazy hydration
/// on `Edit Item`) for a single vault item `id`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - Target vault item [`Uuid`].
/// * `reveal` - `false` for read-only Inspector rendering with masked secrets; `true` when opening
///   the item editor (counted by `coyoted`'s Anti-Harvesting Velocity Guard).
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Item`), or `Err(String)` if locked, missing, or
///   cold-locked by the Velocity Guard.
#[tauri::command]
pub(super) async fn get_item(
    state: State<'_, DesktopState>,
    id: Uuid,
    reveal: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::GetItem {
                id,
                reveal,
                step_up_auth: None,
            },
        )
    })
}

/// Validates and encrypts a new vault item (`Login`, `SecureNote`, `PaymentCard`, `Identity`,
/// `SshKey`, or `ApiCredential`) in `coyoted` after enforcing strict field, tag, and custom-field
/// boundaries.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `title` - Required single-line item title (`1..=4096` chars).
/// * `username` - Optional/empty single-line username or identifier (`<= 4096` chars).
/// * `password` - Primary secret payload (`SensitiveString`, up to [`MAX_SECRET_BYTES`]).
/// * `item_type` - Category [`ItemType`] governing `details` validation.
/// * `totp` - Optional `otpauth://` URI or Base32 TOTP secret (`<= 2048` chars).
/// * `details` - Optional structured category details matching `item_type`.
/// * `custom_fields` - Up to `32` validated [`CustomFieldInput`] rows.
/// * `url` - Optional single-line website URL.
/// * `notes` - Optional multiline notes (`<= 64 KiB` chars).
/// * `folder_id` - Optional shared folder [`Uuid`] assignment.
/// * `favorite` - Whether the item is pinned to Favorites.
/// * `personal_folder_id` - Optional encrypted Personal Folder [`Uuid`] assignment.
/// * `tags` - Up to `16` validated user tags (`1..=64` chars each).
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::ItemAdded`), or `Err(String)` on boundary validation
///   or daemon storage/sync failure.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn add_item(
    state: State<'_, DesktopState>,
    title: String,
    username: String,
    password: SensitiveString,
    item_type: ItemType,
    totp: Option<SensitiveString>,
    details: Option<ItemDetailsInput>,
    custom_fields: Vec<CustomFieldInput>,
    url: Option<String>,
    notes: Option<String>,
    folder_id: Option<Uuid>,
    favorite: bool,
    personal_folder_id: Option<Uuid>,
    tags: Vec<String>,
    require_step_up: Option<bool>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        validate_item_shape(item_type, details.as_ref())?;
        validate_custom_fields(&custom_fields)?;
        validate_tags(&tags)?;
        rich_secret(totp.as_ref(), 2048, false)?;
        send(
            &state,
            DaemonRequest::AddItem {
                title: required_text(title, "title", 4096)?,
                username: single_line_text(username, "username", 4096, true)?,
                password: secret(password, true)?,
                item_type,
                totp,
                details,
                custom_fields,
                url: optional_single_line_text(url, MAX_TEXT_CHARS)?,
                notes: optional_text(notes, MAX_TEXT_CHARS)?,
                folder_id,
                favorite,
                personal_folder_id,
                tags,
                require_step_up: require_step_up.unwrap_or(false),
            },
        )
    })
}

/// Constructs an optional `StepUpAuth::HumanCredentials` payload when a shared-folder boundary
/// move or membership mutation supplies `current_password`.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] resolving active profile and fallback `.key` paths.
/// * `current_password` - Optional Master Password; `None` yields `Ok(None)`.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Optional flag enabling YubiKey challenge-response / FIDO2 step-up.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(Some(StepUpAuth::HumanCredentials))` when `current_password` is provided, `Ok(None)` when
///   omitted, or `Err(String)` if credentials fail validation.
#[allow(clippy::too_many_arguments)]
pub(super) fn optional_human_step_up_from_args(
    state: &DesktopState,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<Option<coyote_vault_daemon::StepUpAuth>, String> {
    let Some(current_password) = current_password else {
        return Ok(None);
    };
    Ok(Some(coyote_vault_daemon::StepUpAuth::HumanCredentials {
        credentials: active_credentials(
            state,
            current_password,
            keyfile_paths.unwrap_or_default(),
            use_yubikey.unwrap_or(false),
            yubikey_serial,
            fido2_pin,
        )?,
    }))
}

/// Updates an existing vault item's metadata, secrets, folder placement, and tags in `coyoted`,
/// forwarding optional non-biometric human `StepUpAuth` whenever an item crosses a shared-folder
/// trust boundary.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated IPC and post-failure session scrub.
/// * `id` - Target vault item [`Uuid`].
/// * `title` - Required single-line item title (`1..=4096` chars).
/// * `username` - Single-line username or identifier (`<= 4096` chars).
/// * `password` - Optional replacement primary secret (`None` preserves the stored password).
/// * `item_type` - Item category [`ItemType`].
/// * `totp` - Optional replacement TOTP URI/secret.
/// * `details` - Optional updated structured category fields.
/// * `custom_fields` - Optional replacement custom-field vector (`<= 32` entries).
/// * `url` - Optional single-line website URL.
/// * `notes` - Optional multiline notes (`<= 64 KiB` chars).
/// * `keep_existing_notes` - When `Some(true)`, preserves existing encrypted notes untouched.
/// * `folder_id` - Target shared folder [`Uuid`] (`None` for personal vault).
/// * `favorite` - Whether the item is marked as a Favorite.
/// * `personal_folder_id` - Optional Personal Folder [`Uuid`].
/// * `tags` - Up to `16` validated item tags.
/// * `current_password` - Optional Master Password for shared-boundary human step-up.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths for step-up.
/// * `use_yubikey` - Optional YubiKey hardware step-up flag.
/// * `yubikey_serial` - Optional YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key step-up.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::ItemUpdated` or `StepUpRequired`), or `Err(String)` on
///   validation, step-up failure, or storage error.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn update_item(
    state: State<'_, DesktopState>,
    id: Uuid,
    title: String,
    username: String,
    password: Option<SensitiveString>,
    item_type: ItemType,
    totp: Option<SensitiveString>,
    details: Option<ItemDetailsInput>,
    custom_fields: Option<Vec<CustomFieldInput>>,
    url: Option<String>,
    notes: Option<String>,
    keep_existing_notes: Option<bool>,
    folder_id: Option<Uuid>,
    favorite: bool,
    personal_folder_id: Option<Uuid>,
    tags: Vec<String>,
    require_step_up: Option<bool>,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        if details.is_some() || matches!(item_type, ItemType::Login | ItemType::SecureNote) {
            validate_item_shape(item_type, details.as_ref())?;
        } else {
            validate_rich_details(details.as_ref())?;
        }
        if let Some(fields) = custom_fields.as_deref() {
            validate_custom_fields(fields)?;
        }
        validate_tags(&tags)?;
        rich_secret(totp.as_ref(), 2048, false)?;
        let password = password.map(|value| secret(value, true)).transpose()?;
        let step_up_auth = optional_human_step_up_from_args(
            &state,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let had_step_up = step_up_auth.is_some();
        let result = send(
            &state,
            DaemonRequest::UpdateItem {
                id,
                title: required_text(title, "title", 4096)?,
                username: single_line_text(username, "username", 4096, true)?,
                password,
                item_type,
                totp,
                details,
                custom_fields,
                url: optional_single_line_text(url, MAX_TEXT_CHARS)?,
                notes: optional_text(notes, MAX_TEXT_CHARS)?,
                keep_existing_notes: keep_existing_notes.unwrap_or(false),
                folder_id,
                favorite,
                personal_folder_id,
                tags,
                step_up_auth,
                require_step_up,
            },
        );
        if result.is_err() && had_step_up {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Generates a live RFC 6238 TOTP code and remaining validity window for vault item `id` on an
/// explicit user reveal gesture.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - Target vault item [`Uuid`] configured with a TOTP secret.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Totp` with current code and seconds remaining), or
///   `Err(String)` if locked, unconfigured, or blocked by the Velocity Guard.
#[tauri::command]
pub(super) async fn generate_totp(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::GenerateTotp {
                id,
                step_up_auth: None,
            },
        )
    })
}

/// Retrieves the encrypted previous-password rotation history stored inside vault item `id`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - Target vault item [`Uuid`].
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::PasswordHistory`), or `Err(String)` if locked or
///   blocked by the Velocity Guard.
#[tauri::command]
pub(super) async fn get_password_history(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::GetPasswordHistory {
                id,
                step_up_auth: None,
            },
        )
    })
}

/// Permanently purges all stored previous-password history entries from vault item `id`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - Target vault item [`Uuid`].
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming history erasure, or `Err(String)` if locked or missing.
#[tauri::command]
pub(super) async fn clear_password_history(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::ClearPasswordHistory {
                id,
                step_up_auth: None,
            },
        )
    })
}

/// Permanently deletes vault item `id` (emitting an encrypted tombstone to the blind pool).
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - Target vault item [`Uuid`] to permanently erase.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming permanent deletion, or `Err(String)` if locked or not found.
#[tauri::command]
pub(super) async fn delete_item(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::DeleteItem {
                id,
                step_up_auth: None,
            },
        )
    })
}

/// Moves vault item `id` into the encrypted Trash scope (`trashed_at` timestamp inside ciphertext).
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - Target vault item [`Uuid`] to move to Trash.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming the item was trashed, or `Err(String)` if locked or missing.
#[tauri::command]
pub(super) async fn trash_item(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::TrashItem {
                id,
                step_up_auth: None,
            },
        )
    })
}

/// Restores trashed vault item `id` back to active vault scopes.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - Trashed vault item [`Uuid`] to restore.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming restoration, or `Err(String)` if locked or missing.
#[tauri::command]
pub(super) async fn restore_item(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::RestoreItem { id }) })
}

/// Moves encrypted file attachment `file_id` into the Trash scope.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `file_id` - Target encrypted file [`Uuid`].
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming the file was trashed, or `Err(String)` if locked or missing.
#[tauri::command]
pub(super) async fn trash_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::TrashFile { file_id })
    })
}

/// Restores trashed encrypted file `file_id` back to active file listings.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `file_id` - Trashed encrypted file [`Uuid`] to restore.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming file restoration, or `Err(String)` if locked or missing.
#[tauri::command]
pub(super) async fn restore_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::RestoreFile { file_id })
    })
}

/// Permanently deletes every trashed item and encrypted file currently residing in Trash.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` reporting purged counts, or `Err(String)` if locked or sync write fails.
#[tauri::command]
pub(super) async fn empty_trash(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::EmptyTrash) })
}

/// Atomically toggles the Favorite flag on vault item `id` in `O(1)` without opening or re-saving
/// the full item editor form.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - Target vault item [`Uuid`].
/// * `favorite` - Desired Favorite boolean state (`true` to pin, `false` to unpin).
///
/// # Returns
/// * `Ok(DaemonResponse)` with the updated item state, or `Err(String)` if locked or missing.
#[tauri::command]
pub(super) async fn set_item_favorite(
    state: State<'_, DesktopState>,
    id: Uuid,
    favorite: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::SetItemFavorite { id, favorite })
    })
}

/// Previews (`dry_run = true`) or executes (`dry_run = false`) an unencrypted 1Password `.1pux`
/// archive import through `coyoted`, preserving categories, TOTP seeds, custom fields, and file
/// attachments up to `12 MiB`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `input_path` - Filesystem path to the `.1pux` archive.
/// * `include_archived` - Whether archived `.1pux` entries should be imported.
/// * `include_trashed` - Whether trashed `.1pux` entries should be imported into Coyote Trash.
/// * `create_vault_folders` - Whether `.1pux` source vault names should map to Personal Folders.
/// * `dry_run` - `true` to inspect counts and warnings without mutating the vault; `false` to commit.
///
/// # Returns
/// * `Ok(DaemonResponse)` containing the import summary report, or `Err(String)` on malformed
///   archive, locked vault, or path error.
#[tauri::command]
pub(super) async fn import_1pux(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
    include_archived: bool,
    include_trashed: bool,
    create_vault_folders: bool,
    dry_run: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::Import1PuxFromPath {
                input_path: path(input_path)?,
                include_archived,
                include_trashed,
                create_vault_folders,
                dry_run,
            },
        )
    })
}

/// Previews (`dry_run = true`) or executes (`dry_run = false`) an encrypted KeePass `.kdbx` (`3.x` /
/// `4.x`) database import in `coyoted` using a password and/or keyfile.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `input_path` - Filesystem path to the `.kdbx` database file.
/// * `kdbx_password` - Optional `.kdbx` archive master password.
/// * `keyfile_path` - Optional `.kdbx` keyfile path.
/// * `include_recycle_bin` - Whether entries in the KeePass Recycle Bin should be imported.
/// * `create_group_folders` - Whether top-level KeePass groups should map to Personal Folders.
/// * `dry_run` - `true` to validate credentials and preview counts; `false` to import items/files.
///
/// # Returns
/// * `Ok(DaemonResponse)` containing the `.kdbx` import report, or `Err(String)` on wrong archive
///   credentials, unsupported format, or locked vault.
#[tauri::command]
pub(super) async fn import_kdbx(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
    kdbx_password: Option<SensitiveString>,
    keyfile_path: Option<PathBuf>,
    include_recycle_bin: bool,
    create_group_folders: bool,
    dry_run: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let keyfile_path = keyfile_path.map(path).transpose()?;
        send(
            &state,
            DaemonRequest::ImportKdbxFromPath {
                input_path: path(input_path)?,
                kdbx_password,
                keyfile_path,
                include_recycle_bin,
                create_group_folders,
                dry_run,
            },
        )
    })
}

/// Runs either a dry-run preview or a live FIDO Alliance `CXF` (`.cxf` or `.coyote-cxf`) passkey
/// import inside `coyoted`'s isolated archive parser worker.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `input_path` - Filesystem path to the `.cxf` or `.coyote-cxf` passkey file.
/// * `passphrase` - Optional export passphrase required when importing an encrypted `.coyote-cxf` bundle.
/// * `dry_run` - `true` to validate and preview passkey counts; `false` to commit passkeys into the vault.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::CxfImported`) containing the import report, or
///   `Err(String)` on invalid passphrase, schema error, protected-path overlap, or locked vault.
#[tauri::command]
pub(super) async fn import_cxf(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
    passphrase: Option<SensitiveString>,
    dry_run: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::ImportCxfFromPath {
                input_path: path(input_path)?,
                passphrase,
                dry_run,
            },
        )
    })
}

/// Rotates the immutable 37-byte `CYQ1` Recovery Kit after human step-up re-authentication and
/// cuts the Vault Data Folder over to a fresh `blind_channel_id` pool (`8` x `512 KiB` initial
/// objects) using two-phase crash-durable handoff.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and post-failure scrub.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::RecoveryKitRotated` carrying the new `CYQ1` kit), or
///   `Err(String)` if step-up fails or blind-pool cutover encounters an I/O error.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn rotate_recovery_kit(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let response = match send(
            &state,
            DaemonRequest::RotateRecoveryKit {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        ) {
            Ok(response) => response,
            Err(error) => {
                scrub_if_session_ended(&state);
                return Err(error);
            }
        };
        if let DaemonResponse::RecoveryKitRotated { ref profile, .. } = response {
            let _ = set_active_profile_context(
                &state,
                Some(profile.profile_id),
                Some(profile.data_dir.clone()),
            );
        }
        Ok(response)
    })
}

/// Retrieves a committed-but-unacknowledged rotated `CYQ1` Recovery Kit after an interrupted IPC
/// response or application crash so the user can save it before finalizing old-channel deletion.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing active human credentials and post-failure scrub.
/// * `current_password` - Current Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Whether additive YubiKey authentication is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key verification.
///
/// # Returns
/// * `Ok(DaemonResponse)` returning the pending rotated `CYQ1` kit, or `Err(String)` if no
///   rotation is pending or step-up authentication fails.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn retrieve_pending_recovery_kit(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::RetrievePendingRecoveryKit {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Acknowledges that the user has saved a newly rotated `CYQ1` Recovery Kit and idempotently
/// purges the superseded blind-sync channel directory.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming cleanup completion, or `Err(String)` if locked or purge I/O
///   remains incomplete.
#[tauri::command]
pub(super) async fn finalize_recovery_kit_rotation(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::FinalizeRecoveryKitRotation)
    })
}

/// Triggers write-first `512 KiB` blind-pool compaction (`Quantum: 8`, `>= 3` decoys),
/// password-free Setup Capsule renaming, and `2`-decoy churn on the active Vault Data Folder
/// without prompting for the Master Password.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` reporting compacted blind-pool statistics, or `Err(String)` if locked or
///   `data_dir` I/O fails.
#[tauri::command]
pub(super) async fn compact_data_directory(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::CompactDataDirectory) })
}

/// Reads an external regular UTF-8 text file (`<= 64 KiB`) outside protected directories and
/// extracts a CRC32-verified `CYQ1` Recovery Kit code into a zeroizing [`SensitiveString`].
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing external read-path isolation.
/// * `path` - Filesystem path to the user's saved recovery text file.
///
/// # Returns
/// * `Ok(SensitiveString)` containing the canonical `CYQ1` recovery code, or `Err(String)` if the
///   file is a symlink, overlaps protected state/`data_dir`, exceeds `64 KiB`, or lacks a valid
///   `CYQ1` payload.
#[tauri::command]
pub(super) async fn load_recovery_kit(
    state: State<'_, DesktopState>,
    path: PathBuf,
) -> Result<SensitiveString, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let path = validate_external_read_path(&state, path, "recovery kit")?;
        let metadata = std::fs::symlink_metadata(&path).map_err(command_error)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 65_536 {
            return Err("recovery kit must be a regular text file no larger than 64 KiB".into());
        }
        let bytes = Zeroizing::new(std::fs::read(path).map_err(command_error)?);
        let text = Zeroizing::new(
            std::str::from_utf8(&bytes)
                .map_err(|_| "recovery kit must contain UTF-8 text")?
                .to_owned(),
        );
        coyote_vault_daemon::extract_valid_recovery_qr(&text)
            .ok_or_else(|| "no valid CYQ1 recovery code was found in this file".into())
    })
    .await
}

/// Lists encrypted file metadata in the active vault, optionally filtered by shared `folder_id` or
/// parent vault item `attached_to`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `folder_id` - Optional shared folder [`Uuid`] filter.
/// * `attached_to` - Optional parent item [`Uuid`] filter for item attachments.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::Files`), or `Err(String)` if the vault is locked.
#[tauri::command]
pub(super) async fn list_files(
    state: State<'_, DesktopState>,
    folder_id: Option<Uuid>,
    attached_to: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::ListFiles {
                folder_id,
                attached_to,
            },
        )
    })
}

/// Encrypts an external local file (`<= 12 MiB`, chunked into `64 KiB` AEAD blocks with chaff
/// padding) into the active vault or shared folder via `coyoted`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `input_path` - Source filesystem path read directly by `coyoted`.
/// * `filename` - Display filename stored inside encrypted file metadata (`1..=255` chars).
/// * `mime_type` - Optional MIME content type (defaults to `"application/octet-stream"`).
/// * `notes` - Optional multiline notes (`<= 64 KiB` chars).
/// * `folder_id` - Optional shared folder [`Uuid`].
/// * `parent_id` - Optional parent vault item [`Uuid`] when attaching to an item.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::FileAdded`), or `Err(String)` if oversized, invalid,
///   or locked.
#[tauri::command]
pub(super) async fn add_file(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
    filename: String,
    mime_type: Option<String>,
    notes: Option<String>,
    folder_id: Option<Uuid>,
    parent_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::AddFileFromPath {
                input_path: path(input_path)?,
                filename: required_text(filename, "filename", 255)?,
                mime_type: mime_type.unwrap_or_else(|| "application/octet-stream".into()),
                notes: optional_text(notes, MAX_TEXT_CHARS)?,
                folder_id,
                parent_id,
            },
        )
    })
}

/// Decrypts stored vault file `file_id` and writes it to `dest_path` through `coyoted` (counted
/// against the Anti-Harvesting Velocity Guard).
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `file_id` - Encrypted vault file [`Uuid`] to export.
/// * `dest_path` - Destination filesystem path validated by `coyoted` against overwrite and
///   protected directories.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming file save, or `Err(String)` on collision, protected path,
///   Velocity Guard lock, or tampered chunks.
#[tauri::command]
pub(super) async fn save_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
    dest_path: PathBuf,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let dest_path = path(dest_path)?;
        let result = send(
            &state,
            DaemonRequest::SaveFileToPath {
                file_id,
                dest_path: dest_path.clone(),
            },
        );
        if result.is_ok() {
            state.approve_reveal_path(&dest_path);
        }
        result
    })
}

/// Updates encrypted file metadata (filename, MIME type, notes, shared folder, or parent item) in
/// `coyoted`, forwarding optional human `StepUpAuth` when crossing a shared-folder boundary.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated IPC and post-failure scrub.
/// * `file_id` - Target encrypted file [`Uuid`].
/// * `filename` - Updated display filename (`1..=255` chars).
/// * `mime_type` - Updated MIME type (`1..=127` chars).
/// * `notes` - Optional multiline notes (`<= 64 KiB` chars).
/// * `folder_id` - Target shared folder [`Uuid`] (`None` for personal vault).
/// * `parent_id` - Optional attached vault item [`Uuid`].
/// * `current_password` - Optional Master Password for shared-boundary human step-up.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths for step-up.
/// * `use_yubikey` - Optional YubiKey hardware step-up flag.
/// * `yubikey_serial` - Optional YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key step-up.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming metadata update (or `StepUpRequired`), or `Err(String)` on
///   validation or step-up failure.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn update_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
    filename: String,
    mime_type: String,
    notes: Option<String>,
    folder_id: Option<Uuid>,
    parent_id: Option<Uuid>,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let step_up_auth = optional_human_step_up_from_args(
            &state,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let had_step_up = step_up_auth.is_some();
        let result = send(
            &state,
            DaemonRequest::UpdateFileMetadata {
                file_id,
                filename: required_text(filename, "filename", 255)?,
                mime_type: required_text(mime_type, "MIME type", 127)?,
                notes: optional_text(notes, MAX_TEXT_CHARS)?,
                folder_id,
                parent_id,
                step_up_auth,
            },
        );
        if result.is_err() && had_step_up {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Replaces the encrypted binary contents (and optional filename/MIME type) of existing vault file
/// `file_id` from `input_path`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `file_id` - Target encrypted file [`Uuid`] whose payload chunks are replaced.
/// * `input_path` - Source filesystem path for the replacement file (`<= 12 MiB`).
/// * `filename` - Optional replacement filename (`1..=255` chars).
/// * `mime_type` - Optional replacement MIME type (`1..=127` chars).
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming file replacement, or `Err(String)` on size, path, or lock
///   error.
#[tauri::command]
pub(super) async fn replace_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
    input_path: PathBuf,
    filename: Option<String>,
    mime_type: Option<String>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::ReplaceFileFromPath {
                file_id,
                input_path: path(input_path)?,
                filename: filename
                    .map(|value| required_text(value, "filename", 255))
                    .transpose()?,
                mime_type: mime_type
                    .map(|value| required_text(value, "MIME type", 127))
                    .transpose()?,
            },
        )
    })
}

/// Permanently deletes encrypted file `file_id` and reclaims its `64 KiB` block slots into the
/// encrypted chaff pool.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `file_id` - Target encrypted file [`Uuid`] to erase.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming file deletion, or `Err(String)` if locked or missing.
#[tauri::command]
pub(super) async fn delete_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::DeleteFile { file_id })
    })
}

/// Lists all post-quantum hybrid-encrypted Shared Folders and member rosters in the active vault.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::SharedFolders`), or `Err(String)` if locked.
#[tauri::command]
pub(super) async fn list_folders(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::ListSharedFolders) })
}

/// Creates a new post-quantum Shared Folder with its own independent folder DEK.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `name` - Required single-line shared folder display name (`1..=256` chars).
///
/// # Returns
/// * `Ok(DaemonResponse)` (`DaemonResponse::SharedFolderCreated`), or `Err(String)` on invalid
///   name or locked session.
#[tauri::command]
pub(super) async fn create_folder(
    state: State<'_, DesktopState>,
    name: String,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::CreateSharedFolder {
                name: required_text(name, "folder name", 256)?,
            },
        )
    })
}

/// Invites a recipient (identified by their hybrid X25519 + ML-KEM-1024 [`RecipientKeyBundle`]) to
/// shared folder `folder_id` and writes the sealed invite bundle to `out_path` after human
/// step-up authentication.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated IPC and post-failure scrub.
/// * `folder_id` - Shared folder [`Uuid`] to grant access to.
/// * `member_label` - Human-readable member display label (`1..=64` chars).
/// * `recipient` - Verified hybrid X25519 + ML-KEM-1024 [`RecipientKeyBundle`] of the invitee.
/// * `out_path` - Destination path for the sealed shared-folder invite file.
/// * `current_password` - Optional Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Optional YubiKey hardware step-up flag.
/// * `yubikey_serial` - Optional YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key step-up.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming invite generation (or `StepUpRequired`), or `Err(String)` on
///   validation, step-up failure, or file output error.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn invite_folder_member(
    state: State<'_, DesktopState>,
    folder_id: Uuid,
    member_label: String,
    recipient: RecipientKeyBundle,
    out_path: PathBuf,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let step_up_auth = optional_human_step_up_from_args(
            &state,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let out_path = path(out_path)?;
        let result = send(
            &state,
            DaemonRequest::InviteFolderMemberToPath {
                folder_id,
                member_label: required_text(member_label, "member label", 64)?,
                recipient,
                out_path: out_path.clone(),
                step_up_auth,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        } else {
            state.approve_reveal_path(&out_path);
        }
        result
    })
}

/// Revokes `member_fingerprint` from shared folder `folder_id`, rotates the folder DEK across
/// remaining members, re-encrypts folder items, and writes the rekey bundle to `out_path` after
/// human step-up authentication.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated IPC and post-failure scrub.
/// * `folder_id` - Target shared folder [`Uuid`].
/// * `member_fingerprint` - Public-key fingerprint (`1..=256` chars) of the member to remove.
/// * `out_path` - Destination path for the rotated shared-folder rekey bundle.
/// * `current_password` - Optional Master Password for mandatory human step-up verification.
/// * `keyfile_paths` - Optional explicit `.key` Device Key paths.
/// * `use_yubikey` - Optional YubiKey hardware step-up flag.
/// * `yubikey_serial` - Optional YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hardware-key step-up.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming member revocation and folder rekeying (or `StepUpRequired`),
///   or `Err(String)` on step-up or I/O failure.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn revoke_folder_member(
    state: State<'_, DesktopState>,
    folder_id: Uuid,
    member_fingerprint: String,
    out_path: PathBuf,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let step_up_auth = optional_human_step_up_from_args(
            &state,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let out_path = path(out_path)?;
        let result = send(
            &state,
            DaemonRequest::RevokeFolderMemberToPath {
                folder_id,
                member_fingerprint: required_text(member_fingerprint, "member fingerprint", 256)?,
                out_path: out_path.clone(),
                step_up_auth,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        } else {
            state.approve_reveal_path(&out_path);
        }
        result
    })
}

/// Imports and unseals a hybrid X25519 + ML-KEM-1024 shared-folder invite or rekey bundle from
/// `input_path` into the active unlocked vault.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `input_path` - Filesystem path to the sealed shared-folder invite bundle.
///
/// # Returns
/// * `Ok(DaemonResponse)` confirming shared-folder import, or `Err(String)` if recipient keys do
///   not match, ciphertext is tampered, or the vault is locked.
#[tauri::command]
pub(super) async fn accept_folder_invite(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::AcceptFolderInviteFromPath {
                input_path: path(input_path)?,
            },
        )
    })
}

/// Authorizes a `60s` monotonic per-item Step-Up lease in `coyoted` using either human factors or
/// cryptographic biometric slot re-derivation.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `item_id` - Target vault item [`Uuid`].
/// * `biometric` - When `true`, requests biometric Step-Up verification.
/// * `current_password` - Optional Master Password for human Step-Up.
/// * `keyfile_paths` - Optional `.key` Device Key paths for human Step-Up.
/// * `use_yubikey` - Whether to include a YubiKey challenge-response/FIDO2 factor.
/// * `yubikey_serial` - Optional target YubiKey serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for hmac-secret verification.
///
/// # Returns
/// * `Ok(DaemonResponse::Ack)` once the `60s` lease is installed, or `Err(String)` on failure.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn authorize_item_step_up(
    state: State<'_, DesktopState>,
    item_id: Uuid,
    biometric: Option<bool>,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let auth = if biometric.unwrap_or(false) {
            coyote_vault_daemon::protocol::StepUpAuth::Biometric {
                yubikey_serial,
                fido2_pin,
            }
        } else {
            optional_human_step_up_from_args(
                &state,
                current_password,
                keyfile_paths,
                use_yubikey,
                yubikey_serial,
                fido2_pin,
            )?
            .ok_or_else(|| "Master Password is required for Step-Up verification".to_owned())?
        };
        send(
            &state,
            DaemonRequest::AuthorizeItemStepUp {
                item_id,
                step_up_auth: auth,
            },
        )
    })
}

/// Atomically moves a shared-folder item and its active attachments into personal scope while
/// tombstoning the original shared UUIDs and preserving `require_step_up`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - Shared item [`Uuid`] to unshare.
///
/// # Returns
/// * `Ok(DaemonResponse::ItemAdded)` carrying the new personal item UUID, or `Err(String)`.
#[tauri::command]
pub(super) async fn unshare_folder_item(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::UnshareFolderItem {
                id,
                step_up_auth: None,
            },
        )
    })
}

/// Atomically moves a shared-folder file into standalone personal scope (`parent_id = None`) while
/// tombstoning the original shared file UUID.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `file_id` - Shared file [`Uuid`] to unshare.
///
/// # Returns
/// * `Ok(DaemonResponse::FileUnshared)` carrying the new personal file UUID, or `Err(String)`.
#[tauri::command]
pub(super) async fn unshare_folder_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::UnshareFolderFile { file_id })
    })
}

/// Seals a single vault item into a serverless `CYDP1-` Coyote Drop token (either PQC Contact Card
/// mode or 5-word EFF passphrase mode), optionally saving it to a Zone-3 `.coyote-drop` file.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `item_id` - Source vault item [`Uuid`].
/// * `recipient_contact_path` - Optional `.coyote-contact` path for hybrid PQC sealing.
/// * `use_passphrase` - When `true`, generates a 5-word EFF diceware passphrase.
/// * `ttl` - Chosen `CoyoteDropTtl` lifetime (`one_hour`, `twenty_four_hours`, `seven_days`, `thirty_days`).
/// * `sender_note` - Optional short sender note (`<= 512` chars).
/// * `output_path` - Optional new `.coyote-drop` output destination.
///
/// # Returns
/// * `Ok(DaemonResponse::CoyoteDropCreated)` with armored token, optional passphrase, and expiry.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(super) async fn create_coyote_drop(
    state: State<'_, DesktopState>,
    item_id: Uuid,
    recipient_contact_path: Option<PathBuf>,
    use_passphrase: bool,
    ttl: coyote_vault_daemon::protocol::CoyoteDropTtl,
    sender_note: Option<String>,
    output_path: Option<PathBuf>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let out_path = output_path.map(path).transpose()?;
        let contact_path = recipient_contact_path.map(path).transpose()?;
        let result = send(
            &state,
            DaemonRequest::CreateCoyoteDrop {
                item_id,
                recipient_contact_path: contact_path,
                use_passphrase,
                ttl,
                sender_note: optional_text(sender_note, 512)?,
                output_path: out_path.clone(),
                step_up_auth: None,
            },
        );
        if let Ok(DaemonResponse::CoyoteDropCreated {
            output_path: Some(ref saved),
            ..
        }) = result
        {
            state.approve_reveal_path(saved);
        }
        result
    })
}

/// Decrypts an inline `CYDP1-` Coyote Drop token or `.coyote-drop` file (passphrase mode works
/// even while locked; PQC mode requires an unlocked active profile).
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `token_or_path` - Inline `CYDP1-...` token or path to a `.coyote-drop` file.
/// * `passphrase` - Optional passphrase for `mode = 2` drops.
///
/// # Returns
/// * `Ok(DaemonResponse::CoyoteDropOpened)` containing the validated payload, or `Err(String)`.
#[tauri::command]
pub(super) async fn open_coyote_drop(
    state: State<'_, DesktopState>,
    token_or_path: SensitiveString,
    passphrase: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let opened_while_locked = match send(&state, DaemonRequest::Status)? {
            DaemonResponse::Status { ref status } => {
                let is_unlocked =
                    status.state == coyote_vault_daemon::protocol::SessionState::Unlocked;
                state.note_daemon_unlocked_state(is_unlocked);
                !is_unlocked
            }
            _ => return Err("daemon returned an unexpected status response".into()),
        };
        let expected_epoch = state.locked_drop_epoch.load(Ordering::SeqCst);
        let response = send(
            &state,
            DaemonRequest::OpenCoyoteDrop {
                token_or_path,
                passphrase,
            },
        );
        match response {
            Ok(DaemonResponse::CoyoteDropOpened { ref payload }) => {
                if opened_while_locked {
                    let _ = state
                        .set_locked_drop_secrets_from_payload_if_epoch(payload, expected_epoch);
                } else {
                    state.clear_locked_drop_secrets();
                }
                response
            }
            other => {
                state.clear_locked_drop_secrets();
                other
            }
        }
    })
}
