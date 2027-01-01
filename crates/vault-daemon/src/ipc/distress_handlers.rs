// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pre-authentication Emergency Distress PIN screening, external neutralization, and PIN management.
//!
//! Preserves opaque `AuthenticationFailed` replies, `distress_wipe_epoch` guards, and bounded sync draining.

use super::*;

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
pub(super) fn self_heal_profile_channel(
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
pub(super) fn finalize_expired_displaced_distress_targets(inner: &ServerInner) {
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
pub(super) fn wipe_candidates_with_protected_data_dirs(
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
pub(super) struct ActiveDistressGuard<'a>(&'a ServerInner);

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
pub(super) fn prepare_bootstrap_distress_guard(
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
pub(super) fn bootstrap_interrupted_by_distress(
    inner: &ServerInner,
    start_distress_epoch: u64,
) -> bool {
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
pub(super) fn merge_authenticated_slot_stamps(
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
pub(super) fn detect_external_cache_slot_shred(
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
pub(super) fn snapshot_registry_cache_stamps(state_dir: &Path) -> Vec<SnapshottedCacheStamps> {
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
pub(super) fn snapshot_all_local_cache_stamps(state_dir: &Path) -> Vec<SnapshottedCacheStamps> {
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
pub(super) fn any_snapshotted_cache_shredded(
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
pub(super) fn neutralize_external_distress(
    inner: &ServerInner,
    active: bool,
    now: Instant,
) -> DaemonResponse {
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
pub(super) fn abort_adopted_unlock_on_distress(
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
pub(super) fn ensure_bootstrap_distress_intact(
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
pub(super) fn execute_matched_distress(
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
pub(super) fn set_distress_pin(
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
pub(super) fn ensure_bound_manifest_intact_for_distress_mutation(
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
pub(super) fn clear_distress_pin(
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
pub(super) fn verify_distress_pin(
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
