// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Profile registry, unlock flows, Step-Up verification, vault creation, `CYQ1` recovery rotation,
//! and Vault Data Folder connection handlers.
//!
//! Enforces `distress_wipe_epoch` rollback guards and pre-unlink handle quiescing.

use super::*;

/// Converts a core `ItemSummary` into the IPC wire-protocol `ItemSummaryView` without cloning
/// heap-allocated strings or vectors.
///
/// # Arguments
/// * `summary` - Owned `coyote_vault_core::storage::ItemSummary` read from the vault.
///
/// # Returns
/// An `ItemSummaryView` containing non-secret item listing metadata.
pub(super) fn item_summary_to_view(
    mut summary: coyote_vault_core::storage::ItemSummary,
) -> ItemSummaryView {
    ItemSummaryView {
        id: summary.id,
        revision: summary.revision,
        title: std::mem::take(&mut summary.title),
        username: std::mem::take(&mut summary.username),
        item_type: summary.item_type,
        subtitle: std::mem::take(&mut summary.subtitle),
        has_totp: summary.has_totp,
        require_step_up: summary.require_step_up,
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
        ssh_public_key_blob_base64: summary.ssh_public_key_blob_base64.take(),
        ssh_fingerprint: summary.ssh_fingerprint.take(),
        ssh_agent_enabled: summary.ssh_agent_enabled,
        has_passkey: summary.has_passkey,
        passkey_rp_id: summary.passkey_rp_id.take(),
        passkey_credential_id_b64url: summary.passkey_credential_id_b64url.take(),
        passkey_user_name: summary.passkey_user_name.take(),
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
pub(super) fn profile_to_view(
    entry: &VaultProfileEntry,
    active_id: Option<Uuid>,
) -> VaultProfileView {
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
pub(super) fn list_profiles(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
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
pub(super) fn resolve_requested_profile(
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
pub(super) fn inspect_profile(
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
pub(super) fn flush_profile_before_switch(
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
pub(super) fn reset_runtime_sync_posture_on_adopt(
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

pub(super) const FAILED_PASSWORD_TARGET_KDFS: usize = 2;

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
pub(super) fn equalize_failed_password_kdfs(
    params: &KdfParams,
    candidate: &str,
    kdf_before: usize,
) {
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
pub(super) fn unlock_with_factors(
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
pub(super) fn unlock_with_biometric(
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
pub(super) fn require_human_step_up_for_harvest_dismissal(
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
pub(super) fn require_human_step_up_for_shared_boundary(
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
pub(super) fn verify_step_up_auth(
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
            if lock_session(inner)?.is_biometric_locked_for_profile(active_profile.profile_id) {
                return Err(VaultError::AuthenticationFailed);
            }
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
pub(super) enum VerifiedKeyfileSource {
    Disk,
    Keychain(Zeroizing<String>),
    None,
}

/// Drop-zeroizing wrapper for `(Uuid, String)` folder lists exchanged with `archive_worker`.
pub(super) struct ZeroizeFolderList(pub(super) Vec<(Uuid, String)>);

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
pub(super) struct VerifiedHumanCredentials {
    pub(super) profile_id: Uuid,
    pub(super) unlock_epoch: u64,
    pub(super) slot: KeySlotSummary,
    pub(super) prepared: PreparedCredentials,
    pub(super) keyfile_source: VerifiedKeyfileSource,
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
pub(super) fn verify_human_credentials_for_security_op(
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
pub(super) fn generate_recovery_qr(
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
pub(super) fn recovery_qr_view(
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
pub(super) struct CreateVaultOptions<'a> {
    pub(super) display_name: &'a str,
    pub(super) data_dir: &'a Path,
    pub(super) master_password: &'a SensitiveString,
    pub(super) label: &'a str,
    pub(super) keyfile_path: Option<&'a PathBuf>,
    pub(super) remember_in_keychain: bool,
    pub(super) enroll_biometric_requested: bool,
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
pub(super) fn validate_isolated_key_destination(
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
pub(super) fn cleanup_vault_cache_and_sidecars(vault_path: &Path) {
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
pub(super) fn create_vault(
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
pub(super) fn export_device_key_backup(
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
pub(super) struct PreparedCredentials {
    pub(super) password: SecretString,
    pub(super) keyfile: Option<LockedKey>,
    pub(super) default_keyfile: Option<LockedKey>,
    pub(super) provider: Arc<dyn HardwareKeyProvider>,
    pub(super) use_yubikey: bool,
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
    pub(super) fn new(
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
    pub(super) fn factors(
        &self,
        target_slot_id: Option<Uuid>,
    ) -> Result<UnlockFactors<'_>, VaultError> {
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
pub(super) fn rotate_recovery_kit(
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
pub(super) fn retrieve_pending_recovery_kit(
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
pub(super) fn finalize_recovery_kit_rotation(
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
pub(super) struct ConnectVaultOptions<'a> {
    pub(super) display_name: Option<&'a str>,
    pub(super) data_dir: &'a Path,
    pub(super) recovery_qr_code: &'a SensitiveString,
    pub(super) master_password: &'a SensitiveString,
    pub(super) remember_in_keychain: bool,
    pub(super) keyfile_path: Option<&'a PathBuf>,
    pub(super) enroll_biometric_requested: bool,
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
pub(super) fn overwrite_private_key_file(
    destination: &Path,
    bytes: &[u8],
) -> Result<(), VaultError> {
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
pub(super) fn restore_or_wipe_rolled_back_default_key(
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
pub(super) fn connect_vault_data_folder(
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
pub(super) struct SyncSessionBinding {
    pub(super) profile_id: Uuid,
    pub(super) unlock_epoch: u64,
    pub(super) background: bool,
}
