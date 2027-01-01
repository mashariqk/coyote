// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Background `coyoted-autosync` worker, per-profile sync locks, personal/shared pool sync,
//! write-first compaction, and protected path/file validation helpers.
//!
//! Binds every sync pass to `(profile_id, unlock_epoch)` and preserves `0%` locked CPU.

use super::*;

/// Checks whether `Session` is still `State::Unlocked` for `(expected_profile_id, expected_unlock_epoch)`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `expected_profile_id` - Profile UUID bound when the sync pass began.
/// * `expected_unlock_epoch` - Monotonic `unlock_epoch` bound when the sync pass began.
///
/// # Returns
/// `true` when `Session` remains unlocked on the exact profile and epoch; `false` otherwise.
pub(super) fn session_matches_epoch(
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
pub(super) fn ensure_sync_write_allowed(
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
pub(super) fn sync_shared_pool(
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
pub(super) fn flush_sync_capsule(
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
pub(super) fn purge_retired_emergency_capsules_daemon(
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
pub(super) fn flush_pending_emergency_capsule(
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
pub(super) fn accumulate_binary_report(
    total: &mut CloudSyncMergeReport,
    report: CloudSyncMergeReport,
) {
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
pub(super) fn binary_report_view(report: &CloudSyncMergeReport) -> SyncReportView {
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
pub(super) fn sync_pool(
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
pub(super) fn sync_io_stage(error: VaultError, stage: &'static str) -> VaultError {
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
pub(super) fn compact_pool(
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
pub(super) fn compact_data_directory(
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
pub(super) fn run_auto_sync(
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
pub(super) struct AutoSyncExitGuard<'a>(&'a (Mutex<bool>, Condvar));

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
pub(super) fn auto_sync_loop(inner: Arc<ServerInner>, interval: Duration) {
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
pub(super) const SYNC_WARNING_TRANSIENT: &str =
    "Some files in your Vault Data Folder could not be read yet. Coyote will retry automatically.";
/// Objects whose header authenticated but whose contents did not; they were skipped.
pub(super) const SYNC_WARNING_INVALID: &str = "Some sync data in your Vault Data Folder failed verification and was skipped. Affected files may be damaged or still syncing.";
/// A sync pass failed authentication while the vault was unlocked.
pub(super) const SYNC_WARNING_AUTH: &str =
    "Sync data in your Vault Data Folder failed verification. Your local vault was left unchanged.";
/// The superseded sync folder from an acknowledged Recovery Kit rotation could not be deleted yet.
pub(super) const SYNC_WARNING_PURGE_PENDING: &str = "Your new Recovery Kit is active, and cleanup of the superseded sync folder will retry when available.";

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
pub(super) fn retry_acknowledged_recovery_purge(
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
pub(super) fn record_sync_warning(inner: &ServerInner, warning: &'static str) {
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
pub(super) fn sync_read<T>(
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
pub(super) fn sync_write<T>(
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
pub(super) fn accumulate_sync_report(total: &mut SyncReportView, report: SyncMergeReport) {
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
pub(super) fn fresh_kdf_params(inner: &ServerInner) -> Result<KdfParams, VaultError> {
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
pub(super) fn derive_optional_keyfiles(paths: &[PathBuf]) -> Result<Option<LockedKey>, VaultError> {
    if paths.is_empty() {
        return Ok(None);
    }
    let paths: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    derive_keyfiles_factor(&paths).map(Some)
}

/// RAII wrapper around a per-profile [`ProfileSyncMutex`] that increments `sync_in_flight`
/// (`total_active` + `per_profile_active[profile_id]`) on acquisition and releases the profile
/// lock before decrementing and waking `sync_in_flight` waiters on drop.
pub(super) struct SyncLockGuard<'a> {
    pub(super) inner: &'a ServerInner,
    pub(super) profile_id: Uuid,
    pub(super) lock: Arc<ProfileSyncMutex>,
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
    pub(super) fn new(
        inner: &'a ServerInner,
        profile_id: Uuid,
        lock: Arc<ProfileSyncMutex>,
    ) -> Self {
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
pub(super) fn lock_sync_for_profile(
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
pub(super) fn lock_sync_for_profile_timeout(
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
pub(super) fn try_lock_sync_for_profile(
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
pub(super) fn lock_session(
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
pub(super) fn error_response(error: VaultError) -> DaemonResponse {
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
pub(super) fn extract_update_required_bytes(message: &str) -> Option<u32> {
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
pub(super) fn client_error_to_vault(error: DaemonClientError) -> VaultError {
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
pub(super) fn sanitize_remote_diagnostic(context: &str, message: &str) -> String {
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
pub(super) fn validate_input(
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
pub(super) fn validate_1pux_input(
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
pub(super) fn validate_kdbx_input(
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

/// Validates an IPC-supplied FIDO `CXF` (`.cxf` or `.coyote-cxf`) input file path before spawning
/// the isolated archive worker: confirms an unlocked session, rejects overlap with protected vault
/// material, `state_dir`, or `runtime_dir`, and checks non-symlink regular file bounds.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `path` - Untrusted `.cxf` or `.coyote-cxf` path received over IPC.
/// * `now` - Monotonic timestamp for active-session protected-path lookup.
///
/// # Returns
/// `Ok((PathBuf, Uuid, u64))` with the validated ancestor-resolved CXF path and bound
/// `(profile_id, unlock_epoch)`, or `Err(VaultError)` otherwise.
pub(super) fn validate_cxf_input(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<(PathBuf, Uuid, u64), VaultError> {
    let (active_profile, unlock_epoch, vault_path, active_keyfiles) =
        lock_session(inner)?.unlocked_protected_paths_with_epoch(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "FIDO CXF input overlaps protected vault material",
        ));
    }
    let candidate = resolve_with_existing_ancestor(path)?;
    let resolved_state = resolve_with_existing_ancestor(&inner.state_dir)?;
    let resolved_runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    if path_overlaps_root(&candidate, &resolved_state)
        || path_overlaps_root(&candidate, &resolved_runtime)
    {
        return Err(VaultError::Crypto(
            "FIDO CXF input must be outside Coyote state and runtime directories",
        ));
    }
    let max_bytes = coyote_vault_core::cxf::MAX_ENCRYPTED_CXF_BYTES as u64;
    for input in [path, candidate.as_path()] {
        let metadata = fs::symlink_metadata(input)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() == 0
            || metadata.len() > max_bytes
        {
            return Err(VaultError::Crypto("invalid FIDO CXF input file"));
        }
    }
    if candidate
        .extension()
        .and_then(|extension| extension.to_str())
        .is_none_or(|extension| {
            !extension.eq_ignore_ascii_case("cxf") && !extension.eq_ignore_ascii_case("coyote-cxf")
        })
    {
        return Err(VaultError::Crypto(
            "input must be a .cxf or .coyote-cxf file",
        ));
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
pub(super) fn validate_kdbx_keyfile_input(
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
pub(super) fn validate_export_output(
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
pub(super) fn validate_new_output(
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
pub(super) fn is_protected_path(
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
pub(super) fn validate_binary_file_input(path: &Path) -> Result<(), VaultError> {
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
pub(super) fn validate_new_output_path(path: &Path) -> Result<(), VaultError> {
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
pub(super) fn reject_protected_extension(
    path: &Path,
    protected: &[&str],
) -> Result<(), VaultError> {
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
pub(super) fn read_file_bounded(
    path: &Path,
    maximum: u64,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let pre_metadata = fs::symlink_metadata(path)?;
    if pre_metadata.file_type().is_symlink()
        || !pre_metadata.is_file()
        || pre_metadata.len() > maximum
    {
        return Err(VaultError::Crypto("input exceeds the file size boundary"));
    }
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts.open(path)?;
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
pub(super) fn read_json_bounded<T: serde::de::DeserializeOwned>(
    path: &Path,
) -> Result<T, VaultError> {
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
pub(super) fn write_json_new<T: Serialize>(path: &Path, value: &T) -> Result<(), VaultError> {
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
pub(super) fn random_uuid() -> Result<Uuid, VaultError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::Rng)?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}
