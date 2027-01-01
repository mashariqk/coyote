// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Cross-process `10-in-10s` mobile Anti-Harvesting Velocity Guard enforcement and forensic
//! `HarvestIncident` projection.
//!
//! Seals sliding-window timestamps in `<state_dir>` and cold-locks before releasing target `#10`.

use super::*;

/// Enforces the cross-process `10` distinct secret-bearing targets in `10s` Anti-Harvesting
/// Velocity Guard **before** decrypting target `#10`, persisting `<state_dir>/velocity-window.bin`
/// across AutoFill `lock()` boundaries and recording encrypted [`HarvestIncident`] forensics in
/// `SlotsManifest` immediately prior to cold-lock.
///
/// # Arguments
/// * `inner` - Mutable [`MobileControllerInner`].
/// * `session_epoch` - Atomic session epoch bumped on cold-lock.
/// * `target_id` - Item or standalone file UUID about to have its secret decrypted.
/// * `is_file` - `true` for standalone encrypted files; `false` for items (or item-attached files).
/// * `access_kind` - [`SecretAccessKind`] classification for forensic reporting.
///
/// # Returns
/// * `Ok(())` when within velocity limits, or `Err(MobileVaultError::HarvestLocked)` after cold-lock.
pub(super) fn check_and_record_velocity_guard(
    inner: &mut MobileControllerInner,
    session_epoch: &AtomicU64,
    target_id: Uuid,
    is_file: bool,
    access_kind: SecretAccessKind,
) -> Result<(), MobileVaultError> {
    let Some(profile_id) = inner.active_profile_id else {
        return Err(MobileVaultError::AuthenticationFailed);
    };
    if has_harvest_lock_flag(&inner.state_dir, profile_id) {
        let _ = session_epoch.fetch_add(1, AtomicOrdering::SeqCst);
        inner.unlocked = None;
        inner.locked_by_harvest_guard = true;
        return Err(MobileVaultError::HarvestLocked);
    }
    if inner.unlocked.is_none() {
        return Err(MobileVaultError::AuthenticationFailed);
    }

    let now_inst = Instant::now();
    let profile_queue = inner
        .in_process_velocity_instants
        .entry(profile_id)
        .or_default();
    while let Some(&(ts, _)) = profile_queue.front() {
        if now_inst.saturating_duration_since(ts) > MOBILE_HARVEST_WINDOW {
            profile_queue.pop_front();
        } else {
            break;
        }
    }

    let now_ms = current_unix_millis();
    let loaded = match load_velocity_window(&inner.state_dir, profile_id, inner.store.as_ref()) {
        Ok(entries) => entries,
        Err(MobileVaultError::HarvestLocked) => {
            let _ = session_epoch.fetch_add(1, AtomicOrdering::SeqCst);
            inner.unlocked = None;
            inner.locked_by_harvest_guard = true;
            let _ = persist_harvest_lock_flag(&inner.state_dir, profile_id);
            return Err(MobileVaultError::HarvestLocked);
        }
        Err(other) => return Err(other),
    };

    let mut active_window: Vec<PersistedVelocityEntry> = Vec::with_capacity(12);
    let profile_queue = inner
        .in_process_velocity_instants
        .entry(profile_id)
        .or_default();
    for entry in loaded {
        let in_process_live = profile_queue.iter().any(|(_, id)| *id == entry.target_id);
        let age_ms = now_ms.saturating_sub(entry.accessed_at_unix_ms);
        let clock_rolled_back = entry.accessed_at_unix_ms > now_ms
            && entry.accessed_at_unix_ms.saturating_sub(now_ms)
                <= MOBILE_VELOCITY_ROLLBACK_CLAMP_MS;
        let wall_live = age_ms <= MOBILE_HARVEST_WINDOW_MS || clock_rolled_back;
        if (in_process_live || wall_live)
            && !active_window
                .iter()
                .any(|existing| existing.target_id == entry.target_id)
        {
            active_window.push(entry);
        }
    }
    for &(_, mono_id) in profile_queue.iter() {
        if !active_window.iter().any(|e| e.target_id == mono_id) {
            active_window.push(PersistedVelocityEntry {
                target_id: mono_id,
                is_file: false,
                title: "Item".to_owned(),
                item_type: None,
                access_kind,
                accessed_at_unix_ms: now_ms,
            });
        }
    }

    if active_window.iter().any(|e| e.target_id == target_id) {
        return Ok(());
    }

    let (target_title, target_item_type) = match inner.unlocked {
        Some(ref active) => resolve_non_secret_target_meta(active, target_id, is_file),
        None => (None, None),
    };

    if active_window.len().saturating_add(1) >= MOBILE_HARVEST_MAX_TARGETS {
        let now_unix = current_unix_secs();
        if let Some(ref mut active) = inner.unlocked {
            let exposed_items: Vec<CompromisedItemRef> = active_window
                .iter()
                .map(|e| CompromisedItemRef {
                    id: e.target_id,
                    is_file: e.is_file,
                    title: e.title.clone(),
                    item_type: e.item_type,
                    accessed_at_unix: (e.accessed_at_unix_ms / 1000).max(0),
                    access_kind: e.access_kind,
                    rotated_since_incident: false,
                })
                .collect();
            let incident = HarvestIncident {
                incident_id: Uuid::new_v4(),
                detected_at_unix: now_unix,
                reason: HarvestTriggerReason::SecretBurst,
                window_seconds: 10,
                blocked_target_id: target_id,
                blocked_target_title: target_title,
                exposed_items,
                acknowledged_at_unix: None,
            };
            let _ = active.vault.record_harvest_incident(incident);
            active.vault.flush_deferred_wal_checkpoint();
        }
        let _ = session_epoch.fetch_add(1, AtomicOrdering::SeqCst);
        inner.unlocked = None;
        inner.locked_by_harvest_guard = true;
        inner.in_process_velocity_instants.remove(&profile_id);
        let _ = persist_harvest_lock_flag(&inner.state_dir, profile_id);
        wipe_velocity_window(&inner.state_dir, profile_id, inner.store.as_ref(), false);
        return Err(MobileVaultError::HarvestLocked);
    }

    active_window.push(PersistedVelocityEntry {
        target_id,
        is_file,
        title: target_title.unwrap_or_else(|| "Item".to_owned()),
        item_type: target_item_type,
        access_kind,
        accessed_at_unix_ms: now_ms,
    });
    inner
        .in_process_velocity_instants
        .entry(profile_id)
        .or_default()
        .push_back((now_inst, target_id));
    save_velocity_window(
        &inner.state_dir,
        profile_id,
        inner.store.as_ref(),
        &active_window,
    )?;
    Ok(())
}

/// Resolves non-secret `(title, item_type)` metadata for Velocity Guard forensic logging without
/// exposing any secret fields.
///
/// # Arguments
/// * `active` - Active [`UnlockedMobileState`].
/// * `target_id` - Target item or standalone file [`Uuid`].
/// * `is_file` - Whether `target_id` is a standalone file.
///
/// # Returns
/// * `(Option<String>, Option<ItemType>)`.
pub(super) fn resolve_non_secret_target_meta(
    active: &UnlockedMobileState,
    target_id: Uuid,
    is_file: bool,
) -> (Option<String>, Option<ItemType>) {
    if is_file {
        if let Ok(fs_meta) = active.vault.get_file_summary(&target_id) {
            return (Some(fs_meta.filename.clone()), None);
        }
        return (None, None);
    }
    if let Some(ref idx) = active.summary_index
        && let Some(&slot) = idx.index_by_id.get(&target_id)
        && let Some(entry) = idx.entries.get(slot)
    {
        return (
            Some(entry.summary.title.clone()),
            Some(entry.summary.item_type),
        );
    }
    if let Ok(summary) = active.vault.get_item_summary(&target_id) {
        return (Some(summary.title.clone()), Some(summary.item_type));
    }
    (None, None)
}

/// Converts a core [`HarvestIncident`] into [`MobileHarvestIncidentView`].
///
/// # Arguments
/// * `inc` - Borrowed [`HarvestIncident`].
///
/// # Returns
/// * [`MobileHarvestIncidentView`].
pub(super) fn harvest_incident_to_mobile(inc: &HarvestIncident) -> MobileHarvestIncidentView {
    let exposed_items = inc
        .exposed_items
        .iter()
        .map(|item| MobileCompromisedItemView {
            id: item.id.to_string(),
            is_file: item.is_file,
            title: item.title.clone(),
            item_type: item.item_type.map(MobileItemType::from),
            accessed_at_unix: item.accessed_at_unix,
            access_kind: match item.access_kind {
                SecretAccessKind::ItemReveal => "item_reveal".to_owned(),
                SecretAccessKind::SecretCopy => "secret_copy".to_owned(),
                SecretAccessKind::SecretFieldReveal => "secret_field_reveal".to_owned(),
                SecretAccessKind::TotpCode => "totp_code".to_owned(),
                SecretAccessKind::PasswordHistory => "password_history".to_owned(),
                SecretAccessKind::FileRead => "file_read".to_owned(),
                SecretAccessKind::AutofillFill => "autofill_fill".to_owned(),
                SecretAccessKind::DropShare => "drop_share".to_owned(),
                SecretAccessKind::SshSign => "ssh_sign".to_owned(),
                SecretAccessKind::PasskeySign => "passkey_sign".to_owned(),
            },
            rotated_since_incident: item.rotated_since_incident,
        })
        .collect();
    MobileHarvestIncidentView {
        incident_id: inc.incident_id.to_string(),
        detected_at_unix: inc.detected_at_unix,
        window_seconds: inc.window_seconds,
        blocked_target_id: inc.blocked_target_id.to_string(),
        blocked_target_title: inc.blocked_target_title.clone(),
        exposed_items,
        acknowledged_at_unix: inc.acknowledged_at_unix,
    }
}
