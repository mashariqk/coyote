// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Authenticated `DaemonRequest` routing (`process_request` / `process_request_inner`).
//!
//! Enforces session lock gates, `HarvestMonitor` secret-read accounting, and `(profile_id, unlock_epoch)` bindings.

use super::*;
use zeroize::Zeroize;

/// Internal request-execution error distinguishing ordinary `VaultError` failures from
/// Anti-Harvesting Velocity Guard cold-locks and missing/insufficient `StepUpAuth`.
#[cfg_attr(test, derive(Debug))]
pub(super) enum RequestError {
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
            MonitoredAccessError::StepUpRequired(msg) => Self::StepUpRequired(msg),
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
pub(super) fn process_request(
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
pub(super) fn process_request_inner(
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
        DaemonRequest::GetItem {
            id,
            reveal,
            ref step_up_auth,
        } => {
            let (profile_id, unlock_epoch) = ensure_item_step_up_authorized(
                inner,
                id,
                step_up_auth.as_ref(),
                "Verify identity to access a protected Coyote Vault item",
                now,
            )?;
            let post_now = Instant::now().max(now);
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
                    require_step_up: record.require_step_up,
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
                    passkey: record.passkey.as_ref().map(|pk| {
                        crate::protocol::PasskeySummaryView {
                            credential_id_b64url: pk.credential_id_b64url.clone(),
                            rp_id: pk.rp_id.clone(),
                            rp_name: pk.rp_name.clone(),
                            user_name: pk.user_name.clone(),
                            user_display_name: pk.user_display_name.clone(),
                            algorithm: pk.algorithm.as_str().to_owned(),
                            created_at_unix: pk.created_at_unix,
                        }
                    }),
                })
            };
            let item = if reveal {
                let now_unix = current_unix_seconds()?;
                lock_session(inner)?.with_vault_monitored_item_if(
                    post_now,
                    now_unix,
                    id,
                    profile_id,
                    unlock_epoch,
                    SecretAccessKind::ItemReveal,
                    |_record| Ok(()),
                    |_vault, record| project_record(record),
                )?
            } else {
                let mut session = lock_session(inner)?;
                let (_, _, still_req, lease_ok) = session.item_step_up_status(post_now, &id)?;
                if still_req && !lease_ok {
                    return Err(RequestError::StepUpRequired(
                        "This item requires Step-Up authentication before access or modification.",
                    ));
                }
                session.with_vault_bound(post_now, profile_id, unlock_epoch, false, |vault| {
                    project_record(vault.get_item(&id)?)
                })?
            };
            Ok(DaemonResponse::Item {
                item: Box::new(item),
            })
        }
        DaemonRequest::AuthorizeItemStepUp {
            item_id,
            ref step_up_auth,
        }
        | DaemonRequest::AuthorizeSshAgentKey {
            item_id,
            ref step_up_auth,
        } => authorize_item_step_up(inner, item_id, step_up_auth, now),
        DaemonRequest::GetSshAgentStatus => {
            let (cfg, listening, socket_path) = inner.ssh_agent.status();
            Ok(crate::ssh_agent::status_response(
                &cfg,
                listening,
                socket_path,
            ))
        }
        DaemonRequest::SetSshAgentConfig {
            enabled,
            confirm_every_sign,
        } => {
            if enabled || !confirm_every_sign {
                lock_session(inner)?.with_vault(now, |_vault| Ok(()))?;
            }
            let ssh_inner = Arc::clone(inner);
            let ssh_handler: crate::ssh_agent::SshAgentHandler =
                Arc::new(move |payload| handle_ssh_agent_payload_for_server(&ssh_inner, payload));
            let (cfg, listening, socket_path) = inner
                .ssh_agent
                .apply_config(enabled, confirm_every_sign, ssh_handler)
                .map_err(RequestError::from)?;
            Ok(crate::ssh_agent::status_response(
                &cfg,
                listening,
                socket_path,
            ))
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
            require_step_up,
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
            record.require_step_up = require_step_up;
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
            require_step_up,
            ref step_up_auth,
        } => {
            let (profile_id, unlock_epoch, existing_folder, existing_step_up) = {
                let mut session = lock_session(inner)?;
                let (profile, epoch) = session
                    .unlocked_profile_with_epoch_background(now)
                    .ok_or(VaultError::AuthenticationFailed)?;
                let existing =
                    session.with_vault_bound(now, profile.profile_id, epoch, true, |vault| {
                        let summary = vault.get_item_summary(&id)?;
                        Ok((summary.folder_id, summary.require_step_up))
                    })?;
                (profile.profile_id, epoch, existing.0, existing.1)
            };
            let mut shared_step_up_verified = false;
            let mut item_step_up_verified = false;
            if existing_folder.is_none() && folder_id.is_some() {
                let (step_pid, step_epoch) =
                    require_human_step_up_for_shared_boundary(inner, step_up_auth.as_ref(), now)?;
                if step_pid != profile_id || step_epoch != unlock_epoch {
                    return Err(RequestError::Vault(VaultError::AuthenticationFailed));
                }
                shared_step_up_verified = true;
            } else if existing_step_up {
                let (step_pid, step_epoch) = ensure_item_step_up_authorized(
                    inner,
                    id,
                    step_up_auth.as_ref(),
                    "Verify identity to edit a protected Coyote Vault item",
                    now,
                )?;
                if step_pid != profile_id || step_epoch != unlock_epoch {
                    return Err(RequestError::Vault(VaultError::AuthenticationFailed));
                }
                item_step_up_verified = true;
            }
            enum UpdateItemOutcome {
                Updated(u64),
                StepUpRequired,
            }
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            let outcome = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| {
                    let existing = vault.get_item(&id)?;
                    if existing.trashed_at_unix.is_some() {
                        return Err(VaultError::Crypto("restore item from Trash before editing"));
                    }
                    if existing.folder_id.is_none() && folder_id.is_some() && !shared_step_up_verified
                    {
                        return Err(VaultError::Crypto(
                            "shared-vault item promotion requires Master Password verification",
                        ));
                    }
                    if existing.require_step_up
                        && !(shared_step_up_verified || item_step_up_verified)
                    {
                        return Ok(UpdateItemOutcome::StepUpRequired);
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
                    record.require_step_up = require_step_up.unwrap_or(existing.require_step_up);
                    record.trashed_at_unix = existing.trashed_at_unix;
                    record.passkey = if item_type == ItemType::Login {
                        existing.passkey.clone()
                    } else {
                        None
                    };
                    Ok(UpdateItemOutcome::Updated(vault.update_item(&id, &record)?))
                },
            )?;
            let revision = match outcome {
                UpdateItemOutcome::Updated(rev) => rev,
                UpdateItemOutcome::StepUpRequired => {
                    return Err(RequestError::StepUpRequired(
                        "This item requires Step-Up authentication before access or modification.",
                    ));
                }
            };
            session.sync_summary_index_items(&[id]);
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::DeleteItem {
            id,
            ref step_up_auth,
        } => {
            let (profile_id, unlock_epoch) = ensure_item_step_up_authorized(
                inner,
                id,
                step_up_auth.as_ref(),
                "Verify identity to delete a protected Coyote Vault item",
                now,
            )?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            let (_, _, still_req, lease_ok) = session.item_step_up_status(post_now, &id)?;
            if still_req && !lease_ok {
                return Err(RequestError::StepUpRequired(
                    "This item requires Step-Up authentication before access or modification.",
                ));
            }
            session.with_vault_mut_bound(post_now, profile_id, unlock_epoch, false, |vault| {
                vault.delete_item(&id)
            })?;
            session.sync_summary_index_removed_item(id);
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::GenerateTotp {
            id,
            ref step_up_auth,
        } => {
            let (profile_id, unlock_epoch) = ensure_item_step_up_authorized(
                inner,
                id,
                step_up_auth.as_ref(),
                "Verify identity to view a TOTP code for a protected Coyote Vault item",
                now,
            )?;
            let post_now = Instant::now().max(now);
            let now_unix = current_unix_seconds()?;
            let snapshot = lock_session(inner)?.with_vault_monitored_item_if(
                post_now,
                now_unix,
                id,
                profile_id,
                unlock_epoch,
                SecretAccessKind::TotpCode,
                |_record| Ok(()),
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
        DaemonRequest::GetPasswordHistory {
            id,
            ref step_up_auth,
        } => {
            let (profile_id, unlock_epoch) = ensure_item_step_up_authorized(
                inner,
                id,
                step_up_auth.as_ref(),
                "Verify identity to view password history for a protected Coyote Vault item",
                now,
            )?;
            let post_now = Instant::now().max(now);
            let now_unix = current_unix_seconds()?;
            let entries = lock_session(inner)?.with_vault_monitored_item_if(
                post_now,
                now_unix,
                id,
                profile_id,
                unlock_epoch,
                SecretAccessKind::PasswordHistory,
                |_record| Ok(()),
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
        DaemonRequest::ClearPasswordHistory {
            id,
            ref step_up_auth,
        } => {
            let (profile_id, unlock_epoch) = ensure_item_step_up_authorized(
                inner,
                id,
                step_up_auth.as_ref(),
                "Verify identity to clear password history for a protected Coyote Vault item",
                now,
            )?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            let (_, _, still_req, lease_ok) = session.item_step_up_status(post_now, &id)?;
            if still_req && !lease_ok {
                return Err(RequestError::StepUpRequired(
                    "This item requires Step-Up authentication before access or modification.",
                ));
            }
            let revision = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| vault.clear_password_history(&id),
            )?;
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
            if let Some(pid) = parent_id {
                let (step_pid, step_epoch) = ensure_item_step_up_authorized(
                    inner,
                    pid,
                    None,
                    "Verify identity to attach a file to a protected Coyote Vault item",
                    now,
                )?;
                if step_pid != profile_id || step_epoch != unlock_epoch {
                    return Err(RequestError::Vault(VaultError::AuthenticationFailed));
                }
            }
            let bytes = read_file_bounded(&input_path, MAX_FILE_BYTES as u64)?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            if let Some(pid) = parent_id {
                let (_, _, still_req, lease_ok) = session.item_step_up_status(post_now, &pid)?;
                if still_req && !lease_ok {
                    return Err(RequestError::StepUpRequired(
                        "This item requires Step-Up authentication before access or modification.",
                    ));
                }
            }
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
            let (auth_pid, auth_epoch, expected_parent) = ensure_file_parent_step_up_authorized(
                inner,
                file_id,
                None,
                "Verify identity to export an attachment from a protected Coyote Vault item",
                now,
            )?;
            if auth_pid != profile_id || auth_epoch != unlock_epoch {
                return Err(RequestError::Vault(VaultError::AuthenticationFailed));
            }
            let now_unix = current_unix_seconds()?;
            let bytes = lock_session(inner)?.with_vault_monitored_file_bound(
                Instant::now().max(now),
                now_unix,
                profile_id,
                unlock_epoch,
                file_id,
                SecretAccessKind::FileRead,
                |file| {
                    if file.summary.parent_id != expected_parent {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    Ok(file.bytes.clone())
                },
            )?;
            write_new_restricted_user_file(&dest_path, &bytes)?;
            Ok(DaemonResponse::PathWritten { path: dest_path })
        }
        DaemonRequest::GetFileBytes { file_id } => {
            let (profile_id, unlock_epoch, expected_parent) =
                ensure_file_parent_step_up_authorized(
                    inner,
                    file_id,
                    None,
                    "Verify identity to read an attachment from a protected Coyote Vault item",
                    now,
                )?;
            let now_unix = current_unix_seconds()?;
            let (summary, bytes) = lock_session(inner)?.with_vault_monitored_file_bound(
                Instant::now().max(now),
                now_unix,
                profile_id,
                unlock_epoch,
                file_id,
                SecretAccessKind::FileRead,
                |file| {
                    if file.summary.parent_id != expected_parent {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    Ok((file_view(file.summary.clone()), file.bytes.clone()))
                },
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
            let (profile_id, unlock_epoch, existing_folder, existing_parent, effective_folder_id) = {
                let mut session = lock_session(inner)?;
                let (profile, epoch) = session
                    .unlocked_profile_with_epoch_background(now)
                    .ok_or(VaultError::AuthenticationFailed)?;
                let (ef, ep, eff) =
                    session.with_vault_bound(now, profile.profile_id, epoch, true, |vault| {
                        let existing_file = vault.get_file_summary(&file_id)?;
                        let effective = if folder_id.is_none()
                            && let Some(parent) = parent_id
                        {
                            vault.get_item_summary(&parent)?.folder_id
                        } else {
                            folder_id
                        };
                        Ok((existing_file.folder_id, existing_file.parent_id, effective))
                    })?;
                (profile.profile_id, epoch, ef, ep, eff)
            };
            if let Some(old_parent) = existing_parent {
                let (step_pid, step_epoch) = ensure_item_step_up_authorized(
                    inner,
                    old_parent,
                    step_up_auth.as_ref(),
                    "Verify identity to modify an attachment on a protected Coyote Vault item",
                    now,
                )?;
                if step_pid != profile_id || step_epoch != unlock_epoch {
                    return Err(RequestError::Vault(VaultError::AuthenticationFailed));
                }
            }
            if let Some(new_parent) = parent_id
                && Some(new_parent) != existing_parent
            {
                let (step_pid, step_epoch) = ensure_item_step_up_authorized(
                    inner,
                    new_parent,
                    step_up_auth.as_ref(),
                    "Verify identity to attach a file to a protected Coyote Vault item",
                    now,
                )?;
                if step_pid != profile_id || step_epoch != unlock_epoch {
                    return Err(RequestError::Vault(VaultError::AuthenticationFailed));
                }
            }
            if existing_folder.is_none() && effective_folder_id.is_some() {
                let (step_pid, step_epoch) =
                    require_human_step_up_for_shared_boundary(inner, step_up_auth.as_ref(), now)?;
                if step_pid != profile_id || step_epoch != unlock_epoch {
                    return Err(RequestError::Vault(VaultError::AuthenticationFailed));
                }
            }
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            if let Some(old_parent) = existing_parent {
                let (_, _, still_req, lease_ok) =
                    session.item_step_up_status(post_now, &old_parent)?;
                if still_req && !lease_ok {
                    return Err(RequestError::StepUpRequired(
                        "This item requires Step-Up authentication before access or modification.",
                    ));
                }
            }
            if let Some(new_parent) = parent_id
                && Some(new_parent) != existing_parent
            {
                let (_, _, still_req, lease_ok) =
                    session.item_step_up_status(post_now, &new_parent)?;
                if still_req && !lease_ok {
                    return Err(RequestError::StepUpRequired(
                        "This item requires Step-Up authentication before access or modification.",
                    ));
                }
            }
            let (revision, committed_previous_parent) = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| {
                    let current_file = vault.get_file_summary(&file_id)?;
                    if current_file.parent_id != existing_parent {
                        return Err(VaultError::AuthenticationFailed);
                    }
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
            let (auth_pid, auth_epoch, expected_parent) = ensure_file_parent_step_up_authorized(
                inner,
                file_id,
                None,
                "Verify identity to replace an attachment on a protected Coyote Vault item",
                now,
            )?;
            if auth_pid != profile_id || auth_epoch != unlock_epoch {
                return Err(RequestError::Vault(VaultError::AuthenticationFailed));
            }
            let bytes = read_file_bounded(&input_path, MAX_FILE_BYTES as u64)?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            if let Some(pid) = expected_parent {
                let (_, _, still_req, lease_ok) = session.item_step_up_status(post_now, &pid)?;
                if still_req && !lease_ok {
                    return Err(RequestError::StepUpRequired(
                        "This item requires Step-Up authentication before access or modification.",
                    ));
                }
            }
            let (revision, parent_id) = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| {
                    let parent = vault.get_file_summary(&file_id)?.parent_id;
                    if parent != expected_parent {
                        return Err(VaultError::AuthenticationFailed);
                    }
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
            let (profile_id, unlock_epoch, expected_parent) =
                ensure_file_parent_step_up_authorized(
                    inner,
                    file_id,
                    None,
                    "Verify identity to delete an attachment from a protected Coyote Vault item",
                    now,
                )?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            if let Some(pid) = expected_parent {
                let (_, _, still_req, lease_ok) = session.item_step_up_status(post_now, &pid)?;
                if still_req && !lease_ok {
                    return Err(RequestError::StepUpRequired(
                        "This item requires Step-Up authentication before access or modification.",
                    ));
                }
            }
            let parent_id = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| {
                    let parent = vault.get_file_summary(&file_id)?.parent_id;
                    if parent != expected_parent {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    vault.delete_file(&file_id)?;
                    Ok(parent)
                },
            )?;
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
        DaemonRequest::UnshareFolderItem {
            id,
            ref step_up_auth,
        } => {
            let (profile_id, unlock_epoch) = ensure_item_step_up_authorized(
                inner,
                id,
                step_up_auth.as_ref(),
                "Verify identity to unshare a protected Coyote Vault item",
                now,
            )?;
            let now_unix = current_unix_seconds()?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            let (_, _, still_req, lease_ok) = session.item_step_up_status(post_now, &id)?;
            if still_req && !lease_ok {
                return Err(RequestError::StepUpRequired(
                    "This item requires Step-Up authentication before access or modification.",
                ));
            }
            let new_id = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| vault.unshare_item(&id, now_unix),
            )?;
            session.sync_summary_index_removed_item(id);
            session.sync_summary_index_items(&[new_id]);
            Ok(DaemonResponse::ItemAdded { id: new_id })
        }
        DaemonRequest::UnshareFolderFile { file_id } => {
            let (profile_id, unlock_epoch, expected_parent) =
                ensure_file_parent_step_up_authorized(
                    inner,
                    file_id,
                    None,
                    "Verify identity to unshare an attachment from a protected Coyote Vault item",
                    now,
                )?;
            let now_unix = current_unix_seconds()?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            if let Some(pid) = expected_parent {
                let (_, _, still_req, lease_ok) = session.item_step_up_status(post_now, &pid)?;
                if still_req && !lease_ok {
                    return Err(RequestError::StepUpRequired(
                        "This item requires Step-Up authentication before access or modification.",
                    ));
                }
            }
            let (new_file_id, old_parent_id) = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| {
                    let old_parent_id = vault.get_file_summary(&file_id)?.parent_id;
                    if old_parent_id != expected_parent {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    let created_id = vault.unshare_file(&file_id, now_unix)?;
                    Ok((created_id, old_parent_id))
                },
            )?;
            if let Some(parent_id) = old_parent_id {
                session.sync_summary_index_items(&[parent_id]);
            }
            Ok(DaemonResponse::FileUnshared {
                file_id: new_file_id,
            })
        }
        DaemonRequest::CreateCoyoteDrop {
            item_id,
            ref recipient_contact_path,
            use_passphrase,
            ttl,
            ref sender_note,
            ref output_path,
            ref step_up_auth,
        } => create_coyote_drop(
            inner,
            item_id,
            recipient_contact_path.as_deref(),
            use_passphrase,
            ttl,
            sender_note.clone(),
            output_path.as_deref(),
            step_up_auth.as_ref(),
            now,
        ),
        DaemonRequest::OpenCoyoteDrop {
            ref token_or_path,
            ref passphrase,
        } => open_coyote_drop(inner, token_or_path, passphrase.as_ref(), now),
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
        ref secret_req @ (DaemonRequest::CopyItemSecret {
            id,
            field,
            ref step_up_auth,
        }
        | DaemonRequest::RevealItemSecret {
            id,
            field,
            ref step_up_auth,
        }) => {
            let (profile_id, unlock_epoch) = ensure_item_step_up_authorized(
                inner,
                id,
                step_up_auth.as_ref(),
                "Verify identity to reveal or copy a secret from a protected Coyote Vault item",
                now,
            )?;
            let post_now = Instant::now().max(now);
            let now_unix = current_unix_seconds()?;
            let access_kind = if matches!(secret_req, DaemonRequest::CopyItemSecret { .. }) {
                SecretAccessKind::SecretCopy
            } else {
                SecretAccessKind::SecretFieldReveal
            };
            let value = lock_session(inner)?.with_vault_monitored_item_if(
                post_now,
                now_unix,
                id,
                profile_id,
                unlock_epoch,
                access_kind,
                |_record| Ok(()),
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
        DaemonRequest::TrashItem {
            id,
            ref step_up_auth,
        } => {
            let (profile_id, unlock_epoch) = ensure_item_step_up_authorized(
                inner,
                id,
                step_up_auth.as_ref(),
                "Verify identity to move a protected Coyote Vault item to Trash",
                now,
            )?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            let (_, _, still_req, lease_ok) = session.item_step_up_status(post_now, &id)?;
            if still_req && !lease_ok {
                return Err(RequestError::StepUpRequired(
                    "This item requires Step-Up authentication before access or modification.",
                ));
            }
            let (revision, summary) = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| vault.trash_item_with_summary(&id),
            )?;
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
            let (profile_id, unlock_epoch, expected_parent) =
                ensure_file_parent_step_up_authorized(
                    inner,
                    file_id,
                    None,
                    "Verify identity to move an attachment on a protected Coyote Vault item to Trash",
                    now,
                )?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            if let Some(pid) = expected_parent {
                let (_, _, still_req, lease_ok) = session.item_step_up_status(post_now, &pid)?;
                if still_req && !lease_ok {
                    return Err(RequestError::StepUpRequired(
                        "This item requires Step-Up authentication before access or modification.",
                    ));
                }
            }
            let (revision, parent_id) = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| {
                    let parent = vault.get_file_summary(&file_id)?.parent_id;
                    if parent != expected_parent {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    let rev = vault.trash_file(&file_id)?;
                    Ok((rev, parent))
                },
            )?;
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
        DaemonRequest::ImportCxfFromPath {
            ref input_path,
            ref passphrase,
            dry_run,
        } => {
            /// Drop-safe wrapper zeroizing collected `(rp_id, credential_id)` tuples.
            struct ZeroizePasskeyList(Vec<(String, String)>);
            impl Drop for ZeroizePasskeyList {
                /// Zeroizes every stored `(rp_id, credential_id)` pair on drop.
                ///
                /// # Arguments
                /// * `&mut self` - Passkey pair list leaving scope.
                ///
                /// # Returns
                /// `()` after scrubbing all strings.
                fn drop(&mut self) {
                    for (rp, cid) in &mut self.0 {
                        rp.zeroize();
                        cid.zeroize();
                    }
                }
            }

            let (profile_id, unlock_epoch, mut existing_passkeys) = {
                let mut session = lock_session(inner)?;
                let (profile, epoch) = session.unlocked_profile_with_epoch(now)?;
                let pairs = session.with_summary_index(now, |vault, index| {
                    let summaries = index.export_core_summaries(false);
                    let mut out = Vec::new();
                    let mut fallback_ids = Vec::new();
                    for s in &summaries {
                        if !s.has_passkey || s.trashed_at_unix.is_some() {
                            continue;
                        }
                        if let (Some(rp), Some(cid)) = (
                            s.passkey_rp_id.as_deref(),
                            s.passkey_credential_id_b64url.as_deref(),
                        ) {
                            out.push((rp.to_ascii_lowercase(), cid.to_owned()));
                        } else {
                            fallback_ids.push(s.id);
                        }
                    }
                    for chunk in fallback_ids.chunks(1024) {
                        for (_, rec) in vault.get_items_batch(chunk)? {
                            if let Some(ref pk) = rec.passkey {
                                out.push((
                                    pk.rp_id.to_ascii_lowercase(),
                                    pk.credential_id_b64url.clone(),
                                ));
                            }
                        }
                    }
                    Ok(out)
                })?;
                (profile.profile_id, epoch, ZeroizePasskeyList(pairs))
            };
            let (input_path, validated_profile, validated_epoch) =
                validate_cxf_input(inner, input_path, now)?;
            if validated_profile != profile_id || validated_epoch != unlock_epoch {
                return Err(RequestError::Vault(VaultError::AuthenticationFailed));
            }
            let allow_test_kdf = fresh_kdf_params(inner)?.m_cost_kib
                == coyote_vault_core::crypto::MIN_TEST_M_COST_KIB;
            let now_unix = current_unix_seconds()?;
            let failpoint_path = input_path.clone();
            let worker_passkeys = std::mem::take(&mut existing_passkeys.0);
            let (entries_raw, mut report) = crate::archive_worker::parse_cxf_in_worker(
                inner.archive_worker_path.as_deref(),
                worker_passkeys,
                input_path,
                passphrase.as_ref().map(SensitiveString::as_str),
                allow_test_kdf,
                dry_run,
                now_unix,
            )?;
            let mut entries = crate::archive_worker::ZeroizePreparedGuard(entries_raw);
            coyote_vault_core::failpoints::check(
                &failpoint_path,
                coyote_vault_core::failpoints::CoreFailpoint::AfterArchiveWorkerParse,
            )?;
            if !dry_run {
                let post_now = Instant::now().max(now);
                let mut session = lock_session(inner)?;
                let prehydrated = session.peek_fresh_export_summaries_bound(
                    post_now,
                    profile_id,
                    unlock_epoch,
                    false,
                )?;
                let summaries = session.with_vault_mut_bound(
                    post_now,
                    profile_id,
                    unlock_epoch,
                    false,
                    |vault| {
                        let live_summaries = match prehydrated {
                            Some(items) => items,
                            None => vault.list_summaries()?,
                        };
                        /// Drop-safe wrapper zeroizing collected `(rp_id, credential_id)` pairs inside a `BTreeSet`.
                        struct ZeroizePasskeySet(std::collections::BTreeSet<(String, String)>);
                        impl Drop for ZeroizePasskeySet {
                            /// Zeroizes every stored `(rp_id, credential_id)` pair on drop.
                            ///
                            /// # Arguments
                            /// * `&mut self` - Passkey set leaving scope.
                            ///
                            /// # Returns
                            /// `()` after scrubbing all strings.
                            fn drop(&mut self) {
                                for (mut rp, mut cid) in std::mem::take(&mut self.0) {
                                    rp.zeroize();
                                    cid.zeroize();
                                }
                            }
                        }
                        let mut live_seen = ZeroizePasskeySet(std::collections::BTreeSet::new());
                        let mut live_fallback_ids = Vec::new();
                        for s in &live_summaries {
                            if !s.has_passkey || s.trashed_at_unix.is_some() {
                                continue;
                            }
                            if let (Some(rp), Some(cid)) = (
                                s.passkey_rp_id.as_deref(),
                                s.passkey_credential_id_b64url.as_deref(),
                            ) {
                                live_seen
                                    .0
                                    .insert((rp.to_ascii_lowercase(), cid.to_owned()));
                            } else {
                                live_fallback_ids.push(s.id);
                            }
                        }
                        for chunk in live_fallback_ids.chunks(1024) {
                            for (_, rec) in vault.get_items_batch(chunk)? {
                                if let Some(ref pk) = rec.passkey {
                                    live_seen.0.insert((
                                        pk.rp_id.to_ascii_lowercase(),
                                        pk.credential_id_b64url.clone(),
                                    ));
                                }
                            }
                        }
                        let mut filtered = crate::archive_worker::ZeroizePreparedGuard(Vec::new());
                        let mut extra_dups = 0usize;
                        for (id, rec, atts) in std::mem::take(&mut entries.0) {
                            if let Some(ref pk) = rec.passkey {
                                let key = (
                                    pk.rp_id.to_ascii_lowercase(),
                                    pk.credential_id_b64url.clone(),
                                );
                                if !live_seen.0.insert(key) {
                                    extra_dups = extra_dups.saturating_add(1);
                                    continue;
                                }
                            }
                            filtered.0.push((id, rec, atts));
                        }
                        if extra_dups > 0 {
                            report.imported_items =
                                report.imported_items.saturating_sub(extra_dups);
                            report.skipped_duplicates =
                                report.skipped_duplicates.saturating_add(extra_dups);
                        }
                        if filtered.0.is_empty() {
                            return Ok(Vec::new());
                        }
                        let (_imported_ids, added) = vault
                            .import_prepared_entries_with_folders_and_summaries(&[], &filtered.0)?;
                        Ok(added)
                    },
                )?;
                if !summaries.is_empty() {
                    session.sync_summary_index_folders_and_summaries(None, summaries);
                }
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
            Ok(DaemonResponse::CxfImported { report })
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
        } => browser_save_login(
            inner,
            extension_origin,
            auth,
            tab_origin,
            title,
            username,
            password,
            now,
        ),
        DaemonRequest::BrowserListPasskeyCandidates {
            ref extension_origin,
            ref auth,
            ref tab_origin,
            ref rp_id,
            ref allow_credential_ids,
        } => Ok(browser_list_passkey_candidates(
            inner,
            extension_origin,
            auth,
            tab_origin,
            rp_id.as_deref(),
            allow_credential_ids,
            now,
        )?),
        DaemonRequest::BrowserCreatePasskey {
            ref extension_origin,
            ref auth,
            ref tab_origin,
            ref rp_id,
            ref rp_name,
            ref user_handle_b64url,
            ref user_name,
            ref user_display_name,
            ref challenge_b64url,
            algorithm,
            ref exclude_credential_ids,
        } => browser_create_passkey(
            inner,
            extension_origin,
            auth,
            tab_origin,
            rp_id,
            rp_name,
            user_handle_b64url,
            user_name,
            user_display_name,
            challenge_b64url,
            algorithm,
            exclude_credential_ids,
            now,
        ),
        DaemonRequest::BrowserGetPasskeyAssertion {
            ref extension_origin,
            ref auth,
            ref tab_origin,
            item_id,
            ref rp_id,
            ref challenge_b64url,
        } => browser_get_passkey_assertion(
            inner,
            extension_origin,
            auth,
            tab_origin,
            item_id,
            rp_id,
            challenge_b64url,
            now,
        ),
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
