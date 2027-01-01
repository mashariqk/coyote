// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cancellable Lookout breach-audit status polling (`O(1)` cached projection) and job execution.
//!
//! Avoids `O(N)` vault re-decryption on warm polls and cancels cooperatively on lock.

use super::*;

/// Builds `DaemonResponse::BreachAuditStatus` for the active unlocked profile by combining current
/// vault breach candidates, persisted `breach_cache` entries, and live `BreachAuditCoordinator`
/// progress without resetting inactivity auto-lock.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for background-safe session access.
///
/// # Returns
/// `Ok(DaemonResponse::BreachAuditStatus)` with projected findings and job phase, or
/// `Err(VaultError)` if the session is locked or candidate inspection fails.
pub(super) fn get_breach_audit_status(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let status = lock_session(inner)?
        .project_breach_audit_status_background(now, &inner.breach_coordinator)?;
    Ok(DaemonResponse::BreachAuditStatus { status })
}

/// Launches a cancellable background `coyoted-breach-audit` worker thread for the bound unlocked
/// `(profile_id, unlock_epoch)` (checking password k-anonymity / offline raw dumps and optional
/// HIBP account breaches), persisting results only if that exact `(profile_id, unlock_epoch)`
/// remains unlocked upon completion.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state (caller must already have verified Lookout `StepUpAuth`).
/// * `profile_id` - Verified active profile UUID bound during Step-Up authorization.
/// * `unlock_epoch` - Verified monotonic unlock epoch bound during Step-Up authorization.
/// * `force_refresh` - When `true`, re-checks candidates even when unexpired cached results exist.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::BreachAuditStatus)` reflecting the newly started job, or `Err(VaultError)`
/// if the session is locked/switched, another job cannot be prepared, or thread spawning fails.
pub(super) fn start_breach_audit(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
    unlock_epoch: u64,
    force_refresh: bool,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let binding = SyncSessionBinding {
        profile_id,
        unlock_epoch,
        background: true,
    };
    let host_prefs = load_host_preferences(&inner.state_dir);
    let forbidden_roots = collect_forbidden_raw_dump_roots(&inner.state_dir, &inner.runtime_dir);
    let (settings, items, existing_cache) = lock_session(inner)?.with_vault_bound(
        now,
        binding.profile_id,
        binding.unlock_epoch,
        binding.background,
        |vault| {
            let settings = vault.integration_settings()?;
            let candidates = vault.collect_breach_audit_candidates()?;
            let security_state = vault.security_state()?;
            let existing_cache = security_state
                .breach_cache
                .clone()
                .into_iter()
                .map(|entry| (entry.item_id, entry))
                .collect();
            let items = prepare_breach_items(candidates);
            Ok((settings, items, existing_cache))
        },
    )?;
    let cancel_flag = inner.breach_coordinator.prepare_job(binding.profile_id)?;
    let job = PreparedBreachJob {
        profile_id: binding.profile_id,
        settings,
        local_raw_dump_path: host_prefs.hibp_raw_dump_path,
        forbidden_roots,
        force_refresh,
        items,
        existing_cache,
    };
    let worker_inner = Arc::clone(inner);
    let worker_flag = Arc::clone(&cancel_flag);
    let profile_id = binding.profile_id;
    let handle = thread::Builder::new()
        .name("coyoted-breach-audit".into())
        .spawn(move || {
            let still_unlocked = || -> bool {
                !worker_inner.shutdown.load(Ordering::SeqCst)
                    && session_matches_epoch(
                        &worker_inner,
                        binding.profile_id,
                        binding.unlock_epoch,
                    )
            };
            match run_breach_job_checks(
                &worker_inner.provider_registry,
                &worker_inner.breach_coordinator,
                job,
                &worker_flag,
                still_unlocked,
            ) {
                Ok((persisted, checked_at_unix)) => {
                    if worker_flag.load(Ordering::SeqCst) {
                        worker_inner.breach_coordinator.finish_job(
                            profile_id,
                            &worker_flag,
                            crate::protocol::BreachAuditPhase::Cancelled,
                            0,
                            0,
                            None,
                        );
                        return;
                    }
                    let saved = worker_inner.session.lock().ok().and_then(|mut s| {
                        s.with_vault_mut_bound(
                            Instant::now(),
                            binding.profile_id,
                            binding.unlock_epoch,
                            true,
                            |vault| vault.persist_breach_audit_cache(checked_at_unix, persisted),
                        )
                        .ok()
                    });
                    if saved.is_some() {
                        worker_inner.bump_vault_generation();
                        let (_, _, done, total, _) = worker_inner
                            .breach_coordinator
                            .snapshot_progress(profile_id);
                        worker_inner.breach_coordinator.finish_job(
                            profile_id,
                            &worker_flag,
                            crate::protocol::BreachAuditPhase::Completed,
                            total.max(done),
                            total.max(done),
                            None,
                        );
                    } else {
                        worker_inner.breach_coordinator.finish_job(
                            profile_id,
                            &worker_flag,
                            crate::protocol::BreachAuditPhase::Cancelled,
                            0,
                            0,
                            None,
                        );
                    }
                }
                Err(coyote_vault_integrations::IntegrationError::Cancelled) => {
                    worker_inner.breach_coordinator.finish_job(
                        profile_id,
                        &worker_flag,
                        crate::protocol::BreachAuditPhase::Cancelled,
                        0,
                        0,
                        None,
                    );
                }
                Err(err) => {
                    let message = map_integration_error(err).to_string();
                    let (_, _, done, total, _) = worker_inner
                        .breach_coordinator
                        .snapshot_progress(profile_id);
                    worker_inner.breach_coordinator.finish_job(
                        profile_id,
                        &worker_flag,
                        crate::protocol::BreachAuditPhase::Failed,
                        done,
                        total,
                        Some(message),
                    );
                }
            }
        })
        .map_err(VaultError::Io)?;
    inner.breach_coordinator.attach_worker(&cancel_flag, handle);
    get_breach_audit_status(inner, now)
}

/// Returns the current wall-clock UTC timestamp in whole seconds since `UNIX_EPOCH` as an `i64`.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(i64)` with the current Unix timestamp, or `Err(VaultError::Crypto)` if the system clock
/// precedes `UNIX_EPOCH` or overflows `i64`.
pub(super) fn current_unix_seconds() -> Result<i64, VaultError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultError::Crypto("system clock is before the Unix epoch"))?
        .as_secs();
    i64::try_from(seconds).map_err(|_| VaultError::Crypto("system timestamp exceeds range"))
}
