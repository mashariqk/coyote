// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Browser extension Native Messaging RPC handlers and `DaemonClipboardCoordinator`.
//!
//! Enforces `coyote-browser-hmac-v2`, `0`-decrypt candidate listing, and non-blocking lock-time scrubs.

use super::*;

/// Returns the daemon's effective UTC Unix timestamp in milliseconds, incorporating any test clock offset.
///
/// # Arguments
/// * `inner` - `ServerInner` owning `simulated_clock_offset_secs`.
///
/// # Returns
/// * `Ok(i64)` effective Unix timestamp in milliseconds, or `Err(VaultError::Crypto)` on clock error.
pub(super) fn server_unix_millis(inner: &ServerInner) -> Result<i64, VaultError> {
    let base_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultError::Crypto("system clock is before the Unix epoch"))?
        .as_millis();
    let base_i64 =
        i64::try_from(base_ms).map_err(|_| VaultError::Crypto("system timestamp exceeds range"))?;
    let total_offset_secs = inner
        .simulated_clock_offset_secs
        .load(Ordering::SeqCst)
        .checked_add(inner.simulated_wall_clock_jump_secs.load(Ordering::SeqCst))
        .ok_or(VaultError::Crypto("system timestamp exceeds range"))?;
    let offset_ms = total_offset_secs
        .checked_mul(1_000)
        .ok_or(VaultError::Crypto("system timestamp exceeds range"))?;
    base_i64
        .checked_add(offset_ms)
        .ok_or(VaultError::Crypto("system timestamp exceeds range"))
}

/// Resolves the daemon's currently active (unlocked or soft-locked) or selected (`profiles.json`
/// most-recent) vault profile UUID for profile-bound browser pairing enforcement.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for session timeout enforcement.
///
/// # Returns
/// * `Ok(Some(Uuid))` for the resident or selected profile, `Ok(None)` if no profiles exist, or
///   `Err(VaultError)` on lock or registry I/O error.
pub(super) fn active_or_selected_browser_profile_id(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<Option<Uuid>, VaultError> {
    let resident = {
        let mut session = lock_session(inner)?;
        session.enforce_timeouts(now);
        session.peek_resident_profile_and_keyfiles().0
    };
    if let Some(pid) = resident {
        return Ok(Some(pid));
    }
    Ok(resolve_requested_profile(&inner.state_dir, None)?.map(|p| p.profile_id))
}

/// Mints a 120-second one-time 4-word EFF browser pairing code bound to the currently unlocked
/// `(profile_id, unlock_epoch)` session.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `raw_label` - Human-readable browser label supplied by Desktop or CLI.
/// * `now` - Monotonic timestamp anchor.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserPairingTicketIssued)` when unlocked, or `Err(VaultError)`.
pub(super) fn begin_browser_pairing(
    inner: &Arc<ServerInner>,
    raw_label: &str,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused()
        || inner.has_any_active_distress()
        || inner.shutdown.load(Ordering::SeqCst)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let (profile_entry, unlock_epoch) = {
        let mut session = lock_session(inner)?;
        if inner.is_watcher_paused()
            || inner.has_any_active_distress()
            || inner.shutdown.load(Ordering::SeqCst)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let pair = session
            .unlocked_profile_with_epoch_background(now)
            .ok_or(VaultError::AuthenticationFailed)?;
        inner.browser_bridge.reset_distress_after_clean_unlock();
        pair
    };
    let now_unix = server_unix_seconds(inner)?;
    let (pairing_code, expires_at_unix, label) = inner.browser_bridge.begin_pairing(
        raw_label,
        profile_entry.profile_id,
        unlock_epoch,
        now,
        now_unix,
    )?;
    Ok(DaemonResponse::BrowserPairingTicketIssued {
        pairing_code,
        expires_at_unix,
        label,
    })
}

/// Lists all paired browser extensions bound strictly to the currently `Unlocked` vault profile.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for session timeout enforcement.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserPairings)` or `Err(VaultError::AuthenticationFailed)` when locked.
pub(super) fn list_browser_pairings(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let profile_id = {
        let mut session = lock_session(inner)?;
        session
            .unlocked_profile_with_epoch_background(now)
            .map(|(entry, _)| entry.profile_id)
            .ok_or(VaultError::AuthenticationFailed)?
    };
    let pairings = inner.browser_bridge.list_pairings(
        &inner.state_dir,
        inner.keychain.as_ref(),
        profile_id,
    )?;
    Ok(DaemonResponse::BrowserPairings { pairings })
}

/// Revokes a paired browser extension by UUID strictly while the owning vault profile is `Unlocked`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pairing_id` - Paired browser UUID to revoke.
/// * `now` - Monotonic timestamp for session timeout enforcement.
///
/// # Returns
/// * `Ok(DaemonResponse::Ack)` once removed, or `Err(VaultError)` when locked or owned by another profile.
pub(super) fn revoke_browser_pairing(
    inner: &Arc<ServerInner>,
    pairing_id: Uuid,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let profile_id = {
        let mut session = lock_session(inner)?;
        session
            .unlocked_profile_with_epoch_background(now)
            .map(|(entry, _)| entry.profile_id)
            .ok_or(VaultError::AuthenticationFailed)?
    };
    inner.browser_bridge.revoke_pairing(
        &inner.state_dir,
        inner.keychain.as_ref(),
        profile_id,
        pairing_id,
    )?;
    Ok(DaemonResponse::Ack)
}

/// Installs per-user Chrome/Chromium/Brave/Edge and Firefox Native Messaging host JSON manifests
/// pointing strictly to the daemon-resolved `coyote-nm-host` sibling binary while `Unlocked`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state verifying an active unlocked session.
/// * `chrome_extension_ids` - Allowlisted 32-character Chrome extension IDs.
/// * `firefox_extension_ids` - Allowlisted Mozilla Gecko add-on IDs.
/// * `now` - Monotonic timestamp for session timeout enforcement.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserNativeHostInstalled)` when unlocked, or `Err(VaultError)`.
pub(super) fn install_browser_native_host(
    inner: &Arc<ServerInner>,
    chrome_extension_ids: &[String],
    firefox_extension_ids: &[String],
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    {
        let mut session = lock_session(inner)?;
        if session
            .unlocked_profile_with_epoch_background(now)
            .is_none()
        {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    let (host_binary_path, written_manifests) =
        crate::browser_bridge::install_native_messaging_manifests(
            chrome_extension_ids,
            firefox_extension_ids,
            None,
            None,
        )?;
    Ok(DaemonResponse::BrowserNativeHostInstalled {
        host_binary_path,
        written_manifests,
    })
}

/// Lightweight zero-subprocess pre-auth probe reporting whether `profile_id` has an enrolled
/// hardware-free biometric split-secret slot ready for cold unlock (`0` OS keychain subprocesses
/// and `0` `<data_dir>` filesystem probes).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Registered vault profile UUID bound to the browser pairing.
///
/// # Returns
/// * `true` when `profile_id` does not require a Master Password, biometrics are available, and at
///   least one enrolled biometric slot requires neither YubiKey nor FIDO2; `false` otherwise.
pub(super) fn is_biometric_unlock_ready_for_profile(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
) -> bool {
    let Ok(registry) = VaultProfileRegistry::load(&inner.state_dir) else {
        return false;
    };
    let Some(profile) = registry.get(&profile_id) else {
        return false;
    };
    let now_unix = current_unix_seconds().ok();
    let master_password_required = lock_session(inner)
        .ok()
        .is_some_and(|session| session.is_profile_master_password_required(profile, now_unix));
    if master_password_required {
        return false;
    }
    let enrolled = enrolled_biometric_slot_ids(&inner.state_dir);
    if enrolled.is_empty() || !inner.biometric.is_available() {
        return false;
    }
    let resolved_vault_path = if profile
        .cache_vault_path
        .parent()
        .is_some_and(|parent| parent.exists())
    {
        resolve_with_existing_ancestor(&profile.cache_vault_path)
            .unwrap_or_else(|_| profile.cache_vault_path.clone())
    } else {
        profile.cache_vault_path.clone()
    };
    if !resolved_vault_path.is_file() {
        return false;
    }
    let Ok(slots) = Vault::inspect_preauth_slots(&resolved_vault_path) else {
        return false;
    };
    slots
        .iter()
        .any(|slot| enrolled.contains(&slot.slot_id) && !slot.requires_yubikey && !slot.is_fido2)
}

/// Projects the browser-extension bridge posture (`BrowserBridgeState`), disclosing pairing label,
/// biometric unlock availability, active profile name, and SimpleLogin readiness strictly when the
/// daemon's active or selected profile matches `verified_pairing.profile_id`, and reporting
/// `pairing_revoked: true` strictly when `pairing_id` was genuinely revoked or wiped by Distress.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin (`chrome-extension://...`, `moz-extension://...`, or `moz-addon://...`).
/// * `auth` - Optional signed [`crate::protocol::BrowserRequestAuth`] header.
/// * `now` - Monotonic timestamp for session and replay evaluation.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserBridgeState)` or `Err(VaultError)` if `extension_origin` is invalid.
pub(super) fn browser_bridge_status(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: Option<&crate::protocol::BrowserRequestAuth>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let _ = crate::browser_bridge::validate_extension_origin(extension_origin)?;
    let Some(signed) = auth else {
        return Ok(DaemonResponse::BrowserBridgeState {
            state: SessionState::ColdLocked,
            paired: false,
            pairing_revoked: false,
            pairing_label: None,
            biometric_unlock_available: false,
            active_profile_name: None,
            simplelogin_configured: false,
        });
    };
    if inner.browser_bridge.is_distress_wiped() {
        return Ok(DaemonResponse::BrowserBridgeState {
            state: SessionState::ColdLocked,
            paired: false,
            pairing_revoked: true,
            pairing_label: None,
            biometric_unlock_available: false,
            active_profile_name: None,
            simplelogin_configured: false,
        });
    }
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        let has_stored = inner.browser_bridge.has_stored_pairing(
            &inner.state_dir,
            inner.keychain.as_ref(),
            signed.pairing_id,
            extension_origin,
        );
        if inner.browser_bridge.is_distress_wiped() {
            return Ok(DaemonResponse::BrowserBridgeState {
                state: SessionState::ColdLocked,
                paired: false,
                pairing_revoked: true,
                pairing_label: None,
                biometric_unlock_available: false,
                active_profile_name: None,
                simplelogin_configured: false,
            });
        }
        return Ok(DaemonResponse::BrowserBridgeState {
            state: SessionState::ColdLocked,
            paired: has_stored.unwrap_or(true),
            pairing_revoked: false,
            pairing_label: None,
            biometric_unlock_available: false,
            active_profile_name: None,
            simplelogin_configured: false,
        });
    }

    let now_ms = server_unix_millis(inner)?;
    let status_fields = crate::browser_bridge::BrowserHmacFields {
        operation: "status",
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = match inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        signed,
        &status_fields,
        now_ms,
    ) {
        Ok(verified) => match VaultProfileRegistry::load(&inner.state_dir) {
            Ok(reg) if reg.get(&verified.profile_id).is_some() => verified,
            Ok(_) => {
                return Ok(DaemonResponse::BrowserBridgeState {
                    state: SessionState::ColdLocked,
                    paired: false,
                    pairing_revoked: true,
                    pairing_label: None,
                    biometric_unlock_available: false,
                    active_profile_name: None,
                    simplelogin_configured: false,
                });
            }
            Err(_) => {
                return Ok(DaemonResponse::BrowserBridgeState {
                    state: SessionState::ColdLocked,
                    paired: true,
                    pairing_revoked: false,
                    pairing_label: None,
                    biometric_unlock_available: false,
                    active_profile_name: None,
                    simplelogin_configured: false,
                });
            }
        },
        Err(_) => {
            if inner.browser_bridge.is_distress_wiped() {
                return Ok(DaemonResponse::BrowserBridgeState {
                    state: SessionState::ColdLocked,
                    paired: false,
                    pairing_revoked: true,
                    pairing_label: None,
                    biometric_unlock_available: false,
                    active_profile_name: None,
                    simplelogin_configured: false,
                });
            }
            let (paired, pairing_revoked) = match inner.browser_bridge.has_stored_pairing(
                &inner.state_dir,
                inner.keychain.as_ref(),
                signed.pairing_id,
                extension_origin,
            ) {
                Ok(true) => (true, false),
                Ok(false) => (false, true),
                Err(_) => (false, inner.browser_bridge.is_distress_wiped()),
            };
            return Ok(DaemonResponse::BrowserBridgeState {
                state: SessionState::ColdLocked,
                paired,
                pairing_revoked,
                pairing_label: None,
                biometric_unlock_available: false,
                active_profile_name: None,
                simplelogin_configured: false,
            });
        }
    };

    let (current_state, resident_pid, unlocked_profile_name, unlocked_sl) = {
        let mut session = lock_session(inner)?;
        session.enforce_timeouts(now);
        let st = session.state();
        let res_pid = session.peek_resident_profile_and_keyfiles().0;
        if st == SessionState::Unlocked && res_pid == Some(pairing.profile_id) {
            let profile_name = session
                .active_profile(now)
                .ok()
                .filter(|p| p.profile_id == pairing.profile_id)
                .map(|p| p.display_name.clone());
            let has_sl = session
                .with_vault_background(now, |vault| {
                    let settings = vault.integration_settings()?;
                    Ok(
                        settings.simplelogin_mode == crate::protocol::ProviderMode::Byok
                            && settings
                                .simplelogin_api_key
                                .as_deref()
                                .is_some_and(|k| !k.trim().is_empty()),
                    )
                })
                .unwrap_or(false);
            (st, res_pid, profile_name, has_sl)
        } else {
            (st, res_pid, None, false)
        }
    };

    let selected_pid = match resident_pid {
        Some(pid) => Some(pid),
        None => resolve_requested_profile(&inner.state_dir, None)?.map(|p| p.profile_id),
    };
    if selected_pid != Some(pairing.profile_id) {
        // Another vault profile is currently selected or unlocked; report locked posture without
        // leaking the other profile's display name, lock state, or SimpleLogin configuration.
        return Ok(DaemonResponse::BrowserBridgeState {
            state: SessionState::ColdLocked,
            paired: true,
            pairing_revoked: false,
            pairing_label: Some(pairing.label.clone()),
            biometric_unlock_available: false,
            active_profile_name: None,
            simplelogin_configured: false,
        });
    }

    let biometric_unlock_available = if current_state != SessionState::Unlocked {
        is_biometric_unlock_ready_for_profile(inner, pairing.profile_id)
    } else {
        false
    };

    Ok(DaemonResponse::BrowserBridgeState {
        state: current_state,
        paired: true,
        pairing_revoked: false,
        pairing_label: Some(pairing.label.clone()),
        biometric_unlock_available,
        active_profile_name: unlocked_profile_name,
        simplelogin_configured: unlocked_sl,
    })
}

/// Redeems an unlocked 4-word browser pairing ticket from `extension_origin` and returns the
/// bound `profile_id` alongside the one-time 256-bit HMAC secret.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `pairing_code` - Submitted 4-word EFF pairing code.
/// * `browser_label` - Optional fallback browser label.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserPairingCompleted)` or `Err(VaultError::AuthenticationFailed)`.
pub(super) fn complete_browser_pairing(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    pairing_code: &str,
    browser_label: Option<&str>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let current_epoch = {
        let mut session = lock_session(inner)?;
        session
            .unlocked_profile_with_epoch_background(now)
            .map(|(entry, epoch)| (entry.profile_id, epoch))
    };
    let now_unix = server_unix_seconds(inner)?;
    let (pairing, pairing_secret_base64) = inner.browser_bridge.complete_pairing(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        pairing_code,
        browser_label,
        current_epoch,
        now,
        now_unix,
    )?;
    inner.browser_bridge.clear_pending_ticket();
    Ok(DaemonResponse::BrowserPairingCompleted {
        profile_id: pairing.profile_id,
        pairing,
        pairing_secret_base64,
    })
}

/// Triggers an OS biometric unlock (Touch ID / Windows Hello / Linux Secret Service) strictly for
/// `pairing.profile_id` when it is the daemon's active/selected locked profile, short-circuiting
/// without touching `HarvestMonitor` or `active_keyfile_paths` if already `Unlocked`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] envelope (`operation = "unlock_biometric"`).
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserBridgeState)` reflecting the post-unlock session state, or `Err(VaultError)`.
pub(super) fn browser_unlock_with_biometric(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let now_ms = server_unix_millis(inner)?;
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "unlock_biometric",
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;

    let pre_unlocked_epoch = {
        let mut session = lock_session(inner)?;
        session.enforce_timeouts(now);
        let resident_pid = session.peek_resident_profile_and_keyfiles().0;
        if let Some(pid) = resident_pid {
            if pid != pairing.profile_id {
                return Err(VaultError::AuthenticationFailed);
            }
            session
                .unlocked_profile_with_epoch_background(now)
                .map(|(_, epoch)| epoch)
        } else {
            drop(session);
            let selected_pid =
                resolve_requested_profile(&inner.state_dir, None)?.map(|p| p.profile_id);
            if selected_pid != Some(pairing.profile_id) {
                return Err(VaultError::AuthenticationFailed);
            }
            None
        }
    };

    if pre_unlocked_epoch.is_none() {
        let _ = unlock_with_biometric(inner, Some(pairing.profile_id), None, None, &None, now)?;
    }

    let post_now = Instant::now().max(now);
    let (state, active_profile_name, simplelogin_configured) = {
        let mut session = lock_session(inner)?;
        session.enforce_timeouts(post_now);
        if bootstrap_interrupted_by_distress(inner, start_distress_epoch)
            || inner.shutdown.load(Ordering::SeqCst)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let Some((active_entry, post_epoch)) =
            session.unlocked_profile_with_epoch_background(post_now)
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        let expected_epoch = pre_unlocked_epoch.unwrap_or(post_epoch);
        if active_entry.profile_id != pairing.profile_id
            || !session.matches_unlocked_epoch(post_now, pairing.profile_id, expected_epoch)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let has_sl = session
            .with_vault_bound(
                post_now,
                pairing.profile_id,
                expected_epoch,
                false,
                |vault| {
                    let settings = vault.integration_settings()?;
                    Ok(
                        settings.simplelogin_mode == crate::protocol::ProviderMode::Byok
                            && settings
                                .simplelogin_api_key
                                .as_deref()
                                .is_some_and(|k| !k.trim().is_empty()),
                    )
                },
            )
            .unwrap_or(false);
        (
            SessionState::Unlocked,
            Some(active_entry.display_name),
            has_sl,
        )
    };
    Ok(DaemonResponse::BrowserBridgeState {
        state,
        paired: true,
        pairing_revoked: false,
        pairing_label: Some(pairing.label.clone()),
        biometric_unlock_available: false,
        active_profile_name,
        simplelogin_configured,
    })
}

/// Lists origin-matched active login autofill candidates for `tab_origin` in `0` SQLite decryptions
/// after verifying the paired browser extension's HMAC signature and bound `profile_id`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] envelope (`operation = "list_candidates"`).
/// * `tab_origin` - Active browser tab URL or origin (must be HTTPS or loopback HTTP).
/// * `search_query` - Optional filter query typed inside the extension popup/popover.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserAutofillCandidates)` or `Err(VaultError)` when locked, profile-mismatched, or HTTP non-loopback.
pub(super) fn browser_list_autofill_candidates(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    search_query: Option<&str>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    if search_query.is_some_and(|q| q.len() > crate::summary_index::MAX_SEARCH_QUERY_BYTES) {
        return Err(VaultError::Crypto(
            "autofill search query exceeds maximum allowed length",
        ));
    }
    let now_ms = server_unix_millis(inner)?;
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "list_candidates",
        tab_origin,
        search_query: search_query.unwrap_or(""),
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)?;
    let canonical_origin = parsed_origin.canonical_origin();
    let now_unix = now_ms / 1000;
    let mut session = lock_session(inner)?;
    let Some((active_entry, _)) = session.unlocked_profile_with_epoch_background(now) else {
        return Err(VaultError::AuthenticationFailed);
    };
    if active_entry.profile_id != pairing.profile_id {
        return Err(VaultError::AuthenticationFailed);
    }
    let candidates = session.with_summary_index(now, |_vault, index| {
        Ok(index.autofill_candidates(
            &parsed_origin,
            search_query,
            now_unix,
            crate::summary_index::MAX_AUTOFILL_CANDIDATES,
        ))
    })?;
    Ok(DaemonResponse::BrowserAutofillCandidates {
        origin: canonical_origin,
        candidates,
    })
}

/// Decrypts and returns a single login credential (`username`, `password`, and optional current
/// 6-digit TOTP code) strictly after verifying the paired browser extension's HMAC signature,
/// bound `profile_id`, pre-decrypt `10-in-10s` Velocity Guard bound, and pre-monitor origin match
/// on the decrypted `VaultRecord`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] envelope (`operation = "fill_credential"`).
/// * `tab_origin` - Active browser tab URL or origin (must be HTTPS or loopback HTTP).
/// * `item_id` - Requested login item UUID.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserAutofillPayload)` or `Err(RequestError)` on Velocity Guard lock,
///   profile/origin mismatch, trashed/non-login item, or authentication failure.
pub(super) fn browser_fill_autofill_credential(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    item_id: Uuid,
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(RequestError::from(VaultError::AuthenticationFailed));
    }
    let now_ms = server_unix_millis(inner)?;
    let target_str = item_id.to_string();
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "fill_credential",
        tab_origin,
        target_id: &target_str,
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)?;
    let now_unix = now_ms / 1000;

    let unlock_epoch = ensure_browser_item_step_up_authorized(
        inner,
        pairing.profile_id,
        item_id,
        "Verify identity to autofill a protected Coyote Vault login",
        now,
    )?;
    let post_now = Instant::now().max(now);
    let (title, username, password, totp_code) = lock_session(inner)?
        .with_vault_monitored_item_if(
            post_now,
            now_unix,
            item_id,
            pairing.profile_id,
            unlock_epoch,
            SecretAccessKind::AutofillFill,
            |record| {
                if record.item_type != ItemType::Login
                    || record.trashed_at_unix.is_some()
                    || coyote_vault_core::autofill::record_matches_autofill_origin(
                        record,
                        &parsed_origin,
                    )
                    .is_none()
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                Ok(())
            },
            |_vault, record| {
                let totp_code = match record.totp.as_deref() {
                    Some(raw_totp) if !raw_totp.trim().is_empty() => {
                        coyote_vault_core::totp::TotpConfig::parse(raw_totp)
                            .ok()
                            .and_then(|cfg| {
                                cfg.generate_at(u64::try_from(now_unix).unwrap_or(0)).ok()
                            })
                            .map(|snap| SensitiveString::new(snap.code.as_str()))
                    }
                    _ => None,
                };
                Ok((
                    record.title.clone(),
                    record.username.clone(),
                    SensitiveString::new(record.password.as_str()),
                    totp_code,
                ))
            },
        )?;

    Ok(DaemonResponse::BrowserAutofillPayload {
        item_id,
        title,
        username,
        password,
        totp_code,
    })
}

/// Maximum secret byte size (`64 KiB`) accepted by [`DaemonClipboardCoordinator`].
pub(super) const MAX_DAEMON_CLIPBOARD_SECRET_BYTES: usize = 64 * 1024;
/// Default auto-clear timeout (`30,000 ms`) for secrets copied to the concealed OS clipboard by `coyoted`.
pub(super) const DEFAULT_DAEMON_CLIPBOARD_CLEAR_MS: u64 = 30_000;
/// Subprocess execution deadline (`5s`) for native pasteboard helpers (`osascript`, `powershell.exe`, `wl-copy`, `xclip`, `xsel`).
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub(super) const DAEMON_CLIPBOARD_HELPER_TIMEOUT: Duration = Duration::from_secs(5);

/// One-shot macOS JXA (`osascript -l JavaScript`) script writing an atomic `NSPasteboardItem`
/// tagged with `org.nspasteboard.ConcealedType`, `org.nspasteboard.LocalOnlyType`,
/// `org.nspasteboard.TransientType`, and `org.nspasteboard.AutoGeneratedType` from UTF-8 `stdin`.
#[cfg(target_os = "macos")]
pub(super) const DAEMON_MACOS_CONCEALED_PASTEBOARD_SCRIPT: &str = r#"
ObjC.import('Foundation');
ObjC.import('AppKit');
const env = $.NSProcessInfo.processInfo.environment;
const pbName = env.objectForKey('COYOTE_PASTEBOARD_NAME');
const modeObj = env.objectForKey('COYOTE_PASTEBOARD_MODE');
const concealed = modeObj.isNil() || ObjC.unwrap(modeObj) !== 'public';
const pb = pbName.isNil() || ObjC.unwrap(pbName).length === 0
    ? $.NSPasteboard.generalPasteboard
    : $.NSPasteboard.pasteboardWithName(ObjC.unwrap(pbName));
const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFileAndReturnError($());
if (typeof pb.clearContents === 'function') {
    pb.clearContents();
}
if (!data.isNil() && Number(data.length) > 0) {
    const mutData = $.NSMutableData.dataWithData(data);
    const text = $.NSString.alloc.initWithDataEncoding(mutData, $.NSUTF8StringEncoding);
    if (text.isNil()) {
        mutData.resetBytesInRange($.NSMakeRange(0, Number(mutData.length)));
        throw new Error('pasteboard UTF-8 decode failed');
    }
    const item = $.NSPasteboardItem.alloc.init;
    const empty = $.NSData.dataWithBytesLength($(), 0);
    let markersOk = true;
    if (concealed) {
        markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.ConcealedType'));
        markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.LocalOnlyType'));
    }
    markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.TransientType'));
    markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.AutoGeneratedType'));
    markersOk = markersOk && Boolean(item.setStringForType(text, 'public.utf8-plain-text'));
    mutData.resetBytesInRange($.NSMakeRange(0, Number(mutData.length)));
    if (!markersOk || !pb.writeObjects($.NSArray.arrayWithObject(item))) {
        if (typeof pb.clearContents === 'function') {
            pb.clearContents();
        }
        throw new Error('pasteboard atomic item write failed');
    }
}
"#;

/// Writes or clears UTF-8 text on macOS `NSPasteboard` with `ConcealedType` and `LocalOnlyType`
/// markers via zeroizing `stdin` (`0` secret bytes on `argv` or environment).
///
/// # Arguments
/// * `secret` - Optional [`SensitiveString`] to copy; `None` or empty clears the pasteboard.
/// * `concealed` - `true` for concealed secrets; `false` for public text.
///
/// # Returns
/// * `Ok(())` once committed or cleared, or `Err(VaultError)` if `osascript` fails or times out.
#[cfg(target_os = "macos")]
pub(super) fn daemon_native_clipboard_write(
    secret: Option<SensitiveString>,
    concealed: bool,
) -> Result<(), VaultError> {
    let input = secret.unwrap_or_default();
    let mut command = std::process::Command::new("/usr/bin/osascript");
    command
        .args([
            "-l",
            "JavaScript",
            "-e",
            DAEMON_MACOS_CONCEALED_PASTEBOARD_SCRIPT,
        ])
        .env(
            "COYOTE_PASTEBOARD_MODE",
            if concealed { "concealed" } else { "public" },
        );
    let status = crate::subprocess::run_command_stdin_null_io_with_timeout(
        &mut command,
        Some(input.as_str().as_bytes()),
        DAEMON_CLIPBOARD_HELPER_TIMEOUT,
    )
    .map_err(VaultError::Io)?;
    if status.success() {
        Ok(())
    } else {
        Err(VaultError::Crypto("native macOS pasteboard write failed"))
    }
}

/// Writes or clears UTF-8 text on the Windows system clipboard via windowless STA PowerShell
/// attaching `ExcludeClipboardContentFromMonitorProcessing`, `Clipboard Viewer Ignore`,
/// `CanIncludeInClipboardHistory = 0`, and `CanUploadToCloudClipboard = 0`.
///
/// # Arguments
/// * `secret` - Optional [`SensitiveString`] piped over UTF-8 `stdin`; `None` or empty clears the clipboard.
/// * `concealed` - `true` to attach monitor-exclusion markers for secrets.
///
/// # Returns
/// * `Ok(())` when PowerShell commits or clears the clipboard, or `Err(VaultError)`.
#[cfg(target_os = "windows")]
pub(super) fn daemon_native_clipboard_write(
    secret: Option<SensitiveString>,
    concealed: bool,
) -> Result<(), VaultError> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let powershell = sys_root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if !powershell.is_file() {
        return Err(VaultError::Crypto(
            "Windows System32 powershell.exe not found",
        ));
    }
    let input = secret.unwrap_or_default();
    let script = if input.as_str().is_empty() {
        "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::Clear();"
    } else if concealed {
        r#"
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false);
$text = [Console]::In.ReadToEnd();
try {
    Add-Type -AssemblyName System.Windows.Forms;
    $do = New-Object System.Windows.Forms.DataObject;
    $do.SetText($text);
    $zeroDword = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $zeroDwordCloud = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $ignoreMonitor = New-Object System.IO.MemoryStream (,[byte[]]@(0));
    $ignoreViewer = New-Object System.IO.MemoryStream (,[byte[]]@(0));
    $do.SetData('ExcludeClipboardContentFromMonitorProcessing', $false, $ignoreMonitor);
    $do.SetData('Clipboard Viewer Ignore', $false, $ignoreViewer);
    $do.SetData('CanIncludeInClipboardHistory', $false, $zeroDword);
    $do.SetData('CanUploadToCloudClipboard', $false, $zeroDwordCloud);
    [System.Windows.Forms.Clipboard]::SetDataObject($do, $true);
} catch {
    exit 1;
}
"#
    } else {
        r#"
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false);
$text = [Console]::In.ReadToEnd();
try {
    Add-Type -AssemblyName System.Windows.Forms;
    $do = New-Object System.Windows.Forms.DataObject;
    $do.SetText($text);
    $zeroDword = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $zeroDwordCloud = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $do.SetData('CanIncludeInClipboardHistory', $false, $zeroDword);
    $do.SetData('CanUploadToCloudClipboard', $false, $zeroDwordCloud);
    [System.Windows.Forms.Clipboard]::SetDataObject($do, $true);
} catch {
    exit 1;
}
"#
    };
    let mut command = std::process::Command::new(powershell);
    command.creation_flags(CREATE_NO_WINDOW).args([
        "-NoProfile",
        "-NonInteractive",
        "-STA",
        "-Command",
        script,
    ]);
    let status = crate::subprocess::run_command_stdin_null_io_with_timeout(
        &mut command,
        Some(input.as_str().as_bytes()),
        DAEMON_CLIPBOARD_HELPER_TIMEOUT,
    )
    .map_err(VaultError::Io)?;
    if status.success() {
        Ok(())
    } else {
        Err(VaultError::Crypto("native Windows clipboard write failed"))
    }
}

/// Verifies a trusted Linux clipboard executable under `/usr/bin`, `/bin`, `/usr/local/bin`, or
/// NixOS `/run/current-system/sw/bin -> /nix/store/...` with `mode & 0o022 == 0`.
///
/// # Arguments
/// * `candidate` - Candidate executable path.
///
/// # Returns
/// * `true` when `candidate` is a verified root/system non-group/world-writable binary; `false` otherwise.
#[cfg(target_os = "linux")]
pub(super) fn validate_trusted_linux_clipboard_helper(candidate: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if fs::symlink_metadata(candidate).is_ok_and(|meta| {
        meta.is_file() && !meta.file_type().is_symlink() && meta.permissions().mode() & 0o022 == 0
    }) {
        return true;
    }
    candidate.starts_with("/run/current-system/sw/bin")
        && fs::symlink_metadata(candidate).is_ok_and(|meta| meta.file_type().is_symlink())
        && fs::canonicalize(candidate).is_ok_and(|resolved| {
            resolved.starts_with("/nix/store/")
                && fs::symlink_metadata(&resolved).is_ok_and(|meta| {
                    meta.is_file()
                        && !meta.file_type().is_symlink()
                        && meta.permissions().mode() & 0o022 == 0
                })
        })
}

/// Writes or clears UTF-8 clipboard bytes on Linux by piping `stdin` to the first trusted Wayland
/// (`wl-copy`) or X11 (`xclip`, `xsel`) helper binary.
///
/// # Arguments
/// * `secret` - Optional [`SensitiveString`] piped over `stdin`; `None` or empty clears the selection.
/// * `_concealed` - Unused on Wayland/X11 clipboard protocols.
///
/// # Returns
/// * `Ok(())` once a trusted clipboard helper succeeds, or `Err(VaultError)`.
#[cfg(target_os = "linux")]
pub(super) fn daemon_native_clipboard_write(
    secret: Option<SensitiveString>,
    _concealed: bool,
) -> Result<(), VaultError> {
    const TRUSTED_DIRS: &[&str] = &[
        "/usr/bin",
        "/bin",
        "/usr/local/bin",
        "/run/current-system/sw/bin",
    ];
    let input = secret.unwrap_or_default();
    let clearing = input.as_str().is_empty();
    let mut candidates: Vec<(&str, &[&str])> = Vec::with_capacity(3);
    if std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty()) {
        let args: &[&str] = if clearing { &["--clear"] } else { &[] };
        candidates.push(("wl-copy", args));
    }
    candidates.push(("xclip", &["-selection", "clipboard"]));
    candidates.push(("xsel", &["--clipboard", "--input"]));

    for (program, arguments) in candidates {
        let Some(binary_path) = TRUSTED_DIRS
            .iter()
            .map(|dir| Path::new(*dir).join(program))
            .find(|candidate| validate_trusted_linux_clipboard_helper(candidate))
        else {
            continue;
        };
        let mut command = std::process::Command::new(binary_path);
        command.args(arguments);
        let stdin_payload = if program == "wl-copy" && clearing {
            None
        } else {
            Some(input.as_str().as_bytes())
        };
        if let Ok(status) = crate::subprocess::run_command_stdin_null_io_with_timeout(
            &mut command,
            stdin_payload,
            DAEMON_CLIPBOARD_HELPER_TIMEOUT,
        ) && status.success()
        {
            return Ok(());
        }
    }
    Err(VaultError::Crypto(
        "no native Linux clipboard provider is available",
    ))
}

/// Fallback clipboard stub on unsupported operating systems.
///
/// # Arguments
/// * `_secret` - Ignored clipboard payload.
/// * `_concealed` - Ignored concealment flag.
///
/// # Returns
/// * `Err(VaultError::Crypto)` indicating native clipboard access is unsupported.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub(super) fn daemon_native_clipboard_write(
    _secret: Option<SensitiveString>,
    _concealed: bool,
) -> Result<(), VaultError> {
    Err(VaultError::Crypto(
        "native clipboard is unsupported on this platform",
    ))
}

/// Daemon-managed `0%`-idle-CPU concealed clipboard coordinator enforcing 30-second auto-clear
/// generations and immediate lock/Distress/profile-switch/shutdown pasteboard scrubbing.
pub(super) struct DaemonClipboardCoordinator {
    pub(super) io_lock: Mutex<()>,
    pub(super) lock_epoch: AtomicU64,
    pub(super) generation: AtomicU64,
    pub(super) active: AtomicBool,
    pub(super) scrub_requested: AtomicBool,
    pub(super) stopped: AtomicBool,
    pub(super) clear_delay_ms: AtomicU64,
    pub(super) clear_at: Mutex<Option<Instant>>,
    pub(super) signal: (Mutex<bool>, Condvar),
    pub(super) worker_started: AtomicBool,
    pub(super) test_sink: Mutex<Option<Arc<Mutex<Option<SensitiveString>>>>>,
}

impl DaemonClipboardCoordinator {
    /// Constructs a new idle [`DaemonClipboardCoordinator`].
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Arc<DaemonClipboardCoordinator>` with a `30s` default clear countdown.
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            io_lock: Mutex::new(()),
            lock_epoch: AtomicU64::new(1),
            generation: AtomicU64::new(0),
            active: AtomicBool::new(false),
            scrub_requested: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            clear_delay_ms: AtomicU64::new(DEFAULT_DAEMON_CLIPBOARD_CLEAR_MS),
            clear_at: Mutex::new(None),
            signal: (Mutex::new(false), Condvar::new()),
            worker_started: AtomicBool::new(false),
            test_sink: Mutex::new(None),
        })
    }

    /// Snapshots the current `lock_epoch` while the vault session is confirmed `Unlocked`.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    ///
    /// # Returns
    /// * Monotonic `u64` lock epoch counter.
    pub(super) fn current_lock_epoch(&self) -> u64 {
        self.lock_epoch.load(Ordering::SeqCst)
    }

    /// Wakes `coyoted-clipboard` while synchronizing through `signal.0` so condition-variable
    /// notifications cannot race sleep transitions.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    ///
    /// # Returns
    /// * `()` after broadcasting on `self.signal.1`.
    pub(super) fn notify_worker(&self) {
        let _guard = self
            .signal
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.signal.1.notify_all();
    }

    /// Installs an isolated in-memory clipboard sink for deterministic integration testing.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    ///
    /// # Returns
    /// * Shared `Arc<Mutex<Option<SensitiveString>>>` capturing active clipboard values.
    pub(super) fn install_test_sink(&self) -> Arc<Mutex<Option<SensitiveString>>> {
        let sink = Arc::new(Mutex::new(None));
        *self
            .test_sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&sink));
        sink
    }

    /// Overrides the auto-clear delay in milliseconds for fast integration tests.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    /// * `delay_ms` - Clear countdown in milliseconds (`>= 10`).
    ///
    /// # Returns
    /// * `()` after updating `clear_delay_ms`, refreshing any active `clear_at` deadline, and waking `Condvar`.
    pub(super) fn set_clear_delay_ms_for_testing(&self, delay_ms: u64) {
        let clamped = delay_ms.max(10);
        self.clear_delay_ms.store(clamped, Ordering::SeqCst);
        let mut deadline = self
            .clear_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.active.load(Ordering::SeqCst) {
            *deadline = Some(Instant::now() + Duration::from_millis(clamped));
        }
        drop(deadline);
        self.notify_worker();
    }

    /// Dispatches a concealed write or clear either to the installed test sink or to the platform
    /// native pasteboard helper.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator (caller must hold `io_lock`).
    /// * `secret` - `Some(SensitiveString)` to write concealed, or `None` to clear.
    ///
    /// # Returns
    /// * `Ok(())` on write/clear success, or `Err(VaultError)`.
    pub(super) fn dispatch_write_locked(
        &self,
        secret: Option<SensitiveString>,
    ) -> Result<(), VaultError> {
        let maybe_sink = self
            .test_sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(sink) = maybe_sink {
            *sink.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) =
                secret.filter(|s| !s.as_str().is_empty());
            return Ok(());
        }
        daemon_native_clipboard_write(secret, true)
    }

    /// Copies `secret` onto the concealed OS clipboard strictly if `lock_epoch` has not advanced
    /// since `expected_lock_epoch`, publishing `active = true` and `scrub_requested = false`
    /// under `SeqCst` strictly before re-checking `lock_epoch` so a racing lock, profile switch,
    /// or Distress event cannot miss `active` or lose `scrub_requested`.
    ///
    /// # Arguments
    /// * `self` - Shared `Arc<DaemonClipboardCoordinator>`.
    /// * `expected_lock_epoch` - `lock_epoch` snapshotted under the unlocked `Session` guard.
    /// * `secret` - Zeroizing [`SensitiveString`] to copy (`1..=64 KiB`).
    ///
    /// # Returns
    /// * `Ok(())` once copied and armed, or `Err(VaultError)` if locked mid-copy, oversized, or rejected.
    pub(super) fn copy_concealed_bound(
        self: &Arc<Self>,
        expected_lock_epoch: u64,
        secret: SensitiveString,
    ) -> Result<(), VaultError> {
        if secret.as_str().is_empty() || secret.as_str().len() > MAX_DAEMON_CLIPBOARD_SECRET_BYTES {
            return Err(VaultError::Crypto(
                "clipboard secret must be non-empty and within 64 KiB",
            ));
        }
        let _io_guard = self
            .io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.stopped.load(Ordering::SeqCst)
            || self.lock_epoch.load(Ordering::SeqCst) != expected_lock_epoch
        {
            return Err(VaultError::AuthenticationFailed);
        }
        self.dispatch_write_locked(Some(secret))?;
        let deadline =
            Instant::now() + Duration::from_millis(self.clear_delay_ms.load(Ordering::SeqCst));
        *self
            .clear_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(deadline);
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.active.store(true, Ordering::SeqCst);
        self.scrub_requested.store(false, Ordering::SeqCst);
        if self.stopped.load(Ordering::SeqCst)
            || self.lock_epoch.load(Ordering::SeqCst) != expected_lock_epoch
        {
            if self.dispatch_write_locked(None).is_ok() {
                self.active.store(false, Ordering::SeqCst);
                self.scrub_requested.store(false, Ordering::SeqCst);
                *self
                    .clear_at
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            } else {
                *self
                    .clear_at
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                if !self.stopped.load(Ordering::SeqCst) {
                    self.scrub_requested.store(true, Ordering::SeqCst);
                    self.ensure_worker_started();
                    self.notify_worker();
                }
            }
            return Err(VaultError::AuthenticationFailed);
        }
        self.ensure_worker_started();
        self.notify_worker();
        Ok(())
    }

    /// Atomically advances `lock_epoch` and schedules an asynchronous clipboard scrub on
    /// `coyoted-clipboard` (clearing an uncontended in-memory `test_sink` immediately via
    /// `try_lock`) with zero blocking `io_lock` waits and zero OS subprocess spawns.
    ///
    /// Safe to invoke while holding `Session`'s mutex (`on_lock_hook`, profile switches) and on
    /// time-critical Emergency Distress destruction paths.
    ///
    /// # Arguments
    /// * `self` - Shared `Arc<DaemonClipboardCoordinator>`.
    ///
    /// # Returns
    /// * `()` after advancing `lock_epoch` and arming/waking the background scrub worker if active.
    pub(crate) fn request_scrub_nonblocking(self: &Arc<Self>) {
        self.lock_epoch.fetch_add(1, Ordering::SeqCst);
        let is_active = self.active.load(Ordering::SeqCst);
        let has_test_sink = self
            .test_sink
            .try_lock()
            .ok()
            .is_some_and(|guard| guard.is_some());
        if !is_active && !has_test_sink {
            return;
        }
        if has_test_sink {
            let cleared = if let Ok(_io_guard) = self.io_lock.try_lock()
                && let Ok(sink_guard) = self.test_sink.try_lock()
                && let Some(ref sink) = *sink_guard
                && let Ok(mut slot) = sink.try_lock()
            {
                if self.active.load(Ordering::SeqCst) || slot.is_some() {
                    *slot = None;
                    self.active.store(false, Ordering::SeqCst);
                    self.scrub_requested.store(false, Ordering::SeqCst);
                    if let Ok(mut deadline) = self.clear_at.try_lock() {
                        *deadline = None;
                    }
                    self.generation.fetch_add(1, Ordering::SeqCst);
                }
                true
            } else {
                false
            };
            if cleared {
                self.notify_worker();
                return;
            }
        }
        self.scrub_requested.store(true, Ordering::SeqCst);
        self.ensure_worker_started();
        self.notify_worker();
    }

    /// Immediately advances `lock_epoch` (aborting any racing copy) and synchronously clears any
    /// active or pending-scrub Coyote secret from the OS clipboard outside `Session`'s mutex
    /// without clobbering unrelated user clipboard contents when idle.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    ///
    /// # Returns
    /// * `()` after best-effort synchronous clipboard scrub.
    pub(super) fn scrub_active(&self) {
        self.lock_epoch.fetch_add(1, Ordering::SeqCst);
        let _io_guard = self
            .io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !self.active.load(Ordering::SeqCst) && !self.scrub_requested.load(Ordering::SeqCst) {
            return;
        }
        if self.dispatch_write_locked(None).is_ok() {
            self.active.store(false, Ordering::SeqCst);
            self.scrub_requested.store(false, Ordering::SeqCst);
            *self
                .clear_at
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            self.generation.fetch_add(1, Ordering::SeqCst);
            self.notify_worker();
        }
    }

    /// Scrubs any active clipboard secret and terminates the background `coyoted-clipboard` worker.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    ///
    /// # Returns
    /// * `()`.
    pub(super) fn shutdown(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        {
            let mut stopped = self
                .signal
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *stopped = true;
        }
        self.scrub_active();
        self.notify_worker();
    }

    /// Lazily spawns the single `coyoted-clipboard` auto-clear and non-blocking scrub thread.
    ///
    /// # Arguments
    /// * `self` - Shared `Arc<DaemonClipboardCoordinator>`.
    ///
    /// # Returns
    /// * `()`.
    pub(super) fn ensure_worker_started(self: &Arc<Self>) {
        if self.stopped.load(Ordering::SeqCst) || self.worker_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let coord = Arc::clone(self);
        if thread::Builder::new()
            .name("coyoted-clipboard".into())
            .spawn(move || coord.worker_loop())
            .is_err()
        {
            self.worker_started.store(false, Ordering::SeqCst);
        }
    }

    /// Runs the `0%`-idle-CPU condition-variable loop servicing immediate non-blocking scrub
    /// requests and clearing active Coyote clipboard secrets when their 30-second `clear_at`
    /// deadline expires.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    ///
    /// # Returns
    /// * `()` when `shutdown()` is signaled.
    pub(super) fn worker_loop(&self) {
        let mut consecutive_failures = 0u32;
        let mut failure_generation: Option<u64> = None;
        loop {
            let guard = self
                .signal
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *guard || self.stopped.load(Ordering::SeqCst) {
                self.worker_started.store(false, Ordering::SeqCst);
                return;
            }
            if self.scrub_requested.load(Ordering::SeqCst) {
                drop(guard);
                let scrub_failed_gen = {
                    let _io_guard = self
                        .io_lock
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if self.scrub_requested.swap(false, Ordering::SeqCst) {
                        match self.dispatch_write_locked(None) {
                            Ok(()) => {
                                self.active.store(false, Ordering::SeqCst);
                                *self
                                    .clear_at
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                                self.generation.fetch_add(1, Ordering::SeqCst);
                                None
                            }
                            Err(_) => {
                                self.scrub_requested.store(true, Ordering::SeqCst);
                                Some(self.generation.load(Ordering::SeqCst))
                            }
                        }
                    } else {
                        None
                    }
                };
                let Some(failed_gen) = scrub_failed_gen else {
                    consecutive_failures = 0;
                    failure_generation = None;
                    continue;
                };
                if failure_generation != Some(failed_gen) {
                    consecutive_failures = 0;
                }
                consecutive_failures = consecutive_failures.saturating_add(1);
                failure_generation = Some(failed_gen);
                let backoff = if consecutive_failures < 10 {
                    Duration::from_secs(2)
                } else {
                    Duration::from_secs(10)
                };
                let retry_guard = self
                    .signal
                    .0
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if *retry_guard || self.stopped.load(Ordering::SeqCst) {
                    self.worker_started.store(false, Ordering::SeqCst);
                    return;
                }
                if !self.scrub_requested.load(Ordering::SeqCst)
                    || self.generation.load(Ordering::SeqCst) != failed_gen
                {
                    drop(retry_guard);
                    continue;
                }
                let (after_guard, _) = self
                    .signal
                    .1
                    .wait_timeout(retry_guard, backoff)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if *after_guard || self.stopped.load(Ordering::SeqCst) {
                    self.worker_started.store(false, Ordering::SeqCst);
                    return;
                }
                continue;
            }
            if !self.active.load(Ordering::SeqCst) {
                consecutive_failures = 0;
                failure_generation = None;
                let next_guard = self
                    .signal
                    .1
                    .wait(guard)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if *next_guard || self.stopped.load(Ordering::SeqCst) {
                    self.worker_started.store(false, Ordering::SeqCst);
                    return;
                }
                continue;
            }
            let generation = self.generation.load(Ordering::SeqCst);
            if failure_generation != Some(generation) {
                consecutive_failures = 0;
                failure_generation = None;
            }
            let now = Instant::now();
            let remaining = if consecutive_failures > 0 {
                if consecutive_failures < 10 {
                    Duration::from_secs(2)
                } else {
                    Duration::from_secs(10)
                }
            } else {
                let deadline = *self
                    .clear_at
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match deadline {
                    Some(at) => at.saturating_duration_since(now),
                    None => Duration::from_millis(self.clear_delay_ms.load(Ordering::SeqCst)),
                }
            };
            if !remaining.is_zero() {
                let (next_guard, _) = self
                    .signal
                    .1
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let is_stopped = *next_guard || self.stopped.load(Ordering::SeqCst);
                drop(next_guard);
                if is_stopped {
                    self.worker_started.store(false, Ordering::SeqCst);
                    return;
                }
                if self.scrub_requested.load(Ordering::SeqCst) {
                    continue;
                }
                if self.generation.load(Ordering::SeqCst) != generation {
                    consecutive_failures = 0;
                    failure_generation = None;
                    continue;
                }
                let expired = self
                    .clear_at
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_some_and(|at| Instant::now() >= at);
                if !expired && consecutive_failures == 0 {
                    continue;
                }
            } else {
                drop(guard);
            }
            let _io_guard = self
                .io_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let should_clear_active = (failure_generation == Some(generation)
                && consecutive_failures > 0)
                || self
                    .clear_at
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_some_and(|at| Instant::now() >= at);
            if self.generation.load(Ordering::SeqCst) == generation
                && self.active.load(Ordering::SeqCst)
                && should_clear_active
            {
                match self.dispatch_write_locked(None) {
                    Ok(()) => {
                        self.active.store(false, Ordering::SeqCst);
                        self.scrub_requested.store(false, Ordering::SeqCst);
                        *self
                            .clear_at
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                        self.generation.fetch_add(1, Ordering::SeqCst);
                        consecutive_failures = 0;
                        failure_generation = None;
                    }
                    Err(_) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        failure_generation = Some(generation);
                    }
                }
            }
        }
    }
}

/// Verifies an HMAC-signed browser extension `copy_password` / `copy_totp` request, enforces
/// profile isolation, `record_matches_autofill_origin`, and `HarvestMonitor` (`10-in-10s` + 2s
/// secret-access amber cue), and writes the secret directly into `coyoted`'s 30-second concealed
/// OS clipboard without ever returning the secret over IPC or `stdio`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] header (`operation = "copy_password" | "copy_totp"`).
/// * `tab_origin` - Active browser tab URL or origin (must be HTTPS or loopback HTTP).
/// * `item_id` - Target login item UUID.
/// * `copy_field` - [`crate::protocol::BrowserCopyField`] selecting `Password` or `Totp`.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::SecretCopied)` once copied to the concealed OS clipboard, or `Err(RequestError)`.
pub(super) fn browser_copy_autofill_secret(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    item_id: Uuid,
    copy_field: crate::protocol::BrowserCopyField,
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(RequestError::from(VaultError::AuthenticationFailed));
    }
    let now_ms = server_unix_millis(inner)?;
    let target_str = item_id.to_string();
    let (operation, access_kind) = match copy_field {
        crate::protocol::BrowserCopyField::Password => {
            ("copy_password", SecretAccessKind::SecretCopy)
        }
        crate::protocol::BrowserCopyField::Totp => ("copy_totp", SecretAccessKind::TotpCode),
    };
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation,
        tab_origin,
        target_id: &target_str,
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)?;
    let now_unix = now_ms / 1000;

    let unlock_epoch = ensure_browser_item_step_up_authorized(
        inner,
        pairing.profile_id,
        item_id,
        "Verify identity to copy a secret from a protected Coyote Vault login",
        now,
    )?;
    let post_now = Instant::now().max(now);
    let (clip_epoch, secret_to_copy) = lock_session(inner)?.with_vault_monitored_item_if(
        post_now,
        now_unix,
        item_id,
        pairing.profile_id,
        unlock_epoch,
        access_kind,
        |record| {
            if record.item_type != ItemType::Login
                || record.trashed_at_unix.is_some()
                || coyote_vault_core::autofill::record_matches_autofill_origin(
                    record,
                    &parsed_origin,
                )
                .is_none()
            {
                return Err(VaultError::AuthenticationFailed);
            }
            match copy_field {
                crate::protocol::BrowserCopyField::Password => {
                    if record.password.is_empty() {
                        return Err(VaultError::Crypto("requested secret is empty"));
                    }
                }
                crate::protocol::BrowserCopyField::Totp => {
                    let raw_totp = record
                        .totp
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .ok_or(VaultError::Crypto(
                            "item has no TOTP authenticator configured",
                        ))?;
                    let _ = coyote_vault_core::totp::TotpConfig::parse(raw_totp)?;
                }
            }
            Ok(())
        },
        |_vault, record| {
            let value = match copy_field {
                crate::protocol::BrowserCopyField::Password => {
                    SensitiveString::new(record.password.as_str())
                }
                crate::protocol::BrowserCopyField::Totp => {
                    let raw_totp = record
                        .totp
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .ok_or(VaultError::Crypto(
                            "item has no TOTP authenticator configured",
                        ))?;
                    let cfg = coyote_vault_core::totp::TotpConfig::parse(raw_totp)?;
                    let snap = cfg.generate_at(u64::try_from(now_unix).unwrap_or(0))?;
                    SensitiveString::new(snap.code.as_str())
                }
            };
            Ok((inner.clipboard.current_lock_epoch(), value))
        },
    )?;

    inner
        .clipboard
        .copy_concealed_bound(clip_epoch, secret_to_copy)?;
    Ok(DaemonResponse::SecretCopied)
}

/// Locks the paired vault profile on behalf of an HMAC-authenticated browser extension (`SoftLocked`
/// when soft-lock policy is active and eligible, otherwise `ColdLocked`) and scrubs any active
/// Coyote secret from the OS clipboard without affecting any other resident profile.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] header (`operation = "lock"`).
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::Locked { state })` or `Err(VaultError)`.
pub(super) fn browser_lock_vault(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let now_ms = server_unix_millis(inner)?;
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "lock",
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    if VaultProfileRegistry::load(&inner.state_dir)?
        .get(&pairing.profile_id)
        .is_none()
    {
        return Err(VaultError::AuthenticationFailed);
    }

    let (did_lock_paired, state, pending_forced) = {
        let mut session = lock_session(inner)?;
        session.enforce_timeouts(now);
        let resident_pid = session.peek_resident_profile_and_keyfiles().0;
        if resident_pid == Some(pairing.profile_id) {
            inner.breach_coordinator.request_cancel();
            let st = session.lock(false, now);
            let pending = session.take_pending_forced_password_profiles();
            (true, st, pending)
        } else if resident_pid.is_none() {
            let pending = session.take_pending_forced_password_profiles();
            (false, SessionState::ColdLocked, pending)
        } else {
            return Err(VaultError::AuthenticationFailed);
        }
    };
    if !pending_forced.is_empty() {
        persist_forced_password_profiles(inner, &pending_forced);
    }
    inner.clipboard.scrub_active();
    if did_lock_paired {
        inner.bump_vault_generation();
        if state == SessionState::ColdLocked {
            inner.wait_for_inflight_sync_bounded(&[pairing.profile_id], Duration::from_millis(500));
        }
    }
    Ok(DaemonResponse::Locked { state })
}

/// Verifies an HMAC-signed `revoke_self` request from a paired browser extension and removes
/// `auth.pairing_id` from `<state_dir>/browser-pairings/registry.bin` (succeeding whether the
/// vault is currently unlocked or locked).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] header (`operation = "revoke_self"`).
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserPairingRevoked)` or `Err(VaultError)`.
pub(super) fn browser_revoke_self(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let now_ms = server_unix_millis(inner)?;
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "revoke_self",
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    inner.browser_bridge.revoke_pairing(
        &inner.state_dir,
        inner.keychain.as_ref(),
        pairing.profile_id,
        pairing.pairing_id,
    )?;
    Ok(DaemonResponse::BrowserPairingRevoked)
}

/// Generates an unbiased CSPRNG random password or EFF passphrase in Rust for an HMAC-authenticated
/// paired browser extension bound to the daemon's active/selected profile.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] envelope (`operation = "generate_secret"`).
/// * `kind` - Requested [`crate::protocol::BrowserSecretGeneratorKind`] parameters.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::SecretValue)` or `Err(VaultError)`.
pub(super) fn browser_generate_secret(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    kind: crate::protocol::BrowserSecretGeneratorKind,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let now_ms = server_unix_millis(inner)?;
    let spec_str = crate::browser_bridge::canonical_generator_spec(kind);
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "generate_secret",
        generator_spec: &spec_str,
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    if active_or_selected_browser_profile_id(inner, now)? != Some(pairing.profile_id) {
        return Err(VaultError::AuthenticationFailed);
    }
    let generated = match kind {
        crate::protocol::BrowserSecretGeneratorKind::Password {
            length,
            uppercase,
            lowercase,
            digits,
            symbols,
        } => coyote_vault_core::autofill::generate_random_password(
            &coyote_vault_core::autofill::PasswordGeneratorSpec {
                length: usize::from(length),
                lowercase,
                uppercase,
                digits,
                symbols,
            },
        )?,
        crate::protocol::BrowserSecretGeneratorKind::Passphrase {
            word_count,
            capitalize,
            include_digit,
        } => coyote_vault_core::autofill::generate_eff_passphrase(
            &coyote_vault_core::autofill::PassphraseGeneratorSpec {
                words: usize::from(word_count),
                separator: '-',
                capitalize,
                include_number: include_digit,
            },
        )?,
    };
    Ok(DaemonResponse::SecretValue {
        value: SensitiveString::new(generated.as_str()),
    })
}

/// Mints a SimpleLogin random email alias for `tab_origin` on behalf of an HMAC-authenticated
/// paired browser extension while `pairing.profile_id` remains `Unlocked` at the same epoch,
/// sharing only `registrable_domain(host)` when `settings.simplelogin_share_hostname` is opted in.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] envelope (`operation = "create_alias"`).
/// * `tab_origin` - Active browser tab URL or origin.
/// * `kind` - Requested [`crate::protocol::RandomAliasKind`] (`Word` or `Uuid`).
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::AliasCreated)` or `Err(VaultError)`.
pub(super) fn browser_create_email_alias(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    kind: crate::protocol::RandomAliasKind,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let now_ms = server_unix_millis(inner)?;
    let alias_kind_str = match kind {
        crate::protocol::RandomAliasKind::Word => "word",
        crate::protocol::RandomAliasKind::Uuid => "uuid",
    };
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "create_alias",
        tab_origin,
        alias_kind: alias_kind_str,
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)?;
    let (bound_unlock_epoch, settings) = {
        let mut session = lock_session(inner)?;
        let (active_entry, epoch) = session
            .unlocked_profile_with_epoch_background(now)
            .ok_or(VaultError::AuthenticationFailed)?;
        if active_entry.profile_id != pairing.profile_id {
            return Err(VaultError::AuthenticationFailed);
        }
        let cfg = session.with_vault_bound(
            now,
            pairing.profile_id,
            epoch,
            false,
            Vault::integration_settings,
        )?;
        (epoch, cfg)
    };
    let note = if settings.simplelogin_share_hostname {
        parsed_origin
            .web_host()
            .and_then(coyote_vault_core::autofill::registrable_domain)
            .map(|reg_domain| format!("Coyote Browser Extension ({reg_domain})"))
    } else {
        None
    };
    let created =
        execute_create_random_alias(&inner.provider_registry, &settings, kind, note.as_deref())?;
    drop(settings);

    let post_now = Instant::now().max(now);
    {
        let mut session = lock_session(inner)?;
        if bootstrap_interrupted_by_distress(inner, start_distress_epoch)
            || inner.shutdown.load(Ordering::SeqCst)
            || !session.matches_unlocked_epoch(post_now, pairing.profile_id, bound_unlock_epoch)
        {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    Ok(DaemonResponse::AliasCreated { created })
}

/// Saves a newly submitted login credential from `tab_origin` into the unlocked vault strictly when
/// `pairing.profile_id` matches the resident unlocked profile, updating `VaultSummaryIndex` in `O(1)`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] envelope (`operation = "save_login"`).
/// * `tab_origin` - Validated HTTPS or loopback HTTP origin where the login occurred.
/// * `title` - Optional/derived login title (`<= 256` chars; defaults to origin hostname when blank).
/// * `username` - Submitted username or email (`<= 512` chars).
/// * `password` - Submitted password (`1..=4096` bytes).
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::ItemAdded { id })` or `Err(RequestError)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn browser_save_login(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    title: &str,
    username: &str,
    password: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(RequestError::Vault(VaultError::AuthenticationFailed));
    }
    if username.len() > 512 || password.as_str().is_empty() || password.as_str().len() > 4096 {
        return Err(RequestError::Vault(VaultError::Crypto(
            "saved browser login credentials must be non-empty and within field length limits",
        )));
    }
    let now_ms = server_unix_millis(inner)?;
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "save_login",
        tab_origin,
        title,
        username,
        password: password.as_str(),
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)?;
    let canonical_url = parsed_origin.canonical_origin();
    let trimmed_title = title.trim();
    let effective_title = if trimmed_title.is_empty() {
        parsed_origin.web_host().unwrap_or("Saved Login").to_owned()
    } else if trimmed_title.chars().count() > 256 {
        trimmed_title.chars().take(256).collect()
    } else {
        trimmed_title.to_owned()
    };

    let trimmed_username = username.trim();
    let trimmed_username_lower = Zeroizing::new(trimmed_username.to_lowercase());
    let now_unix = now_ms / 1000;
    let (bound_epoch, existing_match) = {
        let mut session = lock_session(inner)?;
        let (active_entry, epoch) = session
            .unlocked_profile_with_epoch_background(now)
            .ok_or(VaultError::AuthenticationFailed)?;
        if active_entry.profile_id != pairing.profile_id {
            return Err(RequestError::Vault(VaultError::AuthenticationFailed));
        }

        let matched = session.with_summary_index(now, |_vault, index| {
            let filter = (!trimmed_username.is_empty()).then_some(trimmed_username);
            let candidates = index.autofill_candidates(
                &parsed_origin,
                filter,
                now_unix,
                crate::summary_index::MAX_AUTOFILL_CANDIDATES,
            );
            let matched_id = candidates
                .into_iter()
                .find(|cand| {
                    cand.match_rank == "exact_origin"
                        && Zeroizing::new(cand.username.trim().to_lowercase()).as_str()
                            == trimmed_username_lower.as_str()
                })
                .map(|cand| cand.item_id);
            Ok(matched_id.map(|item_id| {
                let summary_opt = index.get_summaries(&[item_id]).into_iter().next();
                let requires_step_up = summary_opt
                    .as_ref()
                    .is_some_and(|summary| summary.require_step_up);
                (item_id, requires_step_up)
            }))
        })?;
        (epoch, matched)
    };

    if let Some((target_id, requires_step_up)) = existing_match {
        let mut step_up_verified = false;
        let effective_epoch = if requires_step_up {
            step_up_verified = true;
            ensure_browser_item_step_up_authorized(
                inner,
                pairing.profile_id,
                target_id,
                "Verify identity to update a protected Coyote Vault login",
                now,
            )?
        } else {
            bound_epoch
        };
        if effective_epoch != bound_epoch {
            return Err(RequestError::Vault(VaultError::AuthenticationFailed));
        }
        let post_now = Instant::now().max(now);
        enum BrowserSaveOutcome {
            Updated(Box<coyote_vault_core::storage::ItemSummary>),
            StepUpRequired,
            Skipped,
        }
        let mut session = lock_session(inner)?;
        let outcome = session.with_vault_mut_bound(
            post_now,
            pairing.profile_id,
            effective_epoch,
            false,
            |vault| -> Result<BrowserSaveOutcome, VaultError> {
                let Ok(mut existing) = vault.get_item(&target_id) else {
                    return Ok(BrowserSaveOutcome::Skipped);
                };
                if existing.kind != coyote_vault_core::envelope::RecordKind::Real
                    || existing.item_type != ItemType::Login
                    || existing.trashed_at_unix.is_some()
                    || Zeroizing::new(existing.username.trim().to_lowercase()).as_str()
                        != trimmed_username_lower.as_str()
                    || coyote_vault_core::autofill::record_matches_autofill_origin(
                        &existing,
                        &parsed_origin,
                    ) != Some(coyote_vault_core::autofill::AutofillMatchRank::ExactOrigin)
                {
                    return Ok(BrowserSaveOutcome::Skipped);
                }
                if existing.require_step_up && !step_up_verified {
                    return Ok(BrowserSaveOutcome::StepUpRequired);
                }
                if existing.title.trim().is_empty() {
                    existing.title = effective_title.clone();
                }
                existing.password = password.as_str().to_owned();
                existing.updated_at_unix = now_unix.max(existing.updated_at_unix);
                let _ = vault.update_item(&target_id, &existing)?;
                let summary = vault.get_item_summary(&target_id)?;
                Ok(BrowserSaveOutcome::Updated(Box::new(summary)))
            },
        )?;
        match outcome {
            BrowserSaveOutcome::Updated(summary) => {
                session.sync_summary_index_upserted_summary(*summary);
                return Ok(DaemonResponse::ItemAdded { id: target_id });
            }
            BrowserSaveOutcome::StepUpRequired => {
                return Err(RequestError::StepUpRequired(
                    "Step-Up authentication is required in Coyote Desktop or CLI before updating this login.",
                ));
            }
            BrowserSaveOutcome::Skipped => {}
        }
    }

    let mut record = new_record(
        effective_title,
        trimmed_username.to_owned(),
        SensitiveString::new(password.as_str()),
        Some(canonical_url),
        None,
        None,
    )?;
    record.item_type = ItemType::Login;
    let post_now = Instant::now().max(now);
    let mut session = lock_session(inner)?;
    let (id, summary) = session.with_vault_mut_bound(
        post_now,
        pairing.profile_id,
        bound_epoch,
        false,
        |vault| {
            let created_id = vault.add_item(&record)?;
            let summary = vault.get_item_summary(&created_id)?;
            Ok((created_id, summary))
        },
    )?;
    session.sync_summary_index_upserted_summary(summary);
    Ok(DaemonResponse::ItemAdded { id })
}

/// Lists non-secret WebAuthn passkey assertion candidates authorized for `tab_origin` and `rp_id`
/// in `0` SQLite decrypts, after verifying the browser extension's `HMAC-SHA256` signature.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] (`operation = "list_passkey_candidates"`).
/// * `tab_origin` - Verified top-level tab origin from the browser.
/// * `rp_id` - Optional Relying Party ID override (must pass `verify_rp_id_for_origin`).
/// * `allow_credential_ids` - Optional WebAuthn `allowCredentials` filter list.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// `Ok(DaemonResponse::BrowserPasskeyCandidates)` or `Err(VaultError)`.
pub(super) fn browser_list_passkey_candidates(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    rp_id: Option<&str>,
    allow_credential_ids: &[String],
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    if allow_credential_ids.len() > 64
        || allow_credential_ids
            .iter()
            .any(|c| c.len() > 128 || c.contains(','))
    {
        return Err(VaultError::Crypto("invalid allowCredentials filter"));
    }
    let now_ms = server_unix_millis(inner)?;
    let allow_joined = allow_credential_ids.join(",");
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "list_passkey_candidates",
        tab_origin,
        search_query: rp_id.unwrap_or(""),
        generator_spec: &allow_joined,
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)
        .map_err(|_| VaultError::Crypto("The Relying Party ID is invalid for this origin."))?;
    let raw_rp = match rp_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => v,
        None => parsed_origin.web_host().ok_or(VaultError::Crypto(
            "The Relying Party ID is invalid for this origin.",
        ))?,
    };
    let _ = coyote_vault_core::passkey::verify_rp_id_for_origin(raw_rp, &parsed_origin)
        .map_err(|_| VaultError::Crypto("The Relying Party ID is invalid for this origin."))?;
    let canonical_origin = parsed_origin.canonical_origin();
    let mut session = lock_session(inner)?;
    let Some((active_entry, _)) = session.unlocked_profile_with_epoch_background(now) else {
        return Err(VaultError::AuthenticationFailed);
    };
    if active_entry.profile_id != pairing.profile_id {
        return Err(VaultError::AuthenticationFailed);
    }
    let (effective_rp, candidates) = session.with_summary_index(now, |_vault, index| {
        index.match_passkey_candidates(&parsed_origin, rp_id, allow_credential_ids)
    })?;
    Ok(DaemonResponse::BrowserPasskeyCandidates {
        origin: canonical_origin,
        rp_id: effective_rp,
        candidates,
    })
}

/// Creates a new synced WebAuthn passkey bound to `tab_origin` inside the unlocked vault,
/// enforcing `verify_rp_id_for_origin`, `excludeCredentials` duplicate rejection, and
/// daemon-serialized canonical `clientDataJSON`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] (`operation = "create_passkey"`).
/// * `tab_origin` - Verified top-level tab origin.
/// * `rp_id` - Requested Relying Party ID.
/// * `rp_name` - Relying Party display name.
/// * `user_handle_b64url` - Base64URL WebAuthn `user.id` handle.
/// * `user_name` - Account username / email.
/// * `user_display_name` - Friendly display name.
/// * `challenge_b64url` - Base64URL WebAuthn ceremony challenge.
/// * `algorithm` - Requested [`coyote_vault_core::passkey::PasskeyAlgorithm`].
/// * `exclude_credential_ids` - Optional WebAuthn `excludeCredentials` IDs.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// `Ok(DaemonResponse::BrowserPasskeyCreated)` or `Err(RequestError)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn browser_create_passkey(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    rp_id: &str,
    rp_name: &str,
    user_handle_b64url: &str,
    user_name: &str,
    user_display_name: &str,
    challenge_b64url: &str,
    algorithm: coyote_vault_core::passkey::PasskeyAlgorithm,
    exclude_credential_ids: &[String],
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(RequestError::Vault(VaultError::AuthenticationFailed));
    }
    if exclude_credential_ids.len() > 64
        || exclude_credential_ids
            .iter()
            .any(|c| c.len() > 128 || c.contains([',', '\0']))
        || user_display_name.contains('\0')
    {
        return Err(RequestError::Vault(VaultError::Crypto(
            "invalid WebAuthn passkey creation parameters",
        )));
    }
    let now_ms = server_unix_millis(inner)?;
    let bound_meta = format!(
        "{user_display_name}\0{}\0{}",
        algorithm.as_str(),
        exclude_credential_ids.join(",")
    );
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "create_passkey",
        tab_origin,
        search_query: rp_id,
        generator_spec: challenge_b64url,
        alias_kind: user_handle_b64url,
        title: rp_name,
        username: user_name,
        password: &bound_meta,
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)
        .map_err(|_| VaultError::Crypto("The Relying Party ID is invalid for this origin."))?;
    let canonical_url = parsed_origin.canonical_origin();
    let now_unix = now_ms / 1000;
    let created = coyote_vault_core::passkey::create_passkey_credential(
        rp_id,
        rp_name,
        user_handle_b64url,
        user_name,
        user_display_name,
        challenge_b64url,
        &parsed_origin,
        algorithm,
        now_unix,
    )
    .map_err(|err| match err {
        VaultError::Serialization => {
            VaultError::Crypto("invalid WebAuthn passkey creation parameters")
        }
        other => other,
    })?;

    let (bound_epoch, existing_match, excluded_hit) = {
        let mut session = lock_session(inner)?;
        let (active_entry, epoch) = session
            .unlocked_profile_with_epoch_background(now)
            .ok_or(VaultError::AuthenticationFailed)?;
        if active_entry.profile_id != pairing.profile_id {
            return Err(RequestError::Vault(VaultError::AuthenticationFailed));
        }
        let (excluded, rp_item_ids) = session.with_summary_index(now, |_vault, index| {
            Ok(index
                .collect_passkey_item_ids_for_rp(&created.credential.rp_id, exclude_credential_ids))
        })?;
        // Match existing passkeys strictly on WebAuthn `user.id` (`user_handle_b64url`) so
        // empty or shared usernames never overwrite a different account's private key.
        let matched = if excluded || rp_item_ids.is_empty() {
            None
        } else {
            session.with_vault_bound(now, pairing.profile_id, epoch, false, |vault| {
                for id in rp_item_ids {
                    let rec = match vault.get_item(&id) {
                        Ok(rec) => rec,
                        Err(VaultError::ItemNotFound(_)) => continue,
                        Err(err) => return Err(err),
                    };
                    if rec.item_type == ItemType::Login
                        && rec.trashed_at_unix.is_none()
                        && let Some(ref pk) = rec.passkey
                        && pk.rp_id == created.credential.rp_id
                        && pk.user_handle_b64url == created.credential.user_handle_b64url
                    {
                        return Ok(Some((id, rec.require_step_up)));
                    }
                }
                Ok(None)
            })?
        };
        (epoch, matched, excluded)
    };
    if excluded_hit {
        return Err(RequestError::Vault(VaultError::Crypto(
            "a matching passkey already exists in Coyote Vault",
        )));
    }

    let b64 = |bytes: &[u8]| {
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
    };
    let cred_id_b64 = created.credential.credential_id_b64url.clone();
    let user_handle_b64 = created.credential.user_handle_b64url.clone();
    let client_data_b64 = b64(&created.client_data_json);
    let attestation_b64 = b64(&created.attestation_object);
    let auth_data_b64 = b64(&created.authenticator_data);
    let cose_pub_b64 = b64(&created.public_key_cose);
    let alg_str = created.credential.algorithm.as_str().to_owned();

    let item_id = if let Some((target_id, requires_step_up)) = existing_match {
        let mut step_up_verified = false;
        let effective_epoch = if requires_step_up {
            step_up_verified = true;
            ensure_browser_item_step_up_authorized(
                inner,
                pairing.profile_id,
                target_id,
                "Verify identity to replace a protected Coyote Vault passkey",
                now,
            )?
        } else {
            bound_epoch
        };
        if effective_epoch != bound_epoch {
            return Err(RequestError::Vault(VaultError::AuthenticationFailed));
        }
        let post_now = Instant::now().max(now);
        let mut session = lock_session(inner)?;
        let summary = session.with_vault_mut_bound(
            post_now,
            pairing.profile_id,
            effective_epoch,
            false,
            |vault| {
                let mut existing = vault.get_item(&target_id)?;
                if existing.item_type != ItemType::Login || existing.trashed_at_unix.is_some() {
                    return Err(VaultError::AuthenticationFailed);
                }
                if existing.require_step_up && !step_up_verified {
                    return Err(VaultError::AuthenticationFailed);
                }
                if !existing.passkey.as_ref().is_some_and(|pk| {
                    pk.rp_id == created.credential.rp_id
                        && pk.user_handle_b64url == created.credential.user_handle_b64url
                }) {
                    return Err(VaultError::AuthenticationFailed);
                }
                existing.passkey = Some(created.credential.clone());
                existing.updated_at_unix = now_unix.max(existing.updated_at_unix);
                let _ = vault.update_item(&target_id, &existing)?;
                vault.get_item_summary(&target_id)
            },
        )?;
        session.sync_summary_index_upserted_summary(summary);
        target_id
    } else {
        let display_title = if !rp_name.trim().is_empty() {
            rp_name.trim().to_owned()
        } else {
            created.credential.rp_id.clone()
        };
        let mut record = new_record(
            display_title,
            user_name.trim().to_owned(),
            SensitiveString::new(""),
            Some(canonical_url),
            None,
            None,
        )?;
        record.item_type = ItemType::Login;
        record.updated_at_unix = now_unix;
        record.passkey = Some(created.credential.clone());
        let post_now = Instant::now().max(now);
        let mut session = lock_session(inner)?;
        let (created_id, summary) = session.with_vault_mut_bound(
            post_now,
            pairing.profile_id,
            bound_epoch,
            false,
            |vault| {
                let id = vault.add_item(&record)?;
                let summary = vault.get_item_summary(&id)?;
                Ok((id, summary))
            },
        )?;
        session.sync_summary_index_upserted_summary(summary);
        created_id
    };

    Ok(DaemonResponse::BrowserPasskeyCreated {
        item_id,
        credential_id_b64url: cred_id_b64,
        user_handle_b64url: user_handle_b64,
        client_data_json_b64url: client_data_b64,
        attestation_object_b64url: attestation_b64,
        authenticator_data_b64url: auth_data_b64,
        public_key_cose_b64url: cose_pub_b64,
        algorithm: alg_str,
    })
}

/// Signs a WebAuthn assertion using the passkey on `item_id`, enforcing `verify_rp_id_for_origin`,
/// `require_step_up` 60s lease / biometric Step-Up, and the `10-in-10s` `PasskeySign` Velocity
/// Guard.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] (`operation = "get_passkey_assertion"`).
/// * `tab_origin` - Verified top-level tab origin.
/// * `item_id` - Vault login item UUID holding the target passkey.
/// * `rp_id` - Requested Relying Party ID.
/// * `challenge_b64url` - Base64URL WebAuthn challenge bytes.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// `Ok(DaemonResponse::BrowserPasskeyAssertion)` or `Err(RequestError)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn browser_get_passkey_assertion(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    item_id: Uuid,
    rp_id: &str,
    challenge_b64url: &str,
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(RequestError::Vault(VaultError::AuthenticationFailed));
    }
    let now_ms = server_unix_millis(inner)?;
    let target_str = item_id.to_string();
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "get_passkey_assertion",
        tab_origin,
        target_id: &target_str,
        search_query: rp_id,
        generator_spec: challenge_b64url,
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)
        .map_err(|_| VaultError::Crypto("The Relying Party ID is invalid for this origin."))?;
    let effective_rp =
        coyote_vault_core::passkey::verify_rp_id_for_origin(rp_id, &parsed_origin)
            .map_err(|_| VaultError::Crypto("The Relying Party ID is invalid for this origin."))?;
    let now_unix = now_ms / 1000;
    let unlock_epoch = ensure_browser_item_step_up_authorized(
        inner,
        pairing.profile_id,
        item_id,
        "Verify identity to sign in with a protected Coyote Vault passkey",
        now,
    )?;
    let post_now = Instant::now().max(now);
    let assertion = lock_session(inner)?.with_vault_monitored_item_if(
        post_now,
        now_unix,
        item_id,
        pairing.profile_id,
        unlock_epoch,
        SecretAccessKind::PasskeySign,
        |record| {
            if record.item_type != ItemType::Login || record.trashed_at_unix.is_some() {
                return Err(VaultError::AuthenticationFailed);
            }
            let Some(ref pk) = record.passkey else {
                return Err(VaultError::AuthenticationFailed);
            };
            if pk.rp_id != effective_rp {
                return Err(VaultError::AuthenticationFailed);
            }
            Ok(())
        },
        |_vault, record| {
            let Some(ref pk) = record.passkey else {
                return Err(VaultError::AuthenticationFailed);
            };
            coyote_vault_core::passkey::sign_passkey_assertion(
                pk,
                &effective_rp,
                challenge_b64url,
                &parsed_origin,
            )
            .map_err(|err| match err {
                VaultError::Serialization => {
                    VaultError::Crypto("invalid WebAuthn assertion challenge")
                }
                other => other,
            })
        },
    )?;
    let b64 = |bytes: &[u8]| {
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
    };
    Ok(DaemonResponse::BrowserPasskeyAssertion {
        credential_id_b64url: assertion.credential_id_b64url,
        user_handle_b64url: assertion.user_handle_b64url,
        authenticator_data_b64url: b64(&assertion.authenticator_data),
        client_data_json_b64url: b64(&assertion.client_data_json),
        signature_b64url: b64(&assertion.signature),
    })
}
