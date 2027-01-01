// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Trusted Contact Emergency Recovery (`ADR-036`) daemon handlers, monotonic waiting timers,
//! and Zone-1 `active.bin` pre-authentication ceremony persistence.
//!
//! Cuts recovered vaults over to a fresh channel and purges `<old_channel>` after acknowledgment.

use super::*;

/// Returns the daemon's effective UTC Unix timestamp in seconds, adding any deterministic test
/// offset configured via [`DaemonServer::set_simulated_clock_offset_for_testing`] (`0` in production).
///
/// # Arguments
/// * `inner` - `ServerInner` owning `simulated_clock_offset_secs`.
///
/// # Returns
/// `Ok(i64)` effective Unix timestamp, or `Err(VaultError::Crypto)` on clock or overflow error.
pub(super) fn server_unix_seconds(inner: &ServerInner) -> Result<i64, VaultError> {
    let base = current_unix_seconds()?;
    let offset = inner.simulated_clock_offset_secs.load(Ordering::SeqCst);
    let wall_jump = inner.simulated_wall_clock_jump_secs.load(Ordering::SeqCst);
    base.checked_add(offset)
        .and_then(|ts| ts.checked_add(wall_jump))
        .ok_or(VaultError::Crypto("system timestamp exceeds range"))
}

// ============================================================================
// Trusted Contact Emergency Recovery (`ADR-036`)
// ============================================================================

/// HKDF-SHA384 `info` label deriving the single-use AES-256-GCM subkey sealing `<state_dir>/emergency-recovery/active.bin`.
pub(super) const EMERGENCY_CEREMONY_STATE_SUBKEY: &[u8] =
    b"coyote:v1:cnsa2:emergency-ceremony-state-subkey";
/// AES-256-GCM AAD binding `<state_dir>/emergency-recovery/active.bin` ciphertexts.
pub(super) const EMERGENCY_CEREMONY_STATE_AAD: &[u8] =
    b"coyote:v1:cnsa2:emergency-ceremony-state-aad:v1";
/// Maximum lifetime (`7` days) of an unfinished pre-auth emergency recovery ceremony on disk.
pub(super) const EMERGENCY_CEREMONY_TTL_SECS: i64 = 7 * 86_400;
/// Maximum size (`512 KiB`) accepted when reading `<state_dir>/emergency-recovery/active.bin`.
pub(super) const MAX_EMERGENCY_CEREMONY_FILE_BYTES: u64 = 512 * 1024;
/// Maximum backward wall-clock drift (`300s`) tolerated during a Trusted Contact waiting period.
pub(super) const GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS: i64 = 300;

/// Borrowed parameters for `DaemonRequest::ConfigureEmergencyRecovery`.
pub(super) struct ConfigureEmergencyOptions<'a> {
    pub(super) owner_display_name: Option<&'a str>,
    pub(super) threshold: u8,
    pub(super) cooldown_hours: u16,
    pub(super) verification_question: Option<&'a str>,
    pub(super) guardians: &'a [crate::protocol::GuardianEnrollmentInput],
    pub(super) invite_out_dir: Option<&'a Path>,
    pub(super) current: &'a FactorCredentials,
}

/// Borrowed parameters for `DaemonRequest::CompleteEmergencyRecovery`.
pub(super) struct CompleteEmergencyOptions<'a> {
    pub(super) display_name: Option<&'a str>,
    pub(super) new_master_password: &'a SensitiveString,
    pub(super) remember_in_keychain: bool,
    pub(super) keyfile_path: Option<&'a PathBuf>,
    pub(super) enroll_biometric_requested: bool,
}

/// Authenticated `0x07` Emergency Capsule metadata persisted inside `active.bin` once a contact's
/// `CYEL1` Locator Reply has been applied and $K_{\text{loc}}$ has been zeroized.
#[derive(Clone, Serialize, serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct DiscoveredEmergencyCapsule {
    pub(super) channel_hex: String,
    pub(super) capsule_object_id: [u8; 16],
    pub(super) capsule_body: coyote_vault_core::emergency::EmergencyCapsuleBody,
}

/// Pre-auth recovering-device state AEAD-sealed in `<state_dir>/emergency-recovery/active.bin`.
#[derive(Serialize, serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct PersistedEmergencyCeremony {
    #[zeroize(skip)]
    pub(super) format_version: u16,
    #[zeroize(skip)]
    pub(super) data_dir: PathBuf,
    pub(super) requester_note: Option<String>,
    #[zeroize(skip)]
    pub(super) created_at_unix: i64,
    #[zeroize(skip)]
    pub(super) expires_at_unix: i64,
    pub(super) recovery_seed_base64: Zeroizing<String>,
    #[serde(default)]
    pub(super) recovery_public_key: Option<RecipientKeyBundle>,
    pub(super) discovered: Option<DiscoveredEmergencyCapsule>,
    pub(super) collected_shares: Vec<(u8, [u8; 32])>,
}

/// Projects an optional core [`coyote_vault_core::emergency::EmergencyPolicyRecord`] into an IPC
/// [`crate::protocol::EmergencyRecoveryStatusView`].
///
/// # Arguments
/// * `policy` - Optional decrypted owner `EmergencyPolicyRecord`.
///
/// # Returns
/// [`crate::protocol::EmergencyRecoveryStatusView`] describing active/inactive emergency policy state.
pub(super) fn project_emergency_policy_view(
    policy: Option<coyote_vault_core::emergency::EmergencyPolicyRecord>,
) -> crate::protocol::EmergencyRecoveryStatusView {
    let Some(policy) = policy else {
        return crate::protocol::EmergencyRecoveryStatusView::default();
    };
    if !policy.active {
        return crate::protocol::EmergencyRecoveryStatusView {
            active: false,
            relationship_id: Some(policy.relationship_id),
            owner_display_name: (!policy.owner_display_name.is_empty())
                .then_some(policy.owner_display_name.clone()),
            policy_epoch: policy.policy_epoch,
            threshold: 0,
            total_guardians: 0,
            cooldown_hours: policy.cooldown_hours,
            verification_question: None,
            guardians: Vec::new(),
        };
    }
    let total_guardians = u8::try_from(policy.guardians.len()).unwrap_or(0);
    let guardians = policy
        .guardians
        .iter()
        .map(|g| crate::protocol::EnrolledGuardianView {
            guardian_index: g.guardian_index,
            label: g.label.clone(),
            fingerprint: g.fingerprint.clone(),
            public_key: g.public_key_bundle.clone(),
        })
        .collect();
    crate::protocol::EmergencyRecoveryStatusView {
        active: true,
        relationship_id: Some(policy.relationship_id),
        owner_display_name: Some(policy.owner_display_name.clone()),
        policy_epoch: policy.policy_epoch,
        threshold: policy.threshold,
        total_guardians,
        cooldown_hours: policy.cooldown_hours,
        verification_question: policy.verification_question.clone(),
        guardians,
    }
}

/// Re-anchors a monotonic `Instant` waiting-timer entry in `ServerInner.guardian_claim_timers`
/// after a daemon restart whenever `required_hours > 0`, no valid entry exists for
/// `(pass_id, claim.request_id)`, and the remaining cooldown duration computed from
/// `now_unix.max(claim.last_observed_unix).saturating_sub(claim.started_at_unix)` is non-zero.
///
/// # Arguments
/// * `inner` - `ServerInner` holding `guardian_claim_timers` and `simulated_clock_offset_secs`.
/// * `pass_id` - `GuardianPass` UUID.
/// * `claim` - Decrypted [`coyote_vault_core::emergency::PendingGuardianClaim`].
/// * `required_hours` - Effective waiting period in hours (`0 | 24 | 48 | 72`).
/// * `now_unix` - Effective daemon Unix timestamp in seconds.
///
/// # Returns
/// `()` after ensuring `(pass_id, claim.request_id)` has a monotonic `Instant` anchor when `remaining_secs > 0`.
pub(super) fn ensure_monotonic_guardian_timer_anchored(
    inner: &ServerInner,
    pass_id: Uuid,
    claim: &coyote_vault_core::emergency::PendingGuardianClaim,
    required_hours: u16,
    now_unix: i64,
) {
    if required_hours == 0 {
        return;
    }
    let required_secs = u64::from(required_hours).saturating_mul(3600);
    let observed_unix = now_unix.max(claim.last_observed_unix);
    let elapsed_secs =
        u64::try_from(observed_unix.saturating_sub(claim.started_at_unix)).unwrap_or(0);
    let remaining_secs = required_secs.saturating_sub(elapsed_secs);
    if remaining_secs == 0 {
        return;
    }
    let current_offset = inner.simulated_clock_offset_secs.load(Ordering::SeqCst);
    if let Ok(mut timers) = inner.guardian_claim_timers.lock() {
        let has_valid_entry =
            timers
                .get(&pass_id)
                .is_some_and(|(stored_req_id, _, _, anchor_unix)| {
                    bool::from(stored_req_id.ct_eq(&claim.request_id))
                        && *anchor_unix >= claim.started_at_unix
                });
        if !has_valid_entry {
            timers.insert(
                pass_id,
                (
                    claim.request_id,
                    Instant::now(),
                    current_offset,
                    observed_unix,
                ),
            );
        }
    }
}

/// Reports whether any same-daemon monotonic timer entry in `ServerInner.guardian_claim_timers`
/// for `(pass_id, request_id)` has satisfied `required_hours` (accounting for simulated test clock offsets).
///
/// # Arguments
/// * `inner` - `ServerInner` holding `guardian_claim_timers` and `simulated_clock_offset_secs`.
/// * `pass_id` - `GuardianPass` UUID.
/// * `request_id` - 48-byte `SHA-384` recovery request identifier.
/// * `claim_started_at_unix` - Persisted Unix start timestamp of `active_claim`.
/// * `required_hours` - Effective waiting period in hours (`0 | 24 | 48 | 72`).
///
/// # Returns
/// `(monotonic_ready, monotonic_remaining_secs)` combining pre-anchor wall-clock progress prior to
/// daemon re-anchoring with same-daemon monotonic `Instant` progress since `anchor_instant`.
pub(super) fn check_monotonic_guardian_timer(
    inner: &ServerInner,
    pass_id: Uuid,
    request_id: &[u8; 48],
    claim_started_at_unix: i64,
    required_hours: u16,
) -> (bool, u64) {
    if required_hours == 0 {
        return (true, 0);
    }
    let required_secs = u64::from(required_hours).saturating_mul(3600);
    let Ok(guard) = inner.guardian_claim_timers.lock() else {
        return (false, required_secs);
    };
    let Some((stored_req_id, anchor_instant, anchor_offset, anchor_unix)) = guard.get(&pass_id)
    else {
        return (true, 0);
    };
    if !bool::from(stored_req_id.ct_eq(request_id)) || *anchor_unix < claim_started_at_unix {
        return (true, 0);
    }
    let pre_anchor_elapsed =
        u64::try_from(anchor_unix.saturating_sub(claim_started_at_unix)).unwrap_or(0);
    let real_elapsed = Instant::now()
        .saturating_duration_since(*anchor_instant)
        .as_secs();
    let current_offset = inner.simulated_clock_offset_secs.load(Ordering::SeqCst);
    let simulated_advance =
        u64::try_from(current_offset.saturating_sub(*anchor_offset)).unwrap_or(0);
    let effective_elapsed = pre_anchor_elapsed
        .saturating_add(real_elapsed)
        .saturating_add(simulated_advance);
    if effective_elapsed >= required_secs {
        (true, 0)
    } else {
        (false, required_secs.saturating_sub(effective_elapsed))
    }
}

/// Projects a [`coyote_vault_core::emergency::PendingGuardianClaim`] into an IPC
/// [`crate::protocol::PendingGuardianClaimView`] combining wall-clock and monotonic timer state.
///
/// # Arguments
/// * `inner` - `ServerInner` holding monotonic timer anchors.
/// * `pass_id` - `GuardianPass` UUID.
/// * `cooldown_hours` - Configured waiting period in hours on the `GuardianPass`.
/// * `claim` - Decrypted `PendingGuardianClaim`.
/// * `now_unix` - Effective daemon Unix timestamp in seconds.
///
/// # Returns
/// [`crate::protocol::PendingGuardianClaimView`] with `remaining_seconds` and `ready` flags.
pub(super) fn project_pending_claim_view(
    inner: &ServerInner,
    pass_id: Uuid,
    cooldown_hours: u16,
    claim: &coyote_vault_core::emergency::PendingGuardianClaim,
    now_unix: i64,
) -> crate::protocol::PendingGuardianClaimView {
    let recovery_fp = claim
        .recovery_public_key
        .to_public_key()
        .map(|pk| pk.short_fingerprint())
        .unwrap_or_default();
    let wall_remaining = u64::try_from(claim.unlocks_at_unix.saturating_sub(now_unix)).unwrap_or(0);
    ensure_monotonic_guardian_timer_anchored(inner, pass_id, claim, cooldown_hours, now_unix);
    let (mono_ready, mono_remaining) = check_monotonic_guardian_timer(
        inner,
        pass_id,
        &claim.request_id,
        claim.started_at_unix,
        cooldown_hours,
    );
    let remaining_seconds = wall_remaining.max(mono_remaining);
    let clock_intact =
        now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS) >= claim.last_observed_unix;
    let ready = clock_intact && now_unix >= claim.unlocks_at_unix && mono_ready;
    crate::protocol::PendingGuardianClaimView {
        request_id_hex: coyote_vault_core::sync::hex_lower(&claim.request_id),
        recovery_fingerprint: recovery_fp,
        sas_words: claim.sas_words.clone(),
        requester_note: claim.requester_note.clone(),
        started_at_unix: claim.started_at_unix,
        unlocks_at_unix: claim.unlocks_at_unix,
        remaining_seconds,
        ready,
    }
}

/// Projects a `(pass_id, GuardianPassMeta)` pair into an IPC [`crate::protocol::GuardianPassView`].
///
/// # Arguments
/// * `inner` - `ServerInner` holding monotonic timer anchors.
/// * `pass_id` - `GuardianPass` UUID.
/// * `meta` - Decrypted `GuardianPassMeta`.
/// * `now_unix` - Effective daemon Unix timestamp in seconds.
///
/// # Returns
/// [`crate::protocol::GuardianPassView`] for CLI and desktop rendering.
pub(super) fn project_guardian_pass_view(
    inner: &ServerInner,
    pass_id: Uuid,
    meta: &coyote_vault_core::emergency::GuardianPassMeta,
    now_unix: i64,
) -> crate::protocol::GuardianPassView {
    if meta.active_claim.is_none()
        && let Ok(mut timers) = inner.guardian_claim_timers.lock()
    {
        timers.remove(&pass_id);
    }
    let active_claim = meta.active_claim.as_ref().map(|claim| {
        project_pending_claim_view(inner, pass_id, meta.cooldown_hours, claim, now_unix)
    });
    crate::protocol::GuardianPassView {
        pass_id,
        relationship_id: meta.relationship_id,
        owner_display_name: meta.owner_display_name.clone(),
        guardian_index: meta.guardian_index,
        guardian_fingerprint: meta.guardian_fingerprint.clone(),
        threshold: meta.threshold,
        total_guardians: meta.total_guardians,
        cooldown_hours: meta.cooldown_hours,
        verification_question: meta.verification_question.clone(),
        accepted_at_unix: meta.accepted_at_unix,
        active_claim,
    }
}

/// Returns the current Emergency Recovery policy posture for the active unlocked vault.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryStatus)` or `Err(VaultError)` if locked or corrupted.
pub(super) fn get_emergency_recovery_status(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let policy = lock_session(inner)?.with_vault(now, Vault::emergency_policy)?;
    Ok(DaemonResponse::EmergencyRecoveryStatus {
        status: project_emergency_policy_view(policy),
    })
}

/// Exports the active unlocked vault's post-quantum `RecipientKeyBundle` Contact Card to `out_path`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `out_path` - Destination `.coyote-contact` file path outside protected directories.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::PathWritten)` once durably written, or `Err(VaultError)` on path or lock error.
pub(super) fn export_contact_card_to_path(
    inner: &Arc<ServerInner>,
    out_path: &Path,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let (validated_out, profile_id, unlock_epoch) = validate_new_output(inner, out_path, now)?;
    let bundle = lock_session(inner)?.with_vault_bound(
        Instant::now().max(now),
        profile_id,
        unlock_epoch,
        false,
        |vault| Ok(RecipientKeyBundle::from_public_key(vault.public_key())),
    )?;
    write_json_new(&validated_out, &bundle)?;
    Ok(DaemonResponse::PathWritten {
        path: validated_out,
    })
}

/// Loads and validates a contact's `.coyote-contact` `RecipientKeyBundle` file from `input_path`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `input_path` - Untrusted path to a `.coyote-contact` JSON file.
/// * `now` - Monotonic timestamp for active-session protected-path validation.
///
/// # Returns
/// `Ok(DaemonResponse::ContactCardLoaded)` with verified 32-hex fingerprint and optional filename
/// label hint, or `Err(VaultError)` if `input_path` overlaps protected state or holds an invalid key.
pub(super) fn load_contact_card_from_path(
    inner: &Arc<ServerInner>,
    input_path: &Path,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let (validated_in, profile_id, unlock_epoch) = validate_input(inner, input_path, now)?;
    let bundle: RecipientKeyBundle = read_json_bounded(&validated_in)?;
    let pk = bundle.to_public_key()?;
    let owner_pk = lock_session(inner)?.with_vault_bound(
        Instant::now().max(now),
        profile_id,
        unlock_epoch,
        false,
        |vault| Ok(vault.public_key().clone()),
    )?;
    if pk == owner_pk {
        return Err(VaultError::Crypto(
            "cannot enroll your own vault Contact Card as a Trusted Contact",
        ));
    }
    let fingerprint = pk.short_fingerprint();
    let label_hint = validated_in
        .file_stem()
        .and_then(|stem| stem.to_str())
        .map(str::trim)
        .filter(|stem| {
            !stem.is_empty()
                && stem.chars().count() <= 64
                && !stem
                    .chars()
                    .any(|c| c.is_control() || coyote_vault_core::envelope::is_bidi_control(c))
        })
        .map(str::to_owned);
    Ok(DaemonResponse::ContactCardLoaded {
        label_hint,
        fingerprint,
        public_key: bundle,
    })
}

/// Sanitizes a contact label into an ASCII filename slug for `.coyote-guardian` export directories.
///
/// # Arguments
/// * `label` - Validated contact display label.
///
/// # Returns
/// Non-empty lowercase ASCII slug (`<= 32` chars).
pub(super) fn guardian_filename_slug(label: &str) -> String {
    let mut slug = String::new();
    for ch in label.chars() {
        if slug.len() >= 32 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if (ch == ' ' || ch == '-' || ch == '_') && !slug.ends_with('-') && !slug.is_empty()
        {
            slug.push('-');
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        "contact".to_owned()
    } else {
        slug
    }
}

/// Configures or updates Trusted Contact Emergency Recovery (`ConfigureEmergencyRecovery`),
/// verifying human credentials first, validating any optional `invite_out_dir` pre-commit,
/// sealing and publishing the `0x07` Emergency Capsule and `0x02` policy delta to `<data_dir>`,
/// and returning hybrid-KEM-encrypted `CYGI1` Guardian Invites.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `options` - [`ConfigureEmergencyOptions`] specifying threshold, cooldown, contacts, and human credentials.
/// * `now` - Monotonic timestamp for session verification.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryConfigured)` with policy status and per-contact invites,
/// or `Err(VaultError)` on credential, policy, self/duplicate-contact, or path validation failure.
pub(super) fn configure_emergency_recovery(
    inner: &Arc<ServerInner>,
    options: ConfigureEmergencyOptions<'_>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&options.current.master_password)?;
    let verified = verify_human_credentials_for_security_op(inner, options.current, now)?;

    let mut planned_invite_paths: Vec<PathBuf> = Vec::new();
    if let Some(out_dir) = options.invite_out_dir {
        let meta = fs::symlink_metadata(out_dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(VaultError::Crypto(
                "guardian invite output directory must be an existing non-symlink directory",
            ));
        }
        for idx in 0..options.guardians.len() {
            let Some(g) = options.guardians.get(idx) else {
                return Err(VaultError::Serialization);
            };
            let fname = format!(
                "guardian-{}-{}.coyote-guardian",
                idx + 1,
                guardian_filename_slug(&g.label)
            );
            let candidate_raw = out_dir.join(fname);
            let (validated_path, val_pid, val_epoch) =
                validate_new_output(inner, &candidate_raw, Instant::now().max(now))?;
            if val_pid != verified.profile_id || val_epoch != verified.unlock_epoch {
                return Err(VaultError::AuthenticationFailed);
            }
            planned_invite_paths.push(validated_path);
        }
    }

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
    let resolved_owner_name = options
        .owner_display_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(active_profile.display_name.as_str())
        .to_owned();
    let spec = coyote_vault_core::storage::EmergencyPolicySpec {
        owner_display_name: resolved_owner_name,
        threshold: options.threshold,
        cooldown_hours: options.cooldown_hours,
        verification_question: options.verification_question.map(str::to_owned),
        guardians: options
            .guardians
            .iter()
            .map(|g| coyote_vault_core::storage::GuardianEnrollmentInput {
                label: g.label.clone(),
                public_key_bundle: g.public_key.clone(),
            })
            .collect(),
    };
    let now_unix = server_unix_seconds(inner)?;
    let configured = sync_write(inner, Instant::now().max(now), binding, |vault| {
        vault.configure_emergency_recovery(
            prepared_creds.factors(Some(slot_id))?,
            spec.clone(),
            now_unix,
        )
    })?;
    let policy = configured.policy;
    let invites = configured.invites;

    // Immediately publish `0x07` and export the `0x02` `EmergencyPolicyRecord` delta to `<data_dir>`
    // so clean-device recovery works immediately even before the next background autosync tick.
    if let Err(sync_err) = sync_pool(inner, &data_dir, binding, None) {
        ensure_sync_write_allowed(inner, binding)?;
        if let Ok(mut slot) = inner.last_sync_error.lock() {
            *slot = Some(format!(
                "Emergency Recovery saved locally; Vault Data Folder publication will retry automatically ({sync_err})."
            ));
        }
    }
    ensure_sync_write_allowed(inner, binding)?;

    let mut written_invite_paths: Vec<PathBuf> = Vec::with_capacity(planned_invite_paths.len());
    let mut invite_views = Vec::with_capacity(invites.len());
    let write_invites_res = (|| -> Result<(), VaultError> {
        for (idx, (meta, token_str)) in invites.into_iter().enumerate() {
            ensure_sync_write_allowed(inner, binding)?;
            let token = Zeroizing::new(token_str);
            let saved_path = if let Some(path) = planned_invite_paths.get(idx) {
                let mut file_bytes = Zeroizing::new(Vec::with_capacity(token.len() + 1));
                file_bytes.extend_from_slice(token.as_bytes());
                file_bytes.push(b'\n');
                write_new_restricted_user_file(path, file_bytes.as_slice())?;
                written_invite_paths.push(path.clone());
                Some(path.clone())
            } else {
                None
            };
            invite_views.push(crate::protocol::IssuedGuardianInviteView {
                guardian_index: meta.guardian_index,
                label: meta.label.clone(),
                fingerprint: meta.fingerprint.clone(),
                invite_token: SensitiveString::new(token.as_str()),
                saved_path,
            });
        }
        ensure_sync_write_allowed(inner, binding)?;
        Ok(())
    })();
    if let Err(err) = write_invites_res {
        for path in &written_invite_paths {
            let _ = zero_wipe_and_remove_file(path);
        }
        return Err(err);
    }
    Ok(DaemonResponse::EmergencyRecoveryConfigured {
        status: project_emergency_policy_view(Some(policy)),
        invites: invite_views,
    })
}

/// Validates and writes a `CYGI1-...` Guardian Invite token to a brand-new `.coyote-guardian` file.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `invite_token` - Armored `CYGI1-...` Guardian Invite token.
/// * `out_path` - Proposed new file path outside protected directories.
/// * `now` - Monotonic timestamp for active-session verification.
///
/// # Returns
/// `Ok(DaemonResponse::PathWritten)` once written with `0600` permissions, or `Err(VaultError)`.
pub(super) fn save_guardian_invite_to_path(
    inner: &Arc<ServerInner>,
    invite_token: &SensitiveString,
    out_path: &Path,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let parsed =
        coyote_vault_core::emergency::GuardianInvitePayload::decode_token(invite_token.as_str())?;
    let canonical = parsed.encode_token()?;
    let (validated_out, profile_id, unlock_epoch) = validate_new_output(inner, out_path, now)?;
    lock_session(inner)?.with_vault_bound(
        Instant::now().max(now),
        profile_id,
        unlock_epoch,
        false,
        |_| Ok(()),
    )?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(canonical.len() + 1));
    bytes.extend_from_slice(canonical.as_bytes());
    bytes.push(b'\n');
    write_new_restricted_user_file(&validated_out, bytes.as_slice())?;
    Ok(DaemonResponse::PathWritten {
        path: validated_out,
    })
}

/// Disables Trusted Contact Emergency Recovery for the active vault, unlinking the superseded
/// `0x07` Emergency Capsule from `<data_dir>/<channel>/` and re-quantizing decoy chaff to `Quantum: 8`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Human `FactorCredentials` authorizing deactivation.
/// * `now` - Monotonic timestamp for session verification.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryStatus)` (`active: false`), or `Err(VaultError)`.
pub(super) fn disable_emergency_recovery(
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
    let now_unix = server_unix_seconds(inner)?;
    let (channel_hex, policy) = sync_write(inner, Instant::now().max(now), binding, |vault| {
        let channel_hex = vault.sync_channel_id_hex()?;
        let _ =
            vault.disable_emergency_recovery(prepared_creds.factors(Some(slot_id))?, now_unix)?;
        let policy = vault.emergency_policy()?;
        Ok((channel_hex, policy))
    })?;
    if let Ok(transport) = BlindSyncPool::new(data_dir.clone()) {
        let _ = purge_retired_emergency_capsules_daemon(
            inner,
            Instant::now().max(now),
            binding,
            &transport,
            &channel_hex,
        );
        if let Err(sync_err) = sync_pool(inner, &data_dir, binding, None) {
            ensure_sync_write_allowed(inner, binding)?;
            if let Ok(mut slot) = inner.last_sync_error.lock() {
                *slot = Some(format!(
                    "Emergency Recovery disabled locally; Vault Data Folder cleanup will retry automatically ({sync_err})."
                ));
            }
        }
    }
    ensure_sync_write_allowed(inner, binding)?;
    Ok(DaemonResponse::EmergencyRecoveryStatus {
        status: project_emergency_policy_view(policy),
    })
}

/// Accepts an armored `CYGI1-...` Guardian Invite token into the active unlocked vault.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `invite_token` - Armored `CYGI1-...` Guardian Invite token.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::GuardianPassAccepted)` with the persisted [`crate::protocol::GuardianPassView`],
/// or `Err(VaultError)` if locked, malformed, or addressed to a different vault's hybrid key.
pub(super) fn accept_guardian_invite_token(
    inner: &Arc<ServerInner>,
    invite_token: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let now_unix = server_unix_seconds(inner)?;
    let (pass_id, meta) = lock_session(inner)?.with_vault_mut(now, |vault| {
        vault.accept_guardian_invite(invite_token.as_str(), now_unix)
    })?;
    Ok(DaemonResponse::GuardianPassAccepted {
        pass: project_guardian_pass_view(inner, pass_id, &meta, now_unix),
    })
}

/// Reads a `.coyote-guardian` file from `input_path` and accepts its `CYGI1-...` Guardian Invite
/// into the bound unlocked vault.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `input_path` - Untrusted path to a `.coyote-guardian` invite file.
/// * `now` - Monotonic timestamp for active-session verification.
///
/// # Returns
/// `Ok(DaemonResponse::GuardianPassAccepted)` or `Err(VaultError)` on path, format, or key mismatch.
pub(super) fn accept_guardian_invite_from_path(
    inner: &Arc<ServerInner>,
    input_path: &Path,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let (validated_in, profile_id, unlock_epoch) = validate_input(inner, input_path, now)?;
    let raw_bytes = read_file_bounded(
        &validated_in,
        (coyote_vault_core::emergency::MAX_EMERGENCY_TOKEN_BYTES * 2) as u64,
    )?;
    let text = Zeroizing::new(
        std::str::from_utf8(raw_bytes.as_slice())
            .map_err(|_| VaultError::Serialization)?
            .to_owned(),
    );
    let now_unix = server_unix_seconds(inner)?;
    let (pass_id, meta) = lock_session(inner)?.with_vault_mut_bound(
        Instant::now().max(now),
        profile_id,
        unlock_epoch,
        false,
        |vault| vault.accept_guardian_invite(text.as_str(), now_unix),
    )?;
    Ok(DaemonResponse::GuardianPassAccepted {
        pass: project_guardian_pass_view(inner, pass_id, &meta, now_unix),
    })
}

/// Lists all Trusted Contact Passes (`RecordKind::GuardianPass`) held in the active unlocked vault.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::GuardianPasses)` sorted deterministically, or `Err(VaultError)` if locked.
pub(super) fn list_guardian_passes(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let now_unix = server_unix_seconds(inner)?;
    let passes = lock_session(inner)?.with_vault(now, Vault::list_guardian_passes)?;
    let views = passes
        .iter()
        .map(|(id, meta)| project_guardian_pass_view(inner, *id, meta, now_unix))
        .collect();
    Ok(DaemonResponse::GuardianPasses { passes: views })
}

/// Tombstones a `GuardianPass` in the active unlocked vault and removes any monotonic timer entry.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pass_id` - `GuardianPass` UUID to remove.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::Ack)` once deleted, or `Err(VaultError)` if locked or not found.
pub(super) fn delete_guardian_pass(
    inner: &Arc<ServerInner>,
    pass_id: Uuid,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let now_unix = server_unix_seconds(inner)?;
    lock_session(inner)?.with_vault_mut(now, |vault| {
        vault.delete_guardian_pass(&pass_id, now_unix)?;
        if let Ok(mut timers) = inner.guardian_claim_timers.lock() {
            timers.remove(&pass_id);
        }
        Ok(())
    })?;
    Ok(DaemonResponse::Ack)
}

/// Inspects a pasted `CYER1-...` recovery request against the contact's held `GuardianPass` records
/// without mutating vault state, deriving the 4-Word Safety Phrase and waiting-timer status.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pass_id` - Optional explicit `GuardianPass` UUID selected by the contact.
/// * `request_token` - Armored `CYER1-...` recovery request token.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryRequestInspected)` or `Err(VaultError)` on invalid token.
pub(super) fn inspect_emergency_recovery_request(
    inner: &Arc<ServerInner>,
    pass_id: Option<Uuid>,
    request_token: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let (req, recovery_pk) = coyote_vault_core::emergency::EmergencyRecoveryRequest::decode_token(
        request_token.as_str(),
    )?;
    let request_id = coyote_vault_core::emergency::compute_emergency_request_id(&recovery_pk);
    let sas_static = req.sas_words(&recovery_pk);
    let sas_words = sas_static.map(str::to_owned);
    let now_unix = server_unix_seconds(inner)?;

    let matched = lock_session(inner)?.with_vault(now, |vault| {
        if recovery_pk == *vault.public_key() {
            return Err(VaultError::Crypto(
                "recovery request public key cannot match the guardian vault identity",
            ));
        }
        let passes = vault.list_guardian_passes()?;
        if let Some(explicit_id) = pass_id {
            let meta = vault.get_guardian_pass(&explicit_id)?;
            if let Some(rid) = req.relationship_id
                && rid != meta.relationship_id
            {
                return Err(VaultError::AuthenticationFailed);
            }
            return Ok(Some((explicit_id, meta)));
        }
        if let Some(rid) = req.relationship_id {
            let mut by_rel = passes
                .into_iter()
                .filter(|(_, m)| m.relationship_id == rid)
                .collect::<Vec<_>>();
            if by_rel.len() == 1 {
                return Ok(by_rel.pop());
            }
            return Ok(None);
        }
        if passes.len() == 1 {
            let mut single = passes;
            return Ok(single.pop());
        }
        Ok(None)
    })?;

    let (
        matched_pass_id,
        relationship_id,
        owner_display_name,
        guardian_index,
        threshold,
        total_guardians,
        cooldown_hours,
        verification_question,
        active_claim_view,
        matches_active_claim,
    ) = match matched {
        Some((pid, meta)) => {
            let matches_claim = meta
                .active_claim
                .as_ref()
                .is_some_and(|c| bool::from(c.request_id.ct_eq(&request_id)));
            let claim_view = meta
                .active_claim
                .as_ref()
                .map(|c| project_pending_claim_view(inner, pid, meta.cooldown_hours, c, now_unix));
            (
                Some(pid),
                Some(meta.relationship_id),
                Some(meta.owner_display_name.clone()),
                Some(meta.guardian_index),
                Some(meta.threshold),
                Some(meta.total_guardians),
                Some(meta.cooldown_hours),
                meta.verification_question.clone(),
                claim_view,
                matches_claim,
            )
        }
        None => (
            None,
            req.relationship_id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        ),
    };

    Ok(DaemonResponse::EmergencyRecoveryRequestInspected {
        inspection: crate::protocol::EmergencyRequestInspectionView {
            pass_id: matched_pass_id,
            relationship_id,
            owner_display_name,
            guardian_index,
            threshold,
            total_guardians,
            cooldown_hours,
            verification_question,
            request_id_hex: coyote_vault_core::sync::hex_lower(&request_id),
            recovery_fingerprint: recovery_pk.short_fingerprint(),
            sas_words,
            requester_note: req.requester_note.clone(),
            active_claim: active_claim_view,
            matches_active_claim,
        },
    })
}

/// Verifies the contact's human Master Password (screening Distress PIN outside `Session`),
/// validates `CYER1`, and starts (or idempotently ratchets) the contact's waiting timer.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pass_id` - `GuardianPass` UUID being claimed.
/// * `request_token` - Armored `CYER1-...` recovery request token.
/// * `current` - Contact's human `FactorCredentials`.
/// * `now` - Monotonic timestamp for session verification.
///
/// # Returns
/// `Ok(DaemonResponse::GuardianPassUpdated)` with updated waiting-timer state, or `Err(VaultError)`.
pub(super) fn start_guardian_recovery_claim(
    inner: &Arc<ServerInner>,
    pass_id: Uuid,
    request_token: &SensitiveString,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&current.master_password)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let (req, recovery_pk) = coyote_vault_core::emergency::EmergencyRecoveryRequest::decode_token(
        request_token.as_str(),
    )?;
    let request_id = coyote_vault_core::emergency::compute_emergency_request_id(&recovery_pk);
    let sas_words = req.sas_words(&recovery_pk).map(str::to_owned);
    let now_unix = server_unix_seconds(inner)?;
    let current_offset = inner.simulated_clock_offset_secs.load(Ordering::SeqCst);

    let updated_meta = lock_session(inner)?.with_vault_mut_bound(
        Instant::now().max(now),
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            if recovery_pk == *vault.public_key() {
                return Err(VaultError::Crypto(
                    "recovery request public key cannot match the guardian vault identity",
                ));
            }
            let (pass, persisted_causal_floor) = vault.get_guardian_pass_with_floor(&pass_id)?;
            if let Some(rid) = req.relationship_id
                && rid != pass.relationship_id
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                < persisted_causal_floor
            {
                return Err(VaultError::Crypto(
                    "system clock moved backward during waiting period",
                ));
            }
            if let Some(ref existing) = pass.active_claim
                && bool::from(existing.request_id.ct_eq(&request_id))
            {
                let mut bounded_now = now_unix;
                if let Ok(timers) = inner.guardian_claim_timers.lock()
                    && let Some((stored_id, anchor_inst, anchor_offset, anchor_unix)) =
                        timers.get(&pass_id)
                    && bool::from(stored_id.ct_eq(&request_id))
                    && *anchor_unix >= existing.started_at_unix
                    && *anchor_unix >= persisted_causal_floor
                {
                    let mono_secs = i64::try_from(anchor_inst.elapsed().as_secs()).unwrap_or(0);
                    let offset_delta = current_offset.saturating_sub(*anchor_offset).max(0);
                    let max_plausible = anchor_unix
                        .saturating_add(mono_secs)
                        .saturating_add(offset_delta)
                        .saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS);
                    bounded_now = bounded_now.min(max_plausible).max(persisted_causal_floor);
                }
                let mut ratcheted = existing.clone();
                ratcheted.last_observed_unix = existing.last_observed_unix.max(bounded_now);
                let updated =
                    vault.update_guardian_pass_claim(&pass_id, Some(ratcheted), bounded_now)?;
                if let Ok(mut timers) = inner.guardian_claim_timers.lock() {
                    let min_valid_anchor = updated
                        .active_claim
                        .as_ref()
                        .map_or(persisted_causal_floor, |c| {
                            c.started_at_unix.max(persisted_causal_floor)
                        });
                    let needs_anchor =
                        timers
                            .get(&pass_id)
                            .is_none_or(|(stored_id, _, _, anchor_unix)| {
                                !bool::from(stored_id.ct_eq(&request_id))
                                    || *anchor_unix < min_valid_anchor
                            });
                    if needs_anchor {
                        let anchor_unix = updated
                            .active_claim
                            .as_ref()
                            .map_or(bounded_now, |c| c.last_observed_unix);
                        timers.insert(
                            pass_id,
                            (request_id, Instant::now(), current_offset, anchor_unix),
                        );
                    }
                }
                return Ok(updated);
            }
            let effective_start_unix = now_unix.max(persisted_causal_floor);
            let cooldown_secs = i64::from(pass.cooldown_hours).saturating_mul(3600);
            let unlocks_at_unix = effective_start_unix
                .checked_add(cooldown_secs)
                .ok_or(VaultError::Crypto("waiting timer timestamp overflow"))?;
            let fresh_claim = coyote_vault_core::emergency::PendingGuardianClaim {
                request_id,
                recovery_public_key: req.recovery_public_key.clone(),
                sas_words,
                requester_note: req.requester_note.clone(),
                started_at_unix: effective_start_unix,
                last_observed_unix: effective_start_unix,
                unlocks_at_unix,
            };
            let updated =
                vault.update_guardian_pass_claim(&pass_id, Some(fresh_claim), now_unix)?;
            if let Ok(mut timers) = inner.guardian_claim_timers.lock() {
                let anchor_unix = updated
                    .active_claim
                    .as_ref()
                    .map_or(effective_start_unix, |c| c.started_at_unix);
                timers.insert(
                    pass_id,
                    (request_id, Instant::now(), current_offset, anchor_unix),
                );
            }
            Ok(updated)
        },
    )?;

    Ok(DaemonResponse::GuardianPassUpdated {
        pass: project_guardian_pass_view(inner, pass_id, &updated_meta, now_unix),
    })
}

/// Verifies the contact's human Master Password, enforces both wall-clock and same-daemon monotonic
/// waiting-period completion (plus `-300s` clock-rollback detection), and exports a `CYEL1-...`
/// Locator Reply encrypted to the recovering device's ephemeral `PK_rec`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pass_id` - `GuardianPass` UUID.
/// * `request_token` - Armored `CYER1-...` recovery request token matching `active_claim`.
/// * `current` - Contact's human `FactorCredentials`.
/// * `now` - Monotonic timestamp for session verification.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyTokenIssued)` carrying `CYEL1-...`, or `Err(VaultError)` if the
/// waiting period is still active, clock skew occurred, or human authentication failed.
pub(super) fn export_guardian_locator_token(
    inner: &Arc<ServerInner>,
    pass_id: Uuid,
    request_token: &SensitiveString,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&current.master_password)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let (_req, recovery_pk) = coyote_vault_core::emergency::EmergencyRecoveryRequest::decode_token(
        request_token.as_str(),
    )?;
    let request_id = coyote_vault_core::emergency::compute_emergency_request_id(&recovery_pk);
    let now_unix = server_unix_seconds(inner)?;

    let token = lock_session(inner)?.with_vault_mut_bound(
        Instant::now().max(now),
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            let pass = vault.get_guardian_pass(&pass_id)?;
            let Some(mut claim) = pass.active_claim.clone() else {
                return Err(VaultError::Crypto(
                    "waiting timer has not been started for this recovery request",
                ));
            };
            if !bool::from(claim.request_id.ct_eq(&request_id)) {
                return Err(VaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                < claim.last_observed_unix
            {
                return Err(VaultError::Crypto(
                    "system clock moved backward during waiting period",
                ));
            }
            ensure_monotonic_guardian_timer_anchored(
                inner,
                pass_id,
                &claim,
                pass.cooldown_hours,
                now_unix,
            );
            let (mono_ready, _) = check_monotonic_guardian_timer(
                inner,
                pass_id,
                &request_id,
                claim.started_at_unix,
                pass.cooldown_hours,
            );
            if now_unix < claim.unlocks_at_unix || !mono_ready {
                return Err(VaultError::Crypto("waiting period has not elapsed yet"));
            }
            if now_unix > claim.last_observed_unix {
                claim.last_observed_unix = now_unix;
                let _ =
                    vault.update_guardian_pass_claim(&pass_id, Some(claim.clone()), now_unix)?;
            }
            let claim_pk = claim.recovery_public_key.to_public_key()?;
            vault.seal_guardian_locator_reply(&pass_id, &claim_pk)
        },
    )?;

    Ok(DaemonResponse::EmergencyTokenIssued {
        token: SensitiveString::new(token.as_str()),
    })
}

/// Verifies the contact's human Master Password, enforces `effective_cooldown_hours = max(pass, grant)`
/// against the Step-1 claim `started_at_unix` (and monotonic `Instant` without starting a second wait!),
/// unwraps this contact's Shamir share $y_i$, and re-encapsulates it to `PK_rec` as `CYRS1-...`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pass_id` - `GuardianPass` UUID.
/// * `challenge_token` - Armored `CYEC1-...` per-contact challenge ticket.
/// * `current` - Contact's human `FactorCredentials`.
/// * `now` - Monotonic timestamp for session verification.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyTokenIssued)` carrying `CYRS1-...`, or `Err(VaultError)`.
pub(super) fn approve_guardian_recovery_share(
    inner: &Arc<ServerInner>,
    pass_id: Uuid,
    challenge_token: &SensitiveString,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&current.master_password)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let (challenge, challenge_params, challenge_pk) =
        coyote_vault_core::emergency::EmergencyShareChallenge::decode_token(
            challenge_token.as_str(),
        )?;
    let challenge_req_id =
        coyote_vault_core::emergency::compute_emergency_request_id(&challenge_pk);
    let now_unix = server_unix_seconds(inner)?;

    let token = lock_session(inner)?.with_vault_mut_bound(
        Instant::now().max(now),
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            if challenge_pk == *vault.public_key() {
                return Err(VaultError::Crypto(
                    "recovery request public key cannot match the guardian vault identity",
                ));
            }
            let pass = vault.get_guardian_pass(&pass_id)?;
            if challenge.relationship_id != pass.relationship_id
                || challenge.grant.guardian_index != pass.guardian_index
            {
                return Err(VaultError::AuthenticationFailed);
            }
            let effective_cooldown_hours = pass
                .cooldown_hours
                .max(challenge.grant.policy_cooldown_hours);
            let claim_pk = match pass.active_claim.clone() {
                Some(mut claim) => {
                    if !bool::from(claim.request_id.ct_eq(&challenge_req_id)) {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                        < claim.last_observed_unix
                    {
                        return Err(VaultError::Crypto(
                            "system clock moved backward during waiting period",
                        ));
                    }
                    let effective_unlocks_at = claim
                        .started_at_unix
                        .checked_add(i64::from(effective_cooldown_hours).saturating_mul(3600))
                        .ok_or(VaultError::Crypto("waiting timer timestamp overflow"))?;
                    ensure_monotonic_guardian_timer_anchored(
                        inner,
                        pass_id,
                        &claim,
                        effective_cooldown_hours,
                        now_unix,
                    );
                    let (mono_ready, _) = check_monotonic_guardian_timer(
                        inner,
                        pass_id,
                        &challenge_req_id,
                        claim.started_at_unix,
                        effective_cooldown_hours,
                    );
                    if now_unix < effective_unlocks_at || !mono_ready {
                        return Err(VaultError::Crypto("waiting period has not elapsed yet"));
                    }
                    if now_unix > claim.last_observed_unix {
                        claim.last_observed_unix = now_unix;
                        let _ = vault.update_guardian_pass_claim(
                            &pass_id,
                            Some(claim.clone()),
                            now_unix,
                        )?;
                    }
                    claim.recovery_public_key.to_public_key()?
                }
                None => {
                    return Err(VaultError::Crypto(
                        "waiting timer has not been started for this recovery request",
                    ));
                }
            };
            vault.approve_guardian_share_challenge(
                &pass_id,
                &challenge,
                &challenge_params,
                &claim_pk,
            )
        },
    )?;

    Ok(DaemonResponse::EmergencyTokenIssued {
        token: SensitiveString::new(token.as_str()),
    })
}

/// Immediately cancels any active waiting-timer recovery claim on `pass_id` without requiring Step-Up.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pass_id` - `GuardianPass` UUID whose active claim is cleared.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::GuardianPassUpdated)` with `active_claim: None`, or `Err(VaultError)`.
pub(super) fn cancel_guardian_recovery_claim(
    inner: &Arc<ServerInner>,
    pass_id: Uuid,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let now_unix = server_unix_seconds(inner)?;
    let updated = lock_session(inner)?.with_vault_mut(now, |vault| {
        let meta = vault.update_guardian_pass_claim(&pass_id, None, now_unix)?;
        if let Ok(mut timers) = inner.guardian_claim_timers.lock() {
            timers.remove(&pass_id);
        }
        Ok(meta)
    })?;
    Ok(DaemonResponse::GuardianPassUpdated {
        pass: project_guardian_pass_view(inner, pass_id, &updated, now_unix),
    })
}

/// Resolves `<state_dir>/emergency-recovery/active.bin`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// `PathBuf` pointing to `<state_dir>/emergency-recovery/active.bin`.
pub(super) fn emergency_ceremony_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join("emergency-recovery").join("active.bin")
}

/// Stores or replaces the 256-bit AEAD key sealing `<state_dir>/emergency-recovery/active.bin`
/// inside `inner.keychain` (or `0600` headless fallback strictly when `!inner.keychain.is_available()`).
///
/// # Arguments
/// * `inner` - `ServerInner` owning `state_dir` and `keychain`.
/// * `key` - Page-locked 32-byte sealing key.
///
/// # Returns
/// `Ok(())` once durably stored and verified, or `Err(VaultError)`.
pub(super) fn store_ceremony_sealing_key(
    inner: &ServerInner,
    key: &LockedKey,
) -> Result<(), VaultError> {
    if inner.keychain.is_available() {
        inner.keychain.store_emergency_ceremony_key(key.expose())
    } else {
        crate::keychain::provider_distress::ceremony_fallback_store(&inner.state_dir, key.expose())
    }
}

/// Loads the 256-bit AEAD key sealing `<state_dir>/emergency-recovery/active.bin` into a [`LockedKey`].
///
/// # Arguments
/// * `inner` - `ServerInner` owning `state_dir` and `keychain`.
///
/// # Returns
/// `Ok(LockedKey)` or `Err(VaultError)` if absent or unreadable.
pub(super) fn load_ceremony_sealing_key(inner: &ServerInner) -> Result<LockedKey, VaultError> {
    let mut raw = if inner.keychain.is_available() {
        inner.keychain.load_emergency_ceremony_key().or_else(|_| {
            crate::keychain::provider_distress::ceremony_fallback_load(&inner.state_dir)
        })?
    } else {
        crate::keychain::provider_distress::ceremony_fallback_load(&inner.state_dir)?
    };
    LockedKey::from_mut_array(&mut raw)
}

/// Atomically seals and persists `ceremony` to Zone-1 `<state_dir>/emergency-recovery/active.bin` (`0600`).
///
/// # Arguments
/// * `inner` - `ServerInner` owning `state_dir` and `keychain` (caller holds `emergency_ceremony_lock`).
/// * `ceremony` - [`PersistedEmergencyCeremony`] state to encrypt and persist.
/// * `rotate_key` - When `true`, generates and stores a fresh 256-bit ceremony keychain key.
///
/// # Returns
/// `Ok(())` once durably written and replaced, or `Err(VaultError)`.
pub(super) fn save_active_emergency_ceremony(
    inner: &ServerInner,
    ceremony: &PersistedEmergencyCeremony,
    rotate_key: bool,
) -> Result<(), VaultError> {
    let sealing_key = if rotate_key {
        let fresh = LockedKey::generate()?;
        store_ceremony_sealing_key(inner, &fresh)?;
        fresh
    } else {
        load_ceremony_sealing_key(inner)?
    };
    let dest = emergency_ceremony_file_path(&inner.state_dir);
    let dir = dest
        .parent()
        .ok_or(VaultError::Crypto("invalid emergency ceremony directory"))?;
    create_private_directory(dir)?;
    if dest
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(VaultError::Crypto("invalid emergency ceremony state path"));
    }
    let json_plaintext =
        Zeroizing::new(serde_json::to_vec(ceremony).map_err(|_| VaultError::Serialization)?);
    let envelope = aead_seal_with_subkey(
        sealing_key.expose(),
        EMERGENCY_CEREMONY_STATE_SUBKEY,
        json_plaintext.as_slice(),
        EMERGENCY_CEREMONY_STATE_AAD,
    )?;
    let wire_bytes =
        Zeroizing::new(serde_json::to_vec(&envelope).map_err(|_| VaultError::Serialization)?);
    let temp = dir.join(format!(".active-{}.tmp", random_uuid()?));
    let outcome = (|| -> Result<(), VaultError> {
        write_new_private_file(&temp, wire_bytes.as_slice())?;
        crate::atomic_fs::replace_file(&temp, &dest)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = zero_wipe_and_remove_file(&temp);
    }
    outcome
}

/// Loads, decrypts, and validates `<state_dir>/emergency-recovery/active.bin`, automatically wiping
/// expired (`> 7` days) ceremony artifacts.
///
/// # Arguments
/// * `inner` - `ServerInner` owning `state_dir` and `keychain` (caller holds `emergency_ceremony_lock`).
///
/// # Returns
/// `Ok(Some(PersistedEmergencyCeremony))` when an unexpired valid ceremony exists, `Ok(None)` when
/// absent or expired, or `Err(VaultError)` on I/O or authentication failure.
pub(super) fn load_active_emergency_ceremony(
    inner: &ServerInner,
) -> Result<Option<PersistedEmergencyCeremony>, VaultError> {
    let dest = emergency_ceremony_file_path(&inner.state_dir);
    let meta = match fs::symlink_metadata(&dest) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(VaultError::Io(err)),
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_EMERGENCY_CEREMONY_FILE_BYTES
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let raw = read_file_bounded(&dest, MAX_EMERGENCY_CEREMONY_FILE_BYTES)?;
    let envelope: DerivedAeadEnvelope =
        serde_json::from_slice(&raw).map_err(|_| VaultError::AuthenticationFailed)?;
    let sealing_key = load_ceremony_sealing_key(inner)?;
    let plaintext = aead_open_with_subkey(
        sealing_key.expose(),
        EMERGENCY_CEREMONY_STATE_SUBKEY,
        &envelope,
        EMERGENCY_CEREMONY_STATE_AAD,
    )?;
    let ceremony: PersistedEmergencyCeremony =
        serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
    if ceremony.format_version != 1 {
        return Err(VaultError::AuthenticationFailed);
    }
    let now_unix = server_unix_seconds(inner)?;
    if now_unix > ceremony.expires_at_unix
        || now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
            < ceremony.created_at_unix
    {
        inner
            .emergency_ceremony_epoch
            .fetch_add(1, Ordering::SeqCst);
        distress::wipe_emergency_ceremony_artifacts(&inner.state_dir, inner.keychain.as_ref());
        return Ok(None);
    }
    Ok(Some(ceremony))
}

/// Decodes the 96-byte ephemeral `SK_rec` seed from `PersistedEmergencyCeremony` into a page-locked
/// [`coyote_vault_core::memory::LockedHybridSeed`] without expanding `ML-KEM-1024` matrices.
///
/// # Arguments
/// * `ceremony` - Active [`PersistedEmergencyCeremony`].
///
/// # Returns
/// `Ok(LockedHybridSeed)` or `Err(VaultError::AuthenticationFailed)`.
pub(super) fn ceremony_locked_seed(
    ceremony: &PersistedEmergencyCeremony,
) -> Result<coyote_vault_core::memory::LockedHybridSeed, VaultError> {
    let decoded = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(ceremony.recovery_seed_base64.as_bytes())
            .map_err(|_| VaultError::AuthenticationFailed)?,
    );
    let mut seed_arr = Zeroizing::new(
        <[u8; 96]>::try_from(decoded.as_slice()).map_err(|_| VaultError::AuthenticationFailed)?,
    );
    coyote_vault_core::memory::LockedHybridSeed::from_mut_array(&mut seed_arr)
}

/// Returns `(RecipientKeyBundle, HybridPublicKey)` for `ceremony`, reusing cached
/// `ceremony.recovery_public_key` when populated and deriving lazily from `recovery_seed_base64`
/// only when `None`.
///
/// # Arguments
/// * `ceremony` - Active [`PersistedEmergencyCeremony`].
///
/// # Returns
/// `Ok((RecipientKeyBundle, HybridPublicKey))` or `Err(VaultError::AuthenticationFailed)`.
pub(super) fn ceremony_public_key_bundle_and_key(
    ceremony: &PersistedEmergencyCeremony,
) -> Result<(RecipientKeyBundle, coyote_vault_core::pqc::HybridPublicKey), VaultError> {
    if let Some(ref cached_bundle) = ceremony.recovery_public_key {
        let pk = cached_bundle
            .to_public_key()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        return Ok((cached_bundle.clone(), pk));
    }
    let locked_seed = ceremony_locked_seed(ceremony)?;
    let pk = coyote_vault_core::pqc::derive_public_key_from_seed(&locked_seed);
    let bundle = RecipientKeyBundle::from_public_key(&pk);
    Ok((bundle, pk))
}

/// Decodes the 96-byte ephemeral `SK_rec` seed from `PersistedEmergencyCeremony` into a page-locked
/// [`coyote_vault_core::memory::LockedHybridSeed`] alongside its [`coyote_vault_core::pqc::HybridPublicKey`]
/// (reusing `ceremony.recovery_public_key` when cached to avoid redundant `ML-KEM-1024` keygen).
///
/// # Arguments
/// * `ceremony` - Active [`PersistedEmergencyCeremony`].
///
/// # Returns
/// `Ok((LockedHybridSeed, HybridPublicKey))` or `Err(VaultError::AuthenticationFailed)`.
pub(super) fn ceremony_hybrid_keypair(
    ceremony: &PersistedEmergencyCeremony,
) -> Result<
    (
        coyote_vault_core::memory::LockedHybridSeed,
        coyote_vault_core::pqc::HybridPublicKey,
    ),
    VaultError,
> {
    let locked_seed = ceremony_locked_seed(ceremony)?;
    let pk = match ceremony.recovery_public_key {
        Some(ref cached_bundle) => cached_bundle
            .to_public_key()
            .map_err(|_| VaultError::AuthenticationFailed)?,
        None => coyote_vault_core::pqc::derive_public_key_from_seed(&locked_seed),
    };
    Ok((locked_seed, pk))
}

/// Projects an optional [`PersistedEmergencyCeremony`] into an IPC [`crate::protocol::EmergencyCeremonyView`].
///
/// # Arguments
/// * `ceremony` - Optional active [`PersistedEmergencyCeremony`].
///
/// # Returns
/// `Ok(EmergencyCeremonyView)` with `CYER1`, 4-word SAS, per-contact `CYEC1` tickets, and quorum progress.
pub(super) fn project_emergency_ceremony_view(
    ceremony: Option<&PersistedEmergencyCeremony>,
) -> Result<crate::protocol::EmergencyCeremonyView, VaultError> {
    let Some(ceremony) = ceremony else {
        return Ok(crate::protocol::EmergencyCeremonyView::default());
    };
    let (pk_bundle, pk) = ceremony_public_key_bundle_and_key(ceremony)?;
    let relationship_id = ceremony
        .discovered
        .as_ref()
        .map(|d| d.capsule_body.relationship_id);
    let req = coyote_vault_core::emergency::EmergencyRecoveryRequest {
        version: 1,
        relationship_id: None,
        requester_note: ceremony.requester_note.clone(),
        recovery_public_key: pk_bundle.clone(),
    };
    let req_token = req.encode_token()?;
    let sas_words = req.sas_words(&pk).map(str::to_owned);
    let collected_indices: Vec<u8> = ceremony
        .collected_shares
        .iter()
        .map(|(idx, _)| *idx)
        .collect();

    let (
        locator_applied,
        policy_epoch,
        threshold,
        total_guardians,
        cooldown_hours,
        challenges,
        ready_to_complete,
    ) = if let Some(ref disc) = ceremony.discovered {
        let body = &disc.capsule_body;
        let mut challenge_views = Vec::with_capacity(body.guardian_grants.len());
        for grant in &body.guardian_grants {
            let challenge = coyote_vault_core::emergency::EmergencyShareChallenge {
                version: 1,
                relationship_id: body.relationship_id,
                policy_epoch: body.policy_epoch,
                threshold: body.threshold,
                total_guardians: body.total_guardians,
                blind_channel_id: body.blind_channel_id,
                object_bytes: body.object_bytes,
                grant: grant.clone(),
                recovery_public_key: pk_bundle.clone(),
            };
            let encoded_challenge = challenge.encode_token()?;
            challenge_views.push(crate::protocol::GuardianChallengeView {
                guardian_index: grant.guardian_index,
                recipient_fingerprint: coyote_vault_core::sync::hex_lower(
                    &grant.recipient_fingerprint,
                ),
                policy_cooldown_hours: grant.policy_cooldown_hours,
                challenge_token: SensitiveString::new(encoded_challenge.as_str()),
                reply_received: collected_indices.contains(&grant.guardian_index),
            });
        }
        let ready = ceremony.collected_shares.len() >= usize::from(body.threshold);
        (
            true,
            Some(body.policy_epoch),
            Some(body.threshold),
            Some(body.total_guardians),
            Some(body.cooldown_hours),
            challenge_views,
            ready,
        )
    } else {
        (false, None, None, None, None, Vec::new(), false)
    };

    Ok(crate::protocol::EmergencyCeremonyView {
        active: true,
        data_dir: Some(ceremony.data_dir.clone()),
        requester_note: ceremony.requester_note.clone(),
        request_token: Some(SensitiveString::new(req_token.as_str())),
        recovery_fingerprint: Some(pk.short_fingerprint()),
        sas_words: Some(sas_words),
        created_at_unix: Some(ceremony.created_at_unix),
        expires_at_unix: Some(ceremony.expires_at_unix),
        locator_applied,
        relationship_id,
        policy_epoch,
        threshold,
        total_guardians,
        cooldown_hours,
        challenges,
        collected_guardian_indices: collected_indices,
        ready_to_complete,
    })
}

/// Starts a fresh pre-auth emergency recovery ceremony (`BeginEmergencyRecoveryCeremony`),
/// generating a fresh 96-byte hybrid `SK_rec` seed, sealing `active.bin`, and returning `CYER1` + 4-word SAS.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `raw_data_dir` - User-selected Vault Data Folder path.
/// * `requester_note` - Optional short requester note (`<= 80` chars).
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus)` or `Err(VaultError)`.
pub(super) fn begin_emergency_recovery_ceremony(
    inner: &Arc<ServerInner>,
    raw_data_dir: &Path,
    requester_note: Option<&str>,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let canonical_data_dir =
        validate_data_dir_isolation(raw_data_dir, &inner.state_dir, &inner.runtime_dir, false)?;
    let cleaned_note = requester_note
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(ref note) = cleaned_note
        && (note.chars().count() > 80
            || note
                .chars()
                .any(|c| c.is_control() || coyote_vault_core::envelope::is_bidi_control(c)))
    {
        return Err(VaultError::Crypto(
            "invalid emergency recovery requester note",
        ));
    }
    let sk_rec = coyote_vault_core::memory::LockedHybridSeed::generate()?;
    let pk_rec = coyote_vault_core::pqc::derive_public_key_from_seed(&sk_rec);
    let pk_bundle = RecipientKeyBundle::from_public_key(&pk_rec);
    let now_unix = server_unix_seconds(inner)?;
    let expires_at_unix = now_unix
        .checked_add(EMERGENCY_CEREMONY_TTL_SECS)
        .ok_or(VaultError::Crypto("ceremony expiry timestamp overflow"))?;
    let ceremony = PersistedEmergencyCeremony {
        format_version: 1,
        data_dir: canonical_data_dir,
        requester_note: cleaned_note,
        created_at_unix: now_unix,
        expires_at_unix,
        recovery_seed_base64: Zeroizing::new(STANDARD_NO_PAD.encode(sk_rec.expose())),
        recovery_public_key: Some(pk_bundle),
        discovered: None,
        collected_shares: Vec::new(),
    };
    let _guard = inner
        .emergency_ceremony_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    inner
        .emergency_ceremony_epoch
        .fetch_add(1, Ordering::SeqCst);
    save_active_emergency_ceremony(inner, &ceremony, true)?;
    let view = project_emergency_ceremony_view(Some(&ceremony))?;
    Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus {
        ceremony: Box::new(view),
    })
}

/// Resumes an existing unexpired pre-auth emergency recovery ceremony from `<state_dir>/emergency-recovery/active.bin`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus)` (`active: false` if none exists), or `Err(VaultError)`.
pub(super) fn resume_emergency_recovery_ceremony(
    inner: &Arc<ServerInner>,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let _guard = inner
        .emergency_ceremony_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let mut loaded = load_active_emergency_ceremony(inner)?;
    if let Some(ref mut ceremony) = loaded
        && ceremony.recovery_public_key.is_none()
    {
        let (bundle, _) = ceremony_public_key_bundle_and_key(ceremony)?;
        ceremony.recovery_public_key = Some(bundle);
        let _ = save_active_emergency_ceremony(inner, ceremony, false);
    }
    let view = project_emergency_ceremony_view(loaded.as_ref())?;
    Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus {
        ceremony: Box::new(view),
    })
}

/// Applies a contact's `CYEL1-...` Locator Reply to the active recovery ceremony: decapsulates
/// $K_{\text{loc}}$ using `SK_rec`, locates the highest-`policy_epoch` authenticated `0x07`
/// Emergency Capsule in `<data_dir>`, persists its grants in `active.bin`, zeroizes $K_{\text{loc}}$,
/// and returns per-contact `CYEC1-...` challenge tickets.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `locator_token` - Armored `CYEL1-...` Locator Reply from any 1 contact.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus)` with `CYEC1` tickets, or `Err(VaultError)`.
pub(super) fn apply_emergency_locator_token(
    inner: &Arc<ServerInner>,
    locator_token: &SensitiveString,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let reply =
        coyote_vault_core::emergency::EmergencyLocatorReply::decode_token(locator_token.as_str())?;
    let (ceremony_data_dir, expected_req_id, reply_relationship_id, mut locator_key) = {
        let _guard = inner
            .emergency_ceremony_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
        let Some(mut ceremony) = load_active_emergency_ceremony(inner)? else {
            return Err(VaultError::Crypto(
                "no active emergency recovery ceremony on this device",
            ));
        };
        let (sk_rec, pk_rec) = ceremony_hybrid_keypair(&ceremony)?;
        if ceremony.recovery_public_key.is_none() {
            ceremony.recovery_public_key = Some(RecipientKeyBundle::from_public_key(&pk_rec));
            let _ = save_active_emergency_ceremony(inner, &ceremony, false);
        }
        let req_id = coyote_vault_core::emergency::compute_emergency_request_id(&pk_rec);
        let (rel_id, loc_key) = reply.open(&sk_rec, &pk_rec)?;
        (ceremony.data_dir.clone(), req_id, rel_id, loc_key)
    };
    let validated_dir = validate_data_dir_isolation(
        &ceremony_data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let transport = BlindSyncPool::new(validated_dir)?;
    let found_res = transport.find_latest_emergency_capsule(&locator_key);
    zeroize::Zeroize::zeroize(&mut locator_key);
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let (normalized_root, channel_hex, frame, body) = found_res?;
    if body.relationship_id != reply_relationship_id {
        return Err(VaultError::AuthenticationFailed);
    }
    let canonical_root = validate_data_dir_isolation(
        &normalized_root,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let _guard = inner
        .emergency_ceremony_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let Some(mut ceremony) = load_active_emergency_ceremony(inner)? else {
        return Err(VaultError::Crypto(
            "no active emergency recovery ceremony on this device",
        ));
    };
    let (bundle_after, pk_after) = ceremony_public_key_bundle_and_key(&ceremony)?;
    if ceremony.recovery_public_key.is_none() {
        ceremony.recovery_public_key = Some(bundle_after);
    }
    let after_req_id = coyote_vault_core::emergency::compute_emergency_request_id(&pk_after);
    if !bool::from(after_req_id.ct_eq(&expected_req_id)) {
        return Err(VaultError::AuthenticationFailed);
    }
    let preserve_shares = ceremony.discovered.as_ref().is_some_and(|prev| {
        prev.capsule_object_id == frame.id
            && prev.capsule_body.policy_epoch == body.policy_epoch
            && prev.capsule_body.relationship_id == body.relationship_id
    });
    ceremony.data_dir = canonical_root;
    ceremony.discovered = Some(DiscoveredEmergencyCapsule {
        channel_hex,
        capsule_object_id: frame.id,
        capsule_body: body,
    });
    if !preserve_shares {
        zeroize::Zeroize::zeroize(&mut ceremony.collected_shares);
        ceremony.collected_shares.clear();
    }
    save_active_emergency_ceremony(inner, &ceremony, false)?;
    let view = project_emergency_ceremony_view(Some(&ceremony))?;
    Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus {
        ceremony: Box::new(view),
    })
}

/// Decapsulates and records a contact's `CYRS1-...` Share Reply into `active.bin`, deduplicating
/// by `guardian_index` and reporting quorum readiness (`collected >= threshold`).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `reply_token` - Armored `CYRS1-...` Share Reply from a contact.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus)` or `Err(VaultError)`.
pub(super) fn submit_emergency_share_reply(
    inner: &Arc<ServerInner>,
    reply_token: &SensitiveString,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let reply =
        coyote_vault_core::emergency::EmergencyShareReply::decode_token(reply_token.as_str())?;
    let _guard = inner
        .emergency_ceremony_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let Some(mut ceremony) = load_active_emergency_ceremony(inner)? else {
        return Err(VaultError::Crypto(
            "no active emergency recovery ceremony on this device",
        ));
    };
    let (sk_rec, pk_rec) = ceremony_hybrid_keypair(&ceremony)?;
    if ceremony.recovery_public_key.is_none() {
        ceremony.recovery_public_key = Some(RecipientKeyBundle::from_public_key(&pk_rec));
    }
    let expected_req_id = coyote_vault_core::emergency::compute_emergency_request_id(&pk_rec);
    if !bool::from(reply.request_id.ct_eq(&expected_req_id)) {
        return Err(VaultError::AuthenticationFailed);
    }
    let Some(ref disc) = ceremony.discovered else {
        return Err(VaultError::Crypto(
            "apply a contact Locator Token (CYEL1) before submitting recovery shares",
        ));
    };
    if reply.relationship_id != disc.capsule_body.relationship_id
        || reply.policy_epoch != disc.capsule_body.policy_epoch
        || !disc
            .capsule_body
            .guardian_grants
            .iter()
            .any(|g| g.guardian_index == reply.guardian_index)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let expected_params = coyote_vault_core::emergency::EmergencyCapsuleParams {
        relationship_id: disc.capsule_body.relationship_id,
        policy_epoch: disc.capsule_body.policy_epoch,
        threshold: disc.capsule_body.threshold,
        total_guardians: disc.capsule_body.total_guardians,
        cooldown_hours: disc.capsule_body.cooldown_hours,
        blind_channel_id: disc.capsule_body.blind_channel_id,
        object_bytes: disc.capsule_body.object_bytes,
    };
    let (guardian_index, share_bytes) = reply.open(&expected_params, &sk_rec, &pk_rec)?;
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    if let Some(existing) = ceremony
        .collected_shares
        .iter_mut()
        .find(|(idx, _)| *idx == guardian_index)
    {
        existing.1 = *share_bytes;
    } else {
        ceremony
            .collected_shares
            .push((guardian_index, *share_bytes));
        ceremony.collected_shares.sort_by_key(|(idx, _)| *idx);
    }
    save_active_emergency_ceremony(inner, &ceremony, false)?;
    let view = project_emergency_ceremony_view(Some(&ceremony))?;
    Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus {
        ceremony: Box::new(view),
    })
}

/// Cancels any active pre-auth emergency recovery ceremony on this device, zero-wiping `active.bin`
/// and deleting the `coyote-emergency-ceremony` keychain key.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
///
/// # Returns
/// `Ok(DaemonResponse::Ack)`.
pub(super) fn cancel_emergency_recovery_ceremony(
    inner: &Arc<ServerInner>,
) -> Result<DaemonResponse, VaultError> {
    let _guard = inner
        .emergency_ceremony_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    inner
        .emergency_ceremony_epoch
        .fetch_add(1, Ordering::SeqCst);
    distress::wipe_emergency_ceremony_artifacts(&inner.state_dir, inner.keychain.as_ref());
    Ok(DaemonResponse::Ack)
}

/// Completes a quorum-satisfied Trusted Contact Emergency Recovery ceremony (`CompleteEmergencyRecovery`):
/// combines $t$ Shamir shares over $GF(2^8)$, authenticates `BootstrapPayload`, ingests all personal,
/// CAS attachment, and post-quantum `SharedFolder` frames from `<old_channel>`, executes an immediate
/// two-phase `RotateRecoveryKit` cutover to `<new_channel>` (`new_recovery_seed`, new `0x01` Setup
/// Capsule under `new_master_password`, `0x03` checkpoint, and refreshed `0x07` Emergency Capsule at
/// `policy_epoch + 1`), binds every persistence step to `start_distress_epoch`, adopts the unlocked
/// session, zero-wipes `active.bin`, and returns the brand-new `CYQ1` Recovery Kit for confirmation.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `options` - [`CompleteEmergencyOptions`] specifying new Master Password, Device Key destination, and biometric opt-in.
/// * `now` - Monotonic timestamp for session adoption.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryCompleted)` (rolling back `<new_channel>`, staged keys, and
/// `.vault` caches on failure or concurrent Distress), or `Err(VaultError)`.
pub(super) fn complete_emergency_recovery(
    inner: &Arc<ServerInner>,
    options: CompleteEmergencyOptions<'_>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    let entry_registry_stamps = snapshot_registry_cache_stamps(&inner.state_dir);
    prepare_bootstrap_distress_guard(inner, start_distress_epoch)?;
    validate_master_password(options.new_master_password)?;
    if options.remember_in_keychain && !inner.keychain.is_available() {
        return Err(VaultError::InvalidKeyfile(
            "system keychain is unavailable".into(),
        ));
    }
    if options.remember_in_keychain && options.keyfile_path.is_some() {
        return Err(VaultError::InvalidKeyfile(
            "keychain recovery cannot also write a disk keyfile".into(),
        ));
    }

    if inner
        .emergency_ceremony_completing
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err(VaultError::Crypto(
            "emergency recovery completion is already in progress",
        ));
    }
    struct CeremonyCompletingGuard<'a>(&'a AtomicBool);
    impl Drop for CeremonyCompletingGuard<'_> {
        /// Releases `emergency_ceremony_completing` on every normal or error exit path.
        ///
        /// # Arguments
        /// * `&mut self` - Dropping [`CeremonyCompletingGuard`].
        ///
        /// # Returns
        /// `()`.
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
    let _completing_guard = CeremonyCompletingGuard(&inner.emergency_ceremony_completing);

    let (
        start_ceremony_epoch,
        ceremony_data_dir,
        old_channel_hex,
        capsule_object_id,
        capsule_body,
        shares,
    ) = {
        let _guard = inner
            .emergency_ceremony_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
        let Some(ceremony) = load_active_emergency_ceremony(inner)? else {
            return Err(VaultError::Crypto(
                "no active emergency recovery ceremony on this device",
            ));
        };
        let Some(ref disc) = ceremony.discovered else {
            return Err(VaultError::Crypto(
                "emergency locator token has not been applied yet",
            ));
        };
        if ceremony.collected_shares.len() < usize::from(disc.capsule_body.threshold) {
            return Err(VaultError::Crypto(
                "insufficient Trusted Contact recovery shares collected for threshold",
            ));
        }
        (
            inner.emergency_ceremony_epoch.load(Ordering::SeqCst),
            ceremony.data_dir.clone(),
            disc.channel_hex.clone(),
            disc.capsule_object_id,
            disc.capsule_body.clone(),
            Zeroizing::new(ceremony.collected_shares.clone()),
        )
    };
    let ensure_ceremony_intact = || -> Result<(), VaultError> {
        ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
        if inner.emergency_ceremony_epoch.load(Ordering::SeqCst) != start_ceremony_epoch {
            return Err(VaultError::Crypto(
                "emergency recovery ceremony was canceled or replaced",
            ));
        }
        Ok(())
    };

    let k_emg = coyote_vault_core::emergency::shamir_combine_key(
        shares.as_slice(),
        capsule_body.threshold,
    )?;
    let bootstrap_payload =
        coyote_vault_core::emergency::unseal_emergency_bootstrap(&capsule_body, &k_emg)?;
    let canonical_data_dir = validate_data_dir_isolation(
        &ceremony_data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let transport = BlindSyncPool::new(canonical_data_dir.clone())?;
    let on_disk_capsule = transport.object_path(&old_channel_hex, &capsule_object_id)?;
    let capsule_meta =
        fs::symlink_metadata(&on_disk_capsule).map_err(|_| VaultError::AuthenticationFailed)?;
    if capsule_meta.file_type().is_symlink()
        || !capsule_meta.is_file()
        || capsule_meta.len() != u64::from(bootstrap_payload.object_bytes)
    {
        return Err(VaultError::AuthenticationFailed);
    }

    flush_profile_before_switch(inner, None, now)?;

    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let existing_profile = registry
        .find_by_data_dir_and_channel(&canonical_data_dir, &old_channel_hex)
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
                "recovery requires a new, unused .key file path".into(),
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

    let kdf_profile = sync_bootstrap_profile(inner);
    let params = fresh_kdf_params(inner)?;
    let generated_material = generate_keyfile_bytes()?;
    let generated_factor = derive_keyfile_slices_factor(&[generated_material.as_bytes()])?;
    let new_password_secret = SecretString::from(options.new_master_password.as_str().to_owned());

    let mut vault = Vault::create_from_emergency_bootstrap(
        &target_cache_path,
        options.new_master_password.as_str().as_bytes(),
        &bootstrap_payload,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: params,
            keyfile_factor: &generated_factor,
            profile: coyote_vault_core::sync::BootstrapKdfProfile::Testing,
        },
    )?;

    let mut published_new_channel: Option<String> = None;
    let cutover_outcome = (|| -> Result<
        (
            usize,
            usize,
            String,
            coyote_vault_core::recovery_qr::RecoveryQrBundle,
        ),
        VaultError,
    > {
        ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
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
        let has_empty_pending = vault
            .sync_state()?
            .pending_file_manifests
            .values()
            .any(|manifest| manifest.total_size == 0);
        if !pending.is_empty() || has_empty_pending {
            let blobs = transport.read_blobs(&old_channel_hex, &pending)?;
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
        let _ = vault.clear_unmaterialized_pending_files_for_emergency_cutover()?;
        let imported_items = vault.item_count()?;
        let imported_files = vault.file_count()?;

        let _ = capsule_body
            .policy_epoch
            .checked_add(1)
            .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
        let slot_for_cutover = vault.unlocked_via_slot_id();
        let prepared = vault.prepare_recovery_kit_rotation_for_cutover(
            UnlockFactors {
                master_password: &new_password_secret,
                keyfile_factor: &generated_factor,
                hardware_provider: None,
                target_slot_id: Some(slot_for_cutover),
            },
            kdf_profile,
            Some((capsule_body.relationship_id, capsule_body.policy_epoch)),
        )?;
        let object_bytes = prepared.channel_secrets.object_bytes;
        ensure_ceremony_intact()?;
        if prepared.new_channel_id_hex != prepared.old_channel_id_hex {
            published_new_channel = Some(prepared.new_channel_id_hex.clone());
        }
        transport.write_object_for_bytes(
            &prepared.new_channel_id_hex,
            &prepared.capsule,
            object_bytes,
        )?;
        for blob in &prepared.checkpoint.blobs {
            ensure_ceremony_intact()?;
            transport.write_cas_object_for_bytes(
                &prepared.new_channel_id_hex,
                &blob.frame,
                object_bytes,
                |existing| open_cas_blob(&prepared.channel_secrets, &existing.id, existing).is_ok(),
            )?;
        }
        for frame in &prepared.checkpoint.frames {
            ensure_ceremony_intact()?;
            transport.write_object_for_bytes(&prepared.new_channel_id_hex, frame, object_bytes)?;
        }
        let mut new_structured = BTreeSet::new();
        new_structured.insert(prepared.capsule.id);
        new_structured.extend(prepared.checkpoint.token.object_ids.iter().copied());
        new_structured.extend(prepared.checkpoint.blobs.iter().map(|b| b.frame.id));
        if let Some(ref emg_frame) = prepared.emergency_capsule {
            ensure_ceremony_intact()?;
            transport.write_object_for_bytes(
                &prepared.new_channel_id_hex,
                emg_frame,
                object_bytes,
            )?;
            new_structured.insert(emg_frame.id);
        }
        let maintenance = transport.ensure_pool_quantized_with_hook_guarded(
            &prepared.new_channel_id_hex,
            &new_structured,
            &BTreeSet::new(),
            object_bytes,
            |_| Ok(()),
            ensure_ceremony_intact,
        )?;
        let new_channel_hex = prepared.new_channel_id_hex.clone();
        let qr_bundle = vault.commit_recovery_kit_rotation(prepared, &maintenance.created)?;
        Ok((imported_items, imported_files, new_channel_hex, qr_bundle))
    })();

    let (imported_items, imported_files, new_channel_hex, qr_bundle) = match cutover_outcome {
        Ok(result) => result,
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
                let _ceremony_guard = inner
                    .emergency_ceremony_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                distress::wipe_emergency_ceremony_artifacts(
                    &inner.state_dir,
                    inner.keychain.as_ref(),
                );
                return Err(VaultError::AuthenticationFailed);
            }
            if let Some(ref staged_ch) = published_new_channel {
                let _ = transport.purge_channel_guarded(staged_ch, || {
                    ensure_bootstrap_distress_intact(inner, start_distress_epoch)
                });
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
                    let _ceremony_guard = inner
                        .emergency_ceremony_lock
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    distress::wipe_emergency_ceremony_artifacts(
                        &inner.state_dir,
                        inner.keychain.as_ref(),
                    );
                    return Err(VaultError::AuthenticationFailed);
                }
                if let Some(ref staged_ch) = published_new_channel {
                    let _ = transport.purge_channel_guarded(staged_ch, || {
                        ensure_bootstrap_distress_intact(inner, start_distress_epoch)
                    });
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
            ensure_ceremony_intact()?;
            if options.remember_in_keychain {
                inner
                    .keychain
                    .store_slot_key(&slot_id, generated_material.as_str())?;
                enrolled_in_keychain = true;
            } else if let Some(explicit) = &explicit_disk_key_path {
                write_new_restricted_user_file(explicit, generated_material.as_bytes())?;
                wrote_explicit_key = true;
            }
            let now_unix = server_unix_seconds(inner)?;
            let due_at = vault.record_master_password_verified(now_unix)?;
            let entry = VaultProfileEntry {
                profile_id,
                display_name,
                data_dir: canonical_data_dir,
                blind_channel_id: new_channel_hex.clone(),
                cache_vault_path: target_cache_path.clone(),
                last_opened_unix: now_unix,
                master_password_due_at_unix: Some(due_at),
                force_master_password_unlock: false,
            };
            let _reg_guard = inner
                .profile_registry_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            ensure_ceremony_intact()?;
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
                    latest_registry.find_by_data_dir_and_channel(&entry.data_dir, &old_channel_hex)
                })
                .cloned()
                .or_else(|| existing_profile.clone());
            if prior_cache_stamp.is_none()
                && let Some(ref prev) = superseded_previous
            {
                prior_cache_stamp = snapshot_existing_cache_stamp(&prev.cache_vault_path);
            }
            if let Some(ref prev) = superseded_previous
                && prev.profile_id != entry.profile_id
            {
                let _ = latest_registry.remove(&prev.profile_id);
            }
            latest_registry.upsert(entry.clone());
            latest_registry.save(&inner.state_dir)?;
            Ok((entry, now_unix, superseded_previous))
        })();

    let (entry, now_unix, superseded_previous) = match commit_result {
        Ok(committed) => committed,
        Err(error) => {
            drop(vault);
            let external_shred = {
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
                let shred = same_vault_shred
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
                shred
            };
            if external_shred || bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
                let _ceremony_guard = inner
                    .emergency_ceremony_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                distress::wipe_emergency_ceremony_artifacts(
                    &inner.state_dir,
                    inner.keychain.as_ref(),
                );
                return Err(VaultError::AuthenticationFailed);
            }
            if let Some(ref staged_ch) = published_new_channel {
                let _ = transport.purge_channel_guarded(staged_ch, || {
                    ensure_bootstrap_distress_intact(inner, start_distress_epoch)
                });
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
    let mut adopted_epoch: Option<u64> = None;
    let adopt_outcome = (|| -> Result<(Uuid, Vec<Uuid>), VaultError> {
        let _sync_guard =
            lock_sync_for_profile_timeout(inner, profile_id, Duration::from_millis(500));
        let mut session = lock_session(inner)?;
        ensure_ceremony_intact()?;
        let prev_pid = session.peek_resident_profile_and_keyfiles().0;
        if session.state() != SessionState::ColdLocked {
            let _ = session.lock(true, now);
        }
        let (slot_id_adopted, _) = session.adopt_vault(
            vault,
            entry.clone(),
            new_password_secret,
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

    let rollback_post_commit_recovery =
        |adopted_ep: Option<u64>, enrolled_bio: Option<Uuid>, force_distress_wipe: bool| {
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
            if closed_adopted_session || adopted_ep.is_some() {
                inner.wait_for_inflight_sync_bounded(&[profile_id], Duration::from_millis(500));
            }
            let any_stage1_shredded = {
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
                let same_vault_shredded =
                    target_stage1_shredded || same_profile_prior_stage1_shredded;
                let same_vault_stage2_shredded =
                    target_stage2_shredded || same_profile_prior_stage2_shredded;
                let prior_stage1_shredded =
                    any_snapshotted_cache_shredded(inner, &entry_registry_stamps, None)
                        || same_profile_prior_stage1_shredded;
                let shredded = target_stage1_shredded || prior_stage1_shredded;
                if shredded {
                    inner.bump_distress_wipe_epoch();
                }
                {
                    let _reg_guard = inner
                        .profile_registry_lock
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let mut still_owns_profile_entry = true;
                    if let Ok(mut reg) = VaultProfileRegistry::load(&inner.state_dir) {
                        still_owns_profile_entry = reg.get(&profile_id).is_some_and(|cur| {
                            paths_equal(&cur.cache_vault_path, &target_cache_path)
                        });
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
                                            let _ =
                                                inner.keychain.delete_slot_key(&old_slot.slot_id);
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
                                if restored.profile_id != profile_id {
                                    let _ = reg.remove(&profile_id);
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
                shredded
            };
            if force_distress_wipe
                || any_stage1_shredded
                || bootstrap_interrupted_by_distress(inner, start_distress_epoch)
            {
                let _ceremony_guard = inner
                    .emergency_ceremony_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                distress::wipe_emergency_ceremony_artifacts(
                    &inner.state_dir,
                    inner.keychain.as_ref(),
                );
            } else if let Some(ref staged_ch) = published_new_channel {
                let _ = transport.purge_channel_guarded(staged_ch, || {
                    ensure_bootstrap_distress_intact(inner, start_distress_epoch)
                });
            }
        };

    let (slot_id_adopted, mut pending_forced_adopt) = match adopt_outcome {
        Ok(adopted) => adopted,
        Err(error) => {
            rollback_post_commit_recovery(adopted_epoch, None, false);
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

    let mut biometric_enrolled = false;
    let mut enrolled_biometric_slot: Option<Uuid> = None;
    if options.enroll_biometric_requested {
        let current = FactorCredentials {
            master_password: SensitiveString::new(options.new_master_password.as_str()),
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

    let recovery_disk_key_missing = || {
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
    let recovery_interrupted_by_distress = |check_prior: bool| {
        let missing_key = recovery_disk_key_missing();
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
    if recovery_interrupted_by_distress(true) {
        rollback_post_commit_recovery(adopted_epoch, enrolled_biometric_slot, true);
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
            if recovery_interrupted_by_distress(true) {
                drop(_artifact_guard);
                rollback_post_commit_recovery(adopted_epoch, enrolled_biometric_slot, true);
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
        || recovery_interrupted_by_distress(false)
    {
        rollback_post_commit_recovery(adopted_epoch, enrolled_biometric_slot, true);
        return Err(VaultError::AuthenticationFailed);
    }

    {
        let _ceremony_guard = inner
            .emergency_ceremony_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.emergency_ceremony_epoch.load(Ordering::SeqCst) == start_ceremony_epoch {
            inner
                .emergency_ceremony_epoch
                .fetch_add(1, Ordering::SeqCst);
            distress::wipe_emergency_ceremony_artifacts(&inner.state_dir, inner.keychain.as_ref());
        }
    }

    Ok(DaemonResponse::EmergencyRecoveryCompleted {
        profile: profile_to_view(&entry, Some(profile_id)),
        slot_id,
        recovery_qr: recovery_qr_view(&qr_bundle),
        imported_items,
        imported_files,
        used_keychain: enrolled_in_keychain,
        keyfile_path: effective_disk_key_path,
        biometric_enrolled,
    })
}
