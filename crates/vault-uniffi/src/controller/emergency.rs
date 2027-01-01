// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Trusted Contact Emergency Recovery (`ADR-036`) mobile ceremony persistence,
//! monotonic waiting-period timer guards, and status projection helpers.
//!
//! Protects Zone-1 `active.bin` recovery state with `-300s` clock-rollback bounds.

use super::*;

/// Discovered `0x07` Emergency Capsule stored inside [`PersistedMobileEmergencyCeremony`].
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct DiscoveredMobileEmergencyCapsule {
    pub(super) channel_hex: String,
    pub(super) capsule_object_id: [u8; 16],
    pub(super) capsule_body: EmergencyCapsuleBody,
}

/// Sealed pre-auth Trusted Contact Emergency Recovery state persisted at
/// `<state_dir>/emergency-recovery/active.bin`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct PersistedMobileEmergencyCeremony {
    #[zeroize(skip)]
    pub(super) format_version: u8,
    pub(super) requester_note: Option<String>,
    #[zeroize(skip)]
    pub(super) created_at_unix: i64,
    #[zeroize(skip)]
    pub(super) expires_at_unix: i64,
    pub(super) recovery_seed_base64: Zeroizing<String>,
    #[serde(default)]
    pub(super) recovery_public_key: Option<RecipientKeyBundle>,
    pub(super) discovered: Option<DiscoveredMobileEmergencyCapsule>,
    pub(super) collected_shares: Vec<(u8, [u8; 32])>,
}

/// Extracts the 32-byte `SHA-384/256` prefix from a 48-byte emergency request identifier for
/// indexing in `guardian_claim_timers`.
///
/// # Arguments
/// * `request_id` - 48-byte `SHA-384` request ID from [`compute_emergency_request_id`].
///
/// # Returns
/// * 32-byte prefix array (`[u8; 32]`).
pub(super) fn request_anchor_key(request_id: &[u8; 48]) -> [u8; 32] {
    let mut key = [0u8; 32];
    if let Some(prefix) = request_id.get(..32) {
        key.copy_from_slice(prefix);
    }
    key
}

/// Evaluates an active guardian recovery claim against both the wall-clock `required_unlock_unix`
/// and the in-session monotonic `(anchor_unix, anchor_instant)` tuple so forward wall-clock jumps
/// cannot fast-forward the waiting timer or poison `last_observed_unix`.
///
/// # Arguments
/// * `now_unix` - Current wall-clock UTC Unix seconds.
/// * `started_at_unix` - Claim start Unix timestamp.
/// * `last_observed_unix` - Ratcheted last-observed Unix timestamp.
/// * `causal_floor` - Persisted guardian-pass causal floor.
/// * `required_unlock_unix` - Required wall-clock unlock timestamp (`started_at + effective_cooldown`).
/// * `existing_anchor` - Optional existing in-session `(anchor_unix, Instant)` tuple.
///
/// # Returns
/// * `(bounded_now_unix, updated_anchor, monotonic_ready)`.
pub(super) fn evaluate_monotonic_claim_window(
    now_unix: i64,
    started_at_unix: i64,
    last_observed_unix: i64,
    causal_floor: i64,
    required_unlock_unix: i64,
    existing_anchor: Option<(i64, Instant)>,
) -> (i64, (i64, Instant), bool) {
    let min_valid_anchor = started_at_unix.max(causal_floor);
    if let Some((anchor_unix, anchor_inst)) = existing_anchor
        && anchor_unix >= min_valid_anchor
    {
        let mono_elapsed = i64::try_from(anchor_inst.elapsed().as_secs()).unwrap_or(0);
        let mono_now = anchor_unix.saturating_add(mono_elapsed);
        let bounded_now = now_unix
            .min(mono_now.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS))
            .max(last_observed_unix)
            .max(causal_floor);
        let mono_ready = mono_now >= required_unlock_unix && now_unix >= required_unlock_unix;
        (bounded_now, (anchor_unix, anchor_inst), mono_ready)
    } else {
        let fresh_anchor_unix = now_unix.max(last_observed_unix).max(min_valid_anchor);
        let mono_ready =
            fresh_anchor_unix >= required_unlock_unix && now_unix >= required_unlock_unix;
        (
            fresh_anchor_unix,
            (fresh_anchor_unix, Instant::now()),
            mono_ready,
        )
    }
}

/// Seals and persists [`PersistedMobileEmergencyCeremony`] into `<state_dir>/emergency-recovery/active.bin`
/// under a 256-bit key stored in [`MobileSecureStore`].
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
/// * `ceremony` - Ceremony state to encrypt and persist.
/// * `rotate_key` - When `true`, generates and seals a fresh 256-bit ceremony key.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
pub(super) fn save_mobile_emergency_ceremony(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
    ceremony: &PersistedMobileEmergencyCeremony,
    rotate_key: bool,
) -> Result<(), MobileVaultError> {
    let sealing_key = if rotate_key {
        let fresh = LockedKey::generate()?;
        let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(fresh.expose()));
        store.store_secret(
            MOBILE_EMERGENCY_CEREMONY_KEY_SERVICE.to_owned(),
            PRIMARY_EMERGENCY_CEREMONY_ACCOUNT.to_owned(),
            encoded.as_str().to_owned(),
            false,
        )?;
        fresh
    } else {
        load_mobile_ceremony_sealing_key(store)?
    };
    let dir = state_dir.join("emergency-recovery");
    create_private_dir(&dir)?;
    let dest = dir.join("active.bin");
    let plaintext =
        Zeroizing::new(serde_json::to_vec(ceremony).map_err(|_| VaultError::Serialization)?);
    let envelope = aead_seal_with_subkey(
        sealing_key.expose(),
        MOBILE_CEREMONY_STATE_SUBKEY,
        plaintext.as_slice(),
        MOBILE_CEREMONY_STATE_AAD,
    )?;
    let wire_bytes =
        Zeroizing::new(serde_json::to_vec(&envelope).map_err(|_| VaultError::Serialization)?);
    write_private_file_atomic(&dest, wire_bytes.as_slice())
}

/// Loads and authenticates any unexpired [`PersistedMobileEmergencyCeremony`] from
/// `<state_dir>/emergency-recovery/active.bin`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `Ok(Some(PersistedMobileEmergencyCeremony))` if active, `Ok(None)` if absent or expired, or
///   `Err(MobileVaultError)`.
pub(super) fn load_mobile_emergency_ceremony(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
) -> Result<Option<PersistedMobileEmergencyCeremony>, MobileVaultError> {
    let dest = state_dir.join("emergency-recovery").join("active.bin");
    let meta = match fs::symlink_metadata(&dest) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_MOBILE_CEREMONY_FILE_BYTES
    {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    let raw = Zeroizing::new(fs::read(&dest).map_err(|err| MobileVaultError::Storage {
        reason: err.to_string(),
    })?);
    let envelope: DerivedAeadEnvelope =
        serde_json::from_slice(&raw).map_err(|_| MobileVaultError::AuthenticationFailed)?;
    let sealing_key = load_mobile_ceremony_sealing_key(store)?;
    let plaintext = aead_open_with_subkey(
        sealing_key.expose(),
        MOBILE_CEREMONY_STATE_SUBKEY,
        &envelope,
        MOBILE_CEREMONY_STATE_AAD,
    )?;
    let mut ceremony: PersistedMobileEmergencyCeremony =
        serde_json::from_slice(&plaintext).map_err(|_| MobileVaultError::AuthenticationFailed)?;
    if ceremony.format_version != 1 {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    let now_unix = current_unix_secs();
    if now_unix > ceremony.expires_at_unix
        || now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
            < ceremony.created_at_unix
    {
        let _ = wipe_mobile_emergency_ceremony_artifacts(state_dir, store);
        return Ok(None);
    }
    if ceremony.recovery_public_key.is_none() {
        let sk = mobile_ceremony_seed(&ceremony)?;
        let pk = derive_public_key_from_seed(&sk);
        ceremony.recovery_public_key = Some(RecipientKeyBundle::from_public_key(&pk));
        let _ = save_mobile_emergency_ceremony(state_dir, store, &ceremony, false);
    }
    Ok(Some(ceremony))
}

/// Loads the 256-bit ceremony sealing key from [`MobileSecureStore`].
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `Ok(LockedKey)` or `Err(MobileVaultError::AuthenticationFailed)`.
pub(super) fn load_mobile_ceremony_sealing_key(
    store: &dyn MobileSecureStore,
) -> Result<LockedKey, MobileVaultError> {
    let raw_b64 = store
        .load_secret(
            MOBILE_EMERGENCY_CEREMONY_KEY_SERVICE.to_owned(),
            PRIMARY_EMERGENCY_CEREMONY_ACCOUNT.to_owned(),
            String::new(),
        )?
        .map(Zeroizing::new)
        .ok_or(MobileVaultError::AuthenticationFailed)?;
    let decoded = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(raw_b64.trim_ascii().as_bytes())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
    );
    let mut key_arr = Zeroizing::new(
        <[u8; 32]>::try_from(decoded.as_slice())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
    );
    Ok(LockedKey::from_mut_array(&mut key_arr)?)
}

/// Decodes the 96-byte page-locked [`LockedHybridSeed`] from [`PersistedMobileEmergencyCeremony`].
///
/// # Arguments
/// * `ceremony` - Active [`PersistedMobileEmergencyCeremony`].
///
/// # Returns
/// * `Ok(LockedHybridSeed)` or `Err(MobileVaultError::AuthenticationFailed)`.
pub(super) fn mobile_ceremony_seed(
    ceremony: &PersistedMobileEmergencyCeremony,
) -> Result<LockedHybridSeed, MobileVaultError> {
    let decoded = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(ceremony.recovery_seed_base64.as_bytes())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
    );
    let mut seed_arr = Zeroizing::new(
        <[u8; 96]>::try_from(decoded.as_slice())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
    );
    Ok(LockedHybridSeed::from_mut_array(&mut seed_arr)?)
}

/// Resolves the [`HybridPublicKey`] for [`PersistedMobileEmergencyCeremony`], reusing the cached
/// [`RecipientKeyBundle`] when present to avoid repeated `ML-KEM-1024` keypair expansion.
///
/// # Arguments
/// * `ceremony` - Active [`PersistedMobileEmergencyCeremony`].
///
/// # Returns
/// * `Ok(HybridPublicKey)` or `Err(MobileVaultError::AuthenticationFailed)`.
pub(super) fn mobile_ceremony_public_key(
    ceremony: &PersistedMobileEmergencyCeremony,
) -> Result<HybridPublicKey, MobileVaultError> {
    if let Some(ref cached) = ceremony.recovery_public_key {
        return cached
            .to_public_key()
            .map_err(|_| MobileVaultError::AuthenticationFailed);
    }
    let sk = mobile_ceremony_seed(ceremony)?;
    Ok(derive_public_key_from_seed(&sk))
}

/// Resolves `(LockedHybridSeed, HybridPublicKey)` from [`PersistedMobileEmergencyCeremony`],
/// reusing any cached `recovery_public_key` bundle instead of re-expanding `ML-KEM-1024`.
///
/// # Arguments
/// * `ceremony` - Active [`PersistedMobileEmergencyCeremony`].
///
/// # Returns
/// * `Ok((LockedHybridSeed, HybridPublicKey))` or `Err(MobileVaultError::AuthenticationFailed)`.
pub(super) fn mobile_ceremony_keypair(
    ceremony: &PersistedMobileEmergencyCeremony,
) -> Result<(LockedHybridSeed, HybridPublicKey), MobileVaultError> {
    let sk = mobile_ceremony_seed(ceremony)?;
    let pk = match ceremony.recovery_public_key {
        Some(ref cached) => cached
            .to_public_key()
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
        None => derive_public_key_from_seed(&sk),
    };
    Ok((sk, pk))
}

/// Projects an optional [`PersistedMobileEmergencyCeremony`] into [`MobileEmergencyCeremonyStatus`].
///
/// # Arguments
/// * `ceremony` - Optional active [`PersistedMobileEmergencyCeremony`].
///
/// # Returns
/// * `Ok(MobileEmergencyCeremonyStatus)` or `Err(MobileVaultError)`.
pub(super) fn project_mobile_ceremony_status(
    ceremony: Option<&PersistedMobileEmergencyCeremony>,
) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
    let Some(ceremony) = ceremony else {
        return Ok(MobileEmergencyCeremonyStatus {
            active: false,
            requester_note: None,
            request_token: None,
            sas_phrase: None,
            recovery_fingerprint: None,
            locator_applied: false,
            policy_epoch: 0,
            threshold: 0,
            total_guardians: 0,
            cooldown_hours: 0,
            collected_guardian_indices: Vec::new(),
            ready_to_complete: false,
        });
    };
    let pk = mobile_ceremony_public_key(ceremony)?;
    let req = EmergencyRecoveryRequest::new(&pk, None, ceremony.requester_note.clone())?;
    let req_token = req.encode_token()?;
    let sas_phrase = req.sas_words(&pk).join(" - ");
    let collected_indices: Vec<u8> = ceremony
        .collected_shares
        .iter()
        .map(|(idx, _)| *idx)
        .collect();

    if let Some(ref disc) = ceremony.discovered {
        let body = &disc.capsule_body;
        let ready = collected_indices.len() >= usize::from(body.threshold);
        Ok(MobileEmergencyCeremonyStatus {
            active: true,
            requester_note: ceremony.requester_note.clone(),
            request_token: Some(req_token),
            sas_phrase: Some(sas_phrase),
            recovery_fingerprint: Some(pk.short_fingerprint()),
            locator_applied: true,
            policy_epoch: body.policy_epoch,
            threshold: body.threshold,
            total_guardians: body.total_guardians,
            cooldown_hours: body.cooldown_hours,
            collected_guardian_indices: collected_indices,
            ready_to_complete: ready,
        })
    } else {
        Ok(MobileEmergencyCeremonyStatus {
            active: true,
            requester_note: ceremony.requester_note.clone(),
            request_token: Some(req_token),
            sas_phrase: Some(sas_phrase),
            recovery_fingerprint: Some(pk.short_fingerprint()),
            locator_applied: false,
            policy_epoch: 0,
            threshold: 0,
            total_guardians: 0,
            cooldown_hours: 0,
            collected_guardian_indices: collected_indices,
            ready_to_complete: false,
        })
    }
}
