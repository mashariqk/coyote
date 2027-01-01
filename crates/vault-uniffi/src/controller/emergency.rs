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

impl CoyoteMobileVault {
    /// Exports this vault's canonical post-quantum `.coyote-contact` ([`RecipientKeyBundle`])
    /// public-key card as JSON, 100% wire-compatible with Coyote Desktop and `coyote export-pubkey`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(String)` serialized [`RecipientKeyBundle`] JSON, or `Err(MobileVaultError)`.
    pub(super) fn export_contact_card_json_impl(&self) -> Result<String, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let bundle = RecipientKeyBundle::from_public_key(active.vault.public_key());
        serde_json::to_string_pretty(&bundle).map_err(|_| MobileVaultError::InvalidInput {
            reason: "Failed to serialize contact card.".to_owned(),
        })
    }

    /// Configures `ADR-036` Trusted Contact Emergency Recovery (`2-of-3`, `1-of-1`, up to `8`
    /// contacts) after re-verifying the human Master Password + Device Key, immediately flushing
    /// the `0x07` Emergency Capsule and Quantum-8 decoys outside the controller lock when
    /// `transport` is provided.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `owner_display_name` - Owner name displayed on contacts' Guardian Passes.
    /// * `threshold` - Quorum `M` (`1..=guardians.len()`).
    /// * `cooldown_hours` - Waiting timer (`0 | 24 | 48 | 72`).
    /// * `verification_question` - Optional personal live-call prompt.
    /// * `guardians` - Enrolled contacts (`1..=8`) with canonical `.coyote-contact` JSON cards.
    /// * `transport` - Optional [`MobileBlindPoolTransport`] flushing `0x07` immediately when configured.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileEmergencyInvite>)` containing `CYGI1-...` tokens, or `Err(MobileVaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn configure_emergency_recovery_impl(
        &self,
        current_master_password: String,
        owner_display_name: String,
        threshold: u8,
        cooldown_hours: u16,
        verification_question: Option<String>,
        guardians: Vec<MobileGuardianInput>,
        transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<Vec<MobileEmergencyInvite>, MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let mut parsed_guardians = Vec::with_capacity(guardians.len());
        for g in guardians {
            let bundle = parse_canonical_contact_card(&g.contact_card_json).map_err(|_| {
                MobileVaultError::InvalidInput {
                    reason: format!("Invalid .coyote-contact JSON for '{}'.", g.label),
                }
            })?;
            parsed_guardians.push(GuardianEnrollmentInput {
                label: g.label,
                public_key_bundle: bundle,
            });
        }

        let (emg_profile_id, start_epoch, configured) = {
            let mut guard = self.lock_inner()?;
            let (secret_pw, keyfile_factor) =
                verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
            let profile_id = guard
                .active_profile_id
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            invalidate_stale_caches_pre_mutation(active);
            let cfg = active.vault.configure_emergency_recovery(
                UnlockFactors {
                    master_password: &secret_pw,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                },
                EmergencyPolicySpec {
                    owner_display_name,
                    threshold,
                    cooldown_hours,
                    verification_question,
                    guardians: parsed_guardians,
                },
                current_unix_secs(),
            )?;
            active.status_cache = None;
            refresh_summary_stamps_only(active)?;
            (
                profile_id,
                self.session_epoch.load(AtomicOrdering::SeqCst),
                cfg,
            )
        };

        if let Some(ref pool_transport) = transport {
            let _ = self.flush_capsules_preemptibly(
                emg_profile_id,
                start_epoch,
                pool_transport.as_ref(),
            )?;
        }

        Ok(configured
            .invites
            .into_iter()
            .map(|(meta, token)| MobileEmergencyInvite {
                guardian_index: meta.guardian_index,
                label: meta.label.clone(),
                fingerprint: meta.fingerprint.clone(),
                invite_token: token,
            })
            .collect())
    }

    /// Disables Trusted Contact Emergency Recovery on this vault after re-verifying the human
    /// Master Password + Device Key, retiring active `0x07` Emergency Capsules (and unlinking +
    /// re-quantizing `<channel_hex>` immediately when `transport` is provided).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `transport` - Optional [`MobileBlindPoolTransport`] unlinking retired `0x07` objects immediately.
    ///
    /// # Returns
    /// * `Ok(())` once disabled, or `Err(MobileVaultError)`.
    pub(super) fn disable_emergency_recovery_impl(
        &self,
        current_master_password: String,
        transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<(), MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let (disable_profile_id, start_epoch) = {
            let mut guard = self.lock_inner()?;
            let (secret_pw, keyfile_factor) =
                verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
            let profile_id = guard
                .active_profile_id
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            invalidate_stale_caches_pre_mutation(active);
            let _ = active.vault.disable_emergency_recovery(
                UnlockFactors {
                    master_password: &secret_pw,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                },
                current_unix_secs(),
            )?;
            active.status_cache = None;
            refresh_summary_stamps_only(active)?;
            (profile_id, self.session_epoch.load(AtomicOrdering::SeqCst))
        };

        if let Some(ref pool_transport) = transport {
            let _ = self.flush_capsules_preemptibly(
                disable_profile_id,
                start_epoch,
                pool_transport.as_ref(),
            )?;
        }
        Ok(())
    }

    /// Returns the owner's current Trusted Contact Emergency Recovery policy status.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyStatus)` or `Err(MobileVaultError)`.
    pub(super) fn emergency_recovery_status_impl(
        &self,
    ) -> Result<MobileEmergencyStatus, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        match active.vault.emergency_policy()? {
            Some(policy) if policy.active => Ok(MobileEmergencyStatus {
                active: true,
                policy_epoch: policy.policy_epoch,
                threshold: policy.threshold,
                total_guardians: u8::try_from(policy.guardians.len()).unwrap_or(0),
                cooldown_hours: policy.cooldown_hours,
                verification_question: policy.verification_question.clone(),
                guardian_labels: policy.guardians.iter().map(|g| g.label.clone()).collect(),
            }),
            _ => Ok(MobileEmergencyStatus {
                active: false,
                policy_epoch: 0,
                threshold: 0,
                total_guardians: 0,
                cooldown_hours: 0,
                verification_question: None,
                guardian_labels: Vec::new(),
            }),
        }
    }

    /// Starts a pre-auth Trusted Contact Emergency Recovery ceremony on a recovering mobile device,
    /// generating a fresh 96-byte hybrid `SK_rec` seed sealed in [`MobileSecureStore`] +
    /// `<state_dir>/emergency-recovery/active.bin` and returning the `CYER1-...` request token +
    /// 4-Word Safety Phrase.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `requester_note` - Optional short context note (`<= 80` chars) displayed to contacts.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` carrying `CYER1-...` and SAS words, or `Err(MobileVaultError)`.
    pub(super) fn begin_emergency_recovery_impl(
        &self,
        requester_note: Option<String>,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let sk_rec = LockedHybridSeed::generate()?;
        let pk_rec = derive_public_key_from_seed(&sk_rec);
        let req = EmergencyRecoveryRequest::new(&pk_rec, None, requester_note)?;
        let now_unix = current_unix_secs();
        let expires_at_unix = now_unix
            .checked_add(MOBILE_EMERGENCY_CEREMONY_TTL_SECS)
            .ok_or_else(|| MobileVaultError::InvalidInput {
                reason: "Ceremony expiry timestamp overflow.".to_owned(),
            })?;
        let ceremony = PersistedMobileEmergencyCeremony {
            format_version: 1,
            requester_note: req.requester_note.clone(),
            created_at_unix: now_unix,
            expires_at_unix,
            recovery_seed_base64: Zeroizing::new(STANDARD_NO_PAD.encode(sk_rec.expose())),
            recovery_public_key: Some(RecipientKeyBundle::from_public_key(&pk_rec)),
            discovered: None,
            collected_shares: Vec::new(),
        };

        let guard = self.lock_inner()?;
        save_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref(), &ceremony, true)?;
        project_mobile_ceremony_status(Some(&ceremony))
    }

    /// Returns the status of any unexpired Trusted Contact Emergency Recovery ceremony on this device.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` (`active = false` if none exists), or `Err(MobileVaultError)`.
    pub(super) fn emergency_recovery_ceremony_status_impl(
        &self,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let guard = self.lock_inner()?;
        let loaded = load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?;
        project_mobile_ceremony_status(loaded.as_ref())
    }

    /// Cancels any active Trusted Contact Emergency Recovery ceremony and zero-wipes `active.bin`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(())`.
    pub(super) fn cancel_emergency_recovery_impl(&self) -> Result<(), MobileVaultError> {
        let guard = self.lock_inner()?;
        let _ = wipe_mobile_emergency_ceremony_artifacts(&guard.state_dir, guard.store.as_ref());
        Ok(())
    }

    /// Applies a contact's Step-1 `CYEL1-...` Locator Token to the active mobile recovery ceremony,
    /// decapsulating $K_{\text{loc}}$, scanning `transport` outside the controller lock for the
    /// highest-`policy_epoch` authenticated `0x07` Emergency Capsule, and staging its per-contact
    /// challenge grants.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - [`MobileBlindPoolTransport`] pointing at the user's Vault Data Folder.
    /// * `locator_token` - Armored `CYEL1-...` Locator Reply from any `1` contact.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` with `locator_applied = true`, or `Err(MobileVaultError)`.
    pub(super) fn apply_emergency_locator_impl(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
        locator_token: String,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let tok_zero = Zeroizing::new(locator_token);
        let reply = EmergencyLocatorReply::decode_token(tok_zero.trim())?;

        let (expected_req_id, reply_relationship_id, mut locator_key) = {
            let guard = self.lock_inner()?;
            let Some(ceremony) =
                load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
            else {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Begin an emergency recovery ceremony first.".to_owned(),
                });
            };
            let (sk_rec, pk_rec) = mobile_ceremony_keypair(&ceremony)?;
            let req_id = compute_emergency_request_id(&pk_rec);
            let (rel_id, loc_key) = reply.open(&sk_rec, &pk_rec)?;
            (req_id, rel_id, loc_key)
        };

        let found_res =
            find_latest_emergency_capsule_on_transport(transport.as_ref(), &locator_key);
        locator_key.zeroize();
        let (channel_hex, capsule_object_id, body) = found_res?;
        if body.relationship_id != reply_relationship_id {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let guard = self.lock_inner()?;
        let Some(mut ceremony) =
            load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
        else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Emergency recovery ceremony is no longer active.".to_owned(),
            });
        };
        let pk_after = mobile_ceremony_public_key(&ceremony)?;
        let after_req_id = compute_emergency_request_id(&pk_after);
        if !bool::from(after_req_id.ct_eq(&expected_req_id)) {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let preserve_shares = ceremony.discovered.as_ref().is_some_and(|prev| {
            prev.capsule_object_id == capsule_object_id
                && prev.capsule_body.policy_epoch == body.policy_epoch
                && prev.capsule_body.relationship_id == body.relationship_id
        });
        ceremony.discovered = Some(DiscoveredMobileEmergencyCapsule {
            channel_hex,
            capsule_object_id,
            capsule_body: body,
        });
        if !preserve_shares {
            ceremony.collected_shares.zeroize();
            ceremony.collected_shares.clear();
        }
        save_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref(), &ceremony, false)?;
        project_mobile_ceremony_status(Some(&ceremony))
    }

    /// Convenience wrapper around [`Self::apply_emergency_locator`] accepting a local POSIX
    /// directory path.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `data_dir_path` - Local Vault Data Folder path.
    /// * `locator_token` - Armored `CYEL1-...` Locator Reply.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` or `Err(MobileVaultError)`.
    pub(super) fn apply_emergency_locator_directory_impl(
        &self,
        data_dir_path: String,
        locator_token: String,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let transport = DirectoryBlindPoolTransport::new(PathBuf::from(data_dir_path))?;
        self.apply_emergency_locator(Box::new(transport), locator_token)
    }

    /// Issues all per-contact Step-2 `CYEC1-...` Share Challenge Tickets extracted from the
    /// discovered `0x07` Emergency Capsule without exposing `sealed_bootstrap_box`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileEmergencyChallenge>)` (`1..=total_guardians`), or `Err(MobileVaultError)`.
    pub(super) fn issue_emergency_share_challenges_impl(
        &self,
    ) -> Result<Vec<MobileEmergencyChallenge>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ceremony) =
            load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
        else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Begin an emergency recovery ceremony first.".to_owned(),
            });
        };
        let Some(ref disc) = ceremony.discovered else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Apply a contact Locator Token (CYEL1) before issuing share challenges."
                    .to_owned(),
            });
        };
        let pk_rec = mobile_ceremony_public_key(&ceremony)?;
        let challenges =
            EmergencyShareChallenge::extract_all_from_capsule(&disc.capsule_body, &pk_rec)?;
        let mut out = Vec::with_capacity(challenges.len());
        for challenge in challenges {
            let received = ceremony
                .collected_shares
                .iter()
                .any(|(idx, _)| *idx == challenge.grant.guardian_index);
            out.push(MobileEmergencyChallenge {
                guardian_index: challenge.grant.guardian_index,
                recipient_fingerprint: hex_lower(&challenge.grant.recipient_fingerprint),
                cooldown_hours: challenge.grant.policy_cooldown_hours,
                challenge_token: challenge.encode_token()?,
                reply_received: received,
            });
        }
        Ok(out)
    }

    /// Collects and authenticates a contact's Step-2 `CYRS1-...` Share Reply into the active mobile
    /// recovery ceremony, deduplicating by `guardian_index` and reporting quorum readiness.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `share_reply_token` - Armored `CYRS1-...` Share Reply from a contact.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` with updated `ready_to_complete`, or `Err(MobileVaultError)`.
    pub(super) fn collect_emergency_share_impl(
        &self,
        share_reply_token: String,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let tok_zero = Zeroizing::new(share_reply_token);
        let reply = EmergencyShareReply::decode_token(tok_zero.trim())?;

        let guard = self.lock_inner()?;
        let Some(mut ceremony) =
            load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
        else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Begin an emergency recovery ceremony first.".to_owned(),
            });
        };
        let (sk_rec, pk_rec) = mobile_ceremony_keypair(&ceremony)?;
        let expected_req_id = compute_emergency_request_id(&pk_rec);
        if !bool::from(reply.request_id.ct_eq(&expected_req_id)) {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let Some(ref disc) = ceremony.discovered else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Apply a contact Locator Token (CYEL1) before collecting share replies."
                    .to_owned(),
            });
        };
        if reply.relationship_id != disc.capsule_body.relationship_id
            || reply.policy_epoch != disc.capsule_body.policy_epoch
            || !disc
                .capsule_body
                .guardian_grants
                .iter()
                .any(|g| g.guardian_index == reply.guardian_index)
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let expected_params = EmergencyCapsuleParams {
            relationship_id: disc.capsule_body.relationship_id,
            policy_epoch: disc.capsule_body.policy_epoch,
            threshold: disc.capsule_body.threshold,
            total_guardians: disc.capsule_body.total_guardians,
            cooldown_hours: disc.capsule_body.cooldown_hours,
            blind_channel_id: disc.capsule_body.blind_channel_id,
            object_bytes: disc.capsule_body.object_bytes,
        };
        let (guardian_index, share_bytes) = reply.open(&expected_params, &sk_rec, &pk_rec)?;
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
        save_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref(), &ceremony, false)?;
        project_mobile_ceremony_status(Some(&ceremony))
    }

    /// Completes a quorum-satisfied Trusted Contact Emergency Recovery ceremony: reconstructs
    /// $K_{\text{emg}}$ via `GF(256)` Shamir interpolation, unseals `BootstrapPayload`, ingests all
    /// personal, CAS, and Shared Folder frames from `<old_channel>`, executes an immediate
    /// `RotateRecoveryKit` cutover enforcing `recovered_policy_epoch` (`policy_epoch + 1`), uploads
    /// the rotated `0x01` Setup Capsule + `0x03` checkpoint + refreshed `0x07` + Quantum-8 decoys
    /// via `transport`, seals a fresh 512-bit Device Key in [`MobileSecureStore`], and returns the
    /// brand-new `CYQ1` Recovery Kit.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - [`MobileBlindPoolTransport`] pointing at the user's Vault Data Folder.
    /// * `new_master_password` - Newly chosen Master Password.
    /// * `device_label` - Human-readable mobile device label.
    /// * `enroll_biometric` - Whether to enroll a hardware-biometric AutoFill slot.
    ///
    /// # Returns
    /// * `Ok(MobileVaultCreated)` carrying the rotated `CYQ1` kit and `<new_channel_id>`, or `Err(MobileVaultError)`.
    pub(super) fn complete_emergency_recovery_impl(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
        new_master_password: String,
        device_label: String,
        enroll_biometric: bool,
    ) -> Result<MobileVaultCreated, MobileVaultError> {
        let pw_zero = Zeroizing::new(new_master_password);
        validate_password_input(&pw_zero)?;
        let clean_label = sanitize_label(&device_label, "Recovered Mobile Device");

        let (vaults_dir, use_testing_kdf, old_channel_hex, capsule_object_id, capsule_body, shares) = {
            let mut guard = self.lock_inner()?;
            sync_registry_from_disk_if_locked(&mut guard)?;
            let disk_reg = load_mobile_profile_registry(&guard.state_dir)?;
            let replacing_is_shredded_or_missing = guard.active_profile_id.is_some_and(|old_pid| {
                let old_path = profile_vault_path(&guard.state_dir, old_pid);
                !is_nonempty_regular_file(&old_path)
                    || is_local_vault_shredded_or_unopenable(
                        &guard.state_dir,
                        old_pid,
                        guard.store.as_ref(),
                        &old_path,
                    )
                    .unwrap_or(false)
            });
            if !replacing_is_shredded_or_missing && disk_reg.profiles.len() >= MAX_MOBILE_PROFILES {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Maximum of 16 local vault profiles reached.".to_owned(),
                });
            }
            let Some(ceremony) =
                load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
            else {
                return Err(MobileVaultError::InvalidInput {
                    reason: "No active emergency recovery ceremony on this device.".to_owned(),
                });
            };
            let Some(ref disc) = ceremony.discovered else {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Apply a contact Locator Token (CYEL1) first.".to_owned(),
                });
            };
            if ceremony.collected_shares.len() < usize::from(disc.capsule_body.threshold) {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Insufficient Trusted Contact recovery shares collected for quorum."
                        .to_owned(),
                });
            }
            let dir = guard.state_dir.join("vaults");
            (
                dir,
                guard.use_testing_kdf,
                disc.channel_hex.clone(),
                disc.capsule_object_id,
                disc.capsule_body.clone(),
                Zeroizing::new(ceremony.collected_shares.clone()),
            )
        };
        create_private_dir(&vaults_dir)?;

        let k_emg = shamir_combine_key(shares.as_slice(), capsule_body.threshold)?;
        let bootstrap_payload = unseal_emergency_bootstrap(&capsule_body, &k_emg)?;
        drop(k_emg);

        let old_ids = list_bounded_channel_ids(transport.as_ref(), &old_channel_hex)?;
        if old_ids.binary_search(&capsule_object_id).is_err() {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let device_key_material = generate_keyfile_bytes()?;
        let staged_trimmed = Zeroizing::new(device_key_material.trim_ascii().to_owned());
        let staged_canonical = Zeroizing::new(format!("{}\n", staged_trimmed.as_str()));
        let staged_factor = derive_keyfile_slices_factor(&[staged_canonical.as_bytes()])?;
        let kdf_params = make_human_kdf(use_testing_kdf)?;
        let cutover_profile = if use_testing_kdf {
            BootstrapKdfProfile::Testing
        } else {
            BootstrapKdfProfile::Production
        };
        let secret_new_pw = SecretString::from(pw_zero.as_str().to_owned());
        let staging_path = vaults_dir.join(format!(".recovery-{}.vault", Uuid::new_v4()));

        let (qr_bundle, rollback_channel, rollback_ids) = {
            let mut staged_vault = Vault::create_from_emergency_bootstrap(
                &staging_path,
                pw_zero.as_bytes(),
                &bootstrap_payload,
                BootstrapOptions {
                    kdf_params,
                    keyfile_factor: &staged_factor,
                    profile: cutover_profile,
                },
            )?;

            let cutover_step = (|| -> Result<
                (
                    coyote_vault_core::recovery_qr::RecoveryQrBundle,
                    String,
                    Vec<[u8; 16]>,
                ),
                MobileVaultError,
            > {
                ingest_old_channel_for_emergency_cutover(&mut staged_vault, transport.as_ref())?;
                let _ = staged_vault.clear_unmaterialized_pending_files_for_emergency_cutover()?;
                let _ = capsule_body.policy_epoch.checked_add(1).ok_or_else(|| {
                    MobileVaultError::InvalidInput {
                        reason: "Emergency policy epoch overflow.".to_owned(),
                    }
                })?;
                let slot_id = staged_vault.unlocked_via_slot_id();
                let prepared = staged_vault.prepare_recovery_kit_rotation_for_cutover(
                    UnlockFactors {
                        master_password: &secret_new_pw,
                        keyfile_factor: &staged_factor,
                        hardware_provider: None,
                        target_slot_id: Some(slot_id),
                    },
                    cutover_profile,
                    Some((capsule_body.relationship_id, capsule_body.policy_epoch)),
                )?;
                let minted_chaff =
                    publish_emergency_cutover_channel(transport.as_ref(), &prepared)?;
                let rollback_channel = prepared.new_channel_id_hex.clone();
                let mut rollback_ids = Vec::with_capacity(
                    1 + prepared.checkpoint.blobs.len()
                        + prepared.checkpoint.frames.len()
                        + usize::from(prepared.emergency_capsule.is_some())
                        + minted_chaff.len(),
                );
                rollback_ids.push(prepared.capsule.id);
                for blob in &prepared.checkpoint.blobs {
                    rollback_ids.push(blob.frame.id);
                }
                for frame in &prepared.checkpoint.frames {
                    rollback_ids.push(frame.id);
                }
                if let Some(ref emg) = prepared.emergency_capsule {
                    rollback_ids.push(emg.id);
                }
                rollback_ids.extend_from_slice(&minted_chaff);
                let qr = staged_vault.commit_recovery_kit_rotation(prepared, &minted_chaff)?;
                Ok((qr, rollback_channel, rollback_ids))
            })();

            match cutover_step {
                Ok(tuple) => tuple,
                Err(err) => {
                    drop(staged_vault);
                    remove_sqlite_and_sidecars(&staging_path);
                    return Err(err);
                }
            }
        };
        remove_sidecars_only(&staging_path);
        drop(staged_factor);

        let mut guard = self.lock_inner()?;
        sync_registry_from_disk_if_locked(&mut guard)?;
        let mut updated_reg = load_mobile_profile_registry(&guard.state_dir)?;
        let replacing_id = guard.active_profile_id;
        let replacing_is_shredded_or_missing = replacing_id.is_some_and(|old_pid| {
            let old_path = profile_vault_path(&guard.state_dir, old_pid);
            !is_nonempty_regular_file(&old_path)
                || is_local_vault_shredded_or_unopenable(
                    &guard.state_dir,
                    old_pid,
                    guard.store.as_ref(),
                    &old_path,
                )
                .unwrap_or(false)
        });
        let profile_id = if let Some(old_pid) = replacing_id
            && replacing_is_shredded_or_missing
        {
            old_pid
        } else {
            if updated_reg.profiles.len() >= MAX_MOBILE_PROFILES {
                for obj_id in &rollback_ids {
                    let _ = transport
                        .delete_channel_object(rollback_channel.clone(), hex_lower(obj_id));
                }
                remove_sqlite_and_sidecars(&staging_path);
                return Err(MobileVaultError::InvalidInput {
                    reason: "Maximum of 16 local vault profiles reached.".to_owned(),
                });
            }
            Uuid::new_v4()
        };
        let target_vault_path = profile_vault_path(&guard.state_dir, profile_id);
        let dk_account = profile_device_key_account(profile_id);
        if let Some(parent) = target_vault_path.parent() {
            create_private_dir(parent)?;
        }

        if let Err(err) = fs::rename(&staging_path, &target_vault_path) {
            for obj_id in &rollback_ids {
                let _ =
                    transport.delete_channel_object(rollback_channel.clone(), hex_lower(obj_id));
            }
            remove_sqlite_and_sidecars(&staging_path);
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }

        self.bump_session_epoch();
        if let Some(ref prev) = guard.unlocked {
            prev.vault.flush_deferred_wal_checkpoint();
        }
        guard.unlocked = None;
        guard.guardian_claim_timers.clear();
        let _ = wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id);
        let _ = clear_mobile_distress_pin(
            &guard.state_dir,
            profile_id,
            guard.store.as_ref(),
            &target_vault_path,
        );
        wipe_biometric_directory(&guard.state_dir, profile_id, guard.store.as_ref());

        let keyfile_factor = match seal_device_key_material(
            guard.store.as_ref(),
            &dk_account,
            device_key_material.as_str(),
        ) {
            Ok(f) => f,
            Err(err) => {
                for obj_id in &rollback_ids {
                    let _ = transport
                        .delete_channel_object(rollback_channel.clone(), hex_lower(obj_id));
                }
                let _ = guard
                    .store
                    .delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account);
                let _ = wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id);
                remove_sqlite_and_sidecars(&target_vault_path);
                return Err(err);
            }
        };

        let mut vault = Vault::open_with_factors(
            &target_vault_path,
            UnlockFactors {
                master_password: &secret_new_pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .map_err(|err| {
            for obj_id in &rollback_ids {
                let _ =
                    transport.delete_channel_object(rollback_channel.clone(), hex_lower(obj_id));
            }
            let _ = guard
                .store
                .delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account.clone());
            let _ = wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id);
            remove_sqlite_and_sidecars(&target_vault_path);
            MobileVaultError::from(err)
        })?;

        let mut bio_ok = false;
        if enroll_biometric {
            bio_ok = enroll_biometric_internal(
                &mut vault,
                &guard.state_dir,
                profile_id,
                guard.store.as_ref(),
                &secret_new_pw,
                &keyfile_factor,
                &clean_label,
            )
            .is_ok();
        }

        sync_or_wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id, &vault);
        let channel_id = vault.sync_channel_id_hex()?;
        let fp = vault.public_key().short_fingerprint();
        vault.set_defer_wal_checkpoint(true);

        if let Some(entry) = updated_reg
            .profiles
            .iter_mut()
            .find(|e| e.profile_id == profile_id)
        {
            entry.blind_channel_id = Some(channel_id.clone());
            entry.last_opened_unix = current_unix_secs();
        } else {
            updated_reg.profiles.push(MobileProfileEntry {
                profile_id,
                display_name: DEFAULT_MOBILE_PROFILE_NAME.to_owned(),
                blind_channel_id: Some(channel_id.clone()),
                last_opened_unix: current_unix_secs(),
            });
        }
        updated_reg.active_profile_id = Some(profile_id);
        if let Err(err) = save_mobile_profile_registry(&guard.state_dir, &updated_reg) {
            for obj_id in &rollback_ids {
                let _ =
                    transport.delete_channel_object(rollback_channel.clone(), hex_lower(obj_id));
            }
            drop(vault);
            wipe_biometric_directory(&guard.state_dir, profile_id, guard.store.as_ref());
            let _ = guard
                .store
                .delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account);
            let _ = wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id);
            remove_sqlite_and_sidecars(&target_vault_path);
            return Err(err);
        }

        let _ = wipe_mobile_emergency_ceremony_artifacts(&guard.state_dir, guard.store.as_ref());
        let _ = clear_harvest_lock_flag(&guard.state_dir, profile_id);
        wipe_velocity_window(&guard.state_dir, profile_id, guard.store.as_ref(), false);
        let _ = wipe_passkey_rp_tag_index(&guard.state_dir, profile_id, guard.store.as_ref(), true);
        let unlocked_state = new_unlocked_state(vault, false);
        let _ = sync_passkey_rp_tag_index_from_state(
            &guard.state_dir,
            profile_id,
            guard.store.as_ref(),
            &unlocked_state,
        );
        guard.registry = updated_reg;
        guard.active_profile_id = Some(profile_id);
        guard.vault_path = target_vault_path;
        guard.in_process_velocity_instants.remove(&profile_id);
        guard.locked_by_harvest_guard = false;
        guard.unlocked = Some(unlocked_state);

        Ok(MobileVaultCreated {
            blind_channel_id: channel_id,
            recovery_compact_code: qr_bundle.compact_code.clone(),
            recovery_grouped_code: qr_bundle.grouped_code.clone(),
            recovery_qr_size: u32::try_from(qr_bundle.qr_size).unwrap_or(41),
            recovery_qr_modules: qr_bundle.qr_modules.clone(),
            public_key_fingerprint: fp,
            biometric_enrolled: bio_ok,
        })
    }

    /// Convenience wrapper around [`Self::complete_emergency_recovery`] accepting a local POSIX
    /// directory path.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `data_dir_path` - Local Vault Data Folder path.
    /// * `new_master_password` - Newly chosen Master Password.
    /// * `device_label` - Human-readable mobile device label.
    /// * `enroll_biometric` - Whether to enroll biometric AutoFill.
    ///
    /// # Returns
    /// * `Ok(MobileVaultCreated)` or `Err(MobileVaultError)`.
    pub(super) fn complete_emergency_recovery_directory_impl(
        &self,
        data_dir_path: String,
        new_master_password: String,
        device_label: String,
        enroll_biometric: bool,
    ) -> Result<MobileVaultCreated, MobileVaultError> {
        let transport = DirectoryBlindPoolTransport::new(PathBuf::from(data_dir_path))?;
        self.complete_emergency_recovery(
            Box::new(transport),
            new_master_password,
            device_label,
            enroll_biometric,
        )
    }

    /// Accepts a `CYGI1-...` Trusted Contact Pass into this mobile vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `invite_token` - Armored `CYGI1-...` invite token.
    ///
    /// # Returns
    /// * `Ok(MobileGuardianPassView)` or `Err(MobileVaultError)`.
    pub(super) fn accept_guardian_invite_impl(
        &self,
        invite_token: String,
    ) -> Result<MobileGuardianPassView, MobileVaultError> {
        let tok_zero = Zeroizing::new(invite_token);
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let (pass_id, meta) = active
            .vault
            .accept_guardian_invite(tok_zero.trim(), current_unix_secs())?;
        refresh_summary_stamps_only(active)?;
        Ok(guardian_pass_to_mobile(pass_id, &meta))
    }

    /// Lists all Trusted Contact Passes (`GuardianPass`) stored in this mobile vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileGuardianPassView>)` or `Err(MobileVaultError)`.
    pub(super) fn list_guardian_passes_impl(
        &self,
    ) -> Result<Vec<MobileGuardianPassView>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let passes = active.vault.list_guardian_passes()?;
        Ok(passes
            .into_iter()
            .map(|(id, meta)| guardian_pass_to_mobile(id, &meta))
            .collect())
    }

    /// Permanently deletes Trusted Contact Pass `pass_id` from this mobile vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `pass_id` - Contact Pass UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once deleted, or `Err(MobileVaultError)`.
    pub(super) fn delete_guardian_pass_impl(
        &self,
        pass_id: String,
    ) -> Result<(), MobileVaultError> {
        let pid = parse_uuid(&pass_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        active
            .vault
            .delete_guardian_pass(&pid, current_unix_secs())?;
        active.vault.flush_deferred_wal_checkpoint();
        refresh_summary_stamps_only(active)?;
        guard.guardian_claim_timers.retain(|(id, _), _| *id != pid);
        Ok(())
    }

    /// Cancels any active waiting-period claim on Contact Pass `pass_id`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `pass_id` - Contact Pass UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once cleared, or `Err(MobileVaultError)`.
    pub(super) fn cancel_guardian_claim_impl(
        &self,
        pass_id: String,
    ) -> Result<(), MobileVaultError> {
        let pid = parse_uuid(&pass_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let _ = active
            .vault
            .update_guardian_pass_claim(&pid, None, current_unix_secs())?;
        refresh_summary_stamps_only(active)?;
        guard.guardian_claim_timers.retain(|(id, _), _| *id != pid);
        Ok(())
    }

    /// Inspects an incoming `CYER1-...` Emergency Recovery Request and computes its 4-Word Safety
    /// Phrase for live voice/video verification.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `request_token` - Armored `CYER1-...` token from the recovering vault owner.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyRequestInspection)` or `Err(MobileVaultError)`.
    pub(super) fn inspect_emergency_request_impl(
        &self,
        request_token: String,
    ) -> Result<MobileEmergencyRequestInspection, MobileVaultError> {
        let tok_zero = Zeroizing::new(request_token);
        let (req, pk) = EmergencyRecoveryRequest::decode_token(tok_zero.trim())?;
        let words = req.sas_words(&pk);
        Ok(MobileEmergencyRequestInspection {
            requester_note: req.requester_note.clone(),
            sas_phrase: words.join(" - "),
            recovery_fingerprint: pk.short_fingerprint(),
        })
    }

    /// Starts the mandatory waiting timer (or exports the `CYEL1-...` Step-1 Locator Token once
    /// both wall-clock and monotonic waiting periods have elapsed) after re-verifying the contact's
    /// Master Password + Device Key.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `pass_id` - Contact Pass UUID string.
    /// * `request_token` - Armored `CYER1-...` request token.
    /// * `current_master_password` - Contact's Master Password.
    ///
    /// # Returns
    /// * `Ok(Option<String>)` containing `Some("CYEL1-...")` when `now >= unlock_at_unix` and the
    ///   in-session monotonic anchor elapsed, or `None` when the waiting timer is still counting down.
    pub(super) fn start_or_approve_guardian_locator_impl(
        &self,
        pass_id: String,
        request_token: String,
        current_master_password: String,
    ) -> Result<Option<String>, MobileVaultError> {
        let pid = parse_uuid(&pass_id)?;
        let req_zero = Zeroizing::new(request_token);
        let pw_zero = Zeroizing::new(current_master_password);
        let (req, recovery_pk) = EmergencyRecoveryRequest::decode_token(req_zero.trim())?;
        let req_id = compute_emergency_request_id(&recovery_pk);
        let req_key = request_anchor_key(&req_id);
        let now_unix = current_unix_secs();

        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        let existing_anchor = guard.guardian_claim_timers.get(&(pid, req_key)).copied();

        let (next_anchor, token_opt) = {
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            if recovery_pk == *active.vault.public_key() {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Recovery request public key cannot match the guardian vault identity."
                        .to_owned(),
                });
            }
            let (pass, causal_floor) = active.vault.get_guardian_pass_with_floor(&pid)?;
            if req
                .relationship_id
                .is_some_and(|rid| rid != pass.relationship_id)
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS) < causal_floor {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Device clock moved backward during waiting period.".to_owned(),
                });
            }

            let cooldown_secs = i64::from(pass.cooldown_hours).saturating_mul(3600);
            let (claim, anchor_to_set, ready) = match pass.active_claim {
                Some(ref existing) if bool::from(existing.request_id.ct_eq(&req_id)) => {
                    if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                        < existing.last_observed_unix
                    {
                        return Err(MobileVaultError::InvalidInput {
                            reason: "Device clock moved backward during waiting period.".to_owned(),
                        });
                    }
                    let required_unlock = existing
                        .started_at_unix
                        .checked_add(cooldown_secs)
                        .ok_or_else(|| MobileVaultError::InvalidInput {
                            reason: "Waiting timer timestamp overflow.".to_owned(),
                        })?
                        .max(existing.unlocks_at_unix);

                    let (bounded_now, anchor_pair, is_mono_ready) = evaluate_monotonic_claim_window(
                        now_unix,
                        existing.started_at_unix,
                        existing.last_observed_unix,
                        causal_floor,
                        required_unlock,
                        existing_anchor,
                    );
                    let mut refreshed = existing.clone();
                    if bounded_now > refreshed.last_observed_unix {
                        invalidate_stale_caches_pre_mutation(active);
                        refreshed.last_observed_unix = bounded_now;
                        let _ = active.vault.update_guardian_pass_claim(
                            &pid,
                            Some(refreshed.clone()),
                            bounded_now,
                        )?;
                        refresh_summary_stamps_only(active)?;
                    }
                    (refreshed, anchor_pair, is_mono_ready)
                }
                _ => {
                    invalidate_stale_caches_pre_mutation(active);
                    let effective_start = now_unix.max(causal_floor);
                    let unlock_at =
                        effective_start.checked_add(cooldown_secs).ok_or_else(|| {
                            MobileVaultError::InvalidInput {
                                reason: "Waiting timer timestamp overflow.".to_owned(),
                            }
                        })?;
                    let sas_words = req.sas_words(&recovery_pk).map(str::to_owned);
                    let new_claim = PendingGuardianClaim {
                        request_id: req_id,
                        recovery_public_key: req.recovery_public_key.clone(),
                        sas_words,
                        requester_note: req.requester_note.clone(),
                        started_at_unix: effective_start,
                        last_observed_unix: effective_start,
                        unlocks_at_unix: unlock_at,
                    };
                    let _ = active.vault.update_guardian_pass_claim(
                        &pid,
                        Some(new_claim.clone()),
                        effective_start,
                    )?;
                    refresh_summary_stamps_only(active)?;
                    let anchor_pair = (effective_start, Instant::now());
                    let is_ready = cooldown_secs == 0 && now_unix >= unlock_at;
                    (new_claim, anchor_pair, is_ready)
                }
            };

            let maybe_token = if ready && now_unix >= claim.unlocks_at_unix {
                let claim_pk = claim
                    .recovery_public_key
                    .to_public_key()
                    .map_err(|_| MobileVaultError::AuthenticationFailed)?;
                Some(active.vault.seal_guardian_locator_reply(&pid, &claim_pk)?)
            } else {
                None
            };
            (anchor_to_set, maybe_token)
        };

        guard
            .guardian_claim_timers
            .insert((pid, req_key), next_anchor);
        Ok(token_opt)
    }

    /// Approves a Step-2 `CYEC1-...` Contact Challenge Ticket and returns the `CYRS1-...` Share
    /// Reply once `effective_cooldown_hours = max(pass, grant)` has elapsed against both
    /// `claim.started_at_unix` and the monotonic `Instant` anchor, seamlessly auto-starting `0h`
    /// claims when `request_token` (`CYER1-...`) is provided and `effective_cooldown_hours == 0`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `pass_id` - Contact Pass UUID string.
    /// * `challenge_token` - Armored `CYEC1-...` challenge token.
    /// * `current_master_password` - Contact's Master Password.
    /// * `request_token` - Optional `CYER1-...` request token auto-starting instant `0h` claims.
    ///
    /// # Returns
    /// * `Ok(String)` containing the `CYRS1-...` share reply token, or `Err(MobileVaultError)`.
    pub(super) fn approve_guardian_share_impl(
        &self,
        pass_id: String,
        challenge_token: String,
        current_master_password: String,
        request_token: Option<String>,
    ) -> Result<String, MobileVaultError> {
        let pid = parse_uuid(&pass_id)?;
        let chal_zero = Zeroizing::new(challenge_token);
        let pw_zero = Zeroizing::new(current_master_password);
        let req_opt_zero = request_token.map(Zeroizing::new);
        let now_unix = current_unix_secs();

        let (challenge, params, recovery_pk) =
            EmergencyShareChallenge::decode_token(chal_zero.trim())?;
        let expected_req_id = compute_emergency_request_id(&recovery_pk);
        let req_key = request_anchor_key(&expected_req_id);

        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        let existing_anchor = guard.guardian_claim_timers.get(&(pid, req_key)).copied();

        let (reply_token, next_anchor) = {
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            if recovery_pk == *active.vault.public_key() {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Recovery request public key cannot match the guardian vault identity."
                        .to_owned(),
                });
            }

            let (pass, causal_floor) = active.vault.get_guardian_pass_with_floor(&pid)?;
            if challenge.relationship_id != pass.relationship_id
                || challenge.grant.guardian_index != pass.guardian_index
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS) < causal_floor {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Device clock moved backward during waiting period.".to_owned(),
                });
            }
            let effective_cooldown_hours = pass
                .cooldown_hours
                .max(challenge.grant.policy_cooldown_hours);

            let mut claim = match pass.active_claim.clone() {
                Some(existing) if bool::from(existing.request_id.ct_eq(&expected_req_id)) => {
                    existing
                }
                _ if effective_cooldown_hours == 0 => {
                    let Some(ref raw_req) = req_opt_zero else {
                        return Err(MobileVaultError::InvalidInput {
                            reason:
                                "Start and complete the recovery waiting period before approving a share."
                                    .to_owned(),
                        });
                    };
                    let trimmed_req = raw_req.trim();
                    if trimmed_req.is_empty() {
                        return Err(MobileVaultError::InvalidInput {
                            reason:
                                "Start and complete the recovery waiting period before approving a share."
                                    .to_owned(),
                        });
                    }
                    let (req, req_pk) = EmergencyRecoveryRequest::decode_token(trimmed_req)?;
                    if req_pk != recovery_pk
                        || req
                            .relationship_id
                            .is_some_and(|rid| rid != pass.relationship_id)
                    {
                        return Err(MobileVaultError::AuthenticationFailed);
                    }
                    let effective_start = now_unix.max(causal_floor);
                    let sas_words = req.sas_words(&recovery_pk).map(str::to_owned);
                    let auto_claim = PendingGuardianClaim {
                        request_id: expected_req_id,
                        recovery_public_key: req.recovery_public_key.clone(),
                        sas_words,
                        requester_note: req.requester_note.clone(),
                        started_at_unix: effective_start,
                        last_observed_unix: effective_start,
                        unlocks_at_unix: effective_start,
                    };
                    invalidate_stale_caches_pre_mutation(active);
                    let _ = active.vault.update_guardian_pass_claim(
                        &pid,
                        Some(auto_claim.clone()),
                        effective_start,
                    )?;
                    refresh_summary_stamps_only(active)?;
                    auto_claim
                }
                _ => {
                    return Err(MobileVaultError::InvalidInput {
                        reason:
                            "Start and complete the recovery waiting period before approving a share."
                                .to_owned(),
                    });
                }
            };

            let claim_pk = claim
                .recovery_public_key
                .to_public_key()
                .map_err(|_| MobileVaultError::AuthenticationFailed)?;
            if !bool::from(claim.request_id.ct_eq(&expected_req_id)) || claim_pk != recovery_pk {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                < claim.last_observed_unix
            {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Device clock moved backward during waiting period.".to_owned(),
                });
            }

            let effective_unlock_at = claim
                .started_at_unix
                .checked_add(i64::from(effective_cooldown_hours).saturating_mul(3600))
                .ok_or_else(|| MobileVaultError::InvalidInput {
                    reason: "Waiting timer timestamp overflow.".to_owned(),
                })?
                .max(claim.unlocks_at_unix);

            let (bounded_now, anchor_pair, mono_ready) = evaluate_monotonic_claim_window(
                now_unix,
                claim.started_at_unix,
                claim.last_observed_unix,
                causal_floor,
                effective_unlock_at,
                existing_anchor,
            );
            if now_unix < effective_unlock_at || !mono_ready {
                guard
                    .guardian_claim_timers
                    .insert((pid, req_key), anchor_pair);
                return Err(MobileVaultError::InvalidInput {
                    reason: "Mandatory waiting period has not elapsed yet.".to_owned(),
                });
            }
            if bounded_now > claim.last_observed_unix {
                invalidate_stale_caches_pre_mutation(active);
                claim.last_observed_unix = bounded_now;
                let _ = active
                    .vault
                    .update_guardian_pass_claim(&pid, Some(claim), bounded_now)?;
                refresh_summary_stamps_only(active)?;
            }

            let token = active
                .vault
                .approve_guardian_share_challenge(&pid, &challenge, &params, &claim_pk)?;
            (token, anchor_pair)
        };

        guard
            .guardian_claim_timers
            .insert((pid, req_key), next_anchor);
        Ok(reply_token)
    }
}
