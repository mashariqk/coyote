// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Credential rotation, Recovery Kit export/rotation, Lookout security audits, Harvest
//! Monitor incident management, item Step-Up verification, password/SSH generators, and
//! SimpleLogin email alias workflows for [`CoyoteMobileVault`].
//!
//! Enforces non-biometric human authentication on credential/recovery rotations and
//! strict SSRF-guarded SimpleLogin alias creation.

use super::*;

impl CoyoteMobileVault {
    /// Rotates the human Master Password across unlocked slots and seals a refreshed `0x01` Setup
    /// Capsule while preserving the device's 512-bit Device Key and immutable `CYQ1` Recovery Kit
    /// (flushing the rotated `0x01` Setup Capsule to `transport` when provided).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `new_master_password` - Newly chosen Master Password (`1..=1024` bytes).
    /// * `transport` - Optional [`MobileBlindPoolTransport`] flushing the rotated `0x01` capsule immediately.
    ///
    /// # Returns
    /// * `Ok(())` once rotated, or `Err(MobileVaultError)`.
    pub(super) fn rotate_master_password_impl(
        &self,
        current_master_password: String,
        new_master_password: String,
        transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<(), MobileVaultError> {
        let cur_zero = Zeroizing::new(current_master_password);
        let new_zero = Zeroizing::new(new_master_password);
        validate_password_input(&new_zero)?;

        let (rotate_pw_profile_id, start_epoch) = {
            let mut guard = self.lock_inner()?;
            let (cur_secret, keyfile_factor) =
                verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;
            let profile_id = guard
                .active_profile_id
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            if verify_mobile_distress_candidate(
                &guard.state_dir,
                profile_id,
                guard.store.as_ref(),
                &guard.vault_path,
                &new_zero,
            )?
            .is_some()
            {
                return Err(MobileVaultError::InvalidInput {
                    reason: "New Master Password must differ from your Emergency Distress PIN."
                        .to_owned(),
                });
            }
            let use_test_kdf = guard.use_testing_kdf;
            let store = Arc::clone(&guard.store);
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            invalidate_stale_caches_pre_mutation(active);
            let slots = active.vault.list_slots()?;
            let human_slot = slots
                .iter()
                .find(|s| !s.label.starts_with("biometric:"))
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            let new_secret = SecretString::from(new_zero.as_str().to_owned());
            let new_kdf = make_human_kdf(use_test_kdf)?;
            let _ = active.vault.rotate_slot_credentials(
                UnlockFactors {
                    master_password: &cur_secret,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: Some(human_slot.slot_id),
                },
                NewSlotEnrollment {
                    label: human_slot.label.clone(),
                    master_password: &new_secret,
                    keyfile_factor: &keyfile_factor,
                    yubikey: None,
                    kdf_params: new_kdf,
                },
            )?;
            active.vault.flush_deferred_wal_checkpoint();
            sync_or_wipe_authenticated_slot_stamp(store.as_ref(), profile_id, &active.vault);
            active.status_cache = None;
            (profile_id, self.session_epoch.load(AtomicOrdering::SeqCst))
        };

        if let Some(ref pool_transport) = transport {
            let _ = self.flush_capsules_preemptibly(
                rotate_pw_profile_id,
                start_epoch,
                pool_transport.as_ref(),
            )?;
        }
        Ok(())
    }

    /// Re-verifies the human Master Password + 512-bit Device Key and exports the vault's current
    /// immutable 37-byte `CYQ1` Recovery Kit QR matrix and grouped code.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(MobileRecoveryKitView)` or `Err(MobileVaultError)`.
    pub(super) fn export_recovery_kit_impl(
        &self,
        current_master_password: String,
    ) -> Result<MobileRecoveryKitView, MobileVaultError> {
        let cur_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        let (cur_secret, keyfile_factor) =
            verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let qr = active.vault.export_recovery_qr(UnlockFactors {
            master_password: &cur_secret,
            keyfile_factor: &keyfile_factor,
            hardware_provider: None,
            target_slot_id: None,
        })?;
        let channel_id = active.vault.sync_channel_id_hex()?;
        let fp = active.vault.public_key().short_fingerprint();
        Ok(MobileRecoveryKitView {
            blind_channel_id: channel_id,
            recovery_compact_code: qr.compact_code.clone(),
            recovery_grouped_code: qr.grouped_code.clone(),
            recovery_qr_size: u32::try_from(qr.qr_size).unwrap_or(41),
            recovery_qr_modules: qr.qr_modules.clone(),
            public_key_fingerprint: fp,
        })
    }

    /// Rotates the vault's 37-byte `CYQ1` Recovery Kit (`recovery_seed` and 64-hex blind channel),
    /// publishing the new channel's `0x01` Setup Capsule, `0x03` checkpoint, `0x04` CAS slices,
    /// refreshed `0x07` Emergency Capsule, and Quantum-8 decoys outside the controller lock when
    /// `transport` is provided.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `transport` - Optional [`MobileBlindPoolTransport`] receiving `<new_channel_id_hex>/`.
    ///
    /// # Returns
    /// * `Ok(MobileRecoveryKitView)` carrying the newly rotated `CYQ1` kit, or `Err(MobileVaultError)`.
    pub(super) fn rotate_recovery_kit_impl(
        &self,
        current_master_password: String,
        transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<MobileRecoveryKitView, MobileVaultError> {
        let _sync_guard = self
            .sync_mutex
            .lock()
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let cur_zero = Zeroizing::new(current_master_password);

        let (start_epoch, prepared) = {
            let mut guard = self.lock_inner()?;
            let (cur_secret, keyfile_factor) =
                verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;
            let profile = if guard.use_testing_kdf {
                BootstrapKdfProfile::Testing
            } else {
                BootstrapKdfProfile::Production
            };
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let prep = active.vault.prepare_recovery_kit_rotation(
                UnlockFactors {
                    master_password: &cur_secret,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                },
                profile,
            )?;
            (self.session_epoch.load(AtomicOrdering::SeqCst), prep)
        };

        let minted_chaff = if let Some(ref pool_transport) = transport {
            self.ensure_session_epoch(start_epoch)?;
            publish_emergency_cutover_channel(pool_transport.as_ref(), &prepared)?
        } else {
            Vec::new()
        };

        let mut guard = self.lock_inner()?;
        if self.session_epoch.load(AtomicOrdering::SeqCst) != start_epoch
            || guard.unlocked.is_none()
        {
            if let Some(ref pool_transport) = transport
                && prepared.new_channel_id_hex != prepared.old_channel_id_hex
            {
                rollback_published_rotation_channel(
                    pool_transport.as_ref(),
                    &prepared,
                    &minted_chaff,
                );
            }
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let profile_id = guard
            .active_profile_id
            .ok_or(MobileVaultError::AuthenticationFailed)?;
        let store = Arc::clone(&guard.store);
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let new_channel = prepared.new_channel_id_hex.clone();
        let qr = active
            .vault
            .commit_recovery_kit_rotation(prepared, &minted_chaff)?;
        active.vault.flush_deferred_wal_checkpoint();
        sync_or_wipe_authenticated_slot_stamp(store.as_ref(), profile_id, &active.vault);
        active.status_cache = None;
        let fp = active.vault.public_key().short_fingerprint();
        if let Ok(mut disk_reg) = load_mobile_profile_registry(&guard.state_dir)
            && let Some(entry) = disk_reg
                .profiles
                .iter_mut()
                .find(|e| e.profile_id == profile_id)
        {
            entry.blind_channel_id = Some(new_channel.clone());
            let _ = save_mobile_profile_registry(&guard.state_dir, &disk_reg);
            guard.registry = disk_reg;
        }

        Ok(MobileRecoveryKitView {
            blind_channel_id: new_channel,
            recovery_compact_code: qr.compact_code.clone(),
            recovery_grouped_code: qr.grouped_code.clone(),
            recovery_qr_size: u32::try_from(qr.qr_size).unwrap_or(41),
            recovery_qr_modules: qr.qr_modules.clone(),
            public_key_fingerprint: fp,
        })
    }

    /// Lists recorded Anti-Harvesting Velocity Guard incidents stored inside `DEK`-encrypted `SlotsManifest`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileHarvestIncidentView>)` ordered newest-first, or `Err(MobileVaultError)`.
    pub(super) fn list_harvest_incidents_impl(
        &self,
    ) -> Result<Vec<MobileHarvestIncidentView>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let posture = active.vault.status_posture()?;
        let mut out: Vec<MobileHarvestIncidentView> = posture
            .security_state
            .harvest_incidents
            .iter()
            .rev()
            .map(harvest_incident_to_mobile)
            .collect();
        out.truncate(16);
        Ok(out)
    }

    /// Acknowledges all pending Anti-Harvesting Velocity Guard incidents after re-verifying the
    /// human Master Password + 512-bit Device Key.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(())` once acknowledged, or `Err(MobileVaultError)`.
    pub(super) fn acknowledge_harvest_incident_impl(
        &self,
        current_master_password: String,
    ) -> Result<(), MobileVaultError> {
        let cur_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let now_unix = current_unix_secs();
        let posture = active.vault.status_posture()?;
        let unacked_ids: Vec<Uuid> = posture
            .security_state
            .harvest_incidents
            .iter()
            .filter(|inc| inc.acknowledged_at_unix.is_none())
            .map(|inc| inc.incident_id)
            .collect();
        for inc_id in unacked_ids {
            active
                .vault
                .acknowledge_harvest_incident(&inc_id, now_unix)?;
        }
        refresh_summary_stamps_only(active)?;
        Ok(())
    }

    /// Authorizes a `60s` monotonic Step-Up lease for `item_id` using the human Master Password,
    /// screening pre-slot Distress PIN candidates before verifying the slot.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Protected item UUID string.
    /// * `master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(())` once the `60s` lease is installed, or `Err(MobileVaultError)`.
    pub(super) fn authorize_item_step_up_with_password_impl(
        &self,
        item_id: String,
        master_password: String,
    ) -> Result<(), MobileVaultError> {
        let iid = parse_uuid(&item_id)?;
        let pw_zero = Zeroizing::new(master_password);
        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let now = Instant::now();
        active.item_step_up_leases.retain(|_, expiry| now < *expiry);
        active
            .item_step_up_leases
            .insert(iid, now + Duration::from_secs(60));
        Ok(())
    }

    /// Authorizes a `60s` monotonic Step-Up lease for `item_id` after verifying device biometric
    /// split-secret slot material cryptographically against the open vault's DEK.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Protected item UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once the `60s` lease is installed, or `Err(MobileVaultError)`.
    pub(super) fn authorize_item_step_up_with_biometric_impl(
        &self,
        item_id: String,
    ) -> Result<(), MobileVaultError> {
        let iid = parse_uuid(&item_id)?;
        let (start_epoch, profile_id, state_dir, store, enrolled_ids) = {
            let guard = self.lock_inner()?;
            let Some(pid) = guard.active_profile_id else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            if guard.locked_by_harvest_guard
                || has_harvest_lock_flag(&guard.state_dir, pid)
                || guard.unlocked.is_none()
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            let enrolled_ids = enrolled_biometric_slot_ids(&guard.state_dir, pid);
            if enrolled_ids.is_empty() {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            (
                self.session_epoch.load(AtomicOrdering::SeqCst),
                pid,
                guard.state_dir.clone(),
                Arc::clone(&guard.store),
                enrolled_ids,
            )
        };
        let (loaded_slot_id, pw, keyfile_factor) = load_biometric_split_halves(
            &state_dir,
            profile_id,
            store.as_ref(),
            "Authorize Step-Up access for a protected Coyote Vault item",
        )?;
        if !enrolled_ids.contains(&loaded_slot_id) {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let mut guard = self.lock_inner()?;
        self.ensure_session_epoch(start_epoch)?;
        if guard.active_profile_id != Some(profile_id)
            || guard.locked_by_harvest_guard
            || has_harvest_lock_flag(&guard.state_dir, profile_id)
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        active
            .vault
            .verify_slot(UnlockFactors {
                master_password: &pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: Some(loaded_slot_id),
            })
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let now = Instant::now();
        active.item_step_up_leases.retain(|_, expiry| now < *expiry);
        active
            .item_step_up_leases
            .insert(iid, now + Duration::from_secs(60));
        Ok(())
    }

    /// Runs a Step-Up authenticated local Lookout vault audit (`weak`, `reused`, `missing_two_factor`,
    /// `expired`, `expiring_soon`) in pure Rust without transmitting passwords over the network.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(MobileLookoutReport)` or `Err(MobileVaultError)`.
    pub(super) fn run_lookout_audit_impl(
        &self,
        current_master_password: String,
    ) -> Result<MobileLookoutReport, MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let report = active.vault.audit_lookout(current_unix_secs())?;
        let findings = report
            .items
            .iter()
            .map(|item| MobileLookoutFinding {
                item_id: item.item_id.to_string(),
                title: item.title.clone(),
                item_type: MobileItemType::from(item.item_type),
                issues: item
                    .issues
                    .iter()
                    .map(|iss| match iss {
                        LookoutIssue::WeakPassword => "weak_password".to_owned(),
                        LookoutIssue::ReusedPassword => "reused_password".to_owned(),
                        LookoutIssue::MissingTwoFactor => "missing_two_factor".to_owned(),
                        LookoutIssue::Expired => "expired".to_owned(),
                        LookoutIssue::ExpiringSoon => "expiring_soon".to_owned(),
                    })
                    .collect(),
            })
            .collect();
        Ok(MobileLookoutReport {
            health_score: report.health_score,
            weak_passwords: u32::try_from(report.weak_passwords).unwrap_or(u32::MAX),
            reused_passwords: u32::try_from(report.reused_passwords).unwrap_or(u32::MAX),
            missing_two_factor: u32::try_from(report.missing_two_factor).unwrap_or(u32::MAX),
            expiring_or_expired: u32::try_from(report.expiring_or_expired).unwrap_or(u32::MAX),
            findings,
        })
    }

    /// Generates an unbiased CSPRNG random password in Rust (`lowercase = true`).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `length` - Password length (`12..=128`).
    /// * `uppercase` - Include `A..=Z`.
    /// * `digits` - Include `2..=9`.
    /// * `symbols` - Include ASCII symbols.
    ///
    /// # Returns
    /// * `Ok(String)` generated password, or `Err(MobileVaultError)`.
    pub(super) fn generate_password_impl(
        &self,
        length: u8,
        uppercase: bool,
        digits: bool,
        symbols: bool,
    ) -> Result<String, MobileVaultError> {
        self.generate_password_full(length, true, uppercase, digits, symbols)
    }

    /// Generates an unbiased CSPRNG random password with full character-class controls in Rust.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `length` - Password length (`12..=128`).
    /// * `lowercase` - Include `a..=z`.
    /// * `uppercase` - Include `A..=Z`.
    /// * `digits` - Include `2..=9`.
    /// * `symbols` - Include ASCII symbols.
    ///
    /// # Returns
    /// * `Ok(String)` generated password, or `Err(MobileVaultError)`.
    pub(super) fn generate_password_full_impl(
        &self,
        length: u8,
        lowercase: bool,
        uppercase: bool,
        digits: bool,
        symbols: bool,
    ) -> Result<String, MobileVaultError> {
        let out = generate_random_password(&PasswordGeneratorSpec {
            length: usize::from(length),
            lowercase,
            uppercase,
            digits,
            symbols,
        })?;
        Ok(out.as_str().to_owned())
    }

    /// Generates an unbiased CSPRNG EFF Short Wordlist #2 passphrase (`separator = '-'`) in Rust.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `words` - Number of words (`4..=12`).
    /// * `capitalize` - Title-case each word.
    /// * `include_number` - Append a random digit.
    ///
    /// # Returns
    /// * `Ok(String)` generated passphrase, or `Err(MobileVaultError)`.
    pub(super) fn generate_passphrase_impl(
        &self,
        words: u8,
        capitalize: bool,
        include_number: bool,
    ) -> Result<String, MobileVaultError> {
        self.generate_passphrase_full(words, "-".to_owned(), capitalize, include_number)
    }

    /// Generates an unbiased CSPRNG EFF Short Wordlist #2 passphrase with configurable separator.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `words` - Number of words (`4..=12`).
    /// * `separator` - Single-character word separator (e.g., `"-"`, `"."`, `"_"`).
    /// * `capitalize` - Title-case each word.
    /// * `include_number` - Append a random digit.
    ///
    /// # Returns
    /// * `Ok(String)` generated passphrase, or `Err(MobileVaultError)`.
    pub(super) fn generate_passphrase_full_impl(
        &self,
        words: u8,
        separator: String,
        capitalize: bool,
        include_number: bool,
    ) -> Result<String, MobileVaultError> {
        let mut chars = separator.chars();
        let sep = chars.next().unwrap_or('-');
        if chars.next().is_some() || sep.is_control() {
            return Err(MobileVaultError::InvalidInput {
                reason: "Passphrase separator must be a single printable character.".to_owned(),
            });
        }
        let out = generate_eff_passphrase(&PassphraseGeneratorSpec {
            words: usize::from(words),
            separator: sep,
            capitalize,
            include_number,
        })?;
        Ok(out.as_str().to_owned())
    }

    /// Generates an OpenSSH (`Ed25519`, `ECDSA-P256`, or `ECDSA-P384`) keypair in pure Rust.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `algorithm` - Requested [`MobileSshKeyAlgorithm`].
    /// * `comment` - Optional OpenSSH key comment.
    ///
    /// # Returns
    /// * `Ok(MobileSshKeypair)` or `Err(MobileVaultError)`.
    pub(super) fn generate_ssh_keypair_impl(
        &self,
        algorithm: MobileSshKeyAlgorithm,
        comment: Option<String>,
    ) -> Result<MobileSshKeypair, MobileVaultError> {
        let generated = generate_openssh_keypair(algorithm.into(), comment.as_deref())?;
        Ok(MobileSshKeypair {
            key_type: generated.key_type,
            public_key: generated.public_key,
            private_key: generated.private_key.as_str().to_owned(),
            fingerprint: generated.fingerprint,
        })
    }

    /// Stores or clears a synced BYOK SimpleLogin API key inside `system:integrations:v1`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `api_key` - Optional SimpleLogin API key (`None` or empty disables BYOK SimpleLogin).
    /// * `custom_base_url` - Optional custom SimpleLogin HTTPS host.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub(super) fn configure_simplelogin_impl(
        &self,
        api_key: Option<String>,
        custom_base_url: Option<String>,
    ) -> Result<(), MobileVaultError> {
        let key_zero = api_key.map(Zeroizing::new);
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let mut settings = active.vault.integration_settings()?;
        match key_zero
            .as_ref()
            .map(|k| Zeroizing::new(k.trim().to_owned()))
            .filter(|k| !k.is_empty())
        {
            Some(clean_key) => {
                settings.simplelogin_mode = ProviderMode::Byok;
                settings.simplelogin_api_key = Some(clean_key);
                settings.simplelogin_base_url = custom_base_url
                    .map(|u| u.trim().to_owned())
                    .filter(|u| !u.is_empty());
            }
            None => {
                settings.simplelogin_mode = ProviderMode::Disabled;
                settings.simplelogin_api_key = None;
            }
        }
        let _ = active.vault.set_integration_settings(settings)?;
        active.status_cache = None;
        refresh_summary_stamps_only(active)?;
        Ok(())
    }

    /// Mints a random SimpleLogin word alias using the SSRF-hardened `rustls` integration client.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `note` - Optional domain/context note attached to the alias.
    ///
    /// # Returns
    /// * `Ok(String)` created email alias address, or `Err(MobileVaultError)`.
    pub(super) fn create_simplelogin_alias_impl(
        &self,
        note: Option<String>,
    ) -> Result<String, MobileVaultError> {
        self.create_simplelogin_alias_with_kind(MobileAliasKind::Word, note)
    }

    /// Mints a random SimpleLogin email alias (`Word` or `Uuid`) outside the controller lock so
    /// outbound HTTPS requests never block `lock()` on backgrounding.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `kind` - [`MobileAliasKind`] (`Word` or `Uuid`).
    /// * `note` - Optional domain/context note attached to the alias.
    ///
    /// # Returns
    /// * `Ok(String)` created email alias address, or `Err(MobileVaultError)`.
    pub(super) fn create_simplelogin_alias_with_kind_impl(
        &self,
        kind: MobileAliasKind,
        note: Option<String>,
    ) -> Result<String, MobileVaultError> {
        let (start_epoch, provider) = {
            let guard = self.lock_inner()?;
            let Some(ref active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let s = active.vault.integration_settings()?;
            let provider =
                guard
                    .providers
                    .alias_provider(&s)
                    .map_err(|e| MobileVaultError::Network {
                        reason: e.to_string(),
                    })?;
            (self.session_epoch.load(AtomicOrdering::SeqCst), provider)
        };
        let created = provider
            .create_random(RandomAliasKind::from(kind), note.as_deref())
            .map_err(|e| MobileVaultError::Network {
                reason: e.to_string(),
            })?;
        self.ensure_session_epoch(start_epoch)?;
        Ok(created.alias.clone())
    }
}
