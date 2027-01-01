// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Synced WebAuthn passkey ceremonies, cold RP-tag index queries, FIDO Alliance `CXF`
//! v1.0 encrypted/plaintext import & export, and `O(|delta|)` RP-tag reconciliation for
//! [`CoyoteMobileVault`].
//!
//! Enforces Jetsam-safe streaming scans (`visit_summaries_streaming`), `O(1)` assertion
//! target verification, and fail-closed `excludeCredentials`/`allowCredentials` handling.

use super::*;

impl CoyoteMobileVault {
    /// Checks in `O(|unique_rps|)` (`0` SQLite decrypts when locked!) whether the active mobile
    /// profile may hold an active WebAuthn passkey for `(request_origin, rp_id)`.
    ///
    /// When locked, queries `<state_dir>/passkey-rp-tags-<profile_id>.bin` via constant-time
    /// `HMAC-SHA256` tag matching under the profile's OS Keystore RP key so Android Credential
    /// Manager only displays an `AuthenticationAction` when a passkey for that RP actually exists.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `request_origin` - Verified caller web origin (e.g. `https://app.example.com`).
    /// * `rp_id` - Optional Relying Party ID override (defaults to origin host).
    ///
    /// # Returns
    /// * `true` if a passkey for the validated RP may exist in the active profile; `false` otherwise.
    pub(super) fn may_have_passkey_for_rp_impl(
        &self,
        request_origin: String,
        rp_id: Option<String>,
    ) -> bool {
        let Ok(parsed_origin) = ParsedAutofillOrigin::parse(&request_origin) else {
            return false;
        };
        let Some(raw_rp) = rp_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| parsed_origin.web_host())
        else {
            return false;
        };
        let Ok(effective_rp) =
            coyote_vault_core::passkey::verify_rp_id_for_origin(raw_rp, &parsed_origin)
        else {
            return false;
        };
        let Ok(mut guard) = self.lock_inner() else {
            return false;
        };
        if sync_registry_from_disk_if_locked(&mut guard).is_err() {
            return false;
        }
        let Some(profile_id) = guard.active_profile_id else {
            return false;
        };
        if !is_nonempty_regular_file(&guard.vault_path) {
            return false;
        }
        if let Some(ref active) = guard.unlocked {
            let matches_summary = |s: &ItemSummary| {
                s.trashed_at_unix.is_none()
                    && s.item_type == ItemType::Login
                    && s.has_passkey
                    && s.passkey_rp_id.as_deref() == Some(effective_rp.as_str())
            };
            if let Some(ref idx) = active.summary_index
                && idx.is_fresh(&active.vault).unwrap_or(false)
            {
                return idx
                    .entries
                    .iter()
                    .any(|entry| matches_summary(&entry.summary));
            }
            let mut found = false;
            let _ = active.vault.visit_summaries_streaming(|summary| {
                if !found && matches_summary(&summary) {
                    found = true;
                }
                Ok(())
            });
            return found;
        }
        lookup_passkey_rp_tag(
            &guard.state_dir,
            profile_id,
            guard.store.as_ref(),
            &effective_rp,
        )
    }

    /// Lists all active (non-trashed) WebAuthn passkey identity descriptors in the unlocked mobile
    /// vault (`0` SQLite decrypts when warm, or Jetsam-safe `< 20 MB` streaming when cold) for
    /// populating OS inline credential stores such as iOS `ASCredentialIdentityStore`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobilePasskeyCandidate>)` of all active passkeys, or `Err(MobileVaultError)`.
    pub(super) fn list_passkey_identities_impl(
        &self,
    ) -> Result<Vec<MobilePasskeyCandidate>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let mut out = Vec::new();
        let mut push_summary = |s: &ItemSummary| {
            if s.trashed_at_unix.is_some() || s.item_type != ItemType::Login || !s.has_passkey {
                return;
            }
            if let (Some(cred_rp), Some(cred_id), Some(user_handle)) = (
                s.passkey_rp_id.as_deref(),
                s.passkey_credential_id_b64url.as_deref(),
                s.passkey_user_handle_b64url.as_deref(),
            ) {
                out.push(MobilePasskeyCandidate {
                    item_id: s.id.to_string(),
                    title: s.title.clone(),
                    username: s.username.clone(),
                    rp_id: cred_rp.to_owned(),
                    credential_id_b64url: cred_id.to_owned(),
                    user_name: s.passkey_user_name.clone().unwrap_or_default(),
                    user_handle_b64url: user_handle.to_owned(),
                    require_step_up: s.require_step_up,
                });
            }
        };
        if let Some(ref idx) = active.summary_index
            && idx.is_fresh(&active.vault)?
        {
            for entry in &idx.entries {
                push_summary(&entry.summary);
            }
            return Ok(out);
        }
        active.vault.visit_summaries_streaming(|summary| {
            push_summary(&summary);
            Ok(())
        })?;
        Ok(out)
    }

    /// Lists non-secret WebAuthn passkey assertion candidates matching `request_origin` and
    /// `rp_id` in `0` SQLite decrypts.
    ///
    /// # Arguments
    /// * `request_origin` - Verified web origin (e.g. `https://app.example.com`).
    /// * `rp_id` - Optional Relying Party ID override (defaults to origin host).
    /// * `allow_credential_ids` - Optional WebAuthn `allowCredentials` filter list.
    ///
    /// # Returns
    /// Matching [`MobilePasskeyCandidate`] entries, or `Err(MobileVaultError)`.
    pub(super) fn passkey_candidates_for_rp_impl(
        &self,
        request_origin: String,
        rp_id: Option<String>,
        allow_credential_ids: Vec<String>,
    ) -> Result<Vec<MobilePasskeyCandidate>, MobileVaultError> {
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let raw_rp = match rp_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => v,
            None => parsed_origin
                .web_host()
                .ok_or(MobileVaultError::InvalidInput {
                    reason: "Passkeys require a verified HTTPS or localhost web origin.".to_owned(),
                })?,
        };
        let effective_rp =
            coyote_vault_core::passkey::verify_rp_id_for_origin(raw_rp, &parsed_origin)?;

        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let need_rp_backfill = guard
            .active_profile_id
            .is_some_and(|pid| !profile_passkey_rp_tags_path(&guard.state_dir, pid).is_file());
        let mut all_active_rps = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        let mut inspect_summary = |s: &ItemSummary| {
            if s.trashed_at_unix.is_some() || s.item_type != ItemType::Login || !s.has_passkey {
                return;
            }
            let (Some(cred_rp), Some(cred_id)) = (
                s.passkey_rp_id.as_deref(),
                s.passkey_credential_id_b64url.as_deref(),
            ) else {
                return;
            };
            if need_rp_backfill {
                all_active_rps.insert(cred_rp.to_owned());
            }
            if cred_rp != effective_rp || out.len() >= MAX_AUTOFILL_CANDIDATES {
                return;
            }
            if !allow_credential_ids.is_empty()
                && !allow_credential_ids
                    .iter()
                    .any(|allowed| allowed == cred_id)
            {
                return;
            }
            out.push(MobilePasskeyCandidate {
                item_id: s.id.to_string(),
                title: s.title.clone(),
                username: s.username.clone(),
                rp_id: cred_rp.to_owned(),
                credential_id_b64url: cred_id.to_owned(),
                user_name: s.passkey_user_name.clone().unwrap_or_default(),
                user_handle_b64url: s.passkey_user_handle_b64url.clone().unwrap_or_default(),
                require_step_up: s.require_step_up,
            });
        };
        if let Some(ref idx) = active.summary_index
            && idx.is_fresh(&active.vault)?
        {
            for entry in &idx.entries {
                inspect_summary(&entry.summary);
            }
        } else {
            active.vault.visit_summaries_streaming(|summary| {
                inspect_summary(&summary);
                Ok(())
            })?;
        }
        if need_rp_backfill && let Some(pid) = guard.active_profile_id {
            let _ = write_passkey_rp_tag_index(
                &guard.state_dir,
                pid,
                guard.store.as_ref(),
                &all_active_rps,
            );
        }
        Ok(out)
    }

    /// Creates and stores a synced WebAuthn passkey bound to `request_origin`, rejecting
    /// duplicate `exclude_credential_ids`, bare public suffixes, and IP literals.
    ///
    /// # Arguments
    /// * `request_origin` - Verified web origin.
    /// * `rp_id` - Requested Relying Party ID.
    /// * `rp_name` - Relying Party display name.
    /// * `user_handle_b64url` - Base64URL WebAuthn `user.id` handle.
    /// * `user_name` - Account username / email.
    /// * `user_display_name` - Friendly display name.
    /// * `challenge_b64url` - Base64URL WebAuthn ceremony challenge.
    /// * `algorithm` - `"es256"` or `"eddsa"`.
    /// * `exclude_credential_ids` - Existing credential IDs to reject if already enrolled.
    ///
    /// # Returns
    /// [`MobileCreatedPasskey`] containing controller-built `clientDataJSON` and attestation.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn create_passkey_credential_impl(
        &self,
        request_origin: String,
        rp_id: String,
        rp_name: String,
        user_handle_b64url: String,
        user_name: String,
        user_display_name: String,
        challenge_b64url: String,
        algorithm: String,
        exclude_credential_ids: Vec<String>,
    ) -> Result<MobileCreatedPasskey, MobileVaultError> {
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let alg = match algorithm.trim().to_ascii_lowercase().as_str() {
            "es256" => coyote_vault_core::passkey::PasskeyAlgorithm::Es256,
            "eddsa" => coyote_vault_core::passkey::PasskeyAlgorithm::EdDsa,
            _ => {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Unsupported passkey algorithm (expected es256 or eddsa).".to_owned(),
                });
            }
        };
        let now_unix = current_unix_secs();
        let created = coyote_vault_core::passkey::create_passkey_credential(
            &rp_id,
            &rp_name,
            &user_handle_b64url,
            &user_name,
            &user_display_name,
            &challenge_b64url,
            &parsed_origin,
            alg,
            now_unix,
        )?;
        self.persist_created_passkey(
            created,
            &parsed_origin.canonical_origin(),
            &rp_name,
            &user_name,
            &exclude_credential_ids,
            now_unix,
            None,
        )
    }

    /// Creates and stores a synced WebAuthn passkey bound directly to an OS-supplied 32-byte
    /// `client_data_hash` (for iOS 17+ `ASPasskeyCredentialRequest.clientDataHash`).
    ///
    /// # Arguments
    /// * `request_origin` - Verified web origin.
    /// * `rp_id` - Requested Relying Party ID.
    /// * `rp_name` - Relying Party display name.
    /// * `user_handle_b64url` - Base64URL WebAuthn `user.id` handle.
    /// * `user_name` - Account username / email.
    /// * `user_display_name` - Friendly display name.
    /// * `client_data_hash` - Exact 32-byte `SHA-256(clientDataJSON)` digest from the OS.
    /// * `algorithm` - `"es256"` or `"eddsa"`.
    /// * `exclude_credential_ids` - Existing credential IDs to reject if already enrolled.
    ///
    /// # Returns
    /// [`MobileCreatedPasskey`] with `client_data_json_b64url` encoding `client_data_hash`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn create_passkey_with_client_data_hash_impl(
        &self,
        request_origin: String,
        rp_id: String,
        rp_name: String,
        user_handle_b64url: String,
        user_name: String,
        user_display_name: String,
        client_data_hash: Vec<u8>,
        algorithm: String,
        exclude_credential_ids: Vec<String>,
    ) -> Result<MobileCreatedPasskey, MobileVaultError> {
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let alg = match algorithm.trim().to_ascii_lowercase().as_str() {
            "es256" => coyote_vault_core::passkey::PasskeyAlgorithm::Es256,
            "eddsa" => coyote_vault_core::passkey::PasskeyAlgorithm::EdDsa,
            _ => {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Unsupported passkey algorithm (expected es256 or eddsa).".to_owned(),
                });
            }
        };
        let now_unix = current_unix_secs();
        let created = coyote_vault_core::passkey::create_passkey_with_client_data_hash(
            &rp_id,
            &rp_name,
            &user_handle_b64url,
            &user_name,
            &user_display_name,
            &client_data_hash,
            &parsed_origin,
            alg,
            now_unix,
        )?;
        self.persist_created_passkey(
            created,
            &parsed_origin.canonical_origin(),
            &rp_name,
            &user_name,
            &exclude_credential_ids,
            now_unix,
            Some(&client_data_hash),
        )
    }

    /// Resolves the existing non-trashed `Login` item UUID matching `(rp_id, user_handle_b64url)`
    /// so mobile Step-Up prompts target the exact protected passkey account rather than guessing
    /// by username.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault controller.
    /// * `request_origin` - Verified caller web origin.
    /// * `rp_id` - Relying Party ID.
    /// * `user_handle_b64url` - Base64URL WebAuthn `user.id` handle.
    ///
    /// # Returns
    /// `Ok(Some(item_id))` when a matching passkey exists, `Ok(None)` otherwise, or `Err(...)`.
    pub(super) fn find_passkey_item_id_for_user_handle_impl(
        &self,
        request_origin: String,
        rp_id: String,
        user_handle_b64url: String,
    ) -> Result<Option<String>, MobileVaultError> {
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let effective_rp =
            coyote_vault_core::passkey::verify_rp_id_for_origin(&rp_id, &parsed_origin)?;
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let mut matched: Option<String> = None;
        let mut inspect_summary = |s: &ItemSummary| -> bool {
            if matched.is_none()
                && s.trashed_at_unix.is_none()
                && s.item_type == ItemType::Login
                && s.has_passkey
                && s.passkey_rp_id.as_deref() == Some(effective_rp.as_str())
                && s.passkey_user_handle_b64url.as_deref() == Some(user_handle_b64url.as_str())
            {
                matched = Some(s.id.to_string());
                return true;
            }
            false
        };
        if let Some(ref idx) = active.summary_index
            && idx.is_fresh(&active.vault)?
        {
            for entry in &idx.entries {
                if inspect_summary(&entry.summary) {
                    break;
                }
            }
        } else {
            active.vault.visit_summaries_streaming(|summary| {
                let _ = inspect_summary(&summary);
                Ok(())
            })?;
        }
        Ok(matched)
    }

    /// Signs a WebAuthn assertion using the passkey stored on `item_id`, enforcing
    /// `verify_rp_id_for_origin`, `require_step_up` 60s lease, and the cross-process `10-in-10s`
    /// `PasskeySign` Velocity Guard (validated before charging the guard).
    ///
    /// # Arguments
    /// * `item_id` - Target login item UUID string.
    /// * `request_origin` - Verified caller web origin.
    /// * `rp_id` - Requested Relying Party ID.
    /// * `challenge_b64url` - Base64URL WebAuthn challenge.
    ///
    /// # Returns
    /// [`MobilePasskeyAssertion`] or `Err(MobileVaultError)`.
    pub(super) fn assert_passkey_credential_impl(
        &self,
        item_id: String,
        request_origin: String,
        rp_id: String,
        challenge_b64url: String,
    ) -> Result<MobilePasskeyAssertion, MobileVaultError> {
        let parsed_id = Uuid::parse_str(item_id.trim()).map_err(|_| MobileVaultError::NotFound)?;
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let effective_rp =
            coyote_vault_core::passkey::verify_rp_id_for_origin(&rp_id, &parsed_origin)?;
        let _ = coyote_vault_core::passkey::decode_b64url_bounded(
            &challenge_b64url,
            coyote_vault_core::passkey::MIN_PASSKEY_CHALLENGE_BYTES,
            coyote_vault_core::passkey::MAX_PASSKEY_CHALLENGE_BYTES,
        )?;

        let mut guard = self.lock_inner()?;
        if let Some(ref mut active) = guard.unlocked {
            validate_passkey_assertion_target(active, &parsed_id, &effective_rp)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            parsed_id,
            false,
            SecretAccessKind::PasskeySign,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&parsed_id)?;
        if record.item_type != ItemType::Login || record.trashed_at_unix.is_some() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let Some(ref pk) = record.passkey else {
            return Err(MobileVaultError::NotFound);
        };
        let assertion = coyote_vault_core::passkey::sign_passkey_assertion(
            pk,
            &effective_rp,
            &challenge_b64url,
            &parsed_origin,
        )?;
        let b64 = |bytes: &[u8]| {
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
        };
        Ok(MobilePasskeyAssertion {
            credential_id_b64url: assertion.credential_id_b64url,
            user_handle_b64url: assertion.user_handle_b64url,
            authenticator_data_b64url: b64(&assertion.authenticator_data),
            client_data_json_b64url: b64(&assertion.client_data_json),
            signature_b64url: b64(&assertion.signature),
        })
    }

    /// Signs a WebAuthn assertion directly over `authenticatorData || client_data_hash` for OS
    /// APIs supplying a 32-byte `SHA-256(clientDataJSON)` (such as iOS 17+ `ASPasskeyCredentialRequest`).
    ///
    /// # Arguments
    /// * `item_id` - Target login item UUID string.
    /// * `request_origin` - Verified caller web origin.
    /// * `rp_id` - Requested Relying Party ID.
    /// * `client_data_hash` - Exact 32-byte `SHA-256(clientDataJSON)` digest.
    ///
    /// # Returns
    /// [`MobilePasskeyAssertion`] with `client_data_json_b64url` encoding `client_data_hash`.
    pub(super) fn assert_passkey_with_client_data_hash_impl(
        &self,
        item_id: String,
        request_origin: String,
        rp_id: String,
        client_data_hash: Vec<u8>,
    ) -> Result<MobilePasskeyAssertion, MobileVaultError> {
        if client_data_hash.len() != 32 {
            return Err(MobileVaultError::InvalidInput {
                reason: "client_data_hash must be exactly 32 bytes.".to_owned(),
            });
        }
        let parsed_id = Uuid::parse_str(item_id.trim()).map_err(|_| MobileVaultError::NotFound)?;
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let effective_rp =
            coyote_vault_core::passkey::verify_rp_id_for_origin(&rp_id, &parsed_origin)?;

        let mut guard = self.lock_inner()?;
        if let Some(ref mut active) = guard.unlocked {
            validate_passkey_assertion_target(active, &parsed_id, &effective_rp)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            parsed_id,
            false,
            SecretAccessKind::PasskeySign,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&parsed_id)?;
        if record.item_type != ItemType::Login || record.trashed_at_unix.is_some() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let Some(ref pk) = record.passkey else {
            return Err(MobileVaultError::NotFound);
        };
        let assertion = coyote_vault_core::passkey::sign_passkey_assertion_with_client_data_hash(
            pk,
            &effective_rp,
            &client_data_hash,
        )?;
        let b64 = |bytes: &[u8]| {
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
        };
        Ok(MobilePasskeyAssertion {
            credential_id_b64url: assertion.credential_id_b64url,
            user_handle_b64url: assertion.user_handle_b64url,
            authenticator_data_b64url: b64(&assertion.authenticator_data),
            client_data_json_b64url: b64(&client_data_hash),
            signature_b64url: b64(&assertion.signature),
        })
    }

    /// Exports passkey credentials in FIDO Alliance `CXF` v1.0 format—either encrypted as a
    /// `CYCXF1\x01` Argon2id + XChaCha20-Poly1305 `.coyote-cxf` container when `passphrase` is
    /// provided or as unencrypted `.cxf` UTF-8 JSON when `passphrase` is `None`/empty—after
    /// verifying [`MobileStepUpAuth`] and releasing `self.inner` before biometric/KDF work.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `step_up` - Human Master Password or cryptographic Biometric Step-Up proof.
    /// * `passphrase` - Optional `>= 12`-char export passphrase (`Some` -> `.coyote-cxf`, `None` -> `.cxf`).
    /// * `include_trashed` - Whether trashed passkey items should be included.
    /// * `now_unix` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    /// * `Ok(MobileFidoCxfExport)` carrying serialized bytes, encryption posture, suggested
    ///   filename, and exported passkey count, or `Err(MobileVaultError)`.
    pub(super) fn export_fido_cxf_impl(
        &self,
        step_up: MobileStepUpAuth,
        passphrase: Option<String>,
        include_trashed: bool,
        now_unix: i64,
    ) -> Result<MobileFidoCxfExport, MobileVaultError> {
        let phrase_zero = passphrase.map(Zeroizing::new).filter(|pw| !pw.is_empty());

        let (start_epoch, profile_id, use_testing_kdf, json_bytes, exported_items) = match step_up {
            MobileStepUpAuth::Biometric => {
                let (bio_epoch, profile_id, state_dir, store, enrolled_ids) = {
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
                    "Authorize FIDO CXF passkey export",
                )?;
                if !enrolled_ids.contains(&loaded_slot_id) {
                    return Err(MobileVaultError::AuthenticationFailed);
                }
                let mut guard = self.lock_inner()?;
                self.ensure_session_epoch(bio_epoch)?;
                if guard.active_profile_id != Some(profile_id)
                    || guard.locked_by_harvest_guard
                    || has_harvest_lock_flag(&guard.state_dir, profile_id)
                {
                    return Err(MobileVaultError::AuthenticationFailed);
                }
                let use_testing_kdf = guard.use_testing_kdf;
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
                let passkey_ids = collect_mobile_passkey_ids(active, include_trashed)?;
                let mut records = Vec::with_capacity(passkey_ids.len());
                for chunk in passkey_ids.chunks(1024) {
                    for (id, rec) in active.vault.get_items_batch(chunk)? {
                        if rec.passkey.is_some()
                            && (include_trashed || rec.trashed_at_unix.is_none())
                        {
                            records.push((id, rec));
                        }
                    }
                }
                let (json_bytes, count) = coyote_vault_core::cxf::export_fido_cxf_json(
                    "coyote-mobile",
                    "Coyote Vault",
                    &records,
                    now_unix,
                )?;
                drop(records);
                (
                    self.session_epoch.load(AtomicOrdering::SeqCst),
                    profile_id,
                    use_testing_kdf,
                    json_bytes,
                    count,
                )
            }
            MobileStepUpAuth::MasterPassword { password } => {
                let pw_zero = Zeroizing::new(password);
                let mut guard = self.lock_inner()?;
                let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
                let Some(profile_id) = guard.active_profile_id else {
                    return Err(MobileVaultError::AuthenticationFailed);
                };
                let use_testing_kdf = guard.use_testing_kdf;
                let Some(ref active) = guard.unlocked else {
                    return Err(MobileVaultError::AuthenticationFailed);
                };
                let passkey_ids = collect_mobile_passkey_ids(active, include_trashed)?;
                let mut records = Vec::with_capacity(passkey_ids.len());
                for chunk in passkey_ids.chunks(1024) {
                    for (id, rec) in active.vault.get_items_batch(chunk)? {
                        if rec.passkey.is_some()
                            && (include_trashed || rec.trashed_at_unix.is_none())
                        {
                            records.push((id, rec));
                        }
                    }
                }
                let (json_bytes, count) = coyote_vault_core::cxf::export_fido_cxf_json(
                    "coyote-mobile",
                    "Coyote Vault",
                    &records,
                    now_unix,
                )?;
                drop(records);
                (
                    self.session_epoch.load(AtomicOrdering::SeqCst),
                    profile_id,
                    use_testing_kdf,
                    json_bytes,
                    count,
                )
            }
        };

        let (payload_zero, encrypted, suggested_filename) = if let Some(ref pw) = phrase_zero {
            let kdf = if use_testing_kdf {
                KdfParams::new_for_testing()?
            } else {
                KdfParams::with_costs(
                    coyote_vault_core::cxf::CXF_PROD_M_COST_KIB,
                    coyote_vault_core::cxf::CXF_PROD_T_COST,
                    coyote_vault_core::cxf::CXF_PROD_P_COST,
                )?
            };
            let sealed = coyote_vault_core::cxf::seal_encrypted_cxf_with_kdf(
                json_bytes.as_slice(),
                pw.as_str(),
                &kdf,
                now_unix,
            )?;
            drop(json_bytes);
            (sealed, true, "coyote-passkeys.coyote-cxf".to_owned())
        } else {
            (json_bytes, false, "coyote-passkeys.cxf".to_owned())
        };

        {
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
            active.vault.record_vault_export(now_unix)?;
            active.vault.flush_deferred_wal_checkpoint();
        }

        let exported_u32 = u32::try_from(exported_items).unwrap_or(u32::MAX);
        Ok(MobileFidoCxfExport {
            payload: payload_zero.as_slice().to_vec(),
            encrypted,
            suggested_filename,
            exported_items: exported_u32,
        })
    }

    /// Imports passkeys from a FIDO Alliance `CXF` v1.0 `.cxf` JSON or encrypted `.coyote-cxf`
    /// payload, running Argon2id decryption and PKCS#8 DER validation outside `self.inner`, then
    /// committing deduplicated passkeys under `(profile_id, session_epoch)` binding.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `payload` - Raw `.cxf` or `.coyote-cxf` file bytes (`<= MAX_ENCRYPTED_CXF_BYTES`).
    /// * `passphrase` - Optional passphrase required when `payload` starts with `CYCXF1\x01`.
    /// * `dry_run` - When `true`, validates and computes counts without writing to SQLite.
    /// * `now_unix` - Current Unix timestamp in seconds stamped on imported passkey records.
    ///
    /// # Returns
    /// * `Ok(MobileFidoCxfImportReport)` or `Err(MobileVaultError)`.
    pub(super) fn import_fido_cxf_impl(
        &self,
        payload: Vec<u8>,
        passphrase: Option<String>,
        dry_run: bool,
        now_unix: i64,
    ) -> Result<MobileFidoCxfImportReport, MobileVaultError> {
        let raw = Zeroizing::new(payload);
        let phrase_zero = passphrase.map(Zeroizing::new).filter(|pw| !pw.is_empty());
        if raw.is_empty() || raw.len() > coyote_vault_core::cxf::MAX_ENCRYPTED_CXF_BYTES {
            return Err(MobileVaultError::InvalidInput {
                reason: "FIDO CXF file is empty or exceeds size limit.".to_owned(),
            });
        }
        let (start_epoch, profile_id, use_testing_kdf) = {
            let guard = self.lock_inner()?;
            let Some(pid) = guard.active_profile_id else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            if guard.unlocked.is_none()
                || guard.locked_by_harvest_guard
                || has_harvest_lock_flag(&guard.state_dir, pid)
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            (
                self.session_epoch.load(AtomicOrdering::SeqCst),
                pid,
                guard.use_testing_kdf,
            )
        };

        let plaintext_json = if coyote_vault_core::cxf::is_encrypted_cxf_payload(raw.as_slice()) {
            let Some(ref pw) = phrase_zero else {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Encrypted FIDO CXF bundle requires an export passphrase.".to_owned(),
                });
            };
            let (min_m, min_t) = if use_testing_kdf {
                (coyote_vault_core::crypto::MIN_TEST_M_COST_KIB, 1)
            } else {
                (
                    coyote_vault_core::cxf::CXF_PROD_M_COST_KIB,
                    coyote_vault_core::cxf::CXF_PROD_T_COST,
                )
            };
            coyote_vault_core::cxf::open_encrypted_cxf_with_min_kdf(
                raw.as_slice(),
                pw.as_str(),
                min_m,
                min_t,
            )
            .map_err(|err| match err {
                VaultError::AuthenticationFailed => MobileVaultError::InvalidInput {
                    reason: "FIDO CXF decryption failed — check the export passphrase.".to_owned(),
                },
                other => MobileVaultError::from(other),
            })?
        } else {
            if phrase_zero.is_some() {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Unencrypted FIDO CXF (.cxf) file does not take a passphrase."
                        .to_owned(),
                });
            }
            if raw.len() > coyote_vault_core::cxf::MAX_CXF_JSON_BYTES {
                return Err(MobileVaultError::InvalidInput {
                    reason: "FIDO CXF JSON exceeds size limit.".to_owned(),
                });
            }
            raw
        };
        let mut parsed =
            coyote_vault_core::cxf::parse_fido_cxf_json(plaintext_json.as_slice(), now_unix)?;
        drop(plaintext_json);

        /// Drop-safe set scrubbing `(rp_id, credential_id)` strings upon exit.
        struct ZeroizeMobilePasskeySet(std::collections::BTreeSet<(String, String)>);
        impl Drop for ZeroizeMobilePasskeySet {
            /// Scrubs all stored passkey identifiers on drop.
            ///
            /// # Arguments
            /// * `&mut self` - Passkey set leaving scope.
            ///
            /// # Returns
            /// * `()`.
            fn drop(&mut self) {
                for (mut rp, mut cid) in std::mem::take(&mut self.0) {
                    rp.zeroize();
                    cid.zeroize();
                }
            }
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
        let passkey_ids = collect_mobile_passkey_ids(active, false)?;
        let mut seen = ZeroizeMobilePasskeySet(std::collections::BTreeSet::new());
        for chunk in passkey_ids.chunks(1024) {
            for (_, rec) in active.vault.get_items_batch(chunk)? {
                if let Some(ref pk) = rec.passkey {
                    seen.0.insert((
                        pk.rp_id.to_ascii_lowercase(),
                        pk.credential_id_b64url.clone(),
                    ));
                }
            }
        }

        let mut imported_items = 0usize;
        let mut skipped_duplicates = 0usize;
        let mut prepared: Vec<coyote_vault_core::storage::PreparedImportEntry> = Vec::new();
        for rec in std::mem::take(&mut parsed.records) {
            let Some(ref pk) = rec.passkey else {
                continue;
            };
            let key = (
                pk.rp_id.to_ascii_lowercase(),
                pk.credential_id_b64url.clone(),
            );
            if !seen.0.insert(key) {
                skipped_duplicates = skipped_duplicates.saturating_add(1);
                continue;
            }
            imported_items = imported_items.saturating_add(1);
            if !dry_run {
                prepared.push((Uuid::new_v4(), rec, Vec::new()));
            }
        }

        if !dry_run && !prepared.is_empty() {
            let imported_rps: Vec<String> = prepared
                .iter()
                .filter_map(|(_, rec, _)| rec.passkey.as_ref().map(|pk| pk.rp_id.clone()))
                .collect();
            invalidate_stale_caches_pre_mutation(active);
            let (_ids, added) = active
                .vault
                .import_prepared_entries_with_folders_and_summaries(&[], &prepared)?;
            active.vault.flush_deferred_wal_checkpoint();
            if active.summary_index.is_some() {
                let epoch = active.vault.items_mutation_epoch();
                let dv = active.vault.current_sqlite_data_version()?;
                if let Some(ref mut idx) = active.summary_index {
                    for summary in added {
                        idx.upsert(summary, epoch, dv);
                    }
                }
            }
            if !matches!(
                insert_passkey_rp_tags_incremental(
                    &guard.state_dir,
                    profile_id,
                    guard.store.as_ref(),
                    &imported_rps,
                ),
                Ok(true)
            ) && let Some(active_ref) = guard.unlocked.as_ref()
            {
                let _ = sync_passkey_rp_tag_index_from_state(
                    &guard.state_dir,
                    profile_id,
                    guard.store.as_ref(),
                    active_ref,
                );
            }
        }

        Ok(MobileFidoCxfImportReport {
            imported_items: u32::try_from(imported_items).unwrap_or(u32::MAX),
            skipped_duplicates: u32::try_from(skipped_duplicates).unwrap_or(u32::MAX),
            skipped_non_passkey_items: u32::try_from(parsed.skipped_non_passkey_items)
                .unwrap_or(u32::MAX),
        })
    }
}

impl CoyoteMobileVault {
    /// Persists a freshly generated passkey on an existing `Login` matching strictly on
    /// `user_handle_b64url` or creates a new `Login` record, rejecting `exclude_credential_ids`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault controller.
    /// * `created` - Validated [`coyote_vault_core::passkey::CreatedPasskeyResult`].
    /// * `canonical_url` - Verified canonical origin URL for new `Login` entries.
    /// * `rp_name` - Relying Party display name.
    /// * `user_name` - Account username / email.
    /// * `exclude_credential_ids` - Existing credential IDs to reject if already enrolled.
    /// * `now_unix` - Current wall-clock Unix timestamp in seconds.
    /// * `override_client_data_hash` - Optional raw 32-byte OS `clientDataHash` to encode in output.
    ///
    /// # Returns
    /// [`MobileCreatedPasskey`] on success, or `Err(MobileVaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn persist_created_passkey(
        &self,
        created: coyote_vault_core::passkey::CreatedPasskeyResult,
        canonical_url: &str,
        rp_name: &str,
        user_name: &str,
        exclude_credential_ids: &[String],
        now_unix: i64,
        override_client_data_hash: Option<&[u8]>,
    ) -> Result<MobileCreatedPasskey, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        // Match existing passkeys strictly on WebAuthn `(rp_id, user.id)` without hydrating 100k
        // items in RAM (Jetsam-safe `< 20 MB` streaming when `summary_index` is cold).
        let mut matched_existing: Option<(Uuid, bool)> = None;
        let mut excluded_hit = false;
        let mut inspect_summary = |s: &ItemSummary| -> bool {
            if s.trashed_at_unix.is_some()
                || s.item_type != ItemType::Login
                || !s.has_passkey
                || s.passkey_rp_id.as_deref() != Some(created.credential.rp_id.as_str())
            {
                return false;
            }
            if let Some(cid) = s.passkey_credential_id_b64url.as_deref()
                && exclude_credential_ids.iter().any(|ex| ex == cid)
            {
                excluded_hit = true;
                return true;
            }
            if matched_existing.is_none()
                && s.passkey_user_handle_b64url.as_deref()
                    == Some(created.credential.user_handle_b64url.as_str())
            {
                matched_existing = Some((s.id, s.require_step_up));
            }
            false
        };
        if let Some(ref idx) = active.summary_index
            && idx.is_fresh(&active.vault)?
        {
            for entry in &idx.entries {
                if inspect_summary(&entry.summary) {
                    break;
                }
            }
        } else {
            active.vault.visit_summaries_streaming(|summary| {
                let _ = inspect_summary(&summary);
                Ok(())
            })?;
        }
        if excluded_hit {
            return Err(MobileVaultError::InvalidInput {
                reason: "A matching passkey already exists in Coyote Vault.".to_owned(),
            });
        }

        let item_id = if let Some((existing_id, req_step_up)) = matched_existing {
            if req_step_up {
                ensure_mobile_item_step_up_lease(active, &existing_id)?;
            }
            invalidate_stale_caches_pre_mutation(active);
            let mut rec = active.vault.get_item(&existing_id)?;
            if rec.require_step_up {
                ensure_mobile_item_step_up_lease(active, &existing_id)?;
            }
            rec.passkey = Some(created.credential.clone());
            rec.updated_at_unix = now_unix.max(rec.updated_at_unix);
            let _ = active.vault.update_item(&existing_id, &rec)?;
            upsert_cached_summary(active, &existing_id)?;
            existing_id
        } else {
            invalidate_stale_caches_pre_mutation(active);
            let display_title = if !rp_name.trim().is_empty() {
                rp_name.trim().to_owned()
            } else {
                created.credential.rp_id.clone()
            };
            let record = VaultRecord {
                kind: RecordKind::Real,
                revision: 1,
                title: display_title,
                username: user_name.trim().to_owned(),
                password: String::new(),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: HlcTimestamp::default(),
                url: Some(canonical_url.to_owned()),
                notes: None,
                updated_at_unix: now_unix,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                trashed_at_unix: None,
                require_step_up: false,
                hlc: HlcTimestamp::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: None,
                guardian_pass: None,
                passkey: Some(created.credential.clone()),
            };
            let new_id = active.vault.add_item(&record)?;
            upsert_cached_summary(active, &new_id)?;
            new_id
        };

        let created_rp = created.credential.rp_id.clone();
        if let Some(pid) = guard.active_profile_id
            && !matches!(
                insert_passkey_rp_tags_incremental(
                    &guard.state_dir,
                    pid,
                    guard.store.as_ref(),
                    std::slice::from_ref(&created_rp),
                ),
                Ok(true)
            )
            && let Some(active_ref) = guard.unlocked.as_ref()
        {
            let _ = sync_passkey_rp_tag_index_from_state(
                &guard.state_dir,
                pid,
                guard.store.as_ref(),
                active_ref,
            );
        }

        let b64 = |bytes: &[u8]| {
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
        };
        let client_data_bytes = override_client_data_hash.unwrap_or(&created.client_data_json);
        Ok(MobileCreatedPasskey {
            item_id: item_id.to_string(),
            credential_id_b64url: created.credential.credential_id_b64url.clone(),
            user_handle_b64url: created.credential.user_handle_b64url.clone(),
            client_data_json_b64url: b64(client_data_bytes),
            attestation_object_b64url: b64(&created.attestation_object),
            authenticator_data_b64url: b64(&created.authenticator_data),
            public_key_cose_b64url: b64(&created.public_key_cose),
            algorithm: created.credential.algorithm.as_str().to_owned(),
        })
    }
}

/// Collects UUIDs of passkey-bearing items in `active` using either the already-fresh in-RAM
/// `summary_index` (`0` SQLite decrypts) or Jetsam-safe `visit_summaries_streaming` (`< 2 MB` RAM
/// even on `100,000`-item vaults).
///
/// # Arguments
/// * `active` - Unlocked mobile session state.
/// * `include_trashed` - Whether trashed passkey items should be included.
///
/// # Returns
/// * `Ok(Vec<Uuid>)` of matching passkey item IDs, or `Err(MobileVaultError)`.
pub(super) fn collect_mobile_passkey_ids(
    active: &UnlockedMobileState,
    include_trashed: bool,
) -> Result<Vec<Uuid>, MobileVaultError> {
    if let Some(ref idx) = active.summary_index
        && idx.is_fresh(&active.vault)?
    {
        return Ok(idx
            .entries
            .iter()
            .filter(|entry| {
                entry.summary.has_passkey
                    && (include_trashed || entry.summary.trashed_at_unix.is_none())
            })
            .map(|entry| entry.summary.id)
            .collect());
    }
    let mut ids = Vec::new();
    active.vault.visit_summaries_streaming(|summary| {
        if summary.has_passkey && (include_trashed || summary.trashed_at_unix.is_none()) {
            ids.push(summary.id);
        }
        Ok(())
    })?;
    Ok(ids)
}

/// Validates a passkey assertion target item and enforces `require_step_up` in `O(1)` (`0`
/// decrypts when `summary_index` is fresh, or `1` SQLite point read when cold — never hydrating
/// `100,000` summaries inside `< 20 MB` AutoFill extensions).
///
/// # Arguments
/// * `active` - Mutable unlocked mobile session state.
/// * `parsed_id` - Target Login item UUID.
/// * `effective_rp` - Validated canonical Relying Party ID.
///
/// # Returns
/// * `Ok(())` when `parsed_id` is an active passkey matching `effective_rp` with valid Step-Up,
///   or `Err(MobileVaultError)`.
pub(super) fn validate_passkey_assertion_target(
    active: &mut UnlockedMobileState,
    parsed_id: &Uuid,
    effective_rp: &str,
) -> Result<(), MobileVaultError> {
    let summary_opt = if let Some(ref idx) = active.summary_index
        && idx.is_fresh(&active.vault)?
    {
        idx.index_by_id
            .get(parsed_id)
            .and_then(|&pos| idx.entries.get(pos))
            .map(|entry| entry.summary.clone())
    } else {
        match active.vault.get_item_summary(parsed_id) {
            Ok(summary) => Some(summary),
            Err(VaultError::ItemNotFound(_)) => None,
            Err(err) => return Err(err.into()),
        }
    };
    let Some(s) = summary_opt else {
        return Err(MobileVaultError::NotFound);
    };
    if s.item_type != ItemType::Login || s.trashed_at_unix.is_some() {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    if !s.has_passkey {
        return Err(MobileVaultError::NotFound);
    }
    if s.passkey_rp_id.as_deref() != Some(effective_rp) {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    ensure_mobile_item_step_up_lease(active, parsed_id)
}

/// Reconciles `PasskeyRpSyncDelta` against `<state_dir>/passkey-rp-tags-<profile_id>.bin` in
/// `O(|delta|)` (`0` SQLite decrypts on non-passkey syncs, incremental HMAC append on added
/// passkeys, and full streaming rebuild only on passkey deletion/trashing or first-time backfill).
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `active` - Unlocked mobile session state.
/// * `rp_delta` - Exact passkey RP delta observed across inbound merges.
///
/// # Returns
/// * `()` (best-effort non-fatal cache maintenance).
pub(super) fn reconcile_passkey_rp_sync_delta(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    active: &UnlockedMobileState,
    rp_delta: &PasskeyRpSyncDelta,
) {
    if rp_delta.removed_any || !profile_passkey_rp_tags_path(state_dir, profile_id).is_file() {
        let _ = sync_passkey_rp_tag_index_from_state(state_dir, profile_id, store, active);
    } else if !rp_delta.added_rps.is_empty() {
        let added: Vec<String> = rp_delta.added_rps.iter().cloned().collect();
        if !matches!(
            insert_passkey_rp_tags_incremental(state_dir, profile_id, store, &added),
            Ok(true)
        ) {
            let _ = sync_passkey_rp_tag_index_from_state(state_dir, profile_id, store, active);
        }
    }
}

/// Reconciles committed inbound `PasskeyRpSyncDelta` changes when a concurrent `lock()` or profile
/// switch preempted `sync_with_transport` / `autofill_quick_sync` after SQLite already merged
/// inbound frames: incrementally appends added RPs when the tag index/key is intact, or wipes the
/// stale tag file so the next unlock/sync rebuilds cleanly without permanently hiding synced passkeys.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID whose inbound frames were merged.
/// * `store` - Platform [`MobileSecureStore`].
/// * `rp_delta` - Exact passkey RP delta observed prior to preemption.
///
/// # Returns
/// * `()` (best-effort non-fatal cache maintenance).
pub(super) fn reconcile_passkey_rp_sync_delta_preempted(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    rp_delta: &PasskeyRpSyncDelta,
) {
    if !rp_delta.removed_any && rp_delta.added_rps.is_empty() {
        return;
    }
    if !rp_delta.removed_any {
        let added: Vec<String> = rp_delta.added_rps.iter().cloned().collect();
        if matches!(
            insert_passkey_rp_tags_incremental(state_dir, profile_id, store, &added),
            Ok(true)
        ) {
            return;
        }
    }
    let _ = zero_wipe_and_unlink(&profile_passkey_rp_tags_path(state_dir, profile_id));
}

/// Synchronizes `profile_id`'s on-disk `<state_dir>/passkey-rp-tags-<profile_id>.bin` file from
/// either the fresh in-memory `summary_index` (`0` SQLite decrypts) or Jetsam-safe
/// `visit_summaries_streaming`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `profile_id` - Vault profile UUID.
/// * `store` - Platform [`MobileSecureStore`].
/// * `active` - Unlocked mobile session state.
///
/// # Returns
/// * `Ok(())` once atomically persisted, or `Err(MobileVaultError)`.
pub(super) fn sync_passkey_rp_tag_index_from_state(
    state_dir: &Path,
    profile_id: Uuid,
    store: &dyn MobileSecureStore,
    active: &UnlockedMobileState,
) -> Result<(), MobileVaultError> {
    let mut rp_ids = std::collections::BTreeSet::new();
    if let Some(ref idx) = active.summary_index
        && idx.is_fresh(&active.vault)?
    {
        for entry in &idx.entries {
            let s = &entry.summary;
            if s.trashed_at_unix.is_none()
                && s.item_type == ItemType::Login
                && s.has_passkey
                && let Some(ref rp) = s.passkey_rp_id
            {
                rp_ids.insert(rp.clone());
            }
        }
        return write_passkey_rp_tag_index(state_dir, profile_id, store, &rp_ids);
    }
    active.vault.visit_summaries_streaming(|summary| {
        if summary.trashed_at_unix.is_none()
            && summary.item_type == ItemType::Login
            && summary.has_passkey
            && let Some(ref rp) = summary.passkey_rp_id
        {
            rp_ids.insert(rp.clone());
        }
        Ok(())
    })?;
    write_passkey_rp_tag_index(state_dir, profile_id, store, &rp_ids)
}
