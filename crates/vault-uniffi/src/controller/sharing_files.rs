// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Personal folders, post-quantum shared folders, member invites/revocations, atomic
//! item/file promotion & unsharing, Coyote Drop, encrypted file attachments, and blind
//! pool synchronization for [`CoyoteMobileVault`].
//!
//! Preserves `(profile_id, unlock_epoch)` session isolation and `O(|delta|)` passkey
//! RP-tag reconciliation across foreground and AutoFill quick-sync flows.

use super::*;

impl CoyoteMobileVault {
    /// Lists all Personal Folders (`RecordKind::PersonalFolder`) sorted case-insensitively by name.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobilePersonalFolderView>)` or `Err(MobileVaultError)`.
    pub(super) fn list_personal_folders_impl(
        &self,
    ) -> Result<Vec<MobilePersonalFolderView>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let mut out: Vec<MobilePersonalFolderView> = active
            .vault
            .list_personal_folders()?
            .into_iter()
            .map(|f| MobilePersonalFolderView {
                folder_id: f.folder_id.to_string(),
                name: f.name.clone(),
                revision: f.revision,
                updated_at_unix: f.updated_at_unix,
            })
            .collect();
        out.sort_by_key(|a| a.name.to_lowercase());
        Ok(out)
    }

    /// Creates a new encrypted Personal Folder (`RecordKind::PersonalFolder`).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `name` - Personal folder display name (`1..=128` chars).
    ///
    /// # Returns
    /// * `Ok(String)` created folder UUID string, or `Err(MobileVaultError)`.
    pub(super) fn create_personal_folder_impl(
        &self,
        name: String,
    ) -> Result<String, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let fid = active.vault.create_personal_folder(name.trim())?;
        refresh_summary_stamps_only(active)?;
        Ok(fid.to_string())
    }

    /// Renames an existing Personal Folder (`folder_id`).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `folder_id` - Personal folder UUID string.
    /// * `new_name` - Updated folder display name (`1..=128` chars).
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub(super) fn rename_personal_folder_impl(
        &self,
        folder_id: String,
        new_name: String,
    ) -> Result<(), MobileVaultError> {
        let fid = parse_uuid(&folder_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        active.vault.rename_personal_folder(&fid, new_name.trim())?;
        refresh_summary_stamps_only(active)?;
        Ok(())
    }

    /// Deletes Personal Folder `folder_id`, unfiling any member items back to unfiled personal
    /// scope and updating affected entries in `MobileSummaryIndex` in `O(|affected|)`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `folder_id` - Personal folder UUID string.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub(super) fn delete_personal_folder_impl(
        &self,
        folder_id: String,
    ) -> Result<(), MobileVaultError> {
        let fid = parse_uuid(&folder_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let unfiled_ids = active.vault.delete_personal_folder(&fid)?;
        active.vault.flush_deferred_wal_checkpoint();
        if active.summary_index.is_some() {
            let mut all_ok = true;
            for id in &unfiled_ids {
                if upsert_cached_summary(active, id).is_err() {
                    active.summary_index = None;
                    all_ok = false;
                    break;
                }
            }
            if all_ok {
                refresh_summary_stamps_only(active)?;
            }
        }
        Ok(())
    }

    /// Lists all post-quantum Shared Folders (`RecordKind::SharedFolder`) enrolled in this vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileSharedFolderView>)` or `Err(MobileVaultError)`.
    pub(super) fn list_shared_folders_impl(
        &self,
    ) -> Result<Vec<MobileSharedFolderView>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let mut out: Vec<MobileSharedFolderView> = active
            .vault
            .list_shared_folders()?
            .into_iter()
            .map(|f| MobileSharedFolderView {
                folder_id: f.folder_id.to_string(),
                name: f.name.clone(),
                key_epoch: f.key_epoch,
                member_count: u32::try_from(f.member_count).unwrap_or(u32::MAX),
                is_owner: f.is_owner,
            })
            .collect();
        out.sort_by_key(|a| a.name.to_lowercase());
        Ok(out)
    }

    /// Lists the owner and invited member roster for Shared Folder `folder_id`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `folder_id` - Shared folder UUID string.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileSharedFolderMemberView>)` or `Err(MobileVaultError)`.
    pub(super) fn list_shared_folder_members_impl(
        &self,
        folder_id: String,
    ) -> Result<Vec<MobileSharedFolderMemberView>, MobileVaultError> {
        let fid = parse_uuid(&folder_id)?;
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let rec = active.vault.shared_folder_record(&fid)?;
        let meta = rec
            .shared_folder
            .as_ref()
            .ok_or(MobileVaultError::NotFound)?;
        let mut roster = Vec::with_capacity(meta.members.len().saturating_add(1));
        if !meta
            .members
            .iter()
            .any(|m| m.fingerprint == meta.owner_fingerprint)
        {
            roster.push(MobileSharedFolderMemberView {
                label: "Owner".to_owned(),
                fingerprint: meta.owner_fingerprint.clone(),
                is_owner: true,
            });
        }
        for m in &meta.members {
            roster.push(MobileSharedFolderMemberView {
                label: m.label.clone(),
                fingerprint: m.fingerprint.clone(),
                is_owner: m.fingerprint == meta.owner_fingerprint,
            });
        }
        Ok(roster)
    }

    /// Creates a new owner-managed post-quantum Shared Folder (`RecordKind::SharedFolder`) so
    /// mobile devices can collaborate over `<data_dir>/<shared_channel>/` `0x05`/`0x06` pools.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `folder_name` - Shared folder title (`1..=256` chars).
    ///
    /// # Returns
    /// * `Ok(String)` created shared folder UUID string, or `Err(MobileVaultError)`.
    pub(super) fn create_shared_folder_impl(
        &self,
        folder_name: String,
    ) -> Result<String, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let folder_id = active.vault.create_shared_folder(folder_name.trim())?;
        refresh_summary_stamps_only(active)?;
        Ok(folder_id.to_string())
    }

    /// Invites a canonical `.coyote-contact` ([`RecipientKeyBundle`]) JSON card to owner-managed
    /// Shared Folder `folder_id` and returns the serialized [`FolderInviteEnvelope`] JSON.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `folder_id` - Shared folder UUID string.
    /// * `member_label` - Human-readable member label (`1..=64` chars).
    /// * `contact_card_json` - Recipient's canonical `.coyote-contact` [`RecipientKeyBundle`] JSON.
    ///
    /// # Returns
    /// * `Ok(String)` serialized [`FolderInviteEnvelope`] JSON, or `Err(MobileVaultError)`.
    pub(super) fn invite_shared_folder_member_json_impl(
        &self,
        folder_id: String,
        member_label: String,
        contact_card_json: String,
    ) -> Result<String, MobileVaultError> {
        let fid = parse_uuid(&folder_id)?;
        let bundle = parse_canonical_contact_card(&contact_card_json)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let envelope = active.vault.invite_folder_member(
            &fid,
            &sanitize_label(&member_label, "Member"),
            &bundle,
        )?;
        refresh_summary_stamps_only(active)?;
        serde_json::to_string(&envelope).map_err(|_| MobileVaultError::InvalidInput {
            reason: "Failed to serialize shared-folder invite.".to_owned(),
        })
    }

    /// Accepts a serialized [`FolderInviteEnvelope`] JSON into this mobile vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `invite_json` - Serialized [`FolderInviteEnvelope`] JSON from the folder owner.
    ///
    /// # Returns
    /// * `Ok(String)` accepted shared folder UUID string, or `Err(MobileVaultError)`.
    pub(super) fn accept_shared_folder_invite_json_impl(
        &self,
        invite_json: String,
    ) -> Result<String, MobileVaultError> {
        let inv_zero = Zeroizing::new(invite_json);
        let envelope: FolderInviteEnvelope = serde_json::from_str(inv_zero.trim())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let folder_id = active.vault.accept_folder_invite(&envelope)?;
        refresh_summary_stamps_only(active)?;
        Ok(folder_id.to_string())
    }

    /// Revokes `member_fingerprint` from owner-managed Shared Folder `folder_id` (advancing
    /// `key_epoch` with a fresh 256-bit `FEK` and post-quantum grants for surviving members) after
    /// re-verifying human Step-Up credentials, optionally publishing the re-keyed `0x06` bundle to
    /// `transport` outside the controller lock.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `folder_id` - Shared folder UUID string.
    /// * `member_fingerprint` - Grouped or lowercase 32-hex member fingerprint to revoke.
    /// * `transport` - Optional [`MobileBlindPoolTransport`] publishing the re-keyed `0x06` bundle.
    ///
    /// # Returns
    /// * `Ok(())` once revoked, or `Err(MobileVaultError)`.
    pub(super) fn revoke_shared_folder_member_impl(
        &self,
        current_master_password: String,
        folder_id: String,
        member_fingerprint: String,
        transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<(), MobileVaultError> {
        let _sync_guard = self
            .sync_mutex
            .lock()
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let cur_zero = Zeroizing::new(current_master_password);
        let fid = parse_uuid(&folder_id)?;

        let (revoke_profile_id, start_epoch, bundle) = {
            let mut guard = self.lock_inner()?;
            let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;
            let profile_id = guard
                .active_profile_id
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            invalidate_stale_caches_pre_mutation(active);
            let b = active
                .vault
                .revoke_folder_member(&fid, &member_fingerprint)?;
            active.vault.flush_deferred_wal_checkpoint();
            refresh_summary_stamps_only(active)?;
            (
                profile_id,
                self.session_epoch.load(AtomicOrdering::SeqCst),
                b,
            )
        };

        if let Some(ref pool_transport) = transport {
            let check_preempted = || self.ensure_session_epoch(start_epoch);
            let mut with_vault =
                |step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>| {
                    self.with_epoch_bound_vault(revoke_profile_id, start_epoch, step)
                };
            publish_shared_revocation_bundle_preemptible(
                &mut with_vault,
                &check_preempted,
                pool_transport.as_ref(),
                fid,
                &bundle,
            )?;
        }
        Ok(())
    }

    /// Assigns personal `item_id` into Shared Folder `folder_id` (or clones/tombstones back to
    /// personal scope when `folder_id` is `None`) after verifying non-biometric human Step-Up
    /// credentials (`Master Password + Device Key`).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `item_id` - Item UUID string.
    /// * `folder_id` - Optional target Shared Folder UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once updated, or `Err(MobileVaultError)`.
    pub(super) fn assign_item_to_shared_folder_impl(
        &self,
        current_master_password: String,
        item_id: String,
        folder_id: Option<String>,
    ) -> Result<(), MobileVaultError> {
        let target_fid = parse_optional_uuid(folder_id.as_deref())?;
        let Some(fid) = target_fid else {
            let iid = parse_uuid(&item_id)?;
            let needs_step_up = {
                let mut guard = self.lock_inner()?;
                let Some(ref mut active) = guard.unlocked else {
                    return Err(MobileVaultError::AuthenticationFailed);
                };
                ensure_mobile_item_step_up_lease(active, &iid).is_err()
            };
            if needs_step_up {
                self.authorize_item_step_up_with_password(
                    item_id.clone(),
                    current_master_password,
                )?;
            }
            let _ = self.unshare_item_to_personal(item_id)?;
            return Ok(());
        };
        let pw_zero = Zeroizing::new(current_master_password);
        let iid = parse_uuid(&item_id)?;

        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let mut record = active.vault.get_item(&iid)?;
        if record.folder_id.is_some() && record.folder_id != Some(fid) {
            record.zeroize();
            return Err(MobileVaultError::InvalidInput {
                reason: "Unshare item to personal scope before moving to another Shared Folder."
                    .to_owned(),
            });
        }
        record.folder_id = Some(fid);
        record.personal_folder_id = None;
        let update_res = active.vault.update_item(&iid, &record);
        record.zeroize();
        let _ = update_res?;
        upsert_cached_summary(active, &iid)?;
        Ok(())
    }

    /// Clones a shared-folder item (`item_id`) and any attached files into a fresh personal item
    /// UUID (`folder_id = None`) and tombstones the original shared UUID (`delete_item`) so peers
    /// converge cleanly over CRDT sync, gated behind human Step-Up authentication.
    ///
    /// Atomically moves a shared-folder item and its active attachments out to personal scope
    /// (`folder_id = None`, preserving `require_step_up`), tombstoning the shared UUIDs. Per
    /// `ADR-006`, no password is required unless `existing.require_step_up == true` (in which case
    /// an active `60s` Step-Up lease is required).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Shared item UUID string to unshare.
    ///
    /// # Returns
    /// * `Ok(String)` newly minted personal item UUID string, or `Err(MobileVaultError)`.
    pub(super) fn unshare_item_to_personal_impl(
        &self,
        item_id: String,
    ) -> Result<String, MobileVaultError> {
        let iid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        ensure_mobile_item_step_up_lease(active, &iid)?;
        invalidate_stale_caches_pre_mutation(active);
        let now_unix = current_unix_secs();
        let new_id = active.vault.unshare_item(&iid, now_unix)?;
        active.vault.flush_deferred_wal_checkpoint();
        remove_cached_summary(active, &iid)?;
        upsert_cached_summary(active, &new_id)?;
        let should_sync_rp_tags = active.summary_index.is_some();
        if should_sync_rp_tags
            && let (Some(pid), Some(active_ref)) =
                (guard.active_profile_id, guard.unlocked.as_ref())
        {
            let _ = sync_passkey_rp_tag_index_from_state(
                &guard.state_dir,
                pid,
                guard.store.as_ref(),
                active_ref,
            );
        }
        Ok(new_id.to_string())
    }

    /// Atomically moves a shared-folder file out to standalone personal scope (`folder_id = None`,
    /// `parent_id = None`) while tombstoning the original shared file UUID.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `file_id` - Shared file UUID string to unshare.
    ///
    /// # Returns
    /// * `Ok(String)` newly minted standalone personal file UUID string, or `Err(MobileVaultError)`.
    pub(super) fn unshare_file_to_personal_impl(
        &self,
        file_id: String,
    ) -> Result<String, MobileVaultError> {
        let fid = parse_uuid(&file_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let old_parent_id = active.vault.get_file_summary(&fid)?.parent_id;
        if let Some(pid) = old_parent_id {
            ensure_mobile_item_step_up_lease(active, &pid)?;
        }
        invalidate_stale_caches_pre_mutation(active);
        let now_unix = current_unix_secs();
        let new_id = active.vault.unshare_file(&fid, now_unix)?;
        active.vault.flush_deferred_wal_checkpoint();
        if let Some(pid) = old_parent_id {
            upsert_cached_summary(active, &pid)?;
        } else {
            refresh_summary_stamps_only(active)?;
        }
        Ok(new_id.to_string())
    }

    /// Normalizes and validates an optional Coyote Drop sender note before Velocity Guard
    /// accounting so overlong or malformed notes never consume a burst slot.
    ///
    /// # Arguments
    /// * `sender_note` - Optional raw sender note string (`<= 512` chars).
    ///
    /// # Returns
    /// * `Ok(Option<String>)` cleaned note or `Err(MobileVaultError::InvalidInput)`.
    fn validate_drop_sender_note(
        sender_note: Option<String>,
    ) -> Result<Option<String>, MobileVaultError> {
        let cleaned = sender_note.and_then(|note| {
            let trimmed = note.trim().to_owned();
            (!trimmed.is_empty()).then_some(trimmed)
        });
        if let Some(ref note) = cleaned
            && (note.chars().count() > coyote_vault_core::drop_share::MAX_DROP_NOTE_CHARS
                || note.chars().any(|ch| {
                    coyote_vault_core::envelope::is_bidi_control(ch)
                        || (ch.is_control() && !matches!(ch, '\n' | '\t'))
                }))
        {
            return Err(MobileVaultError::InvalidInput {
                reason: "Sender note must be 512 characters or fewer without control characters."
                    .to_owned(),
            });
        }
        Ok(cleaned)
    }

    /// Performs an `O(1)` pre-charge check verifying `item_id` exists, is not in Trash, and
    /// satisfies any active `require_step_up` lease **before** charging the Velocity Guard
    /// (without hydrating a `100k`-item `MobileSummaryIndex` on cold sessions).
    ///
    /// # Arguments
    /// * `active` - Mutable [`UnlockedMobileState`].
    /// * `item_id` - Source vault item [`Uuid`].
    ///
    /// # Returns
    /// * `Ok(())` when eligible to charge and seal, or `Err(MobileVaultError)` (`NotFound`,
    ///   `InvalidInput`, or `StepUpRequired`).
    fn verify_drop_source_item_pre_charge(
        active: &mut UnlockedMobileState,
        item_id: &Uuid,
    ) -> Result<(), MobileVaultError> {
        let (is_trashed, requires_step_up) = if let Some(ref idx) = active.summary_index
            && idx.is_fresh(&active.vault)?
        {
            if let Some(entry) = idx
                .index_by_id
                .get(item_id)
                .and_then(|&pos| idx.entries.get(pos))
            {
                (
                    entry.summary.trashed_at_unix.is_some(),
                    entry.summary.require_step_up,
                )
            } else {
                let s = active.vault.get_item_summary(item_id)?;
                (s.trashed_at_unix.is_some(), s.require_step_up)
            }
        } else {
            let s = active.vault.get_item_summary(item_id)?;
            (s.trashed_at_unix.is_some(), s.require_step_up)
        };
        if is_trashed {
            return Err(MobileVaultError::InvalidInput {
                reason: "Restore item from Trash before sharing.".to_owned(),
            });
        }
        let now = Instant::now();
        active.item_step_up_leases.retain(|_, expiry| now < *expiry);
        if requires_step_up && !active.item_step_up_leases.contains_key(item_id) {
            return Err(MobileVaultError::StepUpRequired);
        }
        Ok(())
    }

    /// Seals a vault item into a hybrid `X25519 + ML-KEM-1024` `CYDP1-` Coyote Drop token for a
    /// recipient Contact Card, enforcing existence/Trash checks, `require_step_up`, and Velocity
    /// Guard accounting.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Source vault item UUID string.
    /// * `recipient_contact_json` - Recipient `.coyote-contact` JSON string.
    /// * `ttl` - Chosen [`MobileCoyoteDropTtl`].
    /// * `sender_note` - Optional short sender note (`<= 512` chars).
    ///
    /// # Returns
    /// * `Ok(MobileCoyoteDropCreated)` or `Err(MobileVaultError)`.
    pub(super) fn create_coyote_drop_for_contact_impl(
        &self,
        item_id: String,
        recipient_contact_json: String,
        ttl: MobileCoyoteDropTtl,
        sender_note: Option<String>,
    ) -> Result<MobileCoyoteDropCreated, MobileVaultError> {
        let iid = parse_uuid(&item_id)?;
        let bundle = parse_canonical_contact_card(&recipient_contact_json)?;
        let cleaned_note = Self::validate_drop_sender_note(sender_note)?;
        let core_ttl = match ttl {
            MobileCoyoteDropTtl::OneHour => coyote_vault_core::drop_share::CoyoteDropTtl::OneHour,
            MobileCoyoteDropTtl::TwentyFourHours => {
                coyote_vault_core::drop_share::CoyoteDropTtl::TwentyFourHours
            }
            MobileCoyoteDropTtl::SevenDays => {
                coyote_vault_core::drop_share::CoyoteDropTtl::SevenDays
            }
            MobileCoyoteDropTtl::ThirtyDays => {
                coyote_vault_core::drop_share::CoyoteDropTtl::ThirtyDays
            }
        };
        let (start_epoch, payload) = {
            let mut guard = self.lock_inner()?;
            if let Some(ref mut active) = guard.unlocked {
                Self::verify_drop_source_item_pre_charge(active, &iid)?;
            } else {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            check_and_record_velocity_guard(
                &mut guard,
                &self.session_epoch,
                iid,
                false,
                SecretAccessKind::DropShare,
            )?;
            let Some(ref active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let record = active.vault.get_item(&iid)?;
            if record.trashed_at_unix.is_some() {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Restore item from Trash before sharing.".to_owned(),
                });
            }
            let now_unix = current_unix_secs();
            let payload = coyote_vault_core::drop_share::CoyoteDropPayload::from_record(
                &record,
                cleaned_note,
                now_unix,
                core_ttl,
            )?;
            (self.session_epoch.load(AtomicOrdering::SeqCst), payload)
        };
        let token = Zeroizing::new(coyote_vault_core::drop_share::seal_coyote_drop_pqc(
            &payload, &bundle,
        )?);
        self.ensure_session_epoch(start_epoch)?;
        Ok(MobileCoyoteDropCreated {
            token: token.as_str().to_owned(),
            passphrase: None,
            expires_at_unix: payload.expires_at_unix,
        })
    }

    /// Seals a vault item into a passphrase-protected `CYDP1-` Coyote Drop token using a freshly
    /// generated 5-word EFF diceware passphrase, enforcing existence/Trash checks,
    /// `require_step_up`, and Velocity Guard accounting.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Source vault item UUID string.
    /// * `ttl` - Chosen [`MobileCoyoteDropTtl`].
    /// * `sender_note` - Optional short sender note (`<= 512` chars).
    ///
    /// # Returns
    /// * `Ok(MobileCoyoteDropCreated)` with armored token + generated passphrase, or `Err(MobileVaultError)`.
    pub(super) fn create_coyote_drop_with_passphrase_impl(
        &self,
        item_id: String,
        ttl: MobileCoyoteDropTtl,
        sender_note: Option<String>,
    ) -> Result<MobileCoyoteDropCreated, MobileVaultError> {
        let iid = parse_uuid(&item_id)?;
        let cleaned_note = Self::validate_drop_sender_note(sender_note)?;
        let core_ttl = match ttl {
            MobileCoyoteDropTtl::OneHour => coyote_vault_core::drop_share::CoyoteDropTtl::OneHour,
            MobileCoyoteDropTtl::TwentyFourHours => {
                coyote_vault_core::drop_share::CoyoteDropTtl::TwentyFourHours
            }
            MobileCoyoteDropTtl::SevenDays => {
                coyote_vault_core::drop_share::CoyoteDropTtl::SevenDays
            }
            MobileCoyoteDropTtl::ThirtyDays => {
                coyote_vault_core::drop_share::CoyoteDropTtl::ThirtyDays
            }
        };
        let (start_epoch, payload) = {
            let mut guard = self.lock_inner()?;
            if let Some(ref mut active) = guard.unlocked {
                Self::verify_drop_source_item_pre_charge(active, &iid)?;
            } else {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            check_and_record_velocity_guard(
                &mut guard,
                &self.session_epoch,
                iid,
                false,
                SecretAccessKind::DropShare,
            )?;
            let Some(ref active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let record = active.vault.get_item(&iid)?;
            if record.trashed_at_unix.is_some() {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Restore item from Trash before sharing.".to_owned(),
                });
            }
            let now_unix = current_unix_secs();
            let payload = coyote_vault_core::drop_share::CoyoteDropPayload::from_record(
                &record,
                cleaned_note,
                now_unix,
                core_ttl,
            )?;
            (self.session_epoch.load(AtomicOrdering::SeqCst), payload)
        };
        let phrase = coyote_vault_core::drop_share::generate_coyote_drop_passphrase()?;
        let kdf = coyote_vault_core::drop_share::default_drop_kdf_params()?;
        let token = Zeroizing::new(coyote_vault_core::drop_share::seal_coyote_drop_passphrase(
            &payload, &phrase, &kdf,
        )?);
        self.ensure_session_epoch(start_epoch)?;
        Ok(MobileCoyoteDropCreated {
            token: token.as_str().to_owned(),
            passphrase: Some(phrase.as_str().to_owned()),
            expires_at_unix: payload.expires_at_unix,
        })
    }

    /// Decrypts a `CYDP1-` Coyote Drop token. Passphrase-mode drops decrypt even while locked;
    /// PQC Contact Card drops require an unlocked vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `token` - Armored `CYDP1-...` string.
    /// * `passphrase` - Optional passphrase required for `mode = 2` drops.
    ///
    /// # Returns
    /// * `Ok(MobileCoyoteDropOpened)` or `Err(MobileVaultError)`.
    pub(super) fn open_coyote_drop_impl(
        &self,
        token: String,
        passphrase: Option<String>,
    ) -> Result<MobileCoyoteDropOpened, MobileVaultError> {
        let token_zero = Zeroizing::new(token);
        let phrase_zero = passphrase.map(Zeroizing::new);
        let env = coyote_vault_core::drop_share::decode_coyote_drop_armor(&token_zero)?;
        let now_unix = current_unix_secs();
        let payload = match env.mode {
            coyote_vault_core::drop_share::COYOTE_DROP_MODE_PASSPHRASE => {
                let phrase = phrase_zero
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| MobileVaultError::InvalidInput {
                        reason: "Passphrase is required to open this Coyote Drop.".to_owned(),
                    })?;
                coyote_vault_core::drop_share::open_coyote_drop_passphrase(
                    &token_zero,
                    phrase,
                    now_unix,
                )?
            }
            coyote_vault_core::drop_share::COYOTE_DROP_MODE_PQC => {
                let guard = self.lock_inner()?;
                let Some(ref active) = guard.unlocked else {
                    return Err(MobileVaultError::AuthenticationFailed);
                };
                active.vault.open_coyote_drop_pqc(&token_zero, now_unix)?
            }
            _ => return Err(MobileVaultError::AuthenticationFailed),
        };
        let (card_details, identity_details, ssh_key_details, api_credential_details) =
            item_details_to_mobile(payload.details.as_ref());
        let non_link_fields: Vec<CustomField> = payload
            .custom_fields
            .iter()
            .filter(|cf| cf.kind != CustomFieldKind::ItemLink)
            .cloned()
            .collect();
        Ok(MobileCoyoteDropOpened {
            item_type: MobileItemType::from(payload.item_type),
            title: payload.title.clone(),
            username: payload.username.clone(),
            password: payload.password.clone(),
            totp: payload.totp.clone(),
            url: payload.url.clone(),
            notes: payload.notes.clone(),
            card_details,
            identity_details,
            ssh_key_details,
            api_credential_details,
            custom_fields: custom_fields_to_mobile(&non_link_fields),
            sender_note: payload.sender_note.clone(),
            created_at_unix: payload.created_at_unix,
            expires_at_unix: payload.expires_at_unix,
        })
    }

    /// Saves a decrypted [`MobileCoyoteDropOpened`] snapshot into the active unlocked personal
    /// vault, preserving all category details, TOTP secrets, notes, and non-link custom fields
    /// while zeroizing all intermediate buffers and updating `MobileSummaryIndex` in `O(1)`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `opened` - Decrypted [`MobileCoyoteDropOpened`] snapshot to import.
    ///
    /// # Returns
    /// * `Ok(String)` created item UUID string, or `Err(MobileVaultError)`.
    pub(super) fn save_opened_coyote_drop_impl(
        &self,
        mut opened: MobileCoyoteDropOpened,
    ) -> Result<String, MobileVaultError> {
        let result = (|| -> Result<String, MobileVaultError> {
            let clean_title = opened.title.trim().to_owned();
            if clean_title.is_empty() {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Item title cannot be empty.".to_owned(),
                });
            }
            let totp: Option<Zeroizing<String>> =
                match normalize_optional_single_line(opened.totp.as_deref()) {
                    Some(raw_totp) => {
                        let wrapped = Zeroizing::new(raw_totp);
                        let _ = TotpConfig::parse(wrapped.as_str())?;
                        Some(wrapped)
                    }
                    None => None,
                };
            let mut filtered_fields: Vec<MobileCustomField> = opened
                .custom_fields
                .iter()
                .filter(|cf| !cf.kind.trim().eq_ignore_ascii_case("item_link"))
                .cloned()
                .collect();
            let custom_fields_res = parse_mobile_custom_fields(&filtered_fields);
            filtered_fields.zeroize();
            let custom_fields = custom_fields_res?;
            let mut details_carrier = MobileItemInput {
                item_id: None,
                item_type: opened.item_type,
                title: String::new(),
                username: String::new(),
                password: String::new(),
                url: None,
                notes: None,
                totp_uri: None,
                clear_totp: false,
                favorite: false,
                require_step_up: false,
                personal_folder_id: None,
                folder_id: None,
                step_up_master_password: None,
                tags: Vec::new(),
                custom_fields: Vec::new(),
                card: opened.card_details.clone(),
                identity: opened.identity_details.clone(),
                ssh_key: opened.ssh_key_details.clone().map(|mut s| {
                    s.ssh_agent_enabled = false;
                    s
                }),
                api_credential: opened.api_credential_details.clone(),
            };
            let details_res = build_item_details_from_input(&details_carrier);
            details_carrier.zeroize();
            let details = details_res?;

            let mut record = VaultRecord {
                kind: RecordKind::Real,
                revision: 1,
                title: clean_title,
                username: opened.username.trim().to_owned(),
                password: opened.password.clone(),
                item_type: ItemType::from(opened.item_type),
                totp: totp.as_deref().cloned(),
                details,
                custom_fields,
                password_history: Vec::new(),
                history_cleared_hlc: HlcTimestamp::default(),
                url: normalize_optional_url(opened.url.as_deref()),
                notes: normalize_optional_multiline(opened.notes.as_deref()),
                updated_at_unix: current_unix_secs(),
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
                passkey: None,
            };
            let validate_res = record.validate_real_payload();
            if let Err(err) = validate_res {
                record.zeroize();
                return Err(err.into());
            }

            let mut guard = self.lock_inner()?;
            let Some(ref mut active) = guard.unlocked else {
                record.zeroize();
                return Err(MobileVaultError::AuthenticationFailed);
            };
            invalidate_stale_caches_pre_mutation(active);
            let commit_res = active.vault.add_item(&record);
            record.zeroize();
            let committed_id = commit_res?;
            upsert_cached_summary(active, &committed_id)?;
            Ok(committed_id.to_string())
        })();
        opened.zeroize();
        result
    }

    /// Lists non-secret encrypted file metadata (`<= 12 MiB` files) without decrypting `64 KiB`
    /// `vault_blocks` chunks (`0` SQLite reads when `attached_to_item_id` has no attachments!).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `attached_to_item_id` - Optional parent item UUID filter.
    /// * `include_trashed` - When `true`, returns trashed files; when `false`, active files only.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileFileSummary>)` or `Err(MobileVaultError)`.
    pub(super) fn list_files_impl(
        &self,
        attached_to_item_id: Option<String>,
        include_trashed: bool,
    ) -> Result<Vec<MobileFileSummary>, MobileVaultError> {
        let parent_uuid = parse_optional_uuid(attached_to_item_id.as_deref())?;
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let files = active.vault.list_files_filtered(None, parent_uuid)?;
        Ok(files
            .into_iter()
            .filter(|f| f.trashed_at_unix.is_some() == include_trashed)
            .map(file_summary_to_mobile)
            .collect())
    }

    /// Encrypts and stores a file or item attachment (`<= 12 MiB`) into the quantized `64 KiB`
    /// `vault_blocks` pool, inheriting any parent item's `folder_id` automatically.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `filename` - Sanitized filename (`1..=255` chars, no path separators).
    /// * `mime_type` - MIME content type (defaults to `"application/octet-stream"` when blank).
    /// * `bytes` - Raw plaintext bytes (`<= 12,582,912` bytes), zeroized on drop.
    /// * `attached_to_item_id` - Optional parent item UUID string.
    /// * `folder_id` - Optional Shared Folder UUID string.
    ///
    /// # Returns
    /// * `Ok(String)` created file UUID string, or `Err(MobileVaultError)`.
    pub(super) fn add_file_bytes_impl(
        &self,
        filename: String,
        mime_type: String,
        bytes: Vec<u8>,
        attached_to_item_id: Option<String>,
        folder_id: Option<String>,
    ) -> Result<String, MobileVaultError> {
        let zero_bytes = Zeroizing::new(bytes);
        if zero_bytes.len() > MAX_FILE_BYTES {
            return Err(MobileVaultError::InvalidInput {
                reason: "Encrypted file attachments cannot exceed 12 MiB.".to_owned(),
            });
        }
        let parent_uuid = parse_optional_uuid(attached_to_item_id.as_deref())?;
        let explicit_folder = parse_optional_uuid(folder_id.as_deref())?;
        let clean_mime = {
            let trimmed = mime_type.trim();
            if trimmed.is_empty() {
                DEFAULT_MIME_TYPE.to_owned()
            } else {
                trimmed.to_owned()
            }
        };

        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        if let Some(pid) = parent_uuid {
            ensure_mobile_item_step_up_lease(active, &pid)?;
        }
        invalidate_stale_caches_pre_mutation(active);
        let resolved_folder = if let Some(pid) = parent_uuid {
            let parent = active.vault.get_item(&pid)?;
            explicit_folder.or(parent.folder_id)
        } else {
            explicit_folder
        };

        let fid = active.vault.add_file(NewFileInput {
            filename: filename.trim().to_owned(),
            mime_type: clean_mime,
            notes: None,
            updated_at_unix: current_unix_secs(),
            folder_id: resolved_folder,
            parent_id: parent_uuid,
            bytes: zero_bytes.as_slice(),
        })?;
        if let Some(pid) = parent_uuid {
            upsert_cached_summary(active, &pid)?;
        } else {
            refresh_summary_stamps_only(active)?;
        }
        Ok(fid.to_string())
    }

    /// Decrypts and verifies (`SHA-384`) the full plaintext bytes of `file_id` after enforcing the
    /// cross-process `10-in-10s` Velocity Guard (grouping attached files under their parent item).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `file_id` - File UUID string.
    ///
    /// # Returns
    /// * `Ok(Vec<u8>)` verified plaintext file bytes, or `Err(MobileVaultError)`.
    pub(super) fn get_file_bytes_impl(&self, file_id: String) -> Result<Vec<u8>, MobileVaultError> {
        let fid = parse_uuid(&file_id)?;
        let mut guard = self.lock_inner()?;
        let (target_id, is_standalone_file) = {
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let meta = active.vault.get_file_summary(&fid)?;
            match meta.parent_id {
                Some(pid) => {
                    ensure_mobile_item_step_up_lease(active, &pid)?;
                    (pid, false)
                }
                None => (fid, true),
            }
        };
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            target_id,
            is_standalone_file,
            SecretAccessKind::FileRead,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let decrypted = active.vault.get_file(&fid)?;
        Ok(decrypted.bytes.as_slice().to_vec())
    }

    /// Permanently deletes encrypted file `file_id` and flushes the SQLite WAL checkpoint.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `file_id` - File UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once deleted, or `Err(MobileVaultError)`.
    pub(super) fn delete_file_impl(&self, file_id: String) -> Result<(), MobileVaultError> {
        let fid = parse_uuid(&file_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let parent_id = active.vault.get_file_summary(&fid)?.parent_id;
        if let Some(pid) = parent_id {
            ensure_mobile_item_step_up_lease(active, &pid)?;
        }
        invalidate_stale_caches_pre_mutation(active);
        active.vault.delete_file(&fid)?;
        active.vault.flush_deferred_wal_checkpoint();
        if let Some(pid) = parent_id {
            if upsert_cached_summary(active, &pid).is_err() {
                active.summary_index = None;
            }
        } else {
            refresh_summary_stamps_only(active)?;
        }
        Ok(())
    }

    /// Synchronizes the unlocked mobile vault against a callback [`MobileBlindPoolTransport`]
    /// without holding the controller mutex across cloud/SAF I/O so `lock()` preempts immediately.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - Platform [`MobileBlindPoolTransport`].
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    pub(super) fn sync_with_transport_impl(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let _sync_guard = self
            .sync_mutex
            .lock()
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let (profile_id, start_epoch) = {
            let guard = self.lock_inner()?;
            let pid = guard
                .active_profile_id
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            if guard.unlocked.is_none() {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            (pid, self.session_epoch.load(AtomicOrdering::SeqCst))
        };

        let check_preempted = || self.ensure_session_epoch(start_epoch);
        let mut with_vault = |step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>| {
            self.with_epoch_bound_vault(profile_id, start_epoch, step)
        };
        let mut rp_delta = PasskeyRpSyncDelta::default();
        let sync_res = sync_vault_with_transport_preemptible(
            &mut with_vault,
            &check_preempted,
            transport.as_ref(),
            &mut rp_delta,
        );

        let mut guard = self.lock_inner()?;
        let still_same_session = self.session_epoch.load(AtomicOrdering::SeqCst) == start_epoch
            && guard.active_profile_id == Some(profile_id);
        if still_same_session {
            if let Some(ref mut active) = guard.unlocked {
                invalidate_stale_caches_pre_mutation(active);
            }
            if let Some(active_ref) = guard.unlocked.as_ref() {
                reconcile_passkey_rp_sync_delta(
                    &guard.state_dir,
                    profile_id,
                    guard.store.as_ref(),
                    active_ref,
                    &rp_delta,
                );
            }
        } else {
            reconcile_passkey_rp_sync_delta_preempted(
                &guard.state_dir,
                profile_id,
                guard.store.as_ref(),
                &rp_delta,
            );
        }
        let report = sync_res?;
        if !still_same_session {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        Ok(report)
    }

    /// Jetsam-safe AutoFill Extension delta sync: reads strictly `64`-byte outer locator prefixes,
    /// pulls and merges at most `max_new_shards.clamp(1, 16)` unseen personal `0x02` shards, and
    /// skips `0x04` attachment blobs and outbound pushes so AutoFill stays `< 20 MB` RAM.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - Active [`MobileBlindPoolTransport`].
    /// * `max_new_shards` - Maximum personal delta shards to pull (`1..=16`).
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    pub(super) fn autofill_quick_sync_impl(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
        max_new_shards: u32,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let _sync_guard = self
            .sync_mutex
            .lock()
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let (profile_id, start_epoch) = {
            let guard = self.lock_inner()?;
            let pid = guard
                .active_profile_id
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            if guard.unlocked.is_none() {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            (pid, self.session_epoch.load(AtomicOrdering::SeqCst))
        };
        let check_preempted = || self.ensure_session_epoch(start_epoch);
        let mut with_vault = |step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>| {
            self.with_epoch_bound_vault(profile_id, start_epoch, step)
        };
        let mut rp_delta = PasskeyRpSyncDelta::default();
        let sync_res = autofill_quick_sync_preemptible(
            &mut with_vault,
            &check_preempted,
            transport.as_ref(),
            usize::try_from(max_new_shards).unwrap_or(16).clamp(1, 16),
            &mut rp_delta,
        );
        let mut guard = self.lock_inner()?;
        let still_same_session = self.session_epoch.load(AtomicOrdering::SeqCst) == start_epoch
            && guard.active_profile_id == Some(profile_id);
        if still_same_session {
            if let Some(ref mut active) = guard.unlocked {
                invalidate_stale_caches_pre_mutation(active);
            }
            if let Some(active_ref) = guard.unlocked.as_ref() {
                reconcile_passkey_rp_sync_delta(
                    &guard.state_dir,
                    profile_id,
                    guard.store.as_ref(),
                    active_ref,
                    &rp_delta,
                );
            }
        } else {
            reconcile_passkey_rp_sync_delta_preempted(
                &guard.state_dir,
                profile_id,
                guard.store.as_ref(),
                &rp_delta,
            );
        }
        let report = sync_res?;
        if !still_same_session {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        Ok(report)
    }

    /// Synchronizes the unlocked mobile vault against a local POSIX directory.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `data_dir_path` - Path to the Vault Data Folder.
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    pub(super) fn sync_directory_impl(
        &self,
        data_dir_path: String,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let transport = DirectoryBlindPoolTransport::new(PathBuf::from(data_dir_path))?;
        self.sync_with_transport(Box::new(transport))
    }
}
