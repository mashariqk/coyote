// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Per-item Step-Up lease enforcement and serverless Coyote Drop (`CYDP1-`) IPC handlers.
//!
//! Enforces `60s` monotonic `(profile_id, unlock_epoch, item_id)` Step-Up leases across item
//! reads, secret copies, edits, deletes, unshares, Coyote Drop creation, and browser autofill.

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use coyote_vault_core::{
    VaultError,
    drop_share::{
        COYOTE_DROP_MODE_PASSPHRASE, COYOTE_DROP_MODE_PQC, COYOTE_DROP_PREFIX, CoyoteDropPayload,
        CoyoteDropTtl, MAX_DROP_ARMOR_BYTES, decode_coyote_drop_armor, default_drop_kdf_params,
        generate_coyote_drop_passphrase, open_coyote_drop_passphrase, seal_coyote_drop_passphrase,
        seal_coyote_drop_pqc,
    },
    pqc::RecipientKeyBundle,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    RequestError, ServerInner, current_unix_seconds, is_protected_path, lock_session,
    persist_forced_password_profiles, validate_new_output, verify_step_up_auth,
};
use crate::{
    biometrics::{create_new_external_user_file_sync, enrolled_biometric_slot_ids},
    profiles::{VaultProfileRegistry, resolve_with_existing_ancestor},
    protocol::{DaemonResponse, SecretAccessKind, SensitiveString, StepUpAuth},
    session::MonitoredAccessError,
};

/// Enforces parent-item `require_step_up` authorization before reading, exporting, renaming,
/// replacing, trashing, deleting, or unsharing an encrypted file. Standalone files (`parent_id ==
/// None`) succeed in `O(1)` bound to the active `(profile_id, unlock_epoch)`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` daemon context.
/// * `file_id` - Target encrypted file UUID.
/// * `step_up_auth` - Optional caller-supplied `StepUpAuth` credentials or biometric confirmation.
/// * `purpose` - Human-readable prompt string forwarded to biometric Step-Up providers.
/// * `now` - Current monotonic `Instant`.
///
/// # Returns
/// `(profile_id, unlock_epoch, parent_id)` bound to the active unlocked session, or
/// `RequestError::StepUpRequired` / `RequestError::Vault`.
pub(super) fn ensure_file_parent_step_up_authorized(
    inner: &Arc<ServerInner>,
    file_id: Uuid,
    step_up_auth: Option<&StepUpAuth>,
    purpose: &str,
    now: Instant,
) -> Result<(Uuid, u64, Option<Uuid>), RequestError> {
    let (profile_id, unlock_epoch, parent_id) = {
        let mut session = lock_session(inner)?;
        let (profile, epoch) = session
            .unlocked_profile_with_epoch_background(now)
            .ok_or(VaultError::AuthenticationFailed)?;
        let parent = session.with_vault_bound(now, profile.profile_id, epoch, true, |vault| {
            Ok(vault.get_file_summary(&file_id)?.parent_id)
        })?;
        (profile.profile_id, epoch, parent)
    };
    if let Some(pid) = parent_id {
        let (step_pid, step_epoch) =
            ensure_item_step_up_authorized(inner, pid, step_up_auth, purpose, now)?;
        if step_pid != profile_id || step_epoch != unlock_epoch {
            return Err(RequestError::Vault(VaultError::AuthenticationFailed));
        }
    }
    Ok((profile_id, unlock_epoch, parent_id))
}

/// Ensures an item marked `require_step_up == true` has either an active `60s` monotonic
/// `(profile_id, unlock_epoch, item_id)` lease or a freshly verified `step_up_auth` (installing
/// a `60s` lease on success). Items without `require_step_up` return immediately in `O(1)`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` daemon context.
/// * `item_id` - Target vault item UUID.
/// * `step_up_auth` - Optional caller-supplied `StepUpAuth` credentials or biometric confirmation.
/// * `purpose` - Human-readable prompt string forwarded to biometric Step-Up providers.
/// * `now` - Current monotonic `Instant`.
///
/// # Returns
/// Verified `(profile_id, unlock_epoch)` tuple bound to the active unlocked session, or
/// `RequestError::StepUpRequired` / `RequestError::Vault` if locked or unauthorized.
pub(super) fn ensure_item_step_up_authorized(
    inner: &Arc<ServerInner>,
    item_id: Uuid,
    step_up_auth: Option<&StepUpAuth>,
    purpose: &str,
    now: Instant,
) -> Result<(Uuid, u64), RequestError> {
    let (profile_id, unlock_epoch, require_step_up, lease_active) =
        lock_session(inner)?.item_step_up_status(now, &item_id)?;
    if !require_step_up || lease_active {
        return Ok((profile_id, unlock_epoch));
    }
    let Some(auth) = step_up_auth else {
        return Err(RequestError::StepUpRequired(
            "This item requires Step-Up authentication before access or modification.",
        ));
    };
    let (step_pid, step_epoch) = verify_step_up_auth(inner, auth, purpose, now)?;
    if step_pid != profile_id || step_epoch != unlock_epoch {
        return Err(RequestError::Vault(VaultError::AuthenticationFailed));
    }
    let post_now = Instant::now().max(now);
    let mut session = lock_session(inner)?;
    if !session.grant_item_step_up_lease(post_now, profile_id, unlock_epoch, item_id) {
        return Err(RequestError::Vault(VaultError::AuthenticationFailed));
    }
    Ok((profile_id, unlock_epoch))
}

/// Handles `DaemonRequest::AuthorizeItemStepUp` by verifying `step_up_auth` on the current
/// `(profile_id, unlock_epoch)` and installing a `60s` monotonic Step-Up lease for `item_id`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` daemon context.
/// * `item_id` - Vault item UUID to authorize.
/// * `step_up_auth` - Human credentials or cryptographic biometric Step-Up request.
/// * `now` - Current monotonic `Instant`.
///
/// # Returns
/// `DaemonResponse::Ack` once the `60s` lease is recorded, or `RequestError` on auth failure.
pub(super) fn authorize_item_step_up(
    inner: &Arc<ServerInner>,
    item_id: Uuid,
    step_up_auth: &StepUpAuth,
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    let (profile_id, unlock_epoch, _require_step_up, _lease_active) =
        lock_session(inner)?.item_step_up_status(now, &item_id)?;
    let (step_pid, step_epoch) = verify_step_up_auth(
        inner,
        step_up_auth,
        "Authorize access to a Step-Up protected Coyote Vault item",
        now,
    )?;
    if step_pid != profile_id || step_epoch != unlock_epoch {
        return Err(RequestError::Vault(VaultError::AuthenticationFailed));
    }
    let post_now = Instant::now().max(now);
    let mut session = lock_session(inner)?;
    if !session.grant_item_step_up_lease(post_now, profile_id, unlock_epoch, item_id) {
        return Err(RequestError::Vault(VaultError::AuthenticationFailed));
    }
    Ok(DaemonResponse::Ack)
}

/// Enforces `require_step_up` on browser autofill fill/copy RPCs: if no `60s` lease is active and
/// OS biometrics are enrolled without a YubiKey requirement or forced password lock, performs a
/// live cryptographic biometric split-secret slot re-derivation; otherwise fails closed with
/// `RequestError::StepUpRequired`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` daemon context.
/// * `expected_profile_id` - Profile UUID bound to the authenticated browser pairing.
/// * `item_id` - Target login item UUID.
/// * `purpose` - Prompt string displayed during biometric Step-Up verification.
/// * `now` - Current monotonic `Instant`.
///
/// # Returns
/// `Ok(unlock_epoch)` once authorized on the expected profile, or `RequestError::StepUpRequired`
/// / `RequestError::Vault`.
pub(super) fn ensure_browser_item_step_up_authorized(
    inner: &Arc<ServerInner>,
    expected_profile_id: Uuid,
    item_id: Uuid,
    purpose: &str,
    now: Instant,
) -> Result<u64, RequestError> {
    let (profile_id, unlock_epoch, require_step_up, lease_active, bio_eligible) = {
        let mut session = lock_session(inner)?;
        let (pid, epoch, req_step_up, active) = session.item_step_up_status(now, &item_id)?;
        if pid != expected_profile_id {
            return Err(RequestError::Vault(VaultError::AuthenticationFailed));
        }
        let bio_locked = session.is_biometric_locked_for_profile(pid);
        let eligible = if req_step_up && !active && inner.biometric.is_available() && !bio_locked {
            let enrolled = enrolled_biometric_slot_ids(&inner.state_dir);
            session
                .with_vault_bound(now, pid, epoch, true, |vault| {
                    Ok(vault.list_slots()?.into_iter().any(|slot| {
                        enrolled.contains(&slot.slot_id) && slot.yubikey_config.is_none()
                    }))
                })
                .unwrap_or(false)
        } else {
            false
        };
        (pid, epoch, req_step_up, active, eligible)
    };
    if !require_step_up || lease_active {
        return Ok(unlock_epoch);
    }
    if !bio_eligible {
        return Err(RequestError::StepUpRequired(
            "Step-Up authentication is required in Coyote Desktop or CLI before autofilling this item.",
        ));
    }
    let bio_auth = StepUpAuth::Biometric {
        yubikey_serial: None,
        fido2_pin: None,
    };
    let (step_pid, step_epoch) = verify_step_up_auth(inner, &bio_auth, purpose, now)?;
    if step_pid != profile_id || step_epoch != unlock_epoch {
        return Err(RequestError::Vault(VaultError::AuthenticationFailed));
    }
    let post_now = Instant::now().max(now);
    let mut session = lock_session(inner)?;
    if !session.grant_item_step_up_lease(post_now, profile_id, unlock_epoch, item_id) {
        return Err(RequestError::Vault(VaultError::AuthenticationFailed));
    }
    Ok(unlock_epoch)
}

/// Reads a bounded non-symlink UTF-8 file (`<= max_bytes`) from disk after rejecting protected
/// Coyote state, runtime, vault, keyfile, and `data_dir` paths (including reserved extensions and
/// Unix `dev`/`ino` TOCTOU swaps).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` daemon context used to check protected path boundaries.
/// * `path` - Filesystem path to read.
/// * `max_bytes` - Strict upper bound on accepted byte length.
/// * `now` - Current monotonic `Instant`.
///
/// # Returns
/// `Zeroizing<String>` holding the file text, or `VaultError::Crypto` if symlinked, protected,
/// oversized, swapped during open, or invalid UTF-8.
fn read_bounded_utf8_file(
    inner: &Arc<ServerInner>,
    path: &Path,
    max_bytes: u64,
    now: Instant,
) -> Result<Zeroizing<String>, VaultError> {
    let candidate = resolve_with_existing_ancestor(path)?;
    super::validate_binary_file_input(path)?;
    super::validate_binary_file_input(&candidate)?;
    let unlocked_protected = {
        let mut session = lock_session(inner)?;
        session.unlocked_protected_paths_with_epoch(now).ok()
    };
    if let Some((_profile, _epoch, vault_path, active_keyfiles)) = unlocked_protected {
        if is_protected_path(inner, &vault_path, &active_keyfiles, path)?
            || is_protected_path(inner, &vault_path, &active_keyfiles, &candidate)?
        {
            return Err(VaultError::Crypto(
                "input path overlaps protected Coyote state",
            ));
        }
    } else {
        let registry = VaultProfileRegistry::load(&inner.state_dir)?;
        let fallback_vault = inner.state_dir.join("vaults").join("__locked__.vault");
        if is_protected_path(inner, &fallback_vault, &[], path)?
            || is_protected_path(inner, &fallback_vault, &[], &candidate)?
        {
            return Err(VaultError::Crypto(
                "input path overlaps protected Coyote state",
            ));
        }
        for profile in &registry.profiles {
            if is_protected_path(inner, &profile.cache_vault_path, &[], path)?
                || is_protected_path(inner, &profile.cache_vault_path, &[], &candidate)?
            {
                return Err(VaultError::Crypto(
                    "input path overlaps protected Coyote state",
                ));
            }
        }
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|_| VaultError::Crypto("unable to inspect input file"))?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
        return Err(VaultError::Crypto("invalid or oversized input file"));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|_| VaultError::Crypto("unable to open input file"))?;
    let opened_meta = file
        .metadata()
        .map_err(|_| VaultError::Crypto("unable to inspect opened input file"))?;
    if !opened_meta.is_file() || opened_meta.len() > max_bytes {
        return Err(VaultError::Crypto("invalid or oversized input file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != opened_meta.dev() || meta.ino() != opened_meta.ino() {
            return Err(VaultError::Crypto("input file changed during open"));
        }
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| VaultError::Crypto("unable to read input file"))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(VaultError::Crypto(
            "input file exceeds maximum allowed size",
        ));
    }
    let text = String::from_utf8(std::mem::take(&mut *buf))
        .map_err(|_| VaultError::Crypto("input file is not valid UTF-8"))?;
    Ok(Zeroizing::new(text))
}

/// Loads a recipient's `.coyote-contact` [`RecipientKeyBundle`] from `path` with strict size,
/// symlink, and protected-path checks.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` daemon context.
/// * `path` - Path to the `.coyote-contact` JSON file.
/// * `now` - Current monotonic `Instant`.
///
/// # Returns
/// Validated [`RecipientKeyBundle`], or `VaultError` on invalid file or key bundle contents.
fn load_contact_bundle(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<RecipientKeyBundle, VaultError> {
    #[derive(serde::Deserialize)]
    struct ContactCardEnvelope {
        public_key: RecipientKeyBundle,
    }
    let raw = read_bounded_utf8_file(inner, path, 64 * 1024, now)?;
    let bundle = if let Ok(card) = serde_json::from_str::<ContactCardEnvelope>(&raw) {
        card.public_key
    } else {
        serde_json::from_str::<RecipientKeyBundle>(&raw)
            .map_err(|_| VaultError::Crypto("invalid recipient contact card"))?
    };
    let _ = bundle.to_public_key()?;
    Ok(bundle)
}

/// Creates a serverless `CYDP1-` Coyote Drop token (either hybrid `X25519 + ML-KEM-1024` to a
/// recipient Contact Card or portable `Argon2id` + `XChaCha20-Poly1305` passphrase mode), enforcing
/// `require_step_up`, charging `SecretAccessKind::DropShare` to `HarvestMonitor` + 2s activity
/// cue before releasing output, and writing optional `.coyote-drop` output in Zone 3.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` daemon context.
/// * `item_id` - Source `RecordKind::Real` vault item UUID.
/// * `recipient_contact_path` - Optional `.coyote-contact` path for PQC Contact Card mode.
/// * `use_passphrase` - When `true`, seals under a freshly generated 5-word EFF passphrase.
/// * `ttl` - Chosen [`CoyoteDropTtl`] expiry window.
/// * `sender_note` - Optional short sender note (`<= 512` chars).
/// * `output_path` - Optional new `.coyote-drop` destination outside protected roots (Zone 3).
/// * `step_up_auth` - Optional `StepUpAuth` credentials for `require_step_up` items.
/// * `now` - Current monotonic `Instant`.
///
/// # Returns
/// `DaemonResponse::CoyoteDropCreated` carrying the armored token, optional passphrase, expiry,
/// and optional written output path.
#[allow(clippy::too_many_arguments)]
pub(super) fn create_coyote_drop(
    inner: &Arc<ServerInner>,
    item_id: Uuid,
    recipient_contact_path: Option<&Path>,
    use_passphrase: bool,
    ttl: CoyoteDropTtl,
    sender_note: Option<String>,
    output_path: Option<&Path>,
    step_up_auth: Option<&StepUpAuth>,
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    if recipient_contact_path.is_some() == use_passphrase {
        return Err(RequestError::Vault(VaultError::Crypto(
            "choose exactly one Coyote Drop recipient mode: contact card or passphrase",
        )));
    }
    let (profile_id, unlock_epoch) = ensure_item_step_up_authorized(
        inner,
        item_id,
        step_up_auth,
        "Verify identity to create a Coyote Drop for a protected item",
        now,
    )?;
    let validated_output = if let Some(path) = output_path {
        let (canonical, out_pid, out_epoch) = validate_new_output(inner, path, now)?;
        if out_pid != profile_id || out_epoch != unlock_epoch {
            return Err(RequestError::Vault(VaultError::AuthenticationFailed));
        }
        Some(canonical)
    } else {
        None
    };
    let recipient_bundle = match recipient_contact_path {
        Some(path) => Some(load_contact_bundle(inner, path, now)?),
        None => None,
    };
    let now_unix = current_unix_seconds()?;
    let post_now = Instant::now().max(now);
    let payload = lock_session(inner)?.with_vault_monitored_item_if(
        post_now,
        now_unix,
        item_id,
        profile_id,
        unlock_epoch,
        SecretAccessKind::DropShare,
        |record| {
            if record.trashed_at_unix.is_some() {
                return Err(VaultError::Crypto("restore item from Trash before sharing"));
            }
            Ok(())
        },
        |_vault, record| CoyoteDropPayload::from_record(&record, sender_note, now_unix, ttl),
    )?;
    let expires_at_unix = payload.expires_at_unix;
    let (token, passphrase) = if let Some(bundle) = recipient_bundle {
        let armored = seal_coyote_drop_pqc(&payload, &bundle)?;
        (SensitiveString::new(armored), None)
    } else {
        let phrase = generate_coyote_drop_passphrase()?;
        let kdf = default_drop_kdf_params()?;
        let armored = seal_coyote_drop_passphrase(&payload, &phrase, &kdf)?;
        (
            SensitiveString::new(armored),
            Some(SensitiveString::new(phrase.as_str())),
        )
    };
    let written_path: Option<PathBuf> = if let Some(path) = validated_output {
        create_new_external_user_file_sync(&path, token.as_str().as_bytes())?;
        Some(path)
    } else {
        None
    };
    Ok(DaemonResponse::CoyoteDropCreated {
        token,
        passphrase,
        expires_at_unix,
        output_path: written_path,
    })
}

/// Opens an inline `CYDP1-` Coyote Drop token or `.coyote-drop` file. Passphrase-mode drops
/// decrypt even while the vault is locked; PQC Contact Card drops require an unlocked vault and
/// open against the active profile's pinned hybrid identity seed.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` daemon context.
/// * `token_or_path` - Inline `CYDP1-...` token string or filesystem path to a `.coyote-drop` file.
/// * `passphrase` - Optional passphrase required when `env.mode == COYOTE_DROP_MODE_PASSPHRASE`.
/// * `now` - Current monotonic `Instant`.
///
/// # Returns
/// `DaemonResponse::CoyoteDropOpened` containing the validated, non-expired `CoyoteDropPayload`.
pub(super) fn open_coyote_drop(
    inner: &Arc<ServerInner>,
    token_or_path: &SensitiveString,
    passphrase: Option<&SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    let raw_input = token_or_path.as_str().trim();
    if raw_input.is_empty() {
        return Err(RequestError::Vault(VaultError::AuthenticationFailed));
    }
    let token_buf = if raw_input.starts_with(COYOTE_DROP_PREFIX) {
        if raw_input.len() > MAX_DROP_ARMOR_BYTES {
            return Err(RequestError::Vault(VaultError::AuthenticationFailed));
        }
        Zeroizing::new(raw_input.to_owned())
    } else {
        read_bounded_utf8_file(
            inner,
            Path::new(raw_input),
            MAX_DROP_ARMOR_BYTES as u64,
            now,
        )?
    };
    let env = decode_coyote_drop_armor(&token_buf)?;
    let now_unix = current_unix_seconds()?;
    let payload = match env.mode {
        COYOTE_DROP_MODE_PASSPHRASE => {
            let phrase = passphrase
                .map(SensitiveString::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(RequestError::Vault(VaultError::Crypto(
                    "passphrase required to open this Coyote Drop",
                )))?;
            open_coyote_drop_passphrase(&token_buf, phrase, now_unix)?
        }
        COYOTE_DROP_MODE_PQC => lock_session(inner)?.with_vault(now, |vault| {
            vault.open_coyote_drop_pqc(&token_buf, now_unix)
        })?,
        _ => return Err(RequestError::Vault(VaultError::AuthenticationFailed)),
    };
    Ok(DaemonResponse::CoyoteDropOpened {
        payload: Box::new(payload),
    })
}

/// Processes a single unframed `ssh-agent` wire request against `inner`, enforcing `0`-decrypt
/// identity listing (`SummaryIndex`), `0` identities when locked/soft-locked, `60s`
/// `(profile_id, unlock_epoch, item_id)` Step-Up leases or epoch-bound OS biometric re-verification
/// when `require_step_up || confirm_every_sign`, `SecretAccessKind::SshSign` Velocity Guard
/// accounting, forced-password lockout persistence, and the 2-second activity cue.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` daemon context.
/// * `payload` - Raw unframed inbound `ssh-agent` request bytes.
///
/// # Returns
/// Framed `ssh-agent` response packet ready to send to the client stream.
pub(super) fn handle_ssh_agent_payload_for_server(
    inner: &Arc<ServerInner>,
    payload: &[u8],
) -> Vec<u8> {
    use coyote_vault_core::{
        envelope::{ItemDetails, ItemType},
        ssh::{
            SshAgentRequest, encode_ssh_agent_failure, encode_ssh_agent_identities_answer,
            encode_ssh_agent_sign_response, parse_ssh_agent_request, sign_ssh_agent_request,
        },
    };
    let Ok(request) = parse_ssh_agent_request(payload) else {
        return encode_ssh_agent_failure();
    };
    let now = Instant::now();
    match request {
        SshAgentRequest::RequestIdentities => {
            let Ok(mut session) = lock_session(inner) else {
                return encode_ssh_agent_failure();
            };
            let identities = session.list_ssh_agent_identities(now);
            let pending = session.take_pending_forced_password_profiles();
            drop(session);
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            encode_ssh_agent_identities_answer(&identities)
                .unwrap_or_else(|_| encode_ssh_agent_failure())
        }
        SshAgentRequest::SignRequest {
            key_blob,
            data,
            flags,
        } => {
            if flags != 0 {
                return encode_ssh_agent_failure();
            }
            let matched = {
                let Ok(mut session) = lock_session(inner) else {
                    return encode_ssh_agent_failure();
                };
                let found = session.find_ssh_agent_key_by_blob(now, &key_blob);
                let pending = session.take_pending_forced_password_profiles();
                drop(session);
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                found
            };
            let Some((profile_id, unlock_epoch, item_id, require_step_up)) = matched else {
                return encode_ssh_agent_failure();
            };
            let needs_auth = require_step_up || inner.ssh_agent.confirm_every_sign();
            if needs_auth {
                let (lease_ok, bio_eligible) = {
                    let Ok(mut session) = lock_session(inner) else {
                        return encode_ssh_agent_failure();
                    };
                    let active = matches!(
                        session.item_step_up_status(now, &item_id),
                        Ok((pid, epoch, _, true)) if pid == profile_id && epoch == unlock_epoch
                    );
                    let eligible = if !active
                        && inner.biometric.is_available()
                        && !session.is_biometric_locked_for_profile(profile_id)
                    {
                        let enrolled = enrolled_biometric_slot_ids(&inner.state_dir);
                        session
                            .with_vault_bound(now, profile_id, unlock_epoch, true, |vault| {
                                Ok(vault.list_slots()?.into_iter().any(|slot| {
                                    enrolled.contains(&slot.slot_id)
                                        && slot.yubikey_config.is_none()
                                }))
                            })
                            .unwrap_or(false)
                    } else {
                        false
                    };
                    let res = (active, eligible);
                    let pending = session.take_pending_forced_password_profiles();
                    drop(session);
                    if !pending.is_empty() {
                        persist_forced_password_profiles(inner, &pending);
                    }
                    res
                };
                if !lease_ok {
                    if !bio_eligible {
                        return encode_ssh_agent_failure();
                    }
                    let bio_auth = StepUpAuth::Biometric {
                        yubikey_serial: None,
                        fido2_pin: None,
                    };
                    let Ok((step_pid, step_epoch)) = verify_step_up_auth(
                        inner,
                        &bio_auth,
                        "Authorize Coyote Vault SSH Agent signature",
                        now,
                    ) else {
                        return encode_ssh_agent_failure();
                    };
                    if step_pid != profile_id || step_epoch != unlock_epoch {
                        return encode_ssh_agent_failure();
                    }
                    let post_now = Instant::now().max(now);
                    let Ok(mut session) = lock_session(inner) else {
                        return encode_ssh_agent_failure();
                    };
                    let granted = session.grant_item_step_up_lease(
                        post_now,
                        profile_id,
                        unlock_epoch,
                        item_id,
                    );
                    let pending = session.take_pending_forced_password_profiles();
                    drop(session);
                    if !pending.is_empty() {
                        persist_forced_password_profiles(inner, &pending);
                    }
                    if !granted {
                        return encode_ssh_agent_failure();
                    }
                }
            }
            let now_unix = current_unix_seconds().unwrap_or(0);
            let sign_res = {
                let Ok(mut session) = lock_session(inner) else {
                    return encode_ssh_agent_failure();
                };
                let res = session.with_vault_monitored_item_if(
                    Instant::now().max(now),
                    now_unix,
                    item_id,
                    profile_id,
                    unlock_epoch,
                    SecretAccessKind::SshSign,
                    |record| {
                        if record.item_type != ItemType::SshKey {
                            return Err(VaultError::Crypto("matched record is not an SSH key"));
                        }
                        let Some(ItemDetails::SshKey(ref ssh)) = record.details else {
                            return Err(VaultError::Crypto("missing SSH key details"));
                        };
                        if !ssh.ssh_agent_enabled {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        Ok(())
                    },
                    |_vault, record| {
                        let Some(ItemDetails::SshKey(ref ssh)) = record.details else {
                            return Err(VaultError::Crypto("missing SSH key details"));
                        };
                        sign_ssh_agent_request(&ssh.private_key, &key_blob, &data, flags)
                    },
                );
                let pending = session.take_pending_forced_password_profiles();
                drop(session);
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                res
            };
            match sign_res {
                Ok(sig_blob) => encode_ssh_agent_sign_response(&sig_blob)
                    .unwrap_or_else(|_| encode_ssh_agent_failure()),
                Err(MonitoredAccessError::Vault(_))
                | Err(MonitoredAccessError::StepUpRequired(_))
                | Err(MonitoredAccessError::HarvestLocked) => encode_ssh_agent_failure(),
            }
        }
        SshAgentRequest::Unsupported(_) => encode_ssh_agent_failure(),
    }
}
