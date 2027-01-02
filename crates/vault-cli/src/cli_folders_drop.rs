// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Vault initialization, slot/password rotation, personal & post-quantum shared
//! folders, Coyote Drop ephemeral sharing, blind-pool sync/compaction, and `CYQ1`
//! recovery bootstrap/rotation commands for `coyote`.
//!
//! Maintains disjoint Vault Data Folder isolation, isolated sync frame merging, and
//! quantized `512 KiB` decoy chaff maintenance.

use super::*;

/// Parses a CLI Coyote Drop TTL string (`1h`, `24h`, `7d`, `30d`).
///
/// # Arguments
/// * `raw` - Raw TTL flag value.
///
/// # Returns
/// Matching `CoyoteDropTtl` variant, or an `anyhow::Error` for unrecognized values.
pub(crate) fn parse_drop_ttl(
    raw: &str,
) -> anyhow::Result<coyote_vault_core::drop_share::CoyoteDropTtl> {
    use coyote_vault_core::drop_share::CoyoteDropTtl;
    match raw.trim().to_ascii_lowercase().as_str() {
        "1h" => Ok(CoyoteDropTtl::OneHour),
        "24h" => Ok(CoyoteDropTtl::TwentyFourHours),
        "7d" => Ok(CoyoteDropTtl::SevenDays),
        "30d" => Ok(CoyoteDropTtl::ThirtyDays),
        _ => bail!("invalid --ttl value '{raw}' (expected 1h, 24h, 7d, or 30d)"),
    }
}

/// Prints a Coyote Drop text field to stdout while rejecting raw terminal control or BiDi
/// characters in either label or value when stdout is an interactive terminal.
///
/// # Arguments
/// * `label` - Human-readable field prefix (e.g., `"Password"`).
/// * `value` - Decrypted field string value to print.
///
/// # Returns
/// `Ok(())` when printed safely, or an `anyhow::Error` if terminal checks reject control/BiDi chars.
pub(crate) fn print_drop_field(label: &str, value: &str) -> anyhow::Result<()> {
    let has_terminal_hazard = |text: &str| {
        text.chars().any(|ch| {
            (ch.is_control() && ch != '\n') || coyote_vault_core::envelope::is_bidi_control(ch)
        })
    };
    if std::io::stdout().is_terminal() && (has_terminal_hazard(label) || has_terminal_hazard(value))
    {
        let safe_label = if has_terminal_hazard(label) {
            label.escape_default().to_string()
        } else {
            label.to_owned()
        };
        bail!(
            "refusing to write control or bidirectional characters in {safe_label} to an interactive terminal; pipe stdout to inspect safely"
        );
    }
    println!("{label}: {value}");
    Ok(())
}

/// Collects all populated display `(label, Zeroizing<value>)` rows for a decrypted
/// `CoyoteDropPayload` across all six item categories, TOTP secrets, structured details, and
/// non-link custom fields so copied secrets are scrubbed automatically on drop.
///
/// # Arguments
/// * `payload` - Decrypted and validated `CoyoteDropPayload`.
///
/// # Returns
/// Ordered `Vec<(String, Zeroizing<String>)>` of field labels and zeroizing values to print via
/// [`print_drop_field`].
pub(crate) fn format_drop_display_fields(
    payload: &coyote_vault_core::drop_share::CoyoteDropPayload,
) -> Vec<(String, Zeroizing<String>)> {
    let mut rows: Vec<(String, Zeroizing<String>)> = Vec::new();
    let mut push_row = |label: String, value: String| {
        rows.push((label, Zeroizing::new(value)));
    };
    push_row(
        "Item type".to_owned(),
        item_type_name(payload.item_type).to_owned(),
    );
    push_row("Title".to_owned(), payload.title.clone());
    if !payload.username.is_empty() || payload.item_type == ItemType::Login {
        push_row("Username".to_owned(), payload.username.clone());
    }
    if !payload.password.is_empty() || payload.item_type == ItemType::Login {
        let label = match payload.item_type {
            ItemType::ApiCredential => "API secret",
            ItemType::SshKey => "Key passphrase",
            _ => "Password",
        };
        push_row(label.to_owned(), payload.password.clone());
    }
    if let Some(ref totp) = payload.totp {
        push_row("TOTP".to_owned(), totp.clone());
    }
    if let Some(ref url) = payload.url {
        push_row("URL".to_owned(), url.clone());
    }
    match payload.details.as_ref() {
        Some(ItemDetails::PaymentCard(card)) => {
            if !card.cardholder_name.is_empty() {
                push_row("Cardholder".to_owned(), card.cardholder_name.clone());
            }
            if let Some(ref brand) = card.brand {
                push_row("Brand".to_owned(), brand.clone());
            }
            if !card.card_number.is_empty() {
                push_row("Card Number".to_owned(), card.card_number.clone());
            }
            match (card.expiry_month, card.expiry_year) {
                (Some(month), Some(year)) => {
                    push_row("Expiry".to_owned(), format!("{month:02}/{year:04}"));
                }
                (Some(month), None) => {
                    push_row("Expiry month".to_owned(), format!("{month:02}"));
                }
                (None, Some(year)) => {
                    push_row("Expiry year".to_owned(), year.to_string());
                }
                (None, None) => {}
            }
            if let Some(ref cvv) = card.cvv {
                push_row("CVV".to_owned(), cvv.clone());
            }
            if let Some(ref pin) = card.pin {
                push_row("PIN".to_owned(), pin.clone());
            }
            if let Some(ref zip) = card.billing_zip {
                push_row("Billing ZIP".to_owned(), zip.clone());
            }
        }
        Some(ItemDetails::Identity(identity)) => {
            if !identity.full_name.is_empty() {
                push_row("Full name".to_owned(), identity.full_name.clone());
            }
            if let Some(ref email) = identity.email {
                push_row("Email".to_owned(), email.clone());
            }
            if let Some(ref phone) = identity.phone {
                push_row("Phone".to_owned(), phone.clone());
            }
            if let Some(ref company) = identity.company {
                push_row("Company".to_owned(), company.clone());
            }
            if let Some(ref line1) = identity.address_line1 {
                push_row("Address".to_owned(), line1.clone());
            }
            if let Some(ref line2) = identity.address_line2 {
                push_row("Address 2".to_owned(), line2.clone());
            }
            if let Some(ref city) = identity.city {
                push_row("City".to_owned(), city.clone());
            }
            if let Some(ref region) = identity.state_or_region {
                push_row("Region".to_owned(), region.clone());
            }
            if let Some(ref postal) = identity.postal_code {
                push_row("Postal code".to_owned(), postal.clone());
            }
            if let Some(ref country) = identity.country {
                push_row("Country".to_owned(), country.clone());
            }
            if let Some(ref id_number) = identity.id_number {
                push_row("ID / Passport / SSN".to_owned(), id_number.clone());
            }
        }
        Some(ItemDetails::SshKey(ssh)) => {
            if let Some(ref key_type) = ssh.key_type {
                push_row("Key type".to_owned(), key_type.clone());
            }
            if let Some(ref fp) = ssh.fingerprint {
                push_row("Fingerprint".to_owned(), fp.clone());
            }
            if !ssh.public_key.is_empty() {
                push_row("Public key".to_owned(), ssh.public_key.clone());
            }
            if !ssh.private_key.is_empty() {
                push_row("Private key".to_owned(), ssh.private_key.clone());
            }
        }
        Some(ItemDetails::ApiCredential(api)) => {
            if !api.access_key_id.is_empty() {
                push_row("Access key ID".to_owned(), api.access_key_id.clone());
            }
            if let Some(ref scope) = api.scope {
                push_row("Scope".to_owned(), scope.clone());
            }
            if let Some(expires_at) = api.expires_at_unix {
                push_row("Expires at (unix)".to_owned(), expires_at.to_string());
            }
        }
        None => {}
    }
    for cf in payload
        .custom_fields
        .iter()
        .filter(|cf| cf.kind != CustomFieldKind::ItemLink)
    {
        push_row(format!("Custom field ({})", cf.label), cf.value.clone());
    }
    if let Some(ref note) = payload.notes {
        push_row("Notes".to_owned(), note.clone());
    }
    if let Some(ref sender_note) = payload.sender_note {
        push_row("Sender note".to_owned(), sender_note.clone());
    }
    rows
}

/// Prints all populated fields of a decrypted `CoyoteDropPayload` through [`print_drop_field`].
///
/// # Arguments
/// * `payload` - Decrypted and validated `CoyoteDropPayload`.
///
/// # Returns
/// `Ok(())` when every field prints cleanly, or an `anyhow::Error` if terminal checks fail.
pub(crate) fn print_drop_payload(
    payload: &coyote_vault_core::drop_share::CoyoteDropPayload,
) -> anyhow::Result<()> {
    for (label, value) in format_drop_display_fields(payload) {
        print_drop_field(&label, value.as_str())?;
    }
    Ok(())
}

/// Executes `coyote drop create|open` against the running `coyoted` daemon (or offline for
/// passphrase-mode opens / local vault PQC opens).
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `command` - Selected [`DropCommand`] variant.
///
/// # Returns
/// `Ok(())` on success, or an `anyhow::Error` on invalid flags, auth failure, or I/O error.
pub(crate) fn drop_command(cli: &Cli, command: &DropCommand) -> anyhow::Result<()> {
    match command {
        DropCommand::Create {
            item_id,
            to_contact,
            passphrase,
            ttl,
            note,
            out,
        } => {
            if to_contact.is_some() == *passphrase {
                bail!("specify exactly one of --to-contact <path> or --passphrase");
            }
            let ttl_val = parse_drop_ttl(ttl)?;
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                match request_with_item_step_up_retry(cli, &client, |step_up_auth| {
                    DaemonRequest::CreateCoyoteDrop {
                        item_id: *item_id,
                        recipient_contact_path: to_contact.as_deref().map(absolute_path),
                        use_passphrase: *passphrase,
                        ttl: ttl_val,
                        sender_note: note.clone(),
                        output_path: out.as_deref().map(absolute_path),
                        step_up_auth,
                    }
                })? {
                    DaemonResponse::CoyoteDropCreated {
                        ref token,
                        ref passphrase,
                        expires_at_unix,
                        ref output_path,
                    } => {
                        if let Some(path) = output_path {
                            println!("Saved Coyote Drop to {}", path.display());
                        } else {
                            println!("{}", token.as_str());
                        }
                        if let Some(phrase) = passphrase {
                            println!("Passphrase: {}", phrase.as_str());
                        }
                        println!("Expires at (unix): {expires_at_unix}");
                        return Ok(());
                    }
                    _ => bail!("unexpected Coyote Drop response from daemon"),
                }
            }
            bail!("start and unlock coyoted (coyote daemon unlock) to create a Coyote Drop")
        }
        DropCommand::Open {
            token_or_file,
            save,
        } => {
            let trimmed = token_or_file.trim();
            let token_buf =
                if trimmed.starts_with(coyote_vault_core::drop_share::COYOTE_DROP_PREFIX) {
                    if trimmed.len() > coyote_vault_core::drop_share::MAX_DROP_ARMOR_BYTES {
                        bail!("Coyote Drop token exceeds maximum allowed size");
                    }
                    Zeroizing::new(trimmed.to_owned())
                } else {
                    read_bounded_utf8_input(
                        cli,
                        Path::new(trimmed),
                        coyote_vault_core::drop_share::MAX_DROP_ARMOR_BYTES as u64,
                    )?
                };
            let env = coyote_vault_core::drop_share::decode_coyote_drop_armor(&token_buf)?;
            let passphrase =
                if env.mode == coyote_vault_core::drop_share::COYOTE_DROP_MODE_PASSPHRASE {
                    let pw = read_password("Coyote Drop Passphrase: ")?;
                    Some(coyote_vault_daemon::protocol::SensitiveString::new(
                        pw.expose_secret(),
                    ))
                } else {
                    None
                };
            let daemon_handle = probe_unlocked_daemon_for_cli_profile(cli)?;
            let payload = if let Some((ref client, _)) = daemon_handle {
                match client.request_detailed(&DaemonRequest::OpenCoyoteDrop {
                    token_or_path: coyote_vault_daemon::protocol::SensitiveString::new(
                        token_buf.as_str(),
                    ),
                    passphrase,
                })? {
                    DaemonResponse::CoyoteDropOpened { ref payload } => payload.clone(),
                    _ => bail!("unexpected Coyote Drop open response from daemon"),
                }
            } else if env.mode == coyote_vault_core::drop_share::COYOTE_DROP_MODE_PASSPHRASE {
                let phrase = passphrase.as_ref().map(|p| p.as_str()).unwrap_or_default();
                let now_unix = current_unix_seconds()?;
                Box::new(coyote_vault_core::drop_share::open_coyote_drop_passphrase(
                    &token_buf, phrase, now_unix,
                )?)
            } else {
                let session = unlock_session(cli)?;
                let now_unix = current_unix_seconds()?;
                Box::new(session.vault.open_coyote_drop_pqc(&token_buf, now_unix)?)
            };
            print_drop_payload(&payload)?;
            if *save {
                if let Some((ref client, _)) = daemon_handle {
                    match client.request_detailed(&DaemonRequest::AddItem {
                        title: payload.title.clone(),
                        username: payload.username.clone(),
                        password: coyote_vault_daemon::protocol::SensitiveString::new(
                            &payload.password,
                        ),
                        url: payload.url.clone(),
                        totp: payload
                            .totp
                            .as_deref()
                            .map(coyote_vault_daemon::protocol::SensitiveString::new),
                        notes: payload.notes.clone(),
                        folder_id: None,
                        item_type: payload.item_type,
                        favorite: false,
                        personal_folder_id: None,
                        tags: Vec::new(),
                        details: payload.details.as_ref().map(|d| {
                            let mut input = core_details_to_daemon_input(d);
                            if let coyote_vault_daemon::protocol::ItemDetailsInput::SshKey(
                                ref mut ssh,
                            ) = input
                            {
                                ssh.ssh_agent_enabled = false;
                            }
                            input
                        }),
                        custom_fields: payload
                            .custom_fields
                            .iter()
                            .filter(|cf| cf.kind != CustomFieldKind::ItemLink)
                            .map(core_custom_field_to_daemon_input)
                            .collect(),
                        require_step_up: false,
                    })? {
                        DaemonResponse::ItemAdded { id, .. } => println!("Saved as {id}"),
                        _ => bail!("unexpected save response from daemon"),
                    }
                } else {
                    let mut session = unlock_session(cli)?;
                    cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;
                    let mut rec = make_record(
                        payload.title.clone(),
                        payload.username.clone(),
                        SecretString::from(payload.password.clone()),
                        payload.url.clone(),
                        payload.notes.clone(),
                    )?;
                    rec.item_type = payload.item_type;
                    rec.totp = payload.totp.clone();
                    rec.details = payload.details.clone().map(|mut d| {
                        if let ItemDetails::SshKey(ref mut ssh) = d {
                            ssh.ssh_agent_enabled = false;
                        }
                        d
                    });
                    rec.custom_fields = payload
                        .custom_fields
                        .iter()
                        .filter(|cf| cf.kind != CustomFieldKind::ItemLink)
                        .cloned()
                        .collect();
                    let saved_id = session.vault.add_item(&rec)?;
                    flush_cli_mutation_to_data_dir(&mut session)?;
                    println!("Saved as {saved_id}");
                }
            }
            Ok(())
        }
    }
}

/// Validates and canonicalizes a Vault Data Folder or shared-folder sync directory, confirming
/// strict disjointness from the CLI's `state_dir` and `runtime_dir`.
///
/// # Arguments
/// * `cli` - Parsed global CLI options providing optional state/runtime directory overrides.
/// * `directory` - Candidate sync pool root directory to validate.
///
/// # Returns
/// `Ok(PathBuf)` with the canonical isolated directory path, or an `anyhow::Error` if `directory`
/// is missing, invalid, or overlaps `state_dir` or `runtime_dir`.
pub(crate) fn validate_sync_root_cli(cli: &Cli, directory: &Path) -> anyhow::Result<PathBuf> {
    let state_dir = cli_sync_state_dir(cli)?;
    let runtime_dir = cli
        .runtime_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)?;
    Ok(validate_data_dir_isolation(
        directory,
        &state_dir,
        &runtime_dir,
        false,
    )?)
}

/// Drains any deferred post-commit SQLite maintenance warning from `vault` and prints a non-secret
/// diagnostic line to `stderr`.
///
/// # Arguments
/// * `vault` - Mutable reference to the open `Vault` whose warning slot is checked and cleared.
///
/// # Returns
/// `()` after emitting any pending post-commit maintenance warning.
pub(crate) fn drain_cli_vault_warning(vault: &mut Vault) {
    if let Some(warning) = vault.take_maintenance_warning() {
        eprintln!("Warning: committed locally; post-commit maintenance deferred ({warning})");
    }
}

/// Flushes committed local SQLite mutations to the profile's Vault Data Folder blind sync pool,
/// downgrading post-commit transport errors to `stderr` warnings so local commits remain durable.
///
/// # Arguments
/// * `session` - Mutable standalone CLI `Session` holding the open `Vault` and profile `data_dir`.
///
/// # Returns
/// `Ok(())` after flushing (or logging that sync was deferred until `coyote sync`) and draining
/// post-commit SQLite maintenance warnings.
pub(crate) fn flush_cli_mutation_to_data_dir(session: &mut Session) -> anyhow::Result<()> {
    drain_cli_vault_warning(&mut session.vault);
    if let Err(error) = flush_cli_mutation_to_data_dir_inner(session) {
        eprintln!(
            "Warning: committed locally; Vault Data Folder sync deferred until 'coyote sync' ({error})"
        );
    }
    drain_cli_vault_warning(&mut session.vault);
    Ok(())
}

/// Exports any pending Setup Capsule rotation, CAS file blobs, and delta frames from `session.vault`
/// into the profile's `BlindSyncPool` and re-quantizes the `512 KiB` pool with decoy chaff.
///
/// # Arguments
/// * `session` - Mutable standalone CLI `Session` whose pending sync deltas are published.
///
/// # Returns
/// `Ok(())` when all pending capsules, blobs, deltas, and decoy-chaff quantizations commit cleanly,
/// or an `anyhow::Error` on filesystem or sync-state failure.
pub(crate) fn flush_cli_mutation_to_data_dir_inner(session: &mut Session) -> anyhow::Result<()> {
    let transport = BlindSyncPool::new(session.profile.data_dir.clone())?;
    let state = session.vault.sync_state()?;
    let channel_hex = state.channel.blind_channel_id_hex()?;
    let object_bytes = state.channel.object_bytes;
    if let Some(pending) = session.vault.pending_sync_capsule()? {
        let previous = pending.previous_object_id.or(Some(state.capsule_object_id));
        let _ = transport.rotate_capsule_for_vault(
            &mut session.vault,
            &channel_hex,
            previous,
            &pending,
            object_bytes,
        )?;
    }
    if let Some(pending_emg) = session.vault.pending_emergency_capsule()? {
        let _ = transport.rotate_emergency_capsule_for_vault(
            &mut session.vault,
            &channel_hex,
            &pending_emg,
            object_bytes,
        )?;
    }
    let _ =
        transport.purge_retired_emergency_capsules_for_vault(&mut session.vault, &channel_hex)?;
    while let Some(export) = session.vault.export_sync_delta()? {
        for blob in &export.blobs {
            transport.write_cas_blob(&channel_hex, &blob.frame, &state.channel)?;
        }
        for frame in &export.frames {
            transport.write_object_for_bytes(&channel_hex, frame, object_bytes)?;
        }
        session.vault.commit_sync_delta(&export.token)?;
    }
    let structured = session.vault.sync_structured_object_ids()?;
    transport.quantize_pool_for_vault(
        &mut session.vault,
        &channel_hex,
        &structured,
        object_bytes,
    )?;
    for pending in session.vault.pending_shared_folder_pushes()? {
        let mode = if pending.full_checkpoint || pending.dirty_record_ids.is_empty() {
            CliSharedPushMode::FullCheckpoint
        } else {
            CliSharedPushMode::Delta(pending.dirty_record_ids)
        };
        let root = session.profile.data_dir.clone();
        let _ = sync_shared_pool_cli_inner(&mut *session, &root, pending.folder_id, mode, true)?;
    }
    Ok(())
}

/// Outbound shared-folder bundle selection for standalone CLI synchronization passes.
pub(crate) enum CliSharedPushMode {
    /// Pull and merge peer bundles only unless incoming changes require checkpoint convergence.
    None,
    /// Push a `0x05` delta covering dirty record UUIDs when an on-disk `0x06` checkpoint already exists.
    Delta(BTreeSet<Uuid>),
    /// Push a complete `0x06` shared-folder checkpoint bundle.
    FullCheckpoint,
}

/// Synchronizes a single shared folder against `root`'s `BlindSyncPool`, merging authenticated
/// peer bundles in epoch order, optionally pushing a `0x05` delta or `0x06` checkpoint, quantizing
/// the shared channel's `512 KiB` object count, and acknowledging `SharedFolderPushReceipt` when
/// `acknowledge_outbound_push` is `true`.
///
/// # Arguments
/// * `session` - Mutable standalone CLI `Session` holding the unlocked `Vault`.
/// * `root` - Validated filesystem path to the sync pool directory.
/// * `folder_id` - UUID of the shared folder to synchronize.
/// * `push_mode` - [`CliSharedPushMode`] controlling whether to pull only, push a delta, or push a full checkpoint.
/// * `acknowledge_outbound_push` - `true` when `root` is the active profile's primary `data_dir`.
///
/// # Returns
/// Tuple `(inserted, merged, unchanged, skipped)` merge counters, or an `anyhow::Error` on fatal failure.
pub(crate) fn sync_shared_pool_cli_inner(
    session: &mut Session,
    root: &Path,
    folder_id: Uuid,
    push_mode: CliSharedPushMode,
    acknowledge_outbound_push: bool,
) -> anyhow::Result<(usize, usize, usize, usize)> {
    let transport = BlindSyncPool::new(root.to_path_buf())?;
    let object_bytes = session.vault.shared_folder_object_bytes(&folder_id)?;
    let channel = session
        .vault
        .shared_folder_sync_channel_id(&folder_id)?
        .to_hex();
    let discovery = session.vault.shared_folder_discovery_key(&folder_id)?;
    let mut ignored = session.vault.sync_ignored_shared_object_ids(&channel)?;
    let (mut remaining_frames, newly_ignored) = transport.shared_frames_filtered(
        &channel,
        &discovery,
        &folder_id,
        object_bytes,
        &ignored,
    )?;
    if !newly_ignored.is_empty() {
        session
            .vault
            .record_sync_ignored_shared_object_ids(&channel, &newly_ignored)?;
        ignored.extend(newly_ignored);
    }
    let mut inserted = 0usize;
    let mut merged = 0usize;
    let mut unchanged = 0usize;
    let mut skipped = 0usize;
    let initial_folder_record = session.vault.shared_folder_record(&folder_id)?;
    let initial_folder_rev = initial_folder_record.revision;
    let mut local_epoch = initial_folder_record
        .shared_folder
        .as_ref()
        .map(|metadata| metadata.key_epoch)
        .ok_or(VaultError::AuthenticationFailed)?;
    let mut merged_groups = Vec::new();
    let mut any_bundle_applied = false;
    while !remaining_frames.is_empty() {
        let prev_len = remaining_frames.len();
        let batch = coyote_vault_core::sync::open_shared_folder_objects_isolated(
            &discovery,
            &folder_id,
            object_bytes,
            &remaining_frames,
        )?;
        skipped = skipped.saturating_add(batch.rejected_object_ids.len());
        let budget_deferred = batch
            .budget_deferred_object_ids
            .into_iter()
            .collect::<BTreeSet<_>>();
        let mut objects = batch.objects;
        objects.sort_by_key(|object| {
            (
                object.bundle.recipient_grants.is_empty(),
                object.bundle.key_epoch,
            )
        });
        for object in objects {
            if object.bundle.key_epoch < local_epoch {
                continue;
            }
            let was_grantless = object.bundle.recipient_grants.is_empty();
            let bundle_epoch = object.bundle.key_epoch;
            let object_ids = object.object_ids.clone();
            match session.vault.merge_shared_folder_bundle(&object.bundle) {
                Ok(report) => {
                    any_bundle_applied = true;
                    local_epoch = local_epoch.max(bundle_epoch);
                    inserted = inserted.saturating_add(report.inserted);
                    merged = merged.saturating_add(report.merged);
                    unchanged = unchanged.saturating_add(report.unchanged);
                    merged_groups.push((object_ids, was_grantless, bundle_epoch));
                }
                Err(VaultError::AuthenticationFailed) => {}
                Err(error) if is_invalid_peer_bundle_error(&error) => {
                    skipped = skipped.saturating_add(object.object_ids.len().max(1));
                }
                Err(error) => return Err(error.into()),
            }
        }
        if budget_deferred.is_empty() {
            break;
        }
        remaining_frames.retain(|frame| budget_deferred.contains(&frame.id));
        if remaining_frames.len() >= prev_len {
            break;
        }
    }
    let folder_meta_changed = if any_bundle_applied && inserted == 0 && merged == 0 {
        session.vault.shared_folder_record(&folder_id)?.revision != initial_folder_rev
    } else {
        false
    };
    let mut effective_push_mode = push_mode;
    if inserted > 0 || merged > 0 || folder_meta_changed {
        if !acknowledge_outbound_push {
            session
                .vault
                .mark_shared_folder_full_checkpoint_needed(&folder_id)?;
        } else {
            match &effective_push_mode {
                CliSharedPushMode::None => {
                    session
                        .vault
                        .mark_shared_folder_full_checkpoint_needed(&folder_id)?;
                    effective_push_mode = CliSharedPushMode::FullCheckpoint;
                }
                CliSharedPushMode::Delta(_) => {
                    effective_push_mode = CliSharedPushMode::FullCheckpoint;
                }
                CliSharedPushMode::FullCheckpoint => {}
            }
        }
    }
    if !matches!(effective_push_mode, CliSharedPushMode::None) {
        let mut can_send_delta = false;
        if let CliSharedPushMode::Delta(ref record_ids) = effective_push_mode
            && !record_ids.is_empty()
        {
            let (has_cp, cp_ignored) = transport.has_shared_checkpoint(
                &channel,
                &discovery,
                &folder_id,
                object_bytes,
                &ignored,
            )?;
            if !cp_ignored.is_empty() {
                session
                    .vault
                    .record_sync_ignored_shared_object_ids(&channel, &cp_ignored)?;
                ignored.extend(cp_ignored);
            }
            can_send_delta = has_cp;
        }
        let (bundle, receipt, is_checkpoint) = match &effective_push_mode {
            CliSharedPushMode::Delta(record_ids) if can_send_delta => {
                let (b, r) = session
                    .vault
                    .export_shared_folder_delta_with_receipt(&folder_id, record_ids)?;
                (b, r, false)
            }
            _ => {
                let (b, r) = session
                    .vault
                    .export_shared_folder_bundle_with_receipt(&folder_id)?;
                (b, r, true)
            }
        };
        let group_id = coyote_vault_core::sync::random_object_id()?;
        for frame in coyote_vault_core::sync::seal_shared_folder_objects(
            &discovery,
            &group_id,
            &bundle,
            is_checkpoint,
        )? {
            transport.write_object_for_bytes(&channel, &frame, object_bytes)?;
        }
        if is_checkpoint {
            for (ids, was_grantless, merged_epoch) in merged_groups {
                if !bundle.recipient_grants.is_empty()
                    || (was_grantless && merged_epoch <= bundle.key_epoch)
                {
                    let _ = transport.delete_objects(&channel, &ids)?;
                }
            }
        }
        let (post_push_frames, post_push_ignored) = transport.shared_frames_filtered(
            &channel,
            &discovery,
            &folder_id,
            object_bytes,
            &ignored,
        )?;
        if !post_push_ignored.is_empty() {
            session
                .vault
                .record_sync_ignored_shared_object_ids(&channel, &post_push_ignored)?;
        }
        let remaining_shared = post_push_frames
            .into_iter()
            .map(|frame| frame.id)
            .collect::<BTreeSet<_>>();
        transport.quantize_pool_for_vault(
            &mut session.vault,
            &channel,
            &remaining_shared,
            object_bytes,
        )?;
        if acknowledge_outbound_push {
            session.vault.commit_shared_folder_push(&receipt)?;
        }
    }
    Ok((inserted, merged, unchanged, skipped))
}

/// Synchronizes a single shared folder against `root`'s `BlindSyncPool` and prints merge statistics.
///
/// # Arguments
/// * `session` - Mutable standalone CLI `Session` holding the unlocked `Vault`.
/// * `root` - Validated filesystem path to the sync pool directory.
/// * `folder_id` - UUID of the shared folder to synchronize.
///
/// # Returns
/// `Ok(())` after merging peer bundles, writing updated shared frames, quantizing chaff, and
/// printing merge statistics, or an `anyhow::Error` on fatal vault or I/O errors.
pub(crate) fn sync_shared_pool_cli(
    session: &mut Session,
    root: &Path,
    folder_id: Uuid,
) -> anyhow::Result<()> {
    let is_primary = paths_equal(root, &session.profile.data_dir);
    let (inserted, merged, unchanged, skipped) = sync_shared_pool_cli_inner(
        session,
        root,
        folder_id,
        CliSharedPushMode::FullCheckpoint,
        is_primary,
    )?;
    println!("Directory sync: {inserted} inserted, {merged} merged, {unchanged} unchanged");
    if skipped > 0 {
        println!("Skipped {skipped} invalid or stale peer object(s)");
    }
    Ok(())
}

/// Synchronizes either the personal blind sync pool (`folder_id == None`) or a specific shared
/// folder (`folder_id == Some(...)`), delegating to `coyoted` over IPC when the profile is already
/// unlocked in the daemon.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `directory` - Optional explicit directory override (used by `coyote folder sync-dir --dir`).
/// * `folder_id` - Optional shared-folder UUID; `None` synchronizes the personal Vault Data Folder.
///
/// # Returns
/// `Ok(())` after completing the sync pass and printing inserted/merged/unchanged counts, or an
/// `anyhow::Error` on path isolation, unlock, IPC, or sync failure.
pub(crate) fn sync_directory(
    cli: &Cli,
    directory: Option<&Path>,
    folder_id: Option<Uuid>,
) -> anyhow::Result<()> {
    if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
        let shared_dir = match directory {
            Some(explicit) => Some(validate_sync_root_cli(cli, explicit)?),
            None => None,
        };
        if let DaemonResponse::SyncReport { ref report } =
            client.request_detailed(&DaemonRequest::SyncDataDirectory {
                folder_id,
                shared_dir,
            })?
        {
            println!(
                "Directory sync: {} inserted, {} merged, {} unchanged",
                report.inserted, report.merged, report.unchanged
            );
            if report.skipped_invalid > 0 {
                println!(
                    "Skipped {} invalid or stale peer object(s)",
                    report.skipped_invalid
                );
            }
        }
        return Ok(());
    }
    let mut session = unlock_session(cli)?;
    let root = match directory {
        Some(explicit) => validate_sync_root_cli(cli, explicit)?,
        None => validate_sync_root_cli(cli, &session.profile.data_dir)?,
    };
    match folder_id {
        Some(folder_id) => sync_shared_pool_cli(&mut session, &root, folder_id),
        None => sync_pool_cli(&mut session, &root),
    }
}

/// Resolves the private Coyote `state_dir` from `--state-dir` or the platform default location.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
///
/// # Returns
/// `Ok(PathBuf)` pointing to the private state directory, or an `anyhow::Error` if the platform
/// state directory cannot be determined.
pub(crate) fn cli_sync_state_dir(cli: &Cli) -> anyhow::Result<PathBuf> {
    Ok(cli
        .state_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_state_dir)?)
}

/// Performs a full standalone synchronization pass on the personal `BlindSyncPool` at `root`:
/// rotates any pending Setup Capsule, merges isolated peer frames and CAS blobs, retries pending
/// file assemblies, exports local deltas, and quantizes the `512 KiB` object pool.
///
/// # Arguments
/// * `session` - Mutable standalone CLI `Session` holding the unlocked `Vault`.
/// * `root` - Validated filesystem root of the personal Vault Data Folder.
///
/// # Returns
/// `Ok(())` after merging peer changes, exporting local commits, and printing sync counters, or an
/// `anyhow::Error` on fatal storage or transport errors.
pub(crate) fn sync_pool_cli(session: &mut Session, root: &Path) -> anyhow::Result<()> {
    let transport = BlindSyncPool::new(root.to_path_buf())?;
    let initial_state = session.vault.sync_state()?;
    let channel = initial_state.channel.clone();
    let channel_id = channel.blind_channel_id_hex()?;
    if let Some(pending) = session.vault.pending_sync_capsule()? {
        let previous = pending
            .previous_object_id
            .or(Some(initial_state.capsule_object_id));
        let _ = transport.rotate_capsule_for_vault(
            &mut session.vault,
            &channel_id,
            previous,
            &pending,
            channel.object_bytes,
        )?;
    }
    if let Some(pending_emg) = session.vault.pending_emergency_capsule()? {
        let _ = transport.rotate_emergency_capsule_for_vault(
            &mut session.vault,
            &channel_id,
            &pending_emg,
            channel.object_bytes,
        )?;
    }
    let _ =
        transport.purge_retired_emergency_capsules_for_vault(&mut session.vault, &channel_id)?;
    let state = session.vault.sync_state()?;
    let (frames, newly_ignored) = transport.personal_frames(
        &state.channel,
        &state.applied_op_ids,
        &state.ignored_object_ids,
    )?;
    if !newly_ignored.is_empty() {
        session
            .vault
            .record_sync_ignored_object_ids(&newly_ignored)?;
    }
    let in_flight_peer_ids = frames.iter().map(|frame| frame.id).collect::<Vec<_>>();
    let pending = session.vault.sync_pending_blob_ids()?;
    let blobs = transport.read_blobs(&channel_id, &pending)?;
    let isolated = session.vault.merge_sync_frames_isolated(&frames, &blobs)?;
    if !isolated.rejected_object_ids.is_empty() {
        session
            .vault
            .record_sync_ignored_object_ids(&isolated.rejected_object_ids)?;
    }
    let mut skipped_invalid = isolated.rejected_object_ids.len();
    let mut report = isolated.report;
    let pending = session.vault.sync_pending_blob_ids()?;
    let blobs = transport.read_blobs(&channel_id, &pending)?;
    let has_empty_pending = session
        .vault
        .sync_state()?
        .pending_file_manifests
        .values()
        .any(|manifest| manifest.total_size == 0);
    if !blobs.is_empty() || has_empty_pending {
        let (retried, saw_invalid_cas) = session.vault.retry_pending_files_isolated(&blobs)?;
        if saw_invalid_cas {
            skipped_invalid = skipped_invalid.saturating_add(1);
        }
        report.inserted = report.inserted.saturating_add(retried.inserted);
        report.merged = report.merged.saturating_add(retried.merged);
        report.unchanged = report.unchanged.saturating_add(retried.unchanged);
    }
    while let Some(export) = session.vault.export_sync_delta()? {
        for blob in &export.blobs {
            transport.write_cas_blob(&channel_id, &blob.frame, &channel)?;
        }
        for frame in &export.frames {
            transport.write_object_for_bytes(&channel_id, frame, channel.object_bytes)?;
        }
        session.vault.commit_sync_delta(&export.token)?;
    }
    let _ =
        transport.purge_retired_emergency_capsules_for_vault(&mut session.vault, &channel_id)?;
    let mut structured = session.vault.sync_structured_object_ids()?;
    structured.extend(in_flight_peer_ids);
    transport.quantize_pool_for_vault(
        &mut session.vault,
        &channel_id,
        &structured,
        channel.object_bytes,
    )?;
    let mut total_inserted = report.inserted;
    let mut total_merged = report.merged;
    let mut total_unchanged = report.unchanged;
    let mut total_skipped = skipped_invalid;
    let is_primary = paths_equal(root, &session.profile.data_dir);
    let folders = session.vault.list_shared_folders()?;
    let mut pending_by_folder: BTreeMap<Uuid, coyote_vault_core::sync::PendingSharedFolderPush> =
        session
            .vault
            .pending_shared_folder_pushes()?
            .into_iter()
            .map(|entry| (entry.folder_id, entry))
            .collect();
    for folder in folders {
        let mode = match pending_by_folder.remove(&folder.folder_id) {
            None => CliSharedPushMode::None,
            Some(pending) if pending.full_checkpoint || pending.dirty_record_ids.is_empty() => {
                CliSharedPushMode::FullCheckpoint
            }
            Some(pending) => CliSharedPushMode::Delta(pending.dirty_record_ids),
        };
        match sync_shared_pool_cli_inner(session, root, folder.folder_id, mode, is_primary) {
            Ok((ins, mrg, unc, skp)) => {
                total_inserted = total_inserted.saturating_add(ins);
                total_merged = total_merged.saturating_add(mrg);
                total_unchanged = total_unchanged.saturating_add(unc);
                total_skipped = total_skipped.saturating_add(skp);
            }
            Err(error) => {
                if error
                    .downcast_ref::<VaultError>()
                    .is_some_and(|ve| matches!(ve, VaultError::UpdateRequired { .. }))
                {
                    continue;
                }
                return Err(error);
            }
        }
    }
    println!(
        "Directory sync: {total_inserted} inserted, {total_merged} merged, {total_unchanged} unchanged"
    );
    if total_skipped > 0 {
        println!("Skipped {total_skipped} invalid or stale peer object(s)");
    }
    Ok(())
}

/// Compacts the personal `BlindSyncPool` by writing a consolidated checkpoint and rotated Setup
/// Capsule, churning up to `SYNC_CHURN_CHAFF_COUNT` locally minted decoys, deleting superseded
/// shards, garbage-collecting aged orphaned CAS blobs, and re-quantizing the pool.
///
/// # Arguments
/// * `vault` - Mutable reference to the unlocked `Vault` being compacted.
/// * `transport` - `BlindSyncPool` transport bound to the Vault Data Folder.
/// * `prepared` - Optional pre-built `PendingSyncCapsule`; prepared on demand when `None`.
///
/// # Returns
/// `Ok(())` once the checkpoint and rotated capsule commit and obsolete shards/blobs are pruned,
/// or an `anyhow::Error` if export, disk writes, or SQLite commits fail.
pub(crate) fn compact_cli_pool(
    vault: &mut Vault,
    transport: &BlindSyncPool,
    prepared: Option<coyote_vault_core::sync::PendingSyncCapsule>,
) -> anyhow::Result<()> {
    let state = vault.sync_state()?;
    let channel_secrets = state.channel.clone();
    let object_bytes = channel_secrets.object_bytes;
    let channel = channel_secrets.blind_channel_id_hex()?;
    if let Some(pending_emg) = vault.pending_emergency_capsule()? {
        let _ = transport.rotate_emergency_capsule_for_vault(
            vault,
            &channel,
            &pending_emg,
            object_bytes,
        )?;
    }
    let _ = transport.purge_retired_emergency_capsules_for_vault(vault, &channel)?;
    let state = vault.sync_state()?;
    let mut emergency_capsule_ids = BTreeSet::new();
    if let Some(ref emg) = state.emergency_recovery {
        if emg.capsule_object_id != [0u8; 16] {
            emergency_capsule_ids.insert(emg.capsule_object_id);
        }
        if let Some(ref pending) = emg.pending_emergency_capsule {
            emergency_capsule_ids.insert(pending.object_id);
        }
    }
    let existing_structured = vault.sync_structured_object_ids()?;
    let local_chaff = vault.sync_local_chaff_ids(&channel)?;
    let on_disk_before = transport.object_ids(&channel)?;
    let superseded_shards = on_disk_before
        .iter()
        .copied()
        .filter(|id| {
            *id != state.capsule_object_id
                && !emergency_capsule_ids.contains(id)
                && state.applied_op_ids.contains(id)
        })
        .collect::<Vec<_>>();
    let mut superseded_seen: BTreeSet<[u8; 16]> = superseded_shards.iter().copied().collect();
    let mut superseded_for_payload = superseded_shards.clone();
    for id in &state.applied_op_ids {
        if superseded_for_payload.len() >= MAX_APPLIED_OP_IDS {
            break;
        }
        if *id != state.capsule_object_id
            && !emergency_capsule_ids.contains(id)
            && superseded_seen.insert(*id)
        {
            superseded_for_payload.push(*id);
        }
    }
    let (export, referenced) =
        vault.export_sync_checkpoint_skipping_blobs(&superseded_for_payload, &on_disk_before)?;
    let capsule = match prepared {
        Some(capsule) => capsule,
        None => match vault.pending_sync_capsule()? {
            Some(pending) => pending,
            None => vault.prepare_sync_capsule_compaction()?,
        },
    };
    // Only chaff this device provably minted may be churned (see `ensure_pool_quantized`).
    let old_chaff_victims = on_disk_before
        .intersection(&local_chaff)
        .filter(|id| {
            !existing_structured.contains(*id)
                && !referenced.contains(*id)
                && **id != state.capsule_object_id
        })
        .take(SYNC_CHURN_CHAFF_COUNT)
        .copied()
        .collect::<Vec<_>>();

    for blob in &export.blobs {
        transport.write_cas_blob(&channel, &blob.frame, &channel_secrets)?;
    }
    for frame in &export.frames {
        transport.write_object_for_bytes(&channel, frame, object_bytes)?;
    }
    let capsule_frame = CloudSyncFrame {
        id: capsule.object_id,
        bytes: capsule.bytes.clone(),
    };
    transport.write_object_for_bytes(&channel, &capsule_frame, object_bytes)?;
    let mut created_chaff = Vec::with_capacity(SYNC_CHURN_CHAFF_COUNT);
    for _ in 0..SYNC_CHURN_CHAFF_COUNT {
        let chaff = new_chaff_object_with_bytes(object_bytes)?;
        if transport.write_object_for_bytes(&channel, &chaff, object_bytes)? {
            created_chaff.push(chaff.id);
        }
    }
    vault.commit_sync_checkpoint(&export)?;
    vault.commit_pending_sync_capsule(&capsule)?;

    transport.delete_objects(&channel, &superseded_shards)?;
    if let Some(prev) = capsule.previous_object_id.or(Some(state.capsule_object_id))
        && prev != capsule.object_id
    {
        transport.delete_objects(&channel, &[prev])?;
    }
    if !old_chaff_victims.is_empty() {
        transport.delete_objects(&channel, &old_chaff_victims)?;
    }
    vault.record_sync_pool_maintenance(&channel, &created_chaff, &old_chaff_victims)?;

    let mut protected = BTreeSet::new();
    protected.insert(capsule.object_id);
    protected.extend(emergency_capsule_ids.iter().copied());
    protected.extend(export.token.object_ids.iter().copied());
    protected.extend(referenced.iter().copied());

    let superseded_shard_set: BTreeSet<[u8; 16]> = superseded_shards.iter().copied().collect();
    let old_chaff_victim_set: BTreeSet<[u8; 16]> = old_chaff_victims.iter().copied().collect();
    let grace = Duration::from_secs(86_400);
    let mut orphaned_cas = BTreeSet::new();
    for id in &on_disk_before {
        if protected.contains(id)
            || superseded_shard_set.contains(id)
            || old_chaff_victim_set.contains(id)
            || *id == state.capsule_object_id
        {
            continue;
        }
        let obj_path = transport
            .channel_path(&channel)?
            .join(format!("{}.bin", coyote_vault_core::sync::hex_lower(id)));
        let age_ready = fs::symlink_metadata(&obj_path)
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(|mtime| mtime.elapsed().ok())
            .is_some_and(|age| age >= grace);
        if age_ready
            && let Ok(frame) = read_sync_object_for_bytes(&obj_path, *id, object_bytes)
            && open_cas_blob(&channel_secrets, id, &frame).is_ok()
        {
            orphaned_cas.insert(*id);
        }
    }
    transport.garbage_collect_blobs(&channel, &orphaned_cas, &protected, grace)?;
    transport.quantize_pool_for_vault(vault, &channel, &protected, object_bytes)?;
    Ok(())
}

/// Renders a `CYQ1` `RecoveryQrBundle` as Unicode QR art plus grouped recovery text and either
/// writes it to a new `0600` sheet outside all Vault Data Folders or prints it to `stdout`.
///
/// # Arguments
/// * `cli` - Parsed global CLI options used to validate output path isolation.
/// * `active_data_dir` - Optional active Vault Data Folder path checked against `save_kit`.
/// * `bundle` - Sealed `CYQ1` recovery QR modules and grouped code string.
/// * `save_kit` - Optional destination file path; when `None`, prints directly to the terminal.
///
/// # Returns
/// `Ok(())` after writing or displaying the `CYQ1` sheet, or an `anyhow::Error` if `save_kit`
/// overlaps a protected path, already exists, or QR rendering/writing fails.
pub(crate) fn display_recovery_kit(
    cli: &Cli,
    active_data_dir: Option<&Path>,
    bundle: &coyote_vault_core::recovery_qr::RecoveryQrBundle,
    save_kit: Option<&Path>,
) -> anyhow::Result<()> {
    let recovery_key = bundle.grouped_code.as_str();
    let modules = bundle.qr_modules.clone();
    let qr = Zeroizing::new(render_qr_unicode(
        &modules,
        coyote_vault_core::recovery_qr::QR_V6_MODULES,
    )?);
    if let Some(path) = save_kit {
        let state_dir = cli_sync_state_dir(cli)?;
        let registry = VaultProfileRegistry::load(&state_dir)?;
        reject_key_path_inside_data_dirs(path, active_data_dir, &registry)?;
        validate_json_output(cli, path)?;
        let kit = Zeroizing::new(format!(
            "Coyote Immutable Recovery Kit (CYQ1)\n\n{recovery_key}\n\n{}\nKeep this sheet separate from your device and Vault Data Folder.\n",
            qr.as_str()
        ));
        write_bytes_new(path, kit.as_bytes())?;
        println!("Saved Recovery Kit: {}", path.display());
    } else {
        println!("Recovery Kit (CYQ1): {recovery_key}");
        println!("{}", qr.as_str());
    }
    Ok(())
}

/// Reads up to `1 MiB` from standard input into a `Zeroizing` buffer and splits it into exactly
/// `expected_lines` non-empty secret lines for scripted `coyote connect --stdin` flows.
///
/// # Arguments
/// * `expected_lines` - Exact number of non-empty newline-delimited secret lines required.
///
/// # Returns
/// `Ok(Vec<Zeroizing<String>>)` containing the stripped non-empty secret lines, or an
/// `anyhow::Error` if `stdin` exceeds `1 MiB`, contains empty lines, or has a different line count.
pub(crate) fn read_sync_stdin(expected_lines: usize) -> anyhow::Result<Vec<Zeroizing<String>>> {
    let mut input = Zeroizing::new(String::new());
    std::io::stdin()
        .take(1024 * 1024 + 1)
        .read_to_string(&mut input)?;
    if input.len() > 1024 * 1024 {
        bail!("sync secrets exceed the input size limit");
    }
    let lines = input
        .lines()
        .map(|line| Zeroizing::new(line.strip_suffix('\r').unwrap_or(line).to_owned()))
        .collect::<Vec<_>>();
    if lines.len() != expected_lines || lines.iter().any(|line| line.is_empty()) {
        bail!("expected {expected_lines} non-empty secret line(s) on standard input");
    }
    Ok(lines)
}

/// Atomically writes 512-bit Device Key material to `destination` via a `0600` temporary sibling
/// file inside a private (`0700`) parent directory, zero-wiping the temp file on failure.
///
/// # Arguments
/// * `destination` - Target filesystem path for the private `.key` file.
/// * `bytes` - Raw Device Key bytes to persist.
///
/// # Returns
/// `Ok(())` after atomic replacement succeeds, or an `anyhow::Error` if directory creation, temp
/// write, or atomic rename fails.
pub(crate) fn overwrite_cli_private_key(destination: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = destination.parent() {
        create_private_directory(parent)?;
    }
    let parent = destination
        .parent()
        .context("device key path has no parent directory")?;
    let temporary = parent.join(format!(".key-{}.tmp", Uuid::new_v4()));
    let result = (|| -> anyhow::Result<()> {
        validate_parent_dir(&temporary)?;
        coyote_vault_daemon::biometrics::create_new_private_file_sync(&temporary, bytes)
            .with_context(|| format!("failed to create {}", temporary.display()))?;
        coyote_vault_daemon::atomic_fs::replace_file(&temporary, destination)?;
        Ok(())
    })();
    if result.is_err() {
        zero_wipe_and_remove(&temporary);
    }
    result
}

/// Connects an existing Vault Data Folder to this device using the immutable `CYQ1` Recovery Kit
/// and Master Password, minting a fresh 512-bit Device Key, bootstrapping a local `.vault` SQLite
/// cache from the blind pool's Setup Capsule, ingesting personal and shared sync objects, and
/// registering the profile in `profiles.json`.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `options` - `ConnectCliOptions` specifying `data_dir`, profile name, `CYQ1` input source, and keychain/keyfile mode.
///
/// # Returns
/// `Ok(())` when local cache bootstrap, Device Key storage, sync ingestion, and profile registration
/// succeed (rolling back partial cache/key artifacts on error), or an `anyhow::Error` otherwise.
pub(crate) fn connect_cli(cli: &Cli, options: ConnectCliOptions<'_>) -> anyhow::Result<()> {
    let state_dir = cli_sync_state_dir(cli)?;
    let runtime_dir = cli
        .runtime_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)?;
    let (recovery, password) = if options.use_stdin {
        let lines = read_sync_stdin(2)?;
        let recovery = lines
            .first()
            .ok_or_else(|| anyhow!("missing recovery key"))?;
        let password = lines.get(1).ok_or_else(|| anyhow!("missing password"))?;
        (
            Zeroizing::new(recovery.as_str().to_owned()),
            SecretString::from(password.as_str().to_owned()),
        )
    } else {
        let code = match options.code_file {
            Some(path) => {
                let text = read_text_file(cli, path)?;
                let extracted = coyote_vault_daemon::extract_valid_recovery_qr(text.as_str())
                    .ok_or_else(|| {
                        anyhow!("no valid CYQ1 recovery code found in {}", path.display())
                    })?;
                Zeroizing::new(extracted.as_str().to_owned())
            }
            None => read_tty_line_hidden("Recovery Kit (CYQ1): ")?,
        };
        (code, read_password("Master Password: ")?)
    };

    let recovery_seed = open_recovery_qr(&recovery)?;
    let sync_root_key = derive_sync_root_key(recovery_seed.expose())?;
    let (canonical_data_dir, object_bytes, channel_hex) =
        resolve_connect_data_dir(options.data_dir, &sync_root_key, &state_dir, &runtime_dir)?;

    let registry = VaultProfileRegistry::load(&state_dir)?;
    let existing = registry
        .find_by_data_dir_and_channel(&canonical_data_dir, &channel_hex)
        .cloned();
    if let Some(ref prev) = existing
        && let Ok((client, status)) =
            DaemonClient::probe_status(&runtime_dir, Duration::from_secs(2))
        && (status.active_profile_id == Some(prev.profile_id)
            || (status.active_profile_id.is_none()
                && status.state == coyote_vault_daemon::protocol::SessionState::SoftLocked))
    {
        if status.state == coyote_vault_daemon::protocol::SessionState::Unlocked {
            bail!(
                "coyoted currently has profile '{}' unlocked; lock coyoted first ('coyote daemon lock') or use 'coyote daemon connect'",
                sanitize_terminal_line(&prev.display_name)
            );
        }
        if status.state == coyote_vault_daemon::protocol::SessionState::SoftLocked {
            let _ = client.request_detailed(&DaemonRequest::Lock { hard: true })?;
        }
    }
    let profile_id = existing
        .as_ref()
        .map(|entry| entry.profile_id)
        .unwrap_or_else(Uuid::new_v4);
    let display_name = match options.name.map(str::trim).filter(|name| !name.is_empty()) {
        Some(explicit) => validate_profile_display_name(explicit)?,
        None => existing
            .as_ref()
            .map(|entry| entry.display_name.clone())
            .unwrap_or_else(|| derive_default_display_name(&canonical_data_dir)),
    };

    let keychain_provider = system_keychain(cli)?;
    let use_keychain = if options.explicit_keychain {
        if !keychain_provider.is_available() {
            bail!("OS keychain is unavailable; retry with --no-keychain");
        }
        true
    } else if options.no_keychain || !cli.key_file.is_empty() {
        false
    } else {
        keychain_provider.is_available()
    };

    let target_cache_path = if let Some(override_cache) = cli.cache_path.as_ref() {
        validate_cli_override_cache_output(
            cli,
            override_cache,
            Some(&canonical_data_dir),
            &registry,
        )?
    } else if existing.is_none() && !default_profile_cache_path(&state_dir, &profile_id).exists() {
        default_profile_cache_path(&state_dir, &profile_id)
    } else {
        default_profile_cache_path(&state_dir, &Uuid::new_v4())
    };

    let explicit_key_path = if use_keychain {
        None
    } else if let Some(first) = cli.key_file.first() {
        if cli.key_file.len() > 1 {
            bail!("connect accepts at most one explicit --key-file output path");
        }
        let resolved = validate_generated_cli_keyfile_output(
            cli,
            first,
            Some(&canonical_data_dir),
            &registry,
        )?;
        if paths_equal(&resolved, &target_cache_path) {
            bail!("vault cache and keyfile paths must be different");
        }
        Some(resolved)
    } else {
        None
    };
    let effective_key_path = if use_keychain {
        None
    } else if let Some(explicit) = explicit_key_path.clone() {
        Some(explicit)
    } else {
        Some(default_profile_key_path(&state_dir, &profile_id))
    };

    let transport = BlindSyncPool::new(canonical_data_dir.clone())?;
    let capsule = transport.read_capsule_for_bytes(&sync_root_key, object_bytes)?;
    let params = coyote_vault_core::crypto::KdfParams::new_default()?;
    let generated = generate_keyfile_bytes()?;
    let factor = derive_keyfile_slices_factor(&[generated.as_bytes()])?;

    create_private_directory(&vaults_directory(&state_dir))?;
    if !use_keychain && explicit_key_path.is_none() {
        create_private_directory(&keys_directory(&state_dir))?;
    }
    let mut vault = Vault::create_from_bootstrap_capsule_with_profile(
        &target_cache_path,
        password.expose_secret().as_bytes(),
        &recovery_seed,
        &capsule,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: params,
            keyfile_factor: &factor,
            profile: coyote_vault_core::sync::BootstrapKdfProfile::Production,
        },
    )?;

    let ingest_result = (|| -> anyhow::Result<(usize, usize)> {
        let state = vault.sync_state()?;
        let (frames, newly_ignored) = transport.personal_frames(
            &state.channel,
            &state.applied_op_ids,
            &state.ignored_object_ids,
        )?;
        vault.record_sync_ignored_object_ids(&newly_ignored)?;
        let empty = BTreeMap::new();
        match vault.merge_sync_frames_isolated(&frames, &empty) {
            Ok(isolated) => {
                if !isolated.rejected_object_ids.is_empty() {
                    vault.record_sync_ignored_object_ids(&isolated.rejected_object_ids)?;
                }
            }
            Err(VaultError::UpdateRequired { .. }) => {}
            Err(error) => return Err(error.into()),
        }
        let pending = vault.sync_pending_blob_ids()?;
        if !pending.is_empty() {
            let blobs = transport.read_blobs(&channel_hex, &pending)?;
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
                    let _ = vault.merge_shared_folder_bundle(&object.bundle);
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
        Ok((vault.item_count()?, vault.file_count()?))
    })();

    let (items, files) = match ingest_result {
        Ok(counts) => counts,
        Err(error) => {
            drop(vault);
            cleanup_cache_and_sidecars(&target_cache_path);
            return Err(error);
        }
    };

    let new_slot_id = vault.unlocked_via_slot_id();
    let mut vault_opt = Some(vault);
    let mut enrolled_in_keychain = false;
    let mut wrote_explicit_key = false;
    let mut wrote_default_key = false;
    let mut previous_default_key_backup: Option<Zeroizing<Vec<u8>>> = None;
    let commit_result = (|| -> anyhow::Result<Option<VaultProfileEntry>> {
        if use_keychain {
            keychain_provider.store_slot_key(&new_slot_id, generated.as_str())?;
            enrolled_in_keychain = true;
        } else if let Some(explicit) = &explicit_key_path {
            write_bytes_new(explicit, generated.as_bytes())?;
            wrote_explicit_key = true;
        } else if let Some(default_key) = &effective_key_path {
            if let Ok(meta) = std::fs::symlink_metadata(default_key)
                && meta.is_file()
                && meta.len() <= MAX_KEYFILE_BYTES
            {
                previous_default_key_backup = Some(Zeroizing::new(std::fs::read(default_key)?));
            }
            overwrite_cli_private_key(default_key, generated.as_bytes())?;
            wrote_default_key = true;
        }
        let now_unix = current_unix_seconds()?;
        let due_at = vault_opt
            .as_mut()
            .ok_or_else(|| anyhow!("bootstrap vault handle missing"))?
            .record_master_password_verified(now_unix)?;
        drop(vault_opt.take());
        let entry = VaultProfileEntry {
            profile_id,
            display_name: display_name.clone(),
            data_dir: canonical_data_dir.clone(),
            blind_channel_id: channel_hex,
            cache_vault_path: target_cache_path.clone(),
            last_opened_unix: now_unix,
            master_password_due_at_unix: Some(due_at),
            force_master_password_unlock: false,
        };
        let mut latest_registry = VaultProfileRegistry::load(&state_dir)?;
        let superseded_prev = latest_registry
            .get(&profile_id)
            .cloned()
            .or_else(|| {
                latest_registry
                    .find_by_data_dir_and_channel(&entry.data_dir, &entry.blind_channel_id)
                    .cloned()
            })
            .or_else(|| existing.clone());
        if let Some(ref prev) = superseded_prev
            && let Ok((client, status)) =
                DaemonClient::probe_status(&runtime_dir, Duration::from_secs(2))
            && (status.active_profile_id == Some(prev.profile_id)
                || (status.active_profile_id.is_none()
                    && status.state == coyote_vault_daemon::protocol::SessionState::SoftLocked))
        {
            if status.state == coyote_vault_daemon::protocol::SessionState::Unlocked {
                bail!(
                    "coyoted currently has profile '{}' unlocked; lock coyoted first ('coyote daemon lock') or use 'coyote daemon connect'",
                    sanitize_terminal_line(&prev.display_name)
                );
            }
            if status.state == coyote_vault_daemon::protocol::SessionState::SoftLocked {
                let _ = client.request_detailed(&DaemonRequest::Lock { hard: true })?;
            }
        }
        latest_registry.upsert(entry);
        latest_registry.save(&state_dir)?;
        Ok(superseded_prev)
    })();
    let superseded_prev = match commit_result {
        Ok(prev) => prev,
        Err(error) => {
            if enrolled_in_keychain {
                let _ = keychain_provider.delete_slot_key(&new_slot_id);
            }
            if wrote_explicit_key && let Some(explicit) = &explicit_key_path {
                zero_wipe_and_remove(explicit);
            } else if wrote_default_key && let Some(default_key) = &effective_key_path {
                if let Some(prev_bytes) = &previous_default_key_backup {
                    let _ = overwrite_cli_private_key(default_key, prev_bytes.as_slice());
                } else {
                    zero_wipe_and_remove(default_key);
                }
            }
            drop(vault_opt.take());
            cleanup_cache_and_sidecars(&target_cache_path);
            return Err(error);
        }
    };
    if let Some(prev) = superseded_prev {
        if !paths_equal(&prev.cache_vault_path, &target_cache_path) {
            let biometric_provider = SystemBiometricProvider::new(state_dir.clone());
            coyote_vault_daemon::distress::cleanup_superseded_cache_artifacts(
                &state_dir,
                &keychain_provider,
                &biometric_provider,
                &prev.cache_vault_path,
                Some(new_slot_id),
            );
            cleanup_cache_and_sidecars(&prev.cache_vault_path);
        }
        let old_default_key = default_profile_key_path(&state_dir, &prev.profile_id);
        let keep_old_default = effective_key_path
            .as_deref()
            .is_some_and(|active_key| paths_equal(active_key, &old_default_key));
        if !keep_old_default && old_default_key.symlink_metadata().is_ok() {
            zero_wipe_and_remove(&old_default_key);
        }
    }

    println!(
        "Connected profile '{}' ({}) — {} item(s), {} file(s)",
        sanitize_terminal_line(&display_name),
        canonical_data_dir.display(),
        items,
        files
    );
    if let Some(path) = effective_key_path {
        println!("Device keyfile: {}", path.display());
    } else {
        println!("Device key: {}", keychain_provider.backend_name());
    }
    Ok(())
}

/// Synchronizes and compacts the active profile's Vault Data Folder blind pool and rotates its
/// Setup Capsule, delegating to `coyoted` over IPC when the profile is currently unlocked there.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
///
/// # Returns
/// `Ok(())` after pool sync and capsule compaction complete, or an `anyhow::Error` on unlock,
/// path-isolation, IPC, or compaction failure.
pub(crate) fn sync_compact_cli(cli: &Cli) -> anyhow::Result<()> {
    if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
        client.request_detailed(&DaemonRequest::CompactDataDirectory)?;
        println!("Compacted the Vault Data Folder pool and rotated its Setup Capsule");
        return Ok(());
    }
    let mut session = unlock_session(cli)?;
    let root = validate_sync_root_cli(cli, &session.profile.data_dir)?;
    sync_pool_cli(&mut session, &root)?;
    let transport = BlindSyncPool::new(root)?;
    let capsule = session.vault.prepare_sync_capsule_compaction()?;
    compact_cli_pool(&mut session.vault, &transport, Some(capsule))?;
    println!("Compacted the Vault Data Folder pool and rotated its Setup Capsule");
    Ok(())
}

/// Rotates the vault's `CYQ1` Recovery Kit seed and blind sync channel, delegating two-phase
/// rotation and `FinalizeRecoveryKitRotation` cleanup to an unlocked `coyoted` session or running
/// standalone after prompting for the Master Password.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
///
/// # Returns
/// `Ok(())` after displaying the newly minted `CYQ1` Recovery Kit and committing the new blind
/// sync channel, or an `anyhow::Error` if human step-up verification or channel migration fails.
pub(crate) fn rotate_recovery_cli(cli: &Cli) -> anyhow::Result<()> {
    if let Some((client, profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
        let credentials = collect_daemon_human_credentials(cli, &client)?;
        let response = client.request_detailed(&DaemonRequest::RotateRecoveryKit {
            current: credentials,
        })?;
        if let DaemonResponse::RecoveryKitRotated {
            ref profile,
            ref qr,
        } = response
        {
            let modules = qr.qr_modules.clone();
            let rendered = Zeroizing::new(render_qr_unicode(&modules, qr.qr_size)?);
            println!("Recovery Kit (CYQ1): {}", qr.grouped_code.as_str());
            println!("{}", rendered.as_str());
            println!(
                "Rotated Recovery Kit and blind sync channel: {}",
                profile.blind_channel_id
            );
            let _ = std::io::stdout().flush();
            if let Err(error) = client.request_detailed(&DaemonRequest::FinalizeRecoveryKitRotation)
            {
                eprintln!(
                    "Warning: new Recovery Kit is active; superseded sync folder cleanup deferred ({error})"
                );
            }
        } else {
            let _ = profile;
            bail!("unexpected recovery kit rotation response from daemon");
        }
        return Ok(());
    }
    rotate_recovery_standalone_with_password(cli, read_password("Master Password: ")?)
}

/// Performs standalone two-phase `CYQ1` Recovery Kit and blind-channel rotation: verifies human
/// factors, cold-locks any soft-locked `coyoted` capsule, publishes the new channel's capsule,
/// checkpoint, CAS blobs, and quantized chaff before committing locally, displays the new `CYQ1`
/// kit, updates `profiles.json`, and purges the superseded blind channel.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `current_password` - Verified Master Password for the active human unlock slot.
///
/// # Returns
/// `Ok(())` once the new recovery seed and blind channel are durably committed and printed (rolling
/// back the uncommitted new channel directory on pre-commit failure), or an `anyhow::Error` otherwise.
pub(crate) fn rotate_recovery_standalone_with_password(
    cli: &Cli,
    current_password: SecretString,
) -> anyhow::Result<()> {
    let state_dir = cli_sync_state_dir(cli)?;
    let mut session = unlock_session_with_password(cli, current_password)?;
    cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;
    let root = validate_sync_root_cli(cli, &session.profile.data_dir)?;
    let prepared = session.vault.prepare_recovery_kit_rotation(
        UnlockFactors {
            master_password: &session.master_password,
            keyfile_factor: &session.keyfile_factor,
            hardware_provider: session
                .hardware_provider
                .as_ref()
                .map(|provider| provider as &dyn HardwareKeyProvider),
            target_slot_id: Some(session.vault.unlocked_via_slot_id()),
        },
        coyote_vault_core::sync::BootstrapKdfProfile::Production,
    )?;
    let object_bytes = prepared.channel_secrets.object_bytes;
    let transport = BlindSyncPool::new(root)?;
    let publish_outcome = (|| -> anyhow::Result<_> {
        transport.write_object_for_bytes(
            &prepared.new_channel_id_hex,
            &prepared.capsule,
            object_bytes,
        )?;
        for blob in &prepared.checkpoint.blobs {
            transport.write_cas_blob(
                &prepared.new_channel_id_hex,
                &blob.frame,
                &prepared.channel_secrets,
            )?;
        }
        for frame in &prepared.checkpoint.frames {
            transport.write_object_for_bytes(&prepared.new_channel_id_hex, frame, object_bytes)?;
        }
        let mut new_structured = BTreeSet::new();
        new_structured.insert(prepared.capsule.id);
        new_structured.extend(prepared.checkpoint.token.object_ids.iter().copied());
        new_structured.extend(prepared.checkpoint.blobs.iter().map(|b| b.frame.id));
        if let Some(ref emg_frame) = prepared.emergency_capsule {
            transport.write_object_for_bytes(
                &prepared.new_channel_id_hex,
                emg_frame,
                object_bytes,
            )?;
            new_structured.insert(emg_frame.id);
        }
        Ok(transport.ensure_pool_quantized(
            &prepared.new_channel_id_hex,
            &new_structured,
            &BTreeSet::new(),
            object_bytes,
        )?)
    })();
    let maintenance = match publish_outcome {
        Ok(maintenance) => maintenance,
        Err(error) => {
            if prepared.new_channel_id_hex != prepared.old_channel_id_hex {
                let _ = transport.purge_channel(&prepared.new_channel_id_hex);
            }
            return Err(error);
        }
    };
    let new_channel_id_hex = prepared.new_channel_id_hex.clone();
    let old_channel_id_hex = prepared.old_channel_id_hex.clone();
    let recovery_qr = match session
        .vault
        .commit_recovery_kit_rotation(prepared, &maintenance.created)
    {
        Ok(qr) => qr,
        Err(error) => {
            if new_channel_id_hex != old_channel_id_hex {
                let _ = transport.purge_channel(&new_channel_id_hex);
            }
            return Err(error.into());
        }
    };
    drain_cli_vault_warning(&mut session.vault);
    display_recovery_kit(cli, Some(&session.profile.data_dir), &recovery_qr, None)?;
    println!("Rotated Recovery Kit and blind sync channel: {new_channel_id_hex}");
    let _ = std::io::stdout().flush();

    match VaultProfileRegistry::load(&state_dir) {
        Ok(mut registry) => {
            registry.update_channel(&session.profile.profile_id, new_channel_id_hex.clone());
            if let Err(error) = registry.save(&state_dir) {
                eprintln!(
                    "Warning: new Recovery Kit is active; profile registry metadata will self-heal automatically ({error})"
                );
            }
        }
        Err(error) => {
            eprintln!(
                "Warning: new Recovery Kit is active; profile registry metadata will self-heal automatically ({error})"
            );
        }
    }
    let _ = session.vault.acknowledge_pending_recovery_rotation();
    if old_channel_id_hex != new_channel_id_hex {
        match transport.purge_channel(&old_channel_id_hex) {
            Ok(()) => {
                let _ = session
                    .vault
                    .clear_pending_recovery_rotation(Some(&old_channel_id_hex));
                drain_cli_vault_warning(&mut session.vault);
            }
            Err(error) => {
                eprintln!(
                    "Warning: new Recovery Kit is active; superseded sync folder cleanup deferred ({error})"
                );
            }
        }
    } else {
        let _ = session.vault.clear_pending_recovery_rotation(None);
        drain_cli_vault_warning(&mut session.vault);
    }
    Ok(())
}

/// Dispatches `coyote sync` subcommands, defaulting to `SyncCommand::Now` when invoked without a
/// nested subcommand.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `command` - Optional nested `SyncCommand` (`Now` or `Compact`).
///
/// # Returns
/// `Ok(())` after running sync or compaction, or an `anyhow::Error` on failure.
pub(crate) fn sync_command(cli: &Cli, command: Option<&SyncCommand>) -> anyhow::Result<()> {
    match command.unwrap_or(&SyncCommand::Now) {
        SyncCommand::Now => sync_directory(cli, None, None),
        SyncCommand::Compact => sync_compact_cli(cli),
    }
}

/// Executes `coyote personal-folder` subcommands (`create`, `list`, `rename`, `delete`) via an
/// unlocked `coyoted` session over IPC or directly against a standalone `.vault` session.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `command` - Requested `PersonalFolderCommand` action.
///
/// # Returns
/// `Ok(())` after applying and syncing the personal-folder operation, or an `anyhow::Error` on
/// validation, unlock, storage, or IPC failure.
pub(crate) fn personal_folder_command(
    cli: &Cli,
    command: &PersonalFolderCommand,
) -> anyhow::Result<()> {
    if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
        match command {
            PersonalFolderCommand::Create { name } => {
                if let DaemonResponse::PersonalFolderCreated { folder_id } = client
                    .request_detailed(&DaemonRequest::CreatePersonalFolder { name: name.clone() })?
                {
                    println!("Created personal folder {folder_id}");
                }
            }
            PersonalFolderCommand::List => {
                if let DaemonResponse::PersonalFolders { ref folders } =
                    client.request_detailed(&DaemonRequest::ListPersonalFolders)?
                {
                    for folder in folders {
                        println!(
                            "{} | rev {} | {}",
                            folder.folder_id,
                            folder.revision,
                            sanitize_terminal_line(&folder.name)
                        );
                    }
                }
            }
            PersonalFolderCommand::Rename { folder_id, name } => {
                if let DaemonResponse::PersonalFolderUpdated { revision } = client
                    .request_detailed(&DaemonRequest::RenamePersonalFolder {
                        folder_id: *folder_id,
                        name: name.clone(),
                    })?
                {
                    println!("Renamed personal folder {folder_id} at revision {revision}");
                }
            }
            PersonalFolderCommand::Delete { folder_id } => {
                client.request_detailed(&DaemonRequest::DeletePersonalFolder {
                    folder_id: *folder_id,
                })?;
                println!("Deleted personal folder {folder_id}; items were unfiled safely");
            }
        }
        return Ok(());
    }
    let mut session = unlock_session(cli)?;
    match command {
        PersonalFolderCommand::Create { name } => {
            let id = session.vault.create_personal_folder(name)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("Created personal folder {id}");
        }
        PersonalFolderCommand::List => {
            for folder in session.vault.list_personal_folders()? {
                println!(
                    "{} | rev {} | {}",
                    folder.folder_id,
                    folder.revision,
                    sanitize_terminal_line(&folder.name)
                );
            }
        }
        PersonalFolderCommand::Rename { folder_id, name } => {
            let revision = session.vault.rename_personal_folder(folder_id, name)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("Renamed personal folder {folder_id} at revision {revision}");
        }
        PersonalFolderCommand::Delete { folder_id } => {
            session.vault.delete_personal_folder(folder_id)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("Deleted personal folder {folder_id}; items were unfiled safely");
        }
    }
    Ok(())
}

/// Executes `coyote folder` shared-folder subcommands (`create`, `list`, `invite`, `accept`,
/// `revoke-member`, `sync-out`, `sync-dir`, `sync-in`), enforcing human `StepUpAuth` on daemon
/// member invites and revocations and flushing standalone mutations to the blind sync pool.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `command` - Requested `FolderCommand` subcommand.
///
/// # Returns
/// `Ok(())` when the shared-folder operation succeeds, or an `anyhow::Error` on invalid labels or
/// paths, step-up failure, daemon state conflict, or cryptographic/storage errors.
pub(crate) fn folder_command(cli: &Cli, command: &FolderCommand) -> anyhow::Result<()> {
    match command {
        FolderCommand::Create { name } => {
            validate_folder_name(name)?;
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                if let DaemonResponse::FolderCreated { folder_id } = client
                    .request_detailed(&DaemonRequest::CreateSharedFolder { name: name.clone() })?
                {
                    println!("{folder_id}");
                }
                return Ok(());
            }
            let mut session = unlock_session(cli)?;
            let folder_id = session.vault.create_shared_folder(name)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("{folder_id}");
            Ok(())
        }
        FolderCommand::List => {
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                if let DaemonResponse::Folders { ref folders } =
                    client.request_detailed(&DaemonRequest::ListSharedFolders)?
                {
                    for folder in folders {
                        println!(
                            "{} | {} | epoch {} | {} member(s){}",
                            folder.folder_id,
                            sanitize_terminal_line(&folder.name),
                            folder.key_epoch,
                            folder.member_count,
                            if folder.is_owner { " | OWNER" } else { "" }
                        );
                    }
                }
                return Ok(());
            }
            let session = unlock_session(cli)?;
            for folder in session.vault.list_shared_folders()? {
                println!(
                    "{} | {} | epoch {} | {} member(s){}",
                    folder.folder_id,
                    sanitize_terminal_line(&folder.name),
                    folder.key_epoch,
                    folder.member_count,
                    if folder.is_owner { " | OWNER" } else { "" }
                );
            }
            Ok(())
        }
        FolderCommand::Members { folder_id } => {
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                match client.request_detailed(&DaemonRequest::ListFolderMembers {
                    folder_id: *folder_id,
                })? {
                    DaemonResponse::FolderMembers { ref members, .. } => {
                        for member in members {
                            let role = if member.is_owner { "OWNER" } else { "MEMBER" };
                            println!(
                                "{} | {} | {} | --fingerprint {}",
                                role,
                                sanitize_terminal_line(&member.label),
                                format_grouped_fingerprint(&member.fingerprint),
                                sanitize_terminal_line(&member.fingerprint)
                            );
                        }
                        return Ok(());
                    }
                    _ => bail!("unexpected folder members response from daemon"),
                }
            }
            let session = unlock_session(cli)?;
            let record = session.vault.shared_folder_record(folder_id)?;
            let meta = record
                .shared_folder
                .as_ref()
                .context("corrupt shared folder metadata")?;
            for member in &meta.members {
                let role = if member.fingerprint == meta.owner_fingerprint {
                    "OWNER"
                } else {
                    "MEMBER"
                };
                println!(
                    "{} | {} | {} | --fingerprint {}",
                    role,
                    sanitize_terminal_line(&member.label),
                    format_grouped_fingerprint(&member.fingerprint),
                    sanitize_terminal_line(&member.fingerprint)
                );
            }
            Ok(())
        }
        FolderCommand::UnshareItem { id } => {
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                match request_with_item_step_up_retry(cli, &client, |step_up_auth| {
                    DaemonRequest::UnshareFolderItem {
                        id: *id,
                        step_up_auth,
                    }
                })? {
                    DaemonResponse::ItemAdded { id: new_id } => {
                        println!("{new_id}");
                        return Ok(());
                    }
                    _ => bail!("unexpected unshare response from daemon"),
                }
            }
            let mut session = unlock_session(cli)?;
            let now_unix = current_unix_seconds()?;
            let new_id = session.vault.unshare_item(id, now_unix)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("{new_id}");
            Ok(())
        }
        FolderCommand::UnshareFile { file_id } => {
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                match client
                    .request_detailed(&DaemonRequest::UnshareFolderFile { file_id: *file_id })?
                {
                    DaemonResponse::FileUnshared { file_id: new_id } => {
                        println!("{new_id}");
                        return Ok(());
                    }
                    _ => bail!("unexpected unshare-file response from daemon"),
                }
            }
            let mut session = unlock_session(cli)?;
            let now_unix = current_unix_seconds()?;
            let new_id = session.vault.unshare_file(file_id, now_unix)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("{new_id}");
            Ok(())
        }
        FolderCommand::Invite {
            folder_id,
            pubkey,
            label,
            out,
        } => {
            validate_slot_label(label)?;
            let bytes = read_json_input(cli, pubkey)?;
            let recipient: RecipientKeyBundle = serde_json::from_slice(&bytes)?;
            validate_json_output(cli, out)?;
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                let step_up_auth = Some(collect_daemon_step_up_auth(cli, &client, false)?);
                client.request_detailed(&DaemonRequest::InviteFolderMemberToPath {
                    folder_id: *folder_id,
                    member_label: label.clone(),
                    recipient,
                    out_path: absolute_path(out),
                    step_up_auth,
                })?;
                println!("Wrote encrypted folder invite: {}", out.display());
                return Ok(());
            }
            let mut session = unlock_session(cli)?;
            let invite = session
                .vault
                .invite_folder_member(folder_id, label, &recipient)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            let json = Zeroizing::new(serde_json::to_string_pretty(&invite)?);
            write_json_output(out, &json)?;
            println!("Wrote encrypted folder invite: {}", out.display());
            Ok(())
        }
        FolderCommand::Accept { path } => {
            let bytes = read_json_input(cli, path)?;
            let invite: FolderInviteEnvelope = serde_json::from_slice(&bytes)?;
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                if let DaemonResponse::FolderAccepted { folder_id } =
                    client.request_detailed(&DaemonRequest::AcceptFolderInviteFromPath {
                        input_path: absolute_path(path),
                    })?
                {
                    println!("Accepted folder invite: {folder_id}");
                }
                return Ok(());
            }
            let mut session = unlock_session(cli)?;
            let folder_id = session.vault.accept_folder_invite(&invite)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("Accepted folder invite: {folder_id}");
            Ok(())
        }
        FolderCommand::RevokeMember {
            folder_id,
            fingerprint,
            out,
        } => {
            validate_json_output(cli, out)?;
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                let step_up_auth = Some(collect_daemon_step_up_auth(cli, &client, false)?);
                client.request_detailed(&DaemonRequest::RevokeFolderMemberToPath {
                    folder_id: *folder_id,
                    member_fingerprint: fingerprint.clone(),
                    out_path: absolute_path(out),
                    step_up_auth,
                })?;
                println!(
                    "Rotated folder key and wrote sync bundle: {}",
                    out.display()
                );
                return Ok(());
            }
            let mut session = unlock_session(cli)?;
            let bundle = session.vault.revoke_folder_member(folder_id, fingerprint)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            let json = Zeroizing::new(serde_json::to_string_pretty(&bundle)?);
            write_json_output(out, &json)?;
            println!(
                "Rotated folder key and wrote sync bundle: {}",
                out.display()
            );
            Ok(())
        }
        FolderCommand::SyncOut { folder_id, out } => {
            validate_json_output(cli, out)?;
            let session = unlock_session(cli)?;
            let bundle = session.vault.export_shared_folder_bundle(folder_id)?;
            let json = Zeroizing::new(serde_json::to_string_pretty(&bundle)?);
            write_json_output(out, &json)?;
            println!("Exported shared folder bundle: {}", out.display());
            Ok(())
        }
        FolderCommand::SyncDir { folder_id, dir } => {
            sync_directory(cli, dir.as_deref(), Some(*folder_id))
        }
        FolderCommand::SyncIn { path } => {
            let bytes = read_json_input(cli, path)?;
            let bundle: SharedFolderSyncBundle = serde_json::from_slice(&bytes)?;
            if probe_unlocked_daemon_for_cli_profile(cli)?.is_some() {
                bail!(
                    "coyoted currently has this vault profile unlocked; use 'coyote folder sync-dir' or lock coyoted before importing a standalone shared bundle"
                );
            }
            let mut session = unlock_session(cli)?;
            if probe_unlocked_daemon_for_cli_profile(cli)?.is_some() {
                bail!(
                    "coyoted currently has this vault profile unlocked; use 'coyote folder sync-dir' or lock coyoted before importing a standalone shared bundle"
                );
            }
            cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;
            let initial_rev = session
                .vault
                .shared_folder_record(&bundle.folder_id)
                .ok()
                .map(|record| record.revision);
            let report = session.vault.merge_shared_folder_bundle(&bundle)?;
            let post_rev = session
                .vault
                .shared_folder_record(&bundle.folder_id)
                .ok()
                .map(|record| record.revision);
            if report.inserted > 0 || report.merged > 0 || post_rev != initial_rev {
                session
                    .vault
                    .mark_shared_folder_full_checkpoint_needed(&bundle.folder_id)?;
                flush_cli_mutation_to_data_dir(&mut session)?;
            }
            println!(
                "Merged shared folder: {} inserted, {} updated, {} unchanged",
                report.inserted, report.merged, report.unchanged
            );
            Ok(())
        }
    }
}

/// Validates a human unlock slot label against core length/character rules and forbids the
/// reserved case-insensitive `"biometric:"` prefix.
///
/// # Arguments
/// * `label` - Candidate human slot label supplied on the CLI.
///
/// # Returns
/// `Ok(())` if `label` is valid for a non-biometric slot, or an `anyhow::Error` otherwise.
pub(crate) fn validate_human_slot_label(label: &str) -> anyhow::Result<()> {
    validate_slot_label(label)?;
    if label
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("biometric:"))
    {
        bail!("human unlock slot labels cannot start with 'biometric:'");
    }
    Ok(())
}

/// Initializes a brand-new Coyote vault profile: validates Vault Data Folder isolation, generates
/// or loads the mandatory 512-bit Device Key (in OS keychain or `.key` file outside `data_dir`),
/// confirms the Master Password on TTY, optionally binds a YubiKey factor, initializes the `.vault`
/// cache, publishes the quantized initial Setup Capsule to `BlindSyncPool`, registers the profile,
/// and displays or saves the immutable `CYQ1` Recovery Kit.
///
/// # Arguments
/// * `cli` - Parsed global CLI flags.
/// * `options` - `InitCliOptions` controlling `data_dir`, profile name, slot label, Device Key storage, YubiKey mode, and kit output.
///
/// # Returns
/// `Ok(())` when vault initialization, blind-pool bootstrap, profile registration, and `CYQ1`
/// output succeed (cleaning up any partial files/keychain entries/channel on failure), or an
/// `anyhow::Error` otherwise.
pub(crate) fn init(cli: &Cli, options: InitCliOptions<'_>) -> anyhow::Result<()> {
    validate_human_slot_label(options.label)?;
    let state_dir = cli_sync_state_dir(cli)?;
    let runtime_dir = cli
        .runtime_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)?;
    let canonical_data_dir =
        validate_data_dir_isolation(options.data_dir, &state_dir, &runtime_dir, true)?;
    let display_name = match options.name.map(str::trim).filter(|name| !name.is_empty()) {
        Some(explicit) => validate_profile_display_name(explicit)?,
        None => derive_default_display_name(&canonical_data_dir),
    };
    let registry = VaultProfileRegistry::load(&state_dir)?;
    if let Some(save_path) = options.save_kit {
        reject_key_path_inside_data_dirs(save_path, Some(&canonical_data_dir), &registry)?;
        validate_json_output(cli, save_path)?;
    }

    let profile_id = Uuid::new_v4();
    let vault_path = if let Some(override_cache) = cli.cache_path.as_ref() {
        validate_cli_override_cache_output(
            cli,
            override_cache,
            Some(&canonical_data_dir),
            &registry,
        )?
    } else {
        default_profile_cache_path(&state_dir, &profile_id)
    };

    let keychain_provider = system_keychain(cli)?;
    let use_keychain = if options.explicit_keychain {
        if !keychain_provider.is_available() {
            bail!("system keychain is unavailable; pass --no-keychain to use a disk keyfile");
        }
        true
    } else if options.no_keychain || !cli.key_file.is_empty() || options.generate_key_file {
        false
    } else {
        keychain_provider.is_available()
    };

    for path in &cli.key_file {
        reject_key_path_inside_data_dirs(path, Some(&canonical_data_dir), &registry)?;
        let resolved = resolve_with_existing_ancestor(path)?;
        reject_key_path_inside_data_dirs(&resolved, Some(&canonical_data_dir), &registry)?;
        if paths_equal(&resolved, &vault_path) {
            bail!("vault cache and keyfile paths must be different");
        }
        if path.symlink_metadata().is_err() {
            let _ = validate_generated_cli_keyfile_output(
                cli,
                path,
                Some(&canonical_data_dir),
                &registry,
            )?;
        } else if options.generate_key_file {
            bail!("--generate-key-file requires all explicit keyfile paths to be new");
        } else {
            validate_existing_keyfile(path)?;
        }
    }
    let mut unique_paths: Vec<PathBuf> = Vec::with_capacity(cli.key_file.len());
    for path in &cli.key_file {
        let resolved = resolve_with_existing_ancestor(path)?;
        if unique_paths
            .iter()
            .any(|existing| paths_equal(existing, &resolved))
        {
            bail!("duplicate keyfile paths supplied");
        }
        unique_paths.push(resolved);
    }

    let default_keyfile = default_profile_key_path(&state_dir, &profile_id);

    let master_password =
        confirm_master_password("Master Password: ", "Confirm Master Password: ")?;
    let provider = SystemHardwareProvider::new(cli.yubikey_serial);
    let mut generated_paths = Vec::new();
    let mut created_channel: Option<(BlindSyncPool, String)> = None;
    let mut enrolled_keychain_slot: Option<Uuid> = None;
    let mut vault_opt: Option<Vault> = None;

    let outcome = (|| -> anyhow::Result<(
        Vec<PathBuf>,
        String,
        Uuid,
        coyote_vault_core::recovery_qr::RecoveryQrBundle,
    )> {
        create_private_directory(&vaults_directory(&state_dir))?;
        if !use_keychain && cli.key_file.is_empty() {
            create_private_directory(&keys_directory(&state_dir))?;
        }
        let keychain_material = if use_keychain {
            Some(generate_keyfile_bytes()?)
        } else {
            None
        };
        let keyfile_paths = if use_keychain {
            Vec::new()
        } else if cli.key_file.is_empty() {
            generate_private_state_keyfile(&default_keyfile)?;
            generated_paths.push(default_keyfile.clone());
            vec![default_keyfile.clone()]
        } else {
            let mut paths = Vec::new();
            for path in &cli.key_file {
                if path.symlink_metadata().is_err() {
                    generate_keyfile(path)?;
                    generated_paths.push(path.clone());
                }
                warn_if_insecure(path)?;
                paths.push(path.clone());
            }
            paths
        };
        let path_refs: Vec<&Path> = keyfile_paths.iter().map(PathBuf::as_path).collect();
        let keyfile_factor = if let Some(material) = &keychain_material {
            derive_keyfile_slices_factor(&[material.as_bytes()])?
        } else {
            derive_keyfiles_factor(&path_refs)?
        };
        let kdf_params = coyote_vault_core::crypto::KdfParams::new_default()?;
        let yubikey_config =
            hardware_config(&provider, options.yubikey_slot, options.yubikey_fido2)?;
        let enrollment = NewSlotEnrollment {
            label: options.label.to_owned(),
            master_password: &master_password,
            keyfile_factor: &keyfile_factor,
            yubikey: yubikey_config
                .as_ref()
                .map(|config| (config, &provider as &dyn HardwareKeyProvider)),
            kdf_params,
        };
        vault_opt = Some(Vault::init_with_enrollment(&vault_path, enrollment)?);
        let vault = vault_opt
            .as_mut()
            .ok_or_else(|| anyhow!("initialized vault handle missing"))?;
        let pending_capsule = vault
            .pending_sync_capsule()?
            .ok_or(VaultError::AuthenticationFailed)?;
        let channel_hex = vault.sync_channel_id_hex()?;
        let object_bytes = vault.sync_state()?.channel.object_bytes;
        let transport = BlindSyncPool::new(canonical_data_dir.clone())?;
        created_channel = Some((transport.clone(), channel_hex.clone()));
        let capsule_frame = CloudSyncFrame {
            id: pending_capsule.object_id,
            bytes: pending_capsule.bytes.clone(),
        };
        transport.write_object_for_bytes(&channel_hex, &capsule_frame, object_bytes)?;
        vault.commit_pending_sync_capsule(&pending_capsule)?;
        let mut structured = BTreeSet::new();
        structured.insert(pending_capsule.object_id);
        transport.quantize_pool_for_vault(vault, &channel_hex, &structured, object_bytes)?;

        let slot_id = vault.unlocked_via_slot_id();
        if let Some(material) = &keychain_material {
            keychain_provider.store_slot_key(&slot_id, material.as_str())?;
            enrolled_keychain_slot = Some(slot_id);
        }

        let recovery_qr = seal_recovery_seed(&vault.recovery_seed()?)?;
        let short_fingerprint = vault.public_key().short_fingerprint();
        let now_unix = current_unix_seconds()?;
        let due_at = vault.record_master_password_verified(now_unix)?;
        drop(vault_opt.take());

        let mut latest_registry = VaultProfileRegistry::load(&state_dir)?;
        if let Some(save_path) = options.save_kit {
            reject_key_path_inside_data_dirs(
                save_path,
                Some(&canonical_data_dir),
                &latest_registry,
            )?;
            validate_json_output(cli, save_path)?;
            let qr = Zeroizing::new(render_qr_unicode(
                &recovery_qr.qr_modules,
                coyote_vault_core::recovery_qr::QR_V6_MODULES,
            )?);
            let kit = Zeroizing::new(format!(
                "Coyote Immutable Recovery Kit (CYQ1)\n\n{}\n\n{}\nKeep this sheet separate from your device and Vault Data Folder.\n",
                recovery_qr.grouped_code.as_str(),
                qr.as_str()
            ));
            write_bytes_new(save_path, kit.as_bytes())?;
            generated_paths.push(save_path.to_path_buf());
        }

        let entry = VaultProfileEntry {
            profile_id,
            display_name: display_name.clone(),
            data_dir: canonical_data_dir.clone(),
            blind_channel_id: channel_hex,
            cache_vault_path: vault_path.clone(),
            last_opened_unix: now_unix,
            master_password_due_at_unix: Some(due_at),
            force_master_password_unlock: false,
        };
        latest_registry.upsert(entry);
        latest_registry.save(&state_dir)?;
        Ok((keyfile_paths, short_fingerprint, slot_id, recovery_qr))
    })();

    let (keyfile_paths, short_fingerprint, slot_id, recovery_qr) = match outcome {
        Ok(initialized) => initialized,
        Err(error) => {
            drop(vault_opt.take());
            if let Some(slot_id) = enrolled_keychain_slot {
                let _ = keychain_provider.delete_slot_key(&slot_id);
            }
            cleanup_files(&generated_paths);
            cleanup_cache_and_sidecars(&vault_path);
            if let Some((transport, channel_hex)) = created_channel {
                let _ = transport.purge_channel(&channel_hex);
            }
            return Err(error);
        }
    };

    println!(
        "Profile: {} ({})",
        sanitize_terminal_line(&display_name),
        profile_id
    );
    println!("Vault Data Folder: {}", canonical_data_dir.display());
    if use_keychain {
        println!("Device key: {}", keychain_provider.backend_name());
    }
    for path in &keyfile_paths {
        println!("Key file: {}", path.display());
    }
    println!("Public key fingerprint: {short_fingerprint}");
    println!("Unlock slot: {slot_id}");
    if let Some(save_path) = options.save_kit {
        println!("Saved Recovery Kit: {}", save_path.display());
    } else {
        display_recovery_kit(cli, Some(&canonical_data_dir), &recovery_qr, None)?;
    }
    Ok(())
}

/// Unlocks the selected vault profile and writes a verified `0600` `.key` backup copy of the
/// active 512-bit Device Key to a new path outside all Vault Data Folders and protected directories.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `out` - Destination path ending in `.key` for the exported Device Key backup.
///
/// # Returns
/// `Ok(())` after verifying the backup bytes match the unlocked session's `keyfile_factor` and
/// persisting them to `out`, or an `anyhow::Error` on path overlap, extension mismatch, or auth failure.
pub(crate) fn export_keyfile_backup_cli(cli: &Cli, out: &Path) -> anyhow::Result<()> {
    if out
        .extension()
        .and_then(|ext| ext.to_str())
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("key"))
    {
        bail!("backup destination must end in .key");
    }
    let resolved = validate_new_cli_output(out)?;
    let state_dir = cli_sync_state_dir(cli)?;
    let registry = VaultProfileRegistry::load(&state_dir)?;
    reject_protected_cli_path(cli, out, &registry, true)?;
    reject_protected_cli_path(cli, &resolved, &registry, true)?;
    reject_key_path_inside_data_dirs(out, None, &registry)?;
    reject_key_path_inside_data_dirs(&resolved, None, &registry)?;

    let session = unlock_session(cli)?;
    reject_key_path_inside_data_dirs(out, Some(&session.profile.data_dir), &registry)?;
    reject_key_path_inside_data_dirs(&resolved, Some(&session.profile.data_dir), &registry)?;
    for cache_path in sqlite_path_family(&session.profile.cache_vault_path) {
        if paths_equal(&resolved, &cache_path) {
            bail!("backup destination overlaps the active vault cache");
        }
    }
    let bytes = cli_backup_keyfile_bytes(cli, &session)?;
    write_bytes_new(&resolved, &bytes)?;
    println!("Exported 512-bit Device Key backup: {}", resolved.display());
    Ok(())
}

/// Enrolls an additional human or YubiKey-bound unlock slot on the selected vault profile after
/// validating keyfile isolation, refusing unlocked `coyoted` conflicts, cold-locking any
/// soft-locked daemon capsule, rejecting Distress PIN collisions, and registering new slot/key
/// paths with Distress tracking.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `options` - `NewSlotOptions` specifying label, Device Key reuse/generation/paths, and YubiKey configuration.
///
/// # Returns
/// `Ok(())` after committing the new slot (zero-wiping any newly generated `.key` file on rollback),
/// or an `anyhow::Error` on factor validation, active daemon conflict, or enrollment failure.
pub(crate) fn slot_add(cli: &Cli, options: NewSlotOptions<'_>) -> anyhow::Result<()> {
    validate_human_slot_label(options.label)?;
    let has_explicit_factor = !options.new_key_files.is_empty()
        || options.generate_key_file.is_some()
        || options.reuse_current_keyfiles
        || options.yubikey_slot.is_some()
        || options.yubikey_fido2;
    if !has_explicit_factor {
        bail!("slot add requires an explicit new-slot possession factor");
    }
    let state_dir = cli_sync_state_dir(cli)?;
    let registry = VaultProfileRegistry::load(&state_dir)?;
    let profile = resolve_cli_profile(cli)?;
    for path in options.new_key_files {
        reject_key_path_inside_data_dirs(path, Some(&profile.data_dir), &registry)?;
        let resolved = resolve_with_existing_ancestor(path)?;
        reject_key_path_inside_data_dirs(&resolved, Some(&profile.data_dir), &registry)?;
        reject_protected_cli_path(cli, path, &registry, true)?;
        reject_protected_cli_path(cli, &resolved, &registry, true)?;
    }
    if let Some(path) = options.generate_key_file {
        if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_none_or(|ext| !ext.eq_ignore_ascii_case("key"))
        {
            bail!("keyfile destination must end in .key");
        }
        reject_key_path_inside_data_dirs(path, Some(&profile.data_dir), &registry)?;
        let resolved = resolve_with_existing_ancestor(path)?;
        reject_key_path_inside_data_dirs(&resolved, Some(&profile.data_dir), &registry)?;
        reject_protected_cli_path(cli, path, &registry, true)?;
        reject_protected_cli_path(cli, &resolved, &registry, true)?;
        validate_parent_dir(path)?;
        if path.symlink_metadata().is_ok()
            || resolved.symlink_metadata().is_ok()
            || paths_equal(&resolved, &profile.cache_vault_path)
            || options
                .new_key_files
                .iter()
                .any(|existing| paths_equal(path, existing))
        {
            bail!("generated keyfile path exists or overlaps another protected path");
        }
    }
    let pre_derived_keyfile = if options.generate_key_file.is_none()
        && !options.new_key_files.is_empty()
    {
        let path_refs: Vec<&Path> = options.new_key_files.iter().map(PathBuf::as_path).collect();
        Some(derive_keyfiles_factor(&path_refs)?)
    } else {
        for path in options.new_key_files {
            validate_existing_keyfile(path)?;
        }
        None
    };

    if probe_unlocked_daemon_for_cli_profile(cli)?.is_some() {
        bail!(
            "coyoted currently has this vault profile unlocked; lock coyoted first ('coyote daemon lock') before adding unlock slots from the standalone CLI"
        );
    }
    let mut session = unlock_session(cli)?;
    cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;
    coyote_vault_daemon::distress::reject_distress_password(
        &state_dir,
        &SystemKeychainProvider::new(state_dir.clone()),
        &session.profile.cache_vault_path,
        session.master_password.expose_secret(),
    )?;
    let new_password = SecretString::from(session.master_password.expose_secret().to_owned());
    let backup_bytes = options
        .generate_key_file
        .map(|_| cli_backup_keyfile_bytes(cli, &session))
        .transpose()?;
    let new_provider = SystemHardwareProvider::new(options.new_yubikey_serial);
    let active = session.vault.unlocked_via_slot_id();
    let current_factors = UnlockFactors {
        master_password: &session.master_password,
        keyfile_factor: &session.keyfile_factor,
        hardware_provider: session
            .hardware_provider
            .as_ref()
            .map(|provider| provider as &dyn HardwareKeyProvider),
        target_slot_id: Some(active),
    };
    let mut created_generated_keyfile = false;
    let result = session
        .vault
        .add_slot_with::<anyhow::Error, _>(current_factors, || {
            if (options.yubikey_slot.is_some() || options.yubikey_fido2)
                && session.hardware_provider.is_some()
            {
                let _ = read_tty_line_hidden(&format!(
                    "Current key verified. Insert YubiKey for new slot '{}' and press Enter: ",
                    sanitize_terminal_line(options.label)
                ))
                .map_err(|error| {
                    anyhow!("failed to read hardware swap confirmation from TTY: {error}")
                })?;
            }
            if let Some(path) = options.generate_key_file {
                let bytes = backup_bytes
                    .as_deref()
                    .ok_or_else(|| anyhow!("verified backup key material is unavailable"))?;
                write_bytes_new(path, bytes)?;
                created_generated_keyfile = true;
            }
            let keyfile_factor = if options.reuse_current_keyfiles
                || (options.new_key_files.is_empty() && options.generate_key_file.is_none())
            {
                let current = &session.keyfile_factor;
                let mut copied = zeroize::Zeroizing::new(*current.expose());
                LockedKey::from_mut_array(&mut copied)?
            } else if let Some(factor) = pre_derived_keyfile {
                factor
            } else {
                let mut paths = options.new_key_files.to_vec();
                if let Some(path) = options.generate_key_file {
                    paths.push(path.to_path_buf());
                }
                let path_refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
                if path_refs.is_empty() {
                    return Err(anyhow!(
                        "a 64-byte device key is required for every unlock slot"
                    ));
                }
                derive_keyfiles_factor(&path_refs)?
            };
            let kdf_params = coyote_vault_core::crypto::KdfParams::new_default()?;
            let yubikey_config =
                hardware_config(&new_provider, options.yubikey_slot, options.yubikey_fido2)?;
            Ok(OwnedSlotEnrollment {
                label: options.label.to_owned(),
                master_password: new_password,
                keyfile_factor,
                yubikey: yubikey_config
                    .map(|config| (config, &new_provider as &dyn HardwareKeyProvider)),
                kdf_params,
            })
        });
    if result.is_err()
        && created_generated_keyfile
        && let Some(path) = options.generate_key_file
    {
        zero_wipe_and_remove(path);
    }
    let slot_id = result?;
    if options.generate_key_file.is_none()
        && options.new_key_files.is_empty()
        && let Some(material) = &session.raw_keyfile_material
    {
        system_keychain(cli)?.store_slot_key(&slot_id, material.as_str())?;
    }
    let mut added_key_paths: Vec<PathBuf> = options
        .new_key_files
        .iter()
        .map(|path| absolute_path(path))
        .collect();
    if let Some(generated) = options.generate_key_file {
        added_key_paths.push(absolute_path(generated));
    }
    if let Ok(keychain) = system_keychain(cli) {
        coyote_vault_daemon::distress::register_enrolled_slot_and_paths(
            &state_dir,
            &keychain,
            &session.profile.cache_vault_path,
            Some(slot_id),
            &added_key_paths,
        );
    }
    println!("Added unlock slot {slot_id}");
    Ok(())
}

/// Rotates the Master Password on the active human unlock slot while preserving the vault's
/// hybrid post-quantum public key and printed `CYQ1` Recovery Kit, delegating to `coyoted` over
/// IPC when unlocked or running standalone.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
///
/// # Returns
/// `Ok(())` after re-wrapping the slot DEK, queuing the re-encrypted Setup Capsule, and flushing
/// to the Vault Data Folder, or an `anyhow::Error` if confirmation or authentication fails.
pub(crate) fn rotate_password(cli: &Cli) -> anyhow::Result<()> {
    if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
        let credentials = collect_daemon_human_credentials(cli, &client)?;
        let new_password =
            confirm_master_password("New Master Password: ", "Confirm New Master Password: ")?;
        client.request_detailed(&DaemonRequest::RotateMasterPassword {
            current: credentials,
            new_password: coyote_vault_daemon::protocol::SensitiveString::new(
                new_password.expose_secret(),
            ),
        })?;
        println!("Master password rotated; printed CYQ1 Recovery Kit remains valid");
        return Ok(());
    }
    rotate_password_standalone_with_inputs(cli, read_password("Master Password: ")?, || {
        confirm_master_password("New Master Password: ", "Confirm New Master Password: ")
    })
}

/// Rotates the active human unlock slot's Master Password in standalone mode using caller-supplied
/// current-password and new-password closures, cold-locking any soft-locked `coyoted` capsule,
/// rejecting Distress PIN collisions, flushing the rekeyed Setup Capsule, and verifying hybrid
/// public-key continuity.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `current_password` - Current Master Password used to unlock and re-verify the active slot.
/// * `read_new_password` - Closure returning the confirmed replacement `SecretString`.
///
/// # Returns
/// `Ok(())` once the rotated slot credentials and blind-pool Setup Capsule are committed, or an
/// `anyhow::Error` if authentication, Distress collision checks, or key-fingerprint checks fail.
pub(crate) fn rotate_password_standalone_with_inputs<F>(
    cli: &Cli,
    current_password: SecretString,
    read_new_password: F,
) -> anyhow::Result<()>
where
    F: FnOnce() -> anyhow::Result<SecretString>,
{
    let state_dir = cli_sync_state_dir(cli)?;
    let mut session = unlock_session_with_password(cli, current_password)?;
    let active = session.vault.unlocked_via_slot_id();
    let slots = session.vault.list_slots()?;
    let current = slots
        .iter()
        .find(|slot| slot.slot_id == active)
        .ok_or(VaultError::AuthenticationFailed)?;
    let fingerprint_before = session.vault.public_key().short_fingerprint();
    let new_password = read_new_password()?;
    let provider = session.hardware_provider.as_ref();
    let hardware_provider = if current.yubikey_config.is_some() {
        Some(
            provider
                .map(|provider| provider as &dyn HardwareKeyProvider)
                .ok_or_else(|| anyhow!("rotation requires the current YubiKey provider"))?,
        )
    } else {
        None
    };
    coyote_vault_daemon::distress::reject_distress_password(
        &state_dir,
        &SystemKeychainProvider::new(state_dir.clone()),
        &session.profile.cache_vault_path,
        new_password.expose_secret(),
    )?;
    cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;
    let updated = NewSlotEnrollment {
        label: current.label.clone(),
        master_password: &new_password,
        keyfile_factor: &session.keyfile_factor,
        yubikey: current.yubikey_config.as_ref().zip(hardware_provider),
        kdf_params: coyote_vault_core::crypto::KdfParams::new_default()?,
    };
    session.vault.rotate_slot_credentials(
        UnlockFactors {
            master_password: &session.master_password,
            keyfile_factor: &session.keyfile_factor,
            hardware_provider: provider.map(|provider| provider as &dyn HardwareKeyProvider),
            target_slot_id: Some(active),
        },
        updated,
    )?;
    if let Ok(state) = session.vault.security_state()
        && let Ok(mut reg) = VaultProfileRegistry::load(&state_dir)
    {
        reg.set_master_password_schedule(
            &session.profile.profile_id,
            Some(state.master_password_due_at_unix()),
            false,
        );
        let _ = reg.save(&state_dir);
    }
    flush_cli_mutation_to_data_dir(&mut session)?;
    let fingerprint_after = session.vault.public_key().short_fingerprint();
    if fingerprint_before != fingerprint_after {
        bail!("hybrid public key changed unexpectedly");
    }
    println!("Master password rotated; hybrid public key unchanged: {fingerprint_after}");
    Ok(())
}

/// Builds an optional `YubiKeyConfig` for slot enrollment from `--yubikey-slot` (`1` or `2`
/// challenge-response) or `--yubikey-fido2` (enrolling a FIDO2 `hmac-secret` credential for `coyote.local`).
///
/// # Arguments
/// * `provider` - Platform `SystemHardwareProvider` used for serial binding and FIDO2 enrollment.
/// * `yubikey_slot` - Optional YubiKey OTP HMAC-SHA1 slot number (`1` or `2`).
/// * `yubikey_fido2` - When `true`, enrolls a FIDO2 `hmac-secret` credential on the token.
///
/// # Returns
/// `Ok(Some(YubiKeyConfig))` when a hardware factor was requested, `Ok(None)` when neither flag
/// was set, or an `anyhow::Error` on invalid slot numbers or hardware enrollment errors.
pub(crate) fn hardware_config(
    provider: &SystemHardwareProvider,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
) -> anyhow::Result<Option<YubiKeyConfig>> {
    if let Some(slot) = yubikey_slot {
        let slot = match slot {
            1 => YubiKeyOtpSlot::Slot1,
            2 => YubiKeyOtpSlot::Slot2,
            _ => bail!("YubiKey OTP slot must be 1 or 2"),
        };
        return Ok(Some(YubiKeyConfig::OtpHmacSha1 {
            slot,
            serial: provider.serial_override,
        }));
    }
    if yubikey_fido2 {
        let credential_id = provider.enroll_fido2_credential(FIDO2_RP_ID)?;
        let config = YubiKeyConfig::Fido2HmacSecret {
            rp_id: FIDO2_RP_ID.into(),
            credential_id,
        };
        config.validate()?;
        return Ok(Some(config));
    }
    Ok(None)
}

/// Formats and prints a single `KeySlotSummary` row including its UUID, sanitized label, required
/// factor chain, creation timestamp, and `[ACTIVE]` marker when matching `active`.
///
/// # Arguments
/// * `slot` - Unlock slot summary read from the unlocked `Vault`.
/// * `active` - UUID of the slot used to unlock the current session.
///
/// # Returns
/// `()` after writing the formatted slot summary line to `stdout`.
pub(crate) fn print_slot(slot: &KeySlotSummary, active: Uuid) {
    let mut factors = vec!["password".to_owned()];
    if slot.requires_keyfile {
        factors.push("keyfile".into());
    }
    if let Some(config) = &slot.yubikey_config {
        factors.push(match config {
            YubiKeyConfig::OtpHmacSha1 { slot, .. } => {
                format!("yubikey-otp-slot-{}", slot.number())
            }
            YubiKeyConfig::Fido2HmacSecret { .. } => "yubikey-fido2-hmac-secret".into(),
        });
    }
    let active_marker = if slot.slot_id == active {
        " [ACTIVE]"
    } else {
        ""
    };
    println!(
        "{} | {} | factors: {} | created {}{}",
        slot.slot_id,
        sanitize_terminal_line(&slot.label),
        factors.join(" + "),
        slot.created_at_unix,
        active_marker
    );
}

/// Prints security guidance to `stderr` explaining that `CYQ1` recovery sheets store only the
/// recovery seed (no password-derived material), survive Master Password rotation, and must be
/// stored separately from devices and Vault Data Folders.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `()` after writing the four advisory lines to `stderr`.
pub(crate) fn print_recovery_tradeoffs() {
    eprintln!("CYQ1 contains your recovery seed, but no password-derived material.");
    eprintln!(
        "Use the same kit with your current Master Password for local and Cloud Sync recovery."
    );
    eprintln!("Changing your Master Password does not change or invalidate the printed kit.");
    eprintln!(
        "Protect the printed sheet like a recovery key and store it separately from your vault."
    );
}

/// Verifies active unlock factors and exports the vault's immutable `CYQ1` Recovery Kit either to
/// `stdout` or to a new `0600` file outside all protected directories and Vault Data Folders.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `out` - Optional output path for saving the rendered `CYQ1` sheet; prints to `stdout` when `None`.
/// * `acknowledge_tradeoff` - When `false`, prompts the user on TTY to type `YES` confirming separate storage.
///
/// # Returns
/// `Ok(())` after rendering and writing/printing the `CYQ1` sheet, or an `anyhow::Error` if path
/// checks, interactive acknowledgment, or slot re-verification fail.
pub(crate) fn export_recovery_qr(
    cli: &Cli,
    out: Option<&Path>,
    acknowledge_tradeoff: bool,
) -> anyhow::Result<()> {
    let state_dir = cli_sync_state_dir(cli)?;
    let registry = VaultProfileRegistry::load(&state_dir)?;
    if let Some(path) = out {
        reject_key_path_inside_data_dirs(path, None, &registry)?;
        validate_json_output(cli, path)?;
    }
    let session = unlock_session(cli)?;
    if let Some(path) = out {
        reject_key_path_inside_data_dirs(path, Some(&session.profile.data_dir), &registry)?;
    }
    print_recovery_tradeoffs();
    if !acknowledge_tradeoff {
        let answer =
            read_tty_line_hidden("Type YES to confirm separate storage of the Recovery QR: ")?;
        if answer.as_str() != "YES" {
            bail!("Recovery QR export was not acknowledged");
        }
    }
    let bundle = session.vault.export_recovery_qr(UnlockFactors {
        master_password: &session.master_password,
        keyfile_factor: &session.keyfile_factor,
        hardware_provider: session
            .hardware_provider
            .as_ref()
            .map(|provider| provider as &dyn HardwareKeyProvider),
        target_slot_id: Some(session.vault.unlocked_via_slot_id()),
    })?;
    let qr = Zeroizing::new(render_qr_unicode(&bundle.qr_modules, bundle.qr_size)?);
    if let Some(path) = out {
        let sheet = Zeroizing::new(format!(
            "Coyote Immutable Recovery Kit (CYQ1)\n\n{}\n{}\n\nContains the recovery seed and no password-derived material. Use with your current Master Password. Store separately from your device and Vault Data Folder.\n",
            qr.as_str(),
            bundle.grouped_code,
        ));
        write_bytes_new(path, sheet.as_bytes())?;
        println!("Recovery sheet: {}", path.display());
    } else {
        print!("{}", qr.as_str());
        println!("{}", bundle.grouped_code);
    }
    Ok(())
}

#[cfg(test)]
mod drop_display_tests {
    use super::*;
    use coyote_vault_core::{
        drop_share::{CoyoteDropPayload, CoyoteDropTtl},
        envelope::{
            ApiCredentialDetails, CardDetails, CustomField, CustomFieldKind, IdentityDetails,
            ItemDetails, ItemType, RecordKind, SshKeyDetails, VaultRecord,
        },
        sync::HlcTimestamp,
    };

    fn make_real_record(item_type: ItemType, details: Option<ItemDetails>) -> VaultRecord {
        VaultRecord {
            kind: RecordKind::Real,
            revision: 1,
            title: "Multi-Type Drop".into(),
            username: String::new(),
            password: String::new(),
            item_type,
            totp: Some("JBSWY3DPEHPK3PXP".into()),
            details,
            custom_fields: vec![
                CustomField {
                    label: "Region".into(),
                    kind: CustomFieldKind::Text,
                    value: "us-west-2".into(),
                },
                CustomField {
                    label: "Linked Secret".into(),
                    kind: CustomFieldKind::ItemLink,
                    value: "11111111-2222-3333-4444-555555555555".into(),
                },
                CustomField {
                    label: "Backup Code".into(),
                    kind: CustomFieldKind::Hidden,
                    value: "987654".into(),
                },
            ],
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: Some("https://console.example.com".into()),
            notes: Some("Line A\nLine B".into()),
            updated_at_unix: 1_700_000_000,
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
        }
    }

    #[test]
    fn format_drop_display_fields_covers_all_categories_and_omits_item_links() {
        let card_rec = make_real_record(
            ItemType::PaymentCard,
            Some(ItemDetails::PaymentCard(CardDetails {
                cardholder_name: "Alice".into(),
                brand: Some("Visa".into()),
                card_number: "4111111111111111".into(),
                expiry_month: Some(7),
                expiry_year: Some(2031),
                cvv: Some("321".into()),
                pin: Some("1234".into()),
                billing_zip: Some("94107".into()),
            })),
        );
        let card_payload = CoyoteDropPayload::from_record(
            &card_rec,
            Some("Travel card".into()),
            1_700_000_000,
            CoyoteDropTtl::OneHour,
        )
        .unwrap();
        let rows: Vec<(String, String)> = format_drop_display_fields(&card_payload)
            .into_iter()
            .map(|(k, v)| (k, v.as_str().to_owned()))
            .collect();
        assert!(rows.contains(&("Item type".into(), "Payment card".into())));
        assert!(rows.contains(&("TOTP".into(), "JBSWY3DPEHPK3PXP".into())));
        assert!(rows.contains(&("Cardholder".into(), "Alice".into())));
        assert!(rows.contains(&("Card Number".into(), "4111111111111111".into())));
        assert!(rows.contains(&("Expiry".into(), "07/2031".into())));
        assert!(rows.contains(&("CVV".into(), "321".into())));
        assert!(rows.contains(&("PIN".into(), "1234".into())));
        assert!(rows.contains(&("Billing ZIP".into(), "94107".into())));
        assert!(rows.contains(&("Custom field (Region)".into(), "us-west-2".into())));
        assert!(rows.contains(&("Custom field (Backup Code)".into(), "987654".into())));
        assert!(
            rows.iter().all(|(k, _)| !k.contains("Linked Secret")),
            "ItemLink custom fields must never appear in drop display"
        );

        let id_rec = make_real_record(
            ItemType::Identity,
            Some(ItemDetails::Identity(IdentityDetails {
                full_name: "Bob Example".into(),
                email: Some("bob@example.com".into()),
                phone: Some("+1-555-0100".into()),
                company: Some("Coyote".into()),
                address_line1: Some("100 Main St".into()),
                address_line2: Some("Ste 4".into()),
                city: Some("Austin".into()),
                state_or_region: Some("TX".into()),
                postal_code: Some("78701".into()),
                country: Some("US".into()),
                id_number: Some("P1234567".into()),
            })),
        );
        let id_rows: Vec<(String, String)> = format_drop_display_fields(
            &CoyoteDropPayload::from_record(&id_rec, None, 1_700_000_000, CoyoteDropTtl::OneHour)
                .unwrap(),
        )
        .into_iter()
        .map(|(k, v)| (k, v.as_str().to_owned()))
        .collect();
        assert!(id_rows.contains(&("Item type".into(), "Identity".into())));
        assert!(id_rows.contains(&("Full name".into(), "Bob Example".into())));
        assert!(id_rows.contains(&("ID / Passport / SSN".into(), "P1234567".into())));

        let mut ssh_rec = make_real_record(
            ItemType::SshKey,
            Some(ItemDetails::SshKey(SshKeyDetails {
                public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample test@host".into(),
                private_key:
                    "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
                        .into(),
                fingerprint: Some("SHA256:abcdef".into()),
                key_type: Some("ssh-ed25519".into()),
                ssh_agent_enabled: true,
            })),
        );
        ssh_rec.username = "deploy".into();
        let ssh_rows: Vec<(String, String)> = format_drop_display_fields(
            &CoyoteDropPayload::from_record(&ssh_rec, None, 1_700_000_000, CoyoteDropTtl::OneHour)
                .unwrap(),
        )
        .into_iter()
        .map(|(k, v)| (k, v.as_str().to_owned()))
        .collect();
        assert!(ssh_rows.contains(&("Item type".into(), "SSH key".into())));
        assert!(ssh_rows.contains(&("Fingerprint".into(), "SHA256:abcdef".into())));
        assert!(ssh_rows.iter().any(|(k, _)| k == "Private key"));

        let mut api_rec = make_real_record(
            ItemType::ApiCredential,
            Some(ItemDetails::ApiCredential(ApiCredentialDetails {
                access_key_id: "AKIAEXAMPLE".into(),
                scope: Some("read:all".into()),
                expires_at_unix: Some(1_800_000_000),
            })),
        );
        api_rec.password = "secret-api-token".into();
        let api_rows: Vec<(String, String)> = format_drop_display_fields(
            &CoyoteDropPayload::from_record(&api_rec, None, 1_700_000_000, CoyoteDropTtl::OneHour)
                .unwrap(),
        )
        .into_iter()
        .map(|(k, v)| (k, v.as_str().to_owned()))
        .collect();
        assert!(api_rows.contains(&("Item type".into(), "API credential".into())));
        assert!(api_rows.contains(&("API secret".into(), "secret-api-token".into())));
        assert!(api_rows.contains(&("Access key ID".into(), "AKIAEXAMPLE".into())));
        assert!(api_rows.contains(&("Scope".into(), "read:all".into())));
        assert!(api_rows.contains(&("Expires at (unix)".into(), "1800000000".into())));
    }
}
