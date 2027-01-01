// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Vault item CRUD, paginated listing, Trash management, TOTP/history views, and encrypted file
//! attachment commands for `coyote`.
//!
//! Preserves zero-argument-leak TTY/stdin secret entry, rich item metadata validation, and
//! `--no-default-features` compatibility.

use super::*;

/// Executes `coyote file` subcommands (`add`, `list`, `info`, `save`, `update`, `replace`,
/// `delete`), delegating mutations and verified saves to an unlocked `coyoted` session when active
/// (with `StepUpAuth` when moving a personal file into a shared folder) or running standalone.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `command` - Requested `FileCommand` action.
///
/// # Returns
/// `Ok(())` once the file operation and any blind-pool sync flush succeed, or an `anyhow::Error`
/// on invalid metadata, protected-path overlap, missing targets, or vault/IPC errors.
pub(crate) fn file_command(cli: &Cli, command: &FileCommand) -> anyhow::Result<()> {
    match command {
        FileCommand::Add {
            input,
            name,
            mime,
            notes,
            folder,
            attach,
        } => {
            let bytes = read_file_input(cli, input)?;
            let filename = name.clone().map_or_else(
                || {
                    input
                        .file_name()
                        .and_then(|name| name.to_str())
                        .map(str::to_owned)
                        .context("input filename is not valid UTF-8")
                },
                Ok,
            )?;
            let mime = mime.clone().unwrap_or_else(|| DEFAULT_MIME_TYPE.into());
            validate_filename(&filename)?;
            validate_mime_type(&mime)?;
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                let response = client.request_detailed(&DaemonRequest::AddFileFromPath {
                    input_path: absolute_path(input),
                    filename,
                    mime_type: mime,
                    notes: notes.clone(),
                    folder_id: *folder,
                    parent_id: *attach,
                })?;
                if let DaemonResponse::FileAdded { id } = response {
                    println!("{id}");
                }
                return Ok(());
            }
            let mut session = unlock_session(cli)?;
            let folder_id = if folder.is_none() && attach.is_some() {
                session
                    .vault
                    .get_item(&attach.unwrap_or_default())?
                    .folder_id
            } else {
                *folder
            };
            let file_id = session.vault.add_file(NewFileInput {
                filename,
                mime_type: mime,
                notes: notes.clone(),
                updated_at_unix: current_unix_seconds()?,
                folder_id,
                parent_id: *attach,
                bytes: &bytes,
            })?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("{file_id}");
            Ok(())
        }
        FileCommand::List {
            folder,
            attached_to,
        } => {
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                match client.request_detailed(&DaemonRequest::ListFiles {
                    folder_id: *folder,
                    attached_to: *attached_to,
                })? {
                    DaemonResponse::Files { ref files } => {
                        for file in files.iter().filter(|f| f.trashed_at_unix.is_none()) {
                            println!(
                                "{} | {} | {} | {} bytes{}",
                                file.id,
                                sanitize_terminal_line(&file.filename),
                                sanitize_terminal_line(&file.mime_type),
                                file.byte_len,
                                file.parent_id
                                    .map(|parent| format!(" | attached to {parent}"))
                                    .unwrap_or_default()
                            );
                        }
                        return Ok(());
                    }
                    _ => bail!("unexpected file list response from daemon"),
                }
            }
            let session = unlock_session(cli)?;
            for file in session
                .vault
                .list_files()?
                .into_iter()
                .filter(|file| file.trashed_at_unix.is_none())
                .filter(|file| {
                    folder.is_none_or(|folder| file.folder_id == Some(folder))
                        && attached_to.is_none_or(|parent| file.parent_id == Some(parent))
                })
            {
                println!(
                    "{} | {} | {} | {} bytes{}",
                    file.id,
                    sanitize_terminal_line(&file.filename),
                    sanitize_terminal_line(&file.mime_type),
                    file.byte_len,
                    file.parent_id
                        .map(|parent| format!(" | attached to {parent}"))
                        .unwrap_or_default()
                );
            }
            Ok(())
        }
        FileCommand::Info { file_id } => {
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                match client.request_detailed(&DaemonRequest::GetFileInfo { file_id: *file_id })? {
                    DaemonResponse::FileInfo { ref file } => {
                        println!("File: {}", file.id);
                        println!("Filename: {}", sanitize_terminal_line(&file.filename));
                        println!("MIME: {}", sanitize_terminal_line(&file.mime_type));
                        println!("Bytes: {}", file.byte_len);
                        println!("Revision: {}", file.revision);
                        if let Some(parent) = file.parent_id {
                            println!("Attached to: {parent}");
                        }
                        if let Some(folder) = file.folder_id {
                            println!("Folder: {folder}");
                        }
                        println!(
                            "Notes: {}",
                            sanitize_terminal_multiline(file.notes.as_deref().unwrap_or(""))
                        );
                        println!("Updated at: {}", file.updated_at_unix);
                        return Ok(());
                    }
                    _ => bail!("unexpected file info response from daemon"),
                }
            }
            let session = unlock_session(cli)?;
            let file = session
                .vault
                .get_file_summary(file_id)
                .context("file not found")?;
            println!("File: {}", file.id);
            println!("Filename: {}", sanitize_terminal_line(&file.filename));
            println!("MIME: {}", sanitize_terminal_line(&file.mime_type));
            println!("Bytes: {}", file.byte_len);
            println!("Revision: {}", file.revision);
            if let Some(parent) = file.parent_id {
                println!("Attached to: {parent}");
            }
            if let Some(folder) = file.folder_id {
                println!("Folder: {folder}");
            }
            println!(
                "Notes: {}",
                sanitize_terminal_multiline(file.notes.as_deref().unwrap_or(""))
            );
            println!("Updated at: {}", file.updated_at_unix);
            Ok(())
        }
        FileCommand::Save { file_id, out } => {
            validate_json_output(cli, out)?;
            let resolved = resolve_with_existing_ancestor(out)?;
            if let Some((client, profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                if path_overlaps_root(&resolved, &profile.data_dir) {
                    bail!("path overlaps a protected Vault Data Folder");
                }
                client.request_detailed(&DaemonRequest::SaveFileToPath {
                    file_id: *file_id,
                    dest_path: absolute_path(out),
                })?;
                println!("Saved verified file: {}", out.display());
                return Ok(());
            }
            let session = unlock_session(cli)?;
            if path_overlaps_root(&resolved, &session.profile.data_dir) {
                bail!("path overlaps a protected Vault Data Folder");
            }
            let file = session.vault.get_file(file_id)?;
            write_bytes_new(out, &file.bytes)?;
            println!("Saved verified file: {}", out.display());
            Ok(())
        }
        FileCommand::Update {
            file_id,
            name,
            mime,
            notes,
            clear_notes,
            attach,
            detach,
            folder,
            clear_folder,
        } => {
            if let Some(name) = name {
                validate_filename(name)?;
            }
            if let Some(mime) = mime {
                validate_mime_type(mime)?;
            }
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                let existing = match client
                    .request_detailed(&DaemonRequest::GetFileInfo { file_id: *file_id })?
                {
                    DaemonResponse::FileInfo { ref file } => file.clone(),
                    _ => bail!("unexpected file info response from daemon"),
                };
                let parent_id = if *detach {
                    None
                } else {
                    attach.or(existing.parent_id)
                };
                let mut folder_id = if *clear_folder {
                    None
                } else {
                    folder.or(existing.folder_id)
                };
                if let Some(parent_target) = *attach
                    && folder.is_none()
                    && !clear_folder
                    && let DaemonResponse::Item { ref item } =
                        client.request_detailed(&DaemonRequest::GetItem {
                            id: parent_target,
                            reveal: false,
                            step_up_auth: None,
                        })?
                {
                    folder_id = item.folder_id;
                }
                let step_up_auth = if existing.folder_id.is_none() && folder_id.is_some() {
                    Some(collect_daemon_step_up_auth(cli, &client, false)?)
                } else {
                    None
                };
                let response = client.request_detailed(&DaemonRequest::UpdateFileMetadata {
                    file_id: *file_id,
                    filename: name.clone().unwrap_or_else(|| existing.filename.clone()),
                    mime_type: mime.clone().unwrap_or_else(|| existing.mime_type.clone()),
                    notes: if *clear_notes {
                        None
                    } else {
                        notes.clone().or_else(|| existing.notes.clone())
                    },
                    folder_id,
                    parent_id,
                    step_up_auth,
                })?;
                if let DaemonResponse::FileUpdated { revision } = response {
                    println!("Updated {file_id} to revision {revision}");
                }
                return Ok(());
            }
            let mut session = unlock_session(cli)?;
            let existing = session
                .vault
                .get_file_summary(file_id)
                .context("file not found")?;
            let parent_id = if *detach {
                None
            } else {
                attach.or(existing.parent_id)
            };
            let mut folder_id = if *clear_folder {
                None
            } else {
                folder.or(existing.folder_id)
            };
            if attach.is_some() && folder.is_none() && !clear_folder {
                folder_id = session
                    .vault
                    .get_item(&attach.unwrap_or_default())?
                    .folder_id;
            }
            let revision = session.vault.update_file_metadata(
                file_id,
                FileMetadataPatch {
                    filename: name.clone().unwrap_or(existing.filename.clone()),
                    mime_type: mime.clone().unwrap_or(existing.mime_type.clone()),
                    notes: if *clear_notes {
                        None
                    } else {
                        notes.clone().or(existing.notes.clone())
                    },
                    updated_at_unix: current_unix_seconds()?,
                    folder_id,
                    parent_id,
                },
            )?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("Updated {file_id} to revision {revision}");
            Ok(())
        }
        FileCommand::Replace {
            file_id,
            input,
            name,
            mime,
        } => {
            let bytes = read_file_input(cli, input)?;
            if let Some(name) = name {
                validate_filename(name)?;
            }
            if let Some(mime) = mime {
                validate_mime_type(mime)?;
            }
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                let response = client.request_detailed(&DaemonRequest::ReplaceFileFromPath {
                    file_id: *file_id,
                    input_path: absolute_path(input),
                    filename: name.clone(),
                    mime_type: mime.clone(),
                })?;
                if let DaemonResponse::FileUpdated { revision } = response {
                    println!("Replaced {file_id} at revision {revision}");
                }
                return Ok(());
            }
            let mut session = unlock_session(cli)?;
            let revision = session.vault.replace_file(
                file_id,
                &bytes,
                name.clone(),
                mime.clone(),
                current_unix_seconds()?,
            )?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("Replaced {file_id} at revision {revision}");
            Ok(())
        }
        FileCommand::Delete { file_id } => {
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                client.request_detailed(&DaemonRequest::DeleteFile { file_id: *file_id })?;
                println!("Deleted file {file_id}");
                return Ok(());
            }
            let mut session = unlock_session(cli)?;
            session.vault.delete_file(file_id)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("Deleted file {file_id}");
            Ok(())
        }
    }
}

/// Returns the bracketed display suffix (such as `" [note]"` or `" [ssh]"`, or `""` for `Login`)
/// appended to compact CLI item summary lines.
///
/// # Arguments
/// * `item_type` - Core `ItemType` of the vault record.
///
/// # Returns
/// A static `&'static str` tag suitable for compact summary listings.
pub(crate) fn item_type_tag(item_type: ItemType) -> &'static str {
    match item_type {
        ItemType::Login => "",
        ItemType::SecureNote => " [note]",
        ItemType::PaymentCard => " [card]",
        ItemType::Identity => " [identity]",
        ItemType::SshKey => " [ssh]",
        ItemType::ApiCredential => " [api]",
    }
}

/// Returns the human-readable category label (such as `"Login"` or `"SSH key"`) printed in
/// detailed `coyote get` and `coyote daemon get` views.
///
/// # Arguments
/// * `item_type` - Core `ItemType` of the vault record.
///
/// # Returns
/// A static `&'static str` display name for `item_type`.
pub(crate) fn item_type_name(item_type: ItemType) -> &'static str {
    match item_type {
        ItemType::Login => "Login",
        ItemType::SecureNote => "Secure note",
        ItemType::PaymentCard => "Payment card",
        ItemType::Identity => "Identity",
        ItemType::SshKey => "SSH key",
        ItemType::ApiCredential => "API credential",
    }
}

/// Reports whether any structured Payment Card, Identity, SSH Key, or API Credential flag on
/// `RichItemOptions` was explicitly supplied on the command line.
///
/// # Arguments
/// * `options` - Parsed `RichItemOptions` flags from `coyote add` or `coyote update`.
///
/// # Returns
/// `true` if at least one type-specific metadata or key-file option is `Some`, or `false` otherwise.
pub(crate) fn rich_metadata_requested(options: &RichItemOptions) -> bool {
    options.cardholder.is_some()
        || options.brand.is_some()
        || options.exp_month.is_some()
        || options.exp_year.is_some()
        || options.billing_zip.is_some()
        || options.full_name.is_some()
        || options.email.is_some()
        || options.phone.is_some()
        || options.company.is_some()
        || options.address.is_some()
        || options.city.is_some()
        || options.region.is_some()
        || options.postal_code.is_some()
        || options.country.is_some()
        || options.public_key_file.is_some()
        || options.private_key_file.is_some()
        || options.fingerprint.is_some()
        || options.key_type.is_some()
        || options.access_key_id.is_some()
        || options.scope.is_some()
        || options.expires_unix.is_some()
}

/// Reads a bounded UTF-8 text file via `read_file_input` and normalizes `\r\n` and `\r` line
/// endings to `\n` inside a `Zeroizing<String>` buffer.
///
/// # Arguments
/// * `cli` - Parsed global CLI options for protected-path validation.
/// * `path` - Filesystem path to the UTF-8 text file (such as an SSH key or `CYQ1` code file).
///
/// # Returns
/// `Ok(Zeroizing<String>)` containing the normalized UTF-8 text, or an `anyhow::Error` if path
/// isolation, file bounds, or UTF-8 decoding fail.
pub(crate) fn read_text_file(cli: &Cli, path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let bytes = read_file_input(cli, path)?;
    let text = std::str::from_utf8(bytes.as_slice()).context("key file must contain UTF-8 text")?;
    let mut normalized = Zeroizing::new(String::with_capacity(text.len()));
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if character == '\r' {
            if characters.peek() == Some(&'\n') {
                characters.next();
            }
            normalized.push('\n');
        } else {
            normalized.push(character);
        }
    }
    Ok(normalized)
}

/// Prompts for a sensitive structured field value on TTY and optionally preserves `existing` when
/// the user submits an empty response during updates.
///
/// # Arguments
/// * `prompt` - Echo-disabled TTY prompt label.
/// * `existing` - Optional current field value from the existing record.
/// * `preserve_empty` - When `true`, an empty TTY input retains `existing` (or `""` if unset).
///
/// # Returns
/// `Ok(Zeroizing<String>)` with the newly entered or preserved field value, or an `anyhow::Error`
/// if TTY prompting fails.
pub(crate) fn prompted_or_existing(
    prompt: &str,
    existing: Option<&String>,
    preserve_empty: bool,
) -> anyhow::Result<Zeroizing<String>> {
    let value = read_password(prompt)?;
    if preserve_empty && value.expose_secret().is_empty() {
        return Ok(Zeroizing::new(existing.cloned().unwrap_or_default()));
    }
    Ok(Zeroizing::new(value.expose_secret().to_owned()))
}

/// Constructs type-specific `ItemDetails` (`PaymentCard`, `Identity`, `SshKey`, or `ApiCredential`)
/// by combining CLI metadata flags, bounded SSH key files, existing record fields, and optional
/// TTY prompts for sensitive numbers/CVV/PIN/ID secrets.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments used when reading SSH key files.
/// * `item_type` - Target `ItemType` for the record being created or updated.
/// * `options` - Structured `RichItemOptions` supplied on the command line.
/// * `existing` - Optional existing `VaultRecord` when updating an item in standalone mode.
/// * `updating` - `true` when updating an existing item so blank optional prompts preserve current values.
/// * `prompt_rich_secrets` - `true` when sensitive card/identity fields should be prompted on TTY.
///
/// # Returns
/// `Ok(Some(ItemDetails))` for rich item types, `Ok(None)` for `Login` and `SecureNote`, or an
/// `anyhow::Error` if file reads or TTY prompts fail.
pub(crate) fn build_details(
    cli: &Cli,
    item_type: ItemType,
    options: &RichItemOptions,
    existing: Option<&VaultRecord>,
    updating: bool,
    prompt_rich_secrets: bool,
) -> anyhow::Result<Option<ItemDetails>> {
    match item_type {
        ItemType::Login | ItemType::SecureNote => Ok(None),
        ItemType::PaymentCard => {
            let current = existing.and_then(|record| match &record.details {
                Some(ItemDetails::PaymentCard(card)) => Some(card),
                _ => None,
            });
            let mut card_number = if updating && !prompt_rich_secrets {
                Zeroizing::new(
                    current
                        .map(|card| card.card_number.clone())
                        .unwrap_or_default(),
                )
            } else {
                prompted_or_existing(
                    "Card Number: ",
                    current.map(|card| &card.card_number),
                    updating,
                )?
            };
            let mut cvv = if updating && !prompt_rich_secrets {
                Zeroizing::new(
                    current
                        .and_then(|card| card.cvv.clone())
                        .unwrap_or_default(),
                )
            } else {
                prompted_or_existing(
                    if updating {
                        "CVV (blank keeps current): "
                    } else {
                        "CVV (optional): "
                    },
                    current.and_then(|card| card.cvv.as_ref()),
                    true,
                )?
            };
            let mut pin = if updating && !prompt_rich_secrets {
                Zeroizing::new(
                    current
                        .and_then(|card| card.pin.clone())
                        .unwrap_or_default(),
                )
            } else {
                prompted_or_existing(
                    if updating {
                        "PIN (blank keeps current): "
                    } else {
                        "PIN (optional): "
                    },
                    current.and_then(|card| card.pin.as_ref()),
                    true,
                )?
            };
            Ok(Some(ItemDetails::PaymentCard(CardDetails {
                cardholder_name: options
                    .cardholder
                    .clone()
                    .or_else(|| current.map(|card| card.cardholder_name.clone()))
                    .unwrap_or_default(),
                brand: options
                    .brand
                    .clone()
                    .or_else(|| current.and_then(|card| card.brand.clone())),
                card_number: std::mem::take(&mut *card_number),
                expiry_month: options
                    .exp_month
                    .or_else(|| current.and_then(|card| card.expiry_month)),
                expiry_year: options
                    .exp_year
                    .or_else(|| current.and_then(|card| card.expiry_year)),
                cvv: (!cvv.is_empty()).then(|| std::mem::take(&mut *cvv)),
                pin: (!pin.is_empty()).then(|| std::mem::take(&mut *pin)),
                billing_zip: options
                    .billing_zip
                    .clone()
                    .or_else(|| current.and_then(|card| card.billing_zip.clone())),
            })))
        }
        ItemType::Identity => {
            let current = existing.and_then(|record| match &record.details {
                Some(ItemDetails::Identity(identity)) => Some(identity),
                _ => None,
            });
            let mut id_number = if updating && !prompt_rich_secrets {
                Zeroizing::new(
                    current
                        .and_then(|identity| identity.id_number.clone())
                        .unwrap_or_default(),
                )
            } else {
                prompted_or_existing(
                    if updating {
                        "ID / Passport / SSN (blank keeps current): "
                    } else {
                        "ID / Passport / SSN (optional): "
                    },
                    current.and_then(|identity| identity.id_number.as_ref()),
                    true,
                )?
            };
            Ok(Some(ItemDetails::Identity(IdentityDetails {
                full_name: options
                    .full_name
                    .clone()
                    .or_else(|| current.map(|identity| identity.full_name.clone()))
                    .unwrap_or_default(),
                email: options
                    .email
                    .clone()
                    .or_else(|| current.and_then(|identity| identity.email.clone())),
                phone: options
                    .phone
                    .clone()
                    .or_else(|| current.and_then(|identity| identity.phone.clone())),
                company: options
                    .company
                    .clone()
                    .or_else(|| current.and_then(|identity| identity.company.clone())),
                address_line1: options
                    .address
                    .clone()
                    .or_else(|| current.and_then(|identity| identity.address_line1.clone())),
                address_line2: current.and_then(|identity| identity.address_line2.clone()),
                city: options
                    .city
                    .clone()
                    .or_else(|| current.and_then(|identity| identity.city.clone())),
                state_or_region: options
                    .region
                    .clone()
                    .or_else(|| current.and_then(|identity| identity.state_or_region.clone())),
                postal_code: options
                    .postal_code
                    .clone()
                    .or_else(|| current.and_then(|identity| identity.postal_code.clone())),
                country: options
                    .country
                    .clone()
                    .or_else(|| current.and_then(|identity| identity.country.clone())),
                id_number: (!id_number.is_empty()).then(|| std::mem::take(&mut *id_number)),
            })))
        }
        ItemType::SshKey => {
            let current = existing.and_then(|record| match &record.details {
                Some(ItemDetails::SshKey(ssh)) => Some(ssh),
                _ => None,
            });
            let public_key = if let Some(path) = &options.public_key_file {
                read_text_file(cli, path)?.trim_end_matches('\n').to_owned()
            } else {
                current
                    .map(|ssh| ssh.public_key.clone())
                    .unwrap_or_default()
            };
            let private_key = if let Some(path) = &options.private_key_file {
                read_text_file(cli, path)?.as_str().to_owned()
            } else {
                current
                    .map(|ssh| ssh.private_key.clone())
                    .unwrap_or_default()
            };
            Ok(Some(ItemDetails::SshKey(SshKeyDetails {
                public_key,
                private_key,
                fingerprint: options
                    .fingerprint
                    .clone()
                    .or_else(|| current.and_then(|ssh| ssh.fingerprint.clone())),
                key_type: options
                    .key_type
                    .clone()
                    .or_else(|| current.and_then(|ssh| ssh.key_type.clone())),
                ssh_agent_enabled: if options.ssh_agent {
                    true
                } else if options.no_ssh_agent {
                    false
                } else {
                    current.is_some_and(|ssh| ssh.ssh_agent_enabled)
                },
            })))
        }
        ItemType::ApiCredential => {
            let current = existing.and_then(|record| match &record.details {
                Some(ItemDetails::ApiCredential(api)) => Some(api),
                _ => None,
            });
            Ok(Some(ItemDetails::ApiCredential(ApiCredentialDetails {
                access_key_id: options
                    .access_key_id
                    .clone()
                    .or_else(|| current.map(|api| api.access_key_id.clone()))
                    .unwrap_or_default(),
                scope: options
                    .scope
                    .clone()
                    .or_else(|| current.and_then(|api| api.scope.clone())),
                expires_at_unix: options
                    .expires_unix
                    .or_else(|| current.and_then(|api| api.expires_at_unix)),
            })))
        }
    }
}

/// Merges `--field LABEL=VALUE`, `--url-field LABEL=VALUE`, and TTY-prompted `--secret-field LABEL`
/// custom attributes onto `existing`, replacing matching labels in place and appending new ones.
///
/// # Arguments
/// * `options` - Parsed `RichItemOptions` carrying text, URL, and hidden custom-field arguments.
/// * `existing` - Slice of `CustomField` entries currently stored on the item (empty on `add`).
///
/// # Returns
/// `Ok(Vec<CustomField>)` with the merged custom fields, or an `anyhow::Error` if `LABEL=VALUE`
/// syntax is malformed, a label is blank, or hidden-field TTY input fails.
pub(crate) fn build_custom_fields(
    options: &RichItemOptions,
    existing: &[CustomField],
) -> anyhow::Result<Vec<CustomField>> {
    let mut fields = existing.to_vec();
    for input in &options.fields {
        let (label, value) = input
            .split_once('=')
            .context("--field requires LABEL=VALUE")?;
        if label.trim().is_empty() {
            bail!("custom field labels cannot be empty");
        }
        let field = CustomField {
            label: label.trim().to_owned(),
            kind: CustomFieldKind::Text,
            value: value.to_owned(),
        };
        if let Some(current) = fields
            .iter_mut()
            .find(|current| current.label == field.label)
        {
            *current = field;
        } else {
            fields.push(field);
        }
    }
    for input in &options.url_fields {
        let (label, value) = input
            .split_once('=')
            .context("--url-field requires LABEL=VALUE")?;
        if label.trim().is_empty() {
            bail!("custom field labels cannot be empty");
        }
        let field = CustomField {
            label: label.trim().to_owned(),
            kind: CustomFieldKind::Url,
            value: value.to_owned(),
        };
        if let Some(current) = fields
            .iter_mut()
            .find(|current| current.label == field.label)
        {
            *current = field;
        } else {
            fields.push(field);
        }
    }
    for label in &options.secret_fields {
        if label.trim().is_empty() {
            bail!("custom field labels cannot be empty");
        }
        let value = read_password(&format!(
            "Hidden field '{}': ",
            sanitize_terminal_line(label)
        ))?;
        let field = CustomField {
            label: label.trim().to_owned(),
            kind: CustomFieldKind::Hidden,
            value: value.expose_secret().to_owned(),
        };
        if let Some(current) = fields
            .iter_mut()
            .find(|current| current.label == field.label)
        {
            *current = field;
        } else {
            fields.push(field);
        }
    }
    Ok(fields)
}

/// Checks whether `value` satisfies empty/non-empty rules, `maximum` character count, and control
/// or bidirectional character prohibitions (allowing `\n` and `\t` only when `multiline` is `true`).
///
/// # Arguments
/// * `value` - Candidate string slice to validate.
/// * `maximum` - Maximum permitted number of Unicode scalar values (`char`).
/// * `allow_empty` - Whether an empty string is considered valid.
/// * `multiline` - Whether `\n` and `\t` whitespace characters are permitted.
///
/// # Returns
/// `true` if `value` conforms to all length and character constraints, or `false` otherwise.
pub(crate) fn valid_cli_text(
    value: &str,
    maximum: usize,
    allow_empty: bool,
    multiline: bool,
) -> bool {
    (allow_empty || !value.is_empty())
        && value.chars().count() <= maximum
        && value.chars().all(|character| {
            !coyote_vault_core::envelope::is_bidi_control(character)
                && (!character.is_control() || (multiline && matches!(character, '\n' | '\t')))
        })
}

/// Validates optional `title`, `username`, `url`, and `notes` CLI inputs against Coyote's core
/// character-count limits and control/bidirectional character restrictions before prompting or unlocking.
///
/// # Arguments
/// * `title` - Optional item title (must be non-empty single-line up to `MAX_ITEM_TITLE_CHARS`).
/// * `username` - Optional item username (single-line up to `MAX_ITEM_USERNAME_CHARS`).
/// * `url` - Optional item URL (single-line up to `MAX_ITEM_URL_CHARS`).
/// * `notes` - Optional multiline item notes (up to `MAX_ITEM_NOTES_CHARS`).
///
/// # Returns
/// `Ok(())` when all supplied strings are valid, or an `anyhow::Error` if any field fails bounds.
pub(crate) fn validate_cli_item_text(
    title: Option<&str>,
    username: Option<&str>,
    url: Option<&str>,
    notes: Option<&str>,
) -> anyhow::Result<()> {
    if title.is_some_and(|value| {
        !valid_cli_text(
            value,
            coyote_vault_core::envelope::MAX_ITEM_TITLE_CHARS,
            false,
            false,
        )
    }) || username.is_some_and(|value| {
        !valid_cli_text(
            value,
            coyote_vault_core::envelope::MAX_ITEM_USERNAME_CHARS,
            true,
            false,
        )
    }) || url.is_some_and(|value| {
        !valid_cli_text(
            value,
            coyote_vault_core::envelope::MAX_ITEM_URL_CHARS,
            true,
            false,
        )
    }) || notes.is_some_and(|value| {
        !valid_cli_text(
            value,
            coyote_vault_core::envelope::MAX_ITEM_NOTES_CHARS,
            true,
            true,
        )
    }) {
        bail!("item text exceeds storage limits or contains invalid characters");
    }
    Ok(())
}

/// Pre-validates `RichItemOptions` card expiry ranges, structured attribute lengths, custom-field
/// `LABEL=VALUE` syntax, and SSH key input files before running expensive vault unlock or KDF work.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments used to validate SSH key file paths.
/// * `options` - Structured `RichItemOptions` from `coyote add` or `coyote update`.
///
/// # Returns
/// `Ok(())` if every supplied rich field and key file is valid, or an `anyhow::Error` otherwise.
pub(crate) fn validate_rich_item_inputs(
    cli: &Cli,
    options: &RichItemOptions,
) -> anyhow::Result<()> {
    if options
        .exp_month
        .is_some_and(|month| !(1..=12).contains(&month))
        || options
            .exp_year
            .is_some_and(|year| !(2000..=2200).contains(&year))
    {
        bail!("card expiry is outside the supported range");
    }
    for (value, maximum, multiline) in [
        (options.cardholder.as_ref(), 256, false),
        (options.brand.as_ref(), 64, false),
        (options.billing_zip.as_ref(), 32, false),
        (options.full_name.as_ref(), 256, false),
        (options.email.as_ref(), 320, false),
        (options.phone.as_ref(), 64, false),
        (options.company.as_ref(), 256, false),
        (options.address.as_ref(), 512, false),
        (options.city.as_ref(), 128, false),
        (options.region.as_ref(), 128, false),
        (options.postal_code.as_ref(), 32, false),
        (options.country.as_ref(), 128, false),
        (options.fingerprint.as_ref(), 256, false),
        (options.key_type.as_ref(), 64, false),
        (options.access_key_id.as_ref(), 512, false),
        (options.scope.as_ref(), 1_024, true),
    ] {
        if value.is_some_and(|value| !valid_cli_text(value, maximum, true, multiline)) {
            bail!("rich item text exceeds storage limits or contains invalid characters");
        }
    }
    for input in &options.fields {
        let (label, value) = input
            .split_once('=')
            .context("--field requires LABEL=VALUE")?;
        if !valid_cli_text(label.trim(), 128, false, false)
            || !valid_cli_text(value, 16_384, true, false)
        {
            bail!("invalid custom field label or value");
        }
    }
    for input in &options.url_fields {
        let (label, value) = input
            .split_once('=')
            .context("--url-field requires LABEL=VALUE")?;
        if !valid_cli_text(label.trim(), 128, false, false)
            || !valid_cli_text(value, 16_384, true, false)
        {
            bail!("invalid custom field label or value");
        }
    }
    for label in &options.secret_fields {
        if !valid_cli_text(label.trim(), 128, false, false) {
            bail!("invalid custom field label");
        }
    }
    if let Some(path) = &options.public_key_file {
        let _ = read_text_file(cli, path)?;
    }
    if let Some(path) = &options.private_key_file {
        let _ = read_text_file(cli, path)?;
    }
    Ok(())
}

/// Validates inputs, prompts on TTY for secrets/TOTP/hidden fields (or generates an OpenSSH
/// keypair when `--generate-ssh-key` is requested), and adds a new item via an unlocked `coyoted`
/// session over IPC or a standalone `.vault` session flushed to the Vault Data Folder.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `title` - Non-empty title for the new vault item.
/// * `username` - Optional username or account identifier.
/// * `item_type` - Requested `ItemTypeArg` category.
/// * `options` - Structured metadata, custom fields, and secret-prompting flags.
/// * `url` - Optional primary URL associated with the item.
/// * `notes` - Optional free-form notes text.
/// * `folder` - Optional shared-folder UUID.
/// * `favorite` - Whether to mark the new item as a favorite.
/// * `tags` - Slice of tag strings (`<= 16` tags, `1..=64` chars each).
/// * `personal_folder` - Optional personal-folder UUID.
/// * `generate_ssh_key` - When `true`, generates a fresh OpenSSH keypair in memory for an `SshKey` item.
/// * `ssh_algorithm` - OpenSSH key algorithm used when `generate_ssh_key` is `true`.
///
/// # Returns
/// `Ok(())` after persisting the item and printing its UUID (plus generated SSH public key and
/// fingerprint when applicable), or an `anyhow::Error` on validation, TTY, vault, or IPC failure.
#[allow(clippy::too_many_arguments)]
pub(crate) fn add_cli_item(
    cli: &Cli,
    title: &str,
    username: Option<&str>,
    item_type: ItemTypeArg,
    options: &RichItemOptions,
    url: &Option<String>,
    notes: &Option<String>,
    folder: Option<Uuid>,
    favorite: bool,
    tags: &[String],
    personal_folder: Option<Uuid>,
    generate_ssh_key: bool,
    ssh_algorithm: coyote_vault_core::ssh::SshKeyAlgorithm,
    require_step_up: bool,
) -> anyhow::Result<()> {
    validate_rich_item_inputs(cli, options)?;
    validate_tag_list(tags)?;
    validate_cli_item_text(Some(title), username, url.as_deref(), notes.as_deref())?;
    let item_type = item_type.core();
    if generate_ssh_key && item_type != ItemType::SshKey {
        bail!("--generate-ssh-key requires --item-type ssh-key");
    }
    if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
        let password = if generate_ssh_key
            || (!options.prompt_password
                && matches!(
                    item_type,
                    ItemType::SecureNote | ItemType::PaymentCard | ItemType::Identity
                )) {
            SecretString::from(String::new())
        } else {
            read_password("Entry Password / Secret: ")?
        };
        let totp = if options.totp {
            Some(coyote_vault_daemon::protocol::SensitiveString::new(
                read_password("TOTP Secret or otpauth:// URI: ")?.expose_secret(),
            ))
        } else {
            None
        };
        let mut generated_public = None;
        let details = if generate_ssh_key {
            let generated =
                coyote_vault_core::ssh::generate_openssh_keypair(ssh_algorithm, Some(title))?;
            generated_public = Some((generated.public_key.clone(), generated.fingerprint.clone()));
            Some(ItemDetails::SshKey(SshKeyDetails {
                public_key: generated.public_key,
                private_key: generated.private_key.as_str().to_owned(),
                fingerprint: Some(generated.fingerprint),
                key_type: Some(generated.key_type),
                ssh_agent_enabled: options.ssh_agent,
            }))
        } else {
            build_details(cli, item_type, options, None, false, true)?
        };
        let custom_fields = build_custom_fields(options, &[])?;
        let response = client.request_detailed(&DaemonRequest::AddItem {
            title: title.to_owned(),
            username: username.unwrap_or("").to_owned(),
            password: coyote_vault_daemon::protocol::SensitiveString::new(password.expose_secret()),
            item_type,
            totp,
            details: details.as_ref().map(core_details_to_daemon_input),
            custom_fields: custom_fields
                .iter()
                .map(core_custom_field_to_daemon_input)
                .collect(),
            url: url.clone(),
            notes: notes.clone(),
            folder_id: folder,
            favorite,
            personal_folder_id: personal_folder,
            tags: tags.to_vec(),
            require_step_up,
        })?;
        if let DaemonResponse::ItemAdded { id } = response {
            println!("{id}");
            if let Some((public_key, fingerprint)) = generated_public {
                println!("Public key: {public_key}");
                println!("Fingerprint: {fingerprint}");
            }
        }
        return Ok(());
    }
    let mut session = unlock_session(cli)?;
    let password = if generate_ssh_key
        || (!options.prompt_password
            && matches!(
                item_type,
                ItemType::SecureNote | ItemType::PaymentCard | ItemType::Identity
            )) {
        SecretString::from(String::new())
    } else {
        read_password("Entry Password / Secret: ")?
    };
    let mut totp = if options.totp {
        Some(Zeroizing::new(
            read_password("TOTP Secret or otpauth:// URI: ")?
                .expose_secret()
                .to_owned(),
        ))
    } else {
        None
    };
    let mut generated_public = None;
    let details = if generate_ssh_key {
        let generated =
            coyote_vault_core::ssh::generate_openssh_keypair(ssh_algorithm, Some(title))?;
        generated_public = Some((generated.public_key.clone(), generated.fingerprint.clone()));
        Some(ItemDetails::SshKey(SshKeyDetails {
            public_key: generated.public_key,
            private_key: generated.private_key.as_str().to_owned(),
            fingerprint: Some(generated.fingerprint),
            key_type: Some(generated.key_type),
            ssh_agent_enabled: options.ssh_agent,
        }))
    } else {
        build_details(cli, item_type, options, None, false, true)?
    };
    let custom_fields = build_custom_fields(options, &[])?;
    let mut record = make_record(
        title.to_owned(),
        username.unwrap_or("").to_owned(),
        password,
        url.clone(),
        notes.clone(),
    )?;
    record.item_type = item_type;
    record.totp = totp.as_mut().map(|secret| std::mem::take(&mut **secret));
    record.details = details;
    record.custom_fields = custom_fields;
    record.folder_id = folder;
    record.favorite = favorite;
    record.personal_folder_id = personal_folder;
    record.tags = tags.to_vec();
    record.require_step_up = require_step_up;
    let id = session.vault.add_item(&record)?;
    flush_cli_mutation_to_data_dir(&mut session)?;
    println!("{id}");
    if let Some((public_key, fingerprint)) = generated_public {
        println!("Public key: {public_key}");
        println!("Fingerprint: {fingerprint}");
    }
    Ok(())
}

/// Updates an existing non-trashed vault item over `coyoted` IPC (enforcing `StepUpAuth` when
/// moving a personal item into a shared folder) or in standalone mode, merging rich details,
/// custom fields, linked-item references, TOTP settings, folders, favorites, and tags.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `id` - UUID of the existing vault item to modify.
/// * `title` - Optional replacement title.
/// * `username` - Optional replacement username.
/// * `item_type` - Optional replacement `ItemTypeArg`.
/// * `options` - Structured detail flags, custom fields, and secret-prompting options.
/// * `keep_password` - When `true`, retains the current item password without prompting on TTY.
/// * `clear_totp` - When `true`, removes any configured TOTP secret from the item.
/// * `url` - Optional replacement URL.
/// * `notes` - Optional replacement notes.
/// * `folder` - Optional target shared-folder UUID.
/// * `clear_folder` - When `true`, removes the item from its shared folder.
/// * `favorite` - When `true`, marks the item as a favorite.
/// * `tags` - Replacement tag list when non-empty.
/// * `personal_folder` - Optional target personal-folder UUID.
/// * `unfavorite` - When `true`, clears the item's favorite flag.
/// * `clear_personal_folder` - When `true`, unfiles the item from its personal folder.
/// * `clear_tags` - When `true`, removes all tags from the item.
/// * `link_fields` - Raw `LABEL=TARGET_UUID` linked-item custom-field specifications.
///
/// # Returns
/// `Ok(())` after committing the new item revision and printing confirmation, or an `anyhow::Error`
/// if the item is in Trash, validation fails, step-up fails, or storage/IPC updates fail.
#[allow(clippy::too_many_arguments)]
pub(crate) fn update_cli_item(
    cli: &Cli,
    id: &Uuid,
    title: Option<&str>,
    username: Option<&str>,
    item_type: Option<ItemTypeArg>,
    options: &RichItemOptions,
    keep_password: bool,
    clear_totp: bool,
    url: &Option<String>,
    notes: &Option<String>,
    folder: Option<Uuid>,
    clear_folder: bool,
    favorite: bool,
    tags: &[String],
    personal_folder: Option<Uuid>,
    unfavorite: bool,
    clear_personal_folder: bool,
    clear_tags: bool,
    link_fields: &[String],
    require_step_up_override: Option<bool>,
) -> anyhow::Result<()> {
    validate_rich_item_inputs(cli, options)?;
    validate_tag_list(tags)?;
    let links = parse_link_fields(link_fields)?;
    validate_cli_item_text(title, username, url.as_deref(), notes.as_deref())?;
    let has_metadata_changes = title.is_some()
        || username.is_some()
        || item_type.is_some()
        || clear_totp
        || options.totp
        || url.is_some()
        || notes.is_some()
        || folder.is_some()
        || clear_folder
        || favorite
        || unfavorite
        || !tags.is_empty()
        || clear_tags
        || personal_folder.is_some()
        || clear_personal_folder
        || !link_fields.is_empty()
        || !options.fields.is_empty()
        || !options.secret_fields.is_empty()
        || !options.url_fields.is_empty()
        || options.prompt_secrets
        || require_step_up_override.is_some()
        || rich_metadata_requested(options);
    if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
        let existing = match request_with_item_step_up_retry(cli, &client, |step_up_auth| {
            DaemonRequest::GetItem {
                id: *id,
                reveal: false,
                step_up_auth,
            }
        })? {
            DaemonResponse::Item { ref item } => item.clone(),
            _ => bail!("unexpected item response from daemon"),
        };
        if existing.trashed_at_unix.is_some() {
            bail!("restore item from Trash before editing");
        }
        if existing.folder_id.is_some() && clear_folder {
            bail!(
                "cannot clear shared folder on a shared item in place; run 'coyote folder unshare-item {id}' to create a personal copy and tombstone the shared item"
            );
        }
        if let (Some(existing_folder), Some(new_folder)) = (existing.folder_id, folder)
            && new_folder != existing_folder
        {
            bail!(
                "cannot reassign a shared-folder item in place; run 'coyote folder unshare-item {id}' or delete and re-add in destination"
            );
        }
        let item_type_supplied = item_type.is_some();
        let effective_type = item_type
            .map(ItemTypeArg::core)
            .unwrap_or(existing.item_type);
        let target_folder_id = if clear_folder {
            None
        } else {
            folder.or(existing.folder_id)
        };
        let step_up_auth = if existing.folder_id.is_none() && target_folder_id.is_some() {
            Some(collect_daemon_step_up_auth(cli, &client, false)?)
        } else {
            None
        };
        let password = if keep_password
            || (!options.prompt_password
                && (has_metadata_changes
                    || (!existing.has_password
                        && matches!(
                            effective_type,
                            ItemType::SecureNote | ItemType::PaymentCard | ItemType::Identity
                        ))))
        {
            None
        } else {
            Some(coyote_vault_daemon::protocol::SensitiveString::new(
                read_password("Entry Password / Secret: ")?.expose_secret(),
            ))
        };
        let update_details =
            item_type_supplied || options.prompt_secrets || rich_metadata_requested(options);
        let details = if update_details {
            build_daemon_update_details(
                cli,
                effective_type,
                options,
                existing
                    .details
                    .as_ref()
                    .filter(|_| existing.item_type == effective_type),
                options.prompt_secrets
                    || (item_type_supplied && existing.item_type != effective_type),
            )?
        } else {
            None
        };
        let custom_fields = if options.fields.is_empty()
            && options.url_fields.is_empty()
            && options.secret_fields.is_empty()
            && links.is_empty()
        {
            None
        } else {
            let mut merged: Vec<coyote_vault_daemon::protocol::CustomFieldInput> = existing
                .custom_fields
                .iter()
                .enumerate()
                .map(
                    |(index, field)| coyote_vault_daemon::protocol::CustomFieldInput {
                        label: field.label.clone(),
                        kind: field.kind,
                        value: field.value.clone(),
                        existing_index: Some(index),
                    },
                )
                .collect();
            for added in build_custom_fields(options, &[])? {
                let input = core_custom_field_to_daemon_input(&added);
                if let Some(slot) = merged.iter_mut().find(|entry| entry.label == input.label) {
                    *slot = input;
                } else {
                    merged.push(input);
                }
            }
            for link in &links {
                let input = core_custom_field_to_daemon_input(link);
                merged.retain(|entry| entry.label != input.label);
                merged.push(input);
            }
            Some(merged)
        };
        let totp = if clear_totp {
            Some(coyote_vault_daemon::protocol::SensitiveString::new(""))
        } else if options.totp {
            Some(coyote_vault_daemon::protocol::SensitiveString::new(
                read_password("TOTP Secret or otpauth:// URI: ")?.expose_secret(),
            ))
        } else {
            None
        };
        let resolved_personal_folder_id = if clear_personal_folder {
            None
        } else if let Some(explicit_pf) = personal_folder {
            Some(explicit_pf)
        } else if existing.personal_folder_id.is_some() {
            match client.request_detailed(&DaemonRequest::GetItemSummary { id: *id })? {
                DaemonResponse::ItemSummary { ref item } => item.personal_folder_id,
                _ => bail!("unexpected item summary response from daemon"),
            }
        } else {
            None
        };
        let effective_title = title.unwrap_or(&existing.title).to_owned();
        let effective_username = username.unwrap_or(&existing.username).to_owned();
        let effective_url = url.clone().or_else(|| existing.url.clone());
        let effective_favorite = if unfavorite {
            false
        } else {
            favorite || existing.favorite
        };
        let effective_tags = if clear_tags {
            Vec::new()
        } else if tags.is_empty() {
            existing.tags.clone()
        } else {
            tags.to_vec()
        };
        let response = if let Some(existing_auth) = step_up_auth {
            client.request_detailed(&DaemonRequest::UpdateItem {
                id: *id,
                title: effective_title,
                username: effective_username,
                password,
                item_type: effective_type,
                totp,
                details,
                custom_fields,
                url: effective_url,
                notes: notes.clone(),
                keep_existing_notes: notes.is_none(),
                folder_id: target_folder_id,
                favorite: effective_favorite,
                personal_folder_id: resolved_personal_folder_id,
                tags: effective_tags,
                step_up_auth: Some(existing_auth),
                require_step_up: require_step_up_override,
            })?
        } else {
            request_with_item_step_up_retry(cli, &client, |retry_auth| DaemonRequest::UpdateItem {
                id: *id,
                title: effective_title.clone(),
                username: effective_username.clone(),
                password: password.clone(),
                item_type: effective_type,
                totp: totp.clone(),
                details: details.clone(),
                custom_fields: custom_fields.clone(),
                url: effective_url.clone(),
                notes: notes.clone(),
                keep_existing_notes: notes.is_none(),
                folder_id: target_folder_id,
                favorite: effective_favorite,
                personal_folder_id: resolved_personal_folder_id,
                tags: effective_tags.clone(),
                step_up_auth: retry_auth,
                require_step_up: require_step_up_override,
            })?
        };
        if let DaemonResponse::ItemUpdated { revision } = response {
            println!("Updated {id} to revision {revision}");
        }
        return Ok(());
    }
    let mut session = unlock_session(cli)?;
    let existing = session.vault.get_item(id)?;
    if existing.trashed_at_unix.is_some() {
        bail!("restore item from Trash before editing");
    }
    if existing.folder_id.is_some() && clear_folder {
        bail!(
            "cannot clear shared folder on a shared item in place; run 'coyote folder unshare-item {id}' to create a personal copy and tombstone the shared item"
        );
    }
    if let (Some(existing_folder), Some(new_folder)) = (existing.folder_id, folder)
        && new_folder != existing_folder
    {
        bail!(
            "cannot reassign a shared-folder item in place; run 'coyote folder unshare-item {id}' or delete and re-add in destination"
        );
    }
    let item_type_supplied = item_type.is_some();
    let item_type = item_type
        .map(ItemTypeArg::core)
        .unwrap_or(existing.item_type);
    let password = if keep_password
        || (!options.prompt_password
            && (has_metadata_changes
                || (existing.password.is_empty()
                    && matches!(
                        item_type,
                        ItemType::SecureNote | ItemType::PaymentCard | ItemType::Identity
                    ))))
    {
        SecretString::from(existing.password.clone())
    } else {
        read_password("Entry Password / Secret: ")?
    };
    let update_details =
        item_type_supplied || options.prompt_secrets || rich_metadata_requested(options);
    let details = if update_details {
        build_details(
            cli,
            item_type,
            options,
            Some(&existing),
            true,
            options.prompt_secrets || (item_type_supplied && existing.item_type != item_type),
        )?
    } else {
        existing.details.clone()
    };
    let mut custom_fields = build_custom_fields(options, &existing.custom_fields)?;
    for link in links {
        custom_fields.retain(|field| field.label != link.label);
        custom_fields.push(link);
    }
    let mut totp = if clear_totp {
        None
    } else if options.totp {
        Some(Zeroizing::new(
            read_password("TOTP Secret or otpauth:// URI: ")?
                .expose_secret()
                .to_owned(),
        ))
    } else {
        existing.totp.clone().map(Zeroizing::new)
    };
    let mut record = make_record(
        title.unwrap_or(&existing.title).to_owned(),
        username.unwrap_or(&existing.username).to_owned(),
        password,
        url.clone().or_else(|| existing.url.clone()),
        notes.clone().or_else(|| existing.notes.clone()),
    )?;
    record.item_type = item_type;
    record.totp = totp.as_mut().map(|secret| std::mem::take(&mut **secret));
    record.details = details;
    record.custom_fields = custom_fields;
    record.folder_id = if clear_folder {
        None
    } else {
        folder.or(existing.folder_id)
    };
    record.favorite = if unfavorite {
        false
    } else {
        favorite || existing.favorite
    };
    record.personal_folder_id = if clear_personal_folder {
        None
    } else if let Some(explicit_pf) = personal_folder {
        Some(explicit_pf)
    } else if existing.personal_folder_id.is_some() {
        session.vault.get_item_summary(id)?.personal_folder_id
    } else {
        None
    };
    record.tags = if clear_tags {
        Vec::new()
    } else if tags.is_empty() {
        existing.tags.clone()
    } else {
        tags.to_vec()
    };
    record.trashed_at_unix = existing.trashed_at_unix;
    record.require_step_up = require_step_up_override.unwrap_or(existing.require_step_up);
    let revision = session.vault.update_item(id, &record)?;
    flush_cli_mutation_to_data_dir(&mut session)?;
    println!("Updated {id} to revision {revision}");
    Ok(())
}

/// Validates that an item tag slice contains at most `16` tags, each `1..=64` characters long and
/// free of control or bidirectional formatting characters.
///
/// # Arguments
/// * `tags` - Slice of user-supplied tag strings.
///
/// # Returns
/// `Ok(())` if all tags satisfy count, length, and character bounds, or an `anyhow::Error` otherwise.
pub(crate) fn validate_tag_list(tags: &[String]) -> anyhow::Result<()> {
    if tags.len() > 16 {
        bail!("use at most 16 tags per item");
    }
    if tags.iter().any(|tag| {
        !(1..=64).contains(&tag.chars().count())
            || tag.chars().any(|character| {
                character.is_control() || coyote_vault_core::envelope::is_bidi_control(character)
            })
    }) {
        bail!("each tag must contain 1–64 characters without control or directional formatting");
    }
    Ok(())
}

/// Parses `--link-field LABEL=TARGET_UUID` arguments into `CustomFieldKind::ItemLink` custom
/// fields after validating the label and requiring canonical lowercase UUID formatting.
///
/// # Arguments
/// * `inputs` - Slice of raw `LABEL=TARGET_UUID` strings passed on the CLI.
///
/// # Returns
/// `Ok(Vec<CustomField>)` containing validated `ItemLink` fields, or an `anyhow::Error` on
/// missing `=`, invalid labels, or non-canonical target UUIDs.
pub(crate) fn parse_link_fields(inputs: &[String]) -> anyhow::Result<Vec<CustomField>> {
    inputs
        .iter()
        .map(|input| {
            let (label, raw_target) = input
                .split_once('=')
                .context("--link-field requires LABEL=TARGET_UUID")?;
            let label = label.trim();
            let target = raw_target.trim();
            if !valid_cli_text(label, 128, false, false) {
                bail!("invalid linked-item field label");
            }
            let target_id = Uuid::parse_str(target).context("linked target must be a UUID")?;
            if target_id.to_string() != target {
                bail!("linked target UUID must use canonical lowercase formatting");
            }
            Ok(CustomField {
                label: label.to_owned(),
                kind: CustomFieldKind::ItemLink,
                value: target_id.to_string(),
            })
        })
        .collect()
}

/// Streams item summaries from an unlocked `coyoted` session in bounded `500`-item
/// [`DaemonRequest::QueryItems`] pages so 100,000+-item vaults never serialize or buffer a
/// monolithic `ListItems` IPC payload.
///
/// # Arguments
/// * `client` - Authenticated local [`DaemonClient`] connected to `coyoted`.
/// * `scope` - [`ItemQueryScope`] selecting active, shared-folder, category, or trashed items.
/// * `sort_by` - Wire sort order token (`"title_asc"` for active listings or `"trash_desc"` for Trash).
/// * `on_item` - Callback invoked sequentially for each [`ItemSummaryView`] in the paged stream.
///
/// # Returns
/// `Ok(())` once all pages have been streamed, or an `anyhow::Error` on IPC or authentication failure.
pub(crate) fn stream_daemon_query_items(
    client: &DaemonClient,
    scope: ItemQueryScope,
    sort_by: &str,
    mut on_item: impl FnMut(&ItemSummaryView),
) -> anyhow::Result<()> {
    let mut offset = 0usize;
    loop {
        let mut params = ItemQueryParams::default();
        params.scope = scope.clone();
        params.sort_by = sort_by.to_owned();
        params.offset = offset;
        params.limit = MAX_QUERY_ITEMS_LIMIT;
        let query = Box::new(params);
        match client.request_detailed(&DaemonRequest::QueryItems { query })? {
            DaemonResponse::QueriedItems { ref page } => {
                let count = page.items.len();
                for item in &page.items {
                    on_item(item);
                }
                offset = offset.saturating_add(count);
                if count == 0 || offset >= page.total_matched {
                    break;
                }
            }
            _ => bail!("unexpected coyoted QueryItems response"),
        }
    }
    Ok(())
}

/// Prints active vault item summaries streamed via paged [`DaemonRequest::QueryItems`] calls,
/// applying optional shared-folder and item-category filters without transferring trashed rows.
///
/// # Arguments
/// * `client` - Authenticated local [`DaemonClient`] connected to an unlocked `coyoted` session.
/// * `folder` - Optional shared-folder UUID filter.
/// * `item_type` - Optional CLI item category filter.
///
/// # Returns
/// `Ok(())` once every matching active item summary has been printed to `stdout`, or an `anyhow::Error` on IPC failure.
pub(crate) fn print_daemon_paged_item_list(
    client: &DaemonClient,
    folder: Option<Uuid>,
    item_type: Option<ItemTypeArg>,
) -> anyhow::Result<()> {
    let scope = match (folder, item_type) {
        (Some(folder_id), _) => ItemQueryScope::Shared { folder_id },
        (None, Some(kind)) => ItemQueryScope::Category {
            item_type: kind.core(),
        },
        (None, None) => ItemQueryScope::All,
    };
    stream_daemon_query_items(client, scope, "title_asc", |item| {
        if folder.is_some()
            && let Some(kind) = item_type
            && item.item_type != kind.core()
        {
            return;
        }
        println!(
            "{} | rev {} | {}{}{}{} ({}){}",
            item.id,
            item.revision,
            sanitize_terminal_line(&item.title),
            item_type_tag(item.item_type),
            if item.has_totp { " [2fa]" } else { "" },
            if item.has_passkey { " [passkey]" } else { "" },
            sanitize_terminal_line(&item.subtitle),
            if item.attachment_count > 0 {
                format!(" [files: {}]", item.attachment_count)
            } else {
                String::new()
            }
        );
    })
}

/// Executes `coyote trash` subcommands (`list`, `item`, `restore`, `empty`) via an unlocked
/// `coyoted` session over IPC or directly against a standalone `.vault` session flushed to the
/// Vault Data Folder.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `command` - Requested `TrashCommand` action.
///
/// # Returns
/// `Ok(())` after listing, trashing, restoring, or purging records, or an `anyhow::Error` on
/// unlock, missing-item, storage, or IPC failure.
pub(crate) fn trash_cli_command(cli: &Cli, command: &TrashCommand) -> anyhow::Result<()> {
    if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
        match command {
            TrashCommand::List => {
                stream_daemon_query_items(&client, ItemQueryScope::Trash, "trash_desc", |item| {
                    println!(
                        "{} | rev {} | {} | trashed {}",
                        item.id,
                        item.revision,
                        sanitize_terminal_line(&item.title),
                        item.trashed_at_unix.unwrap_or_default()
                    );
                })?;
                if let DaemonResponse::Files { ref files } =
                    client.request_detailed(&DaemonRequest::ListFiles {
                        folder_id: None,
                        attached_to: None,
                    })?
                {
                    for file in files.iter().filter(|file| file.trashed_at_unix.is_some()) {
                        println!(
                            "{} | rev {} | {} | trashed file",
                            file.id,
                            file.revision,
                            sanitize_terminal_line(&file.filename)
                        );
                    }
                }
            }
            TrashCommand::Item { id } => {
                if let DaemonResponse::ItemUpdated { revision } =
                    request_with_item_step_up_retry(cli, &client, |step_up_auth| {
                        DaemonRequest::TrashItem {
                            id: *id,
                            step_up_auth,
                        }
                    })?
                {
                    println!("Moved {id} to Trash at revision {revision}");
                }
            }
            TrashCommand::Restore { id } => {
                if let DaemonResponse::ItemUpdated { revision } =
                    client.request_detailed(&DaemonRequest::RestoreItem { id: *id })?
                {
                    println!("Restored {id} at revision {revision}");
                }
            }
            TrashCommand::Empty => {
                if let DaemonResponse::TrashEmptied { purged } =
                    client.request_detailed(&DaemonRequest::EmptyTrash)?
                {
                    println!("Permanently purged {purged} trashed record(s)");
                }
            }
        }
        return Ok(());
    }
    let mut session = unlock_session(cli)?;
    match command {
        TrashCommand::List => {
            for item in session
                .vault
                .list_summaries()?
                .into_iter()
                .filter(|item| item.trashed_at_unix.is_some())
            {
                println!(
                    "{} | rev {} | {} | trashed {}",
                    item.id,
                    item.revision,
                    sanitize_terminal_line(&item.title),
                    item.trashed_at_unix.unwrap_or_default()
                );
            }
            for file in session
                .vault
                .list_files()?
                .into_iter()
                .filter(|file| file.trashed_at_unix.is_some())
            {
                println!(
                    "{} | rev {} | {} | trashed file",
                    file.id,
                    file.revision,
                    sanitize_terminal_line(&file.filename)
                );
            }
        }
        TrashCommand::Item { id } => {
            let revision = session.vault.trash_item(id)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("Moved {id} to Trash at revision {revision}");
        }
        TrashCommand::Restore { id } => {
            let revision = session.vault.restore_item(id)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("Restored {id} at revision {revision}");
        }
        TrashCommand::Empty => {
            let purged = session.vault.empty_trash()?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("Permanently purged {purged} trashed record(s)");
        }
    }
    Ok(())
}

/// Builds `ItemDetailsInput` for a daemon-backed `coyote update`, preserving concealed stored
/// card numbers, CVVs, PINs, ID numbers, and SSH private keys (`None` secret fields) whenever
/// `prompt_rich_secrets` is `false` and no replacement file/secret was supplied.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments used when reading SSH key files.
/// * `item_type` - Effective `ItemType` after applying any `--item-type` flag.
/// * `options` - Structured `RichItemOptions` supplied on the CLI.
/// * `existing` - Optional redacted `ItemDetailsView` from `GetItem { reveal: false }` when the item type did not change.
/// * `prompt_rich_secrets` - `true` when concealed card/identity secrets should be prompted on TTY.
///
/// # Returns
/// `Ok(Some(ItemDetailsInput))` for rich item types, `Ok(None)` for `Login`/`SecureNote`, or an
/// `anyhow::Error` if file reading or TTY prompting fails.
pub(crate) fn build_daemon_update_details(
    cli: &Cli,
    item_type: ItemType,
    options: &RichItemOptions,
    existing: Option<&coyote_vault_daemon::protocol::ItemDetailsView>,
    prompt_rich_secrets: bool,
) -> anyhow::Result<Option<coyote_vault_daemon::protocol::ItemDetailsInput>> {
    use coyote_vault_daemon::protocol::{
        ApiCredentialDetailsInput, CardDetailsInput, IdentityDetailsInput, ItemDetailsInput,
        ItemDetailsView, SensitiveString, SshKeyDetailsInput,
    };
    match item_type {
        ItemType::Login | ItemType::SecureNote => Ok(None),
        ItemType::PaymentCard => {
            let current = match existing {
                Some(ItemDetailsView::PaymentCard(card)) => Some(card),
                _ => None,
            };
            let card_number = if prompt_rich_secrets {
                let raw = read_password("Card Number (blank keeps current): ")?;
                (!raw.expose_secret().is_empty()).then(|| SensitiveString::new(raw.expose_secret()))
            } else {
                None
            };
            let cvv = if prompt_rich_secrets {
                let raw = read_password("CVV (blank keeps current): ")?;
                (!raw.expose_secret().is_empty()).then(|| SensitiveString::new(raw.expose_secret()))
            } else {
                None
            };
            let pin = if prompt_rich_secrets {
                let raw = read_password("PIN (blank keeps current): ")?;
                (!raw.expose_secret().is_empty()).then(|| SensitiveString::new(raw.expose_secret()))
            } else {
                None
            };
            Ok(Some(ItemDetailsInput::PaymentCard(CardDetailsInput {
                cardholder_name: options
                    .cardholder
                    .clone()
                    .or_else(|| current.map(|card| card.cardholder_name.clone()))
                    .unwrap_or_default(),
                brand: options
                    .brand
                    .clone()
                    .or_else(|| current.and_then(|card| card.brand.clone())),
                card_number,
                expiry_month: options
                    .exp_month
                    .or_else(|| current.and_then(|card| card.expiry_month)),
                expiry_year: options
                    .exp_year
                    .or_else(|| current.and_then(|card| card.expiry_year)),
                cvv,
                pin,
                billing_zip: options
                    .billing_zip
                    .clone()
                    .or_else(|| current.and_then(|card| card.billing_zip.clone())),
            })))
        }
        ItemType::Identity => {
            let current = match existing {
                Some(ItemDetailsView::Identity(identity)) => Some(identity),
                _ => None,
            };
            let id_number = if prompt_rich_secrets {
                let raw = read_password("ID / Passport / SSN (blank keeps current): ")?;
                (!raw.expose_secret().is_empty()).then(|| SensitiveString::new(raw.expose_secret()))
            } else {
                None
            };
            Ok(Some(ItemDetailsInput::Identity(IdentityDetailsInput {
                full_name: options
                    .full_name
                    .clone()
                    .or_else(|| current.map(|id| id.full_name.clone()))
                    .unwrap_or_default(),
                email: options
                    .email
                    .clone()
                    .or_else(|| current.and_then(|id| id.email.clone())),
                phone: options
                    .phone
                    .clone()
                    .or_else(|| current.and_then(|id| id.phone.clone())),
                company: options
                    .company
                    .clone()
                    .or_else(|| current.and_then(|id| id.company.clone())),
                address_line1: options
                    .address
                    .clone()
                    .or_else(|| current.and_then(|id| id.address_line1.clone())),
                address_line2: current.and_then(|id| id.address_line2.clone()),
                city: options
                    .city
                    .clone()
                    .or_else(|| current.and_then(|id| id.city.clone())),
                state_or_region: options
                    .region
                    .clone()
                    .or_else(|| current.and_then(|id| id.state_or_region.clone())),
                postal_code: options
                    .postal_code
                    .clone()
                    .or_else(|| current.and_then(|id| id.postal_code.clone())),
                country: options
                    .country
                    .clone()
                    .or_else(|| current.and_then(|id| id.country.clone())),
                id_number,
            })))
        }
        ItemType::SshKey => {
            let current = match existing {
                Some(ItemDetailsView::SshKey(ssh)) => Some(ssh),
                _ => None,
            };
            let public_key = if let Some(path) = &options.public_key_file {
                read_text_file(cli, path)?.trim_end_matches('\n').to_owned()
            } else {
                current
                    .map(|ssh| ssh.public_key.clone())
                    .unwrap_or_default()
            };
            let private_key = if let Some(path) = &options.private_key_file {
                Some(SensitiveString::new(read_text_file(cli, path)?.as_str()))
            } else {
                None
            };
            Ok(Some(ItemDetailsInput::SshKey(SshKeyDetailsInput {
                public_key,
                private_key,
                fingerprint: options
                    .fingerprint
                    .clone()
                    .or_else(|| current.and_then(|ssh| ssh.fingerprint.clone())),
                key_type: options
                    .key_type
                    .clone()
                    .or_else(|| current.and_then(|ssh| ssh.key_type.clone())),
                ssh_agent_enabled: if options.ssh_agent {
                    true
                } else if options.no_ssh_agent {
                    false
                } else {
                    current.is_some_and(|ssh| ssh.ssh_agent_enabled)
                },
            })))
        }
        ItemType::ApiCredential => {
            let current = match existing {
                Some(ItemDetailsView::ApiCredential(api)) => Some(api),
                _ => None,
            };
            Ok(Some(ItemDetailsInput::ApiCredential(
                ApiCredentialDetailsInput {
                    access_key_id: options
                        .access_key_id
                        .clone()
                        .or_else(|| current.map(|api| api.access_key_id.clone()))
                        .unwrap_or_default(),
                    scope: options
                        .scope
                        .clone()
                        .or_else(|| current.and_then(|api| api.scope.clone())),
                    expires_at_unix: options
                        .expires_unix
                        .or_else(|| current.and_then(|api| api.expires_at_unix)),
                },
            )))
        }
    }
}

/// Drop-zeroizing guard for `(Uuid, String)` folder lists received from `archive_worker`.
pub(crate) struct ZeroizeCliFolderList(pub(crate) Vec<(Uuid, String)>);

impl Drop for ZeroizeCliFolderList {
    /// Zeroizes every folder name string in `self.0` before dropping the vector.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `()` after scrubbing folder name buffers.
    fn drop(&mut self) {
        for (_, name) in &mut self.0 {
            zeroize::Zeroize::zeroize(name);
        }
    }
}

/// Drop-zeroizing guard for lowercased Personal Folder name maps used during standalone CLI imports.
pub(crate) struct ZeroizeCliNameMap(pub(crate) BTreeMap<String, Uuid>);

impl Drop for ZeroizeCliNameMap {
    /// Zeroizes every lowercased folder-name key in `self.0` on drop.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `()` after draining and scrubbing all map keys.
    fn drop(&mut self) {
        for (mut key, _) in std::mem::take(&mut self.0) {
            zeroize::Zeroize::zeroize(&mut key);
        }
    }
}

/// Converts core `ItemDetails` into daemon IPC `ItemDetailsInput`, wrapping sensitive card,
/// identity, and SSH private-key strings in zeroizing `SensitiveString` fields.
///
/// # Arguments
/// * `details` - Core `ItemDetails` value assembled from CLI flags and TTY prompts.
///
/// # Returns
/// The corresponding `coyote_vault_daemon::protocol::ItemDetailsInput` payload for IPC requests.
pub(crate) fn core_details_to_daemon_input(
    details: &ItemDetails,
) -> coyote_vault_daemon::protocol::ItemDetailsInput {
    use coyote_vault_daemon::protocol::{
        ApiCredentialDetailsInput, CardDetailsInput, IdentityDetailsInput, ItemDetailsInput,
        SensitiveString, SshKeyDetailsInput,
    };
    match details {
        ItemDetails::PaymentCard(card) => ItemDetailsInput::PaymentCard(CardDetailsInput {
            cardholder_name: card.cardholder_name.clone(),
            brand: card.brand.clone(),
            card_number: Some(SensitiveString::new(&card.card_number)),
            expiry_month: card.expiry_month,
            expiry_year: card.expiry_year,
            cvv: card.cvv.as_deref().map(SensitiveString::new),
            pin: card.pin.as_deref().map(SensitiveString::new),
            billing_zip: card.billing_zip.clone(),
        }),
        ItemDetails::Identity(identity) => ItemDetailsInput::Identity(IdentityDetailsInput {
            full_name: identity.full_name.clone(),
            email: identity.email.clone(),
            phone: identity.phone.clone(),
            company: identity.company.clone(),
            address_line1: identity.address_line1.clone(),
            address_line2: identity.address_line2.clone(),
            city: identity.city.clone(),
            state_or_region: identity.state_or_region.clone(),
            postal_code: identity.postal_code.clone(),
            country: identity.country.clone(),
            id_number: identity.id_number.as_deref().map(SensitiveString::new),
        }),
        ItemDetails::SshKey(ssh) => ItemDetailsInput::SshKey(SshKeyDetailsInput {
            public_key: ssh.public_key.clone(),
            private_key: Some(SensitiveString::new(&ssh.private_key)),
            fingerprint: ssh.fingerprint.clone(),
            key_type: ssh.key_type.clone(),
            ssh_agent_enabled: ssh.ssh_agent_enabled,
        }),
        ItemDetails::ApiCredential(api) => {
            ItemDetailsInput::ApiCredential(ApiCredentialDetailsInput {
                access_key_id: api.access_key_id.clone(),
                scope: api.scope.clone(),
                expires_at_unix: api.expires_at_unix,
            })
        }
    }
}

/// Converts a core `CustomField` into a daemon IPC `CustomFieldInput` with its value wrapped in
/// `SensitiveString` and `existing_index` set to `None`.
///
/// # Arguments
/// * `field` - Core `CustomField` entry to serialize over IPC.
///
/// # Returns
/// A `coyote_vault_daemon::protocol::CustomFieldInput` ready for `AddItem` or `UpdateItem`.
pub(crate) fn core_custom_field_to_daemon_input(
    field: &CustomField,
) -> coyote_vault_daemon::protocol::CustomFieldInput {
    coyote_vault_daemon::protocol::CustomFieldInput {
        label: field.label.clone(),
        kind: field.kind,
        value: Some(coyote_vault_daemon::protocol::SensitiveString::new(
            &field.value,
        )),
        existing_index: None,
    }
}

/// Unlocks a standalone session and prints the current TOTP verification code (with remaining
/// validity seconds unless `code_only` is `true`) for item `id`.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `id` - UUID of the vault item holding a TOTP configuration.
/// * `code_only` - When `true`, prints only the raw numeric OTP code line for scripting.
///
/// # Returns
/// `Ok(())` after printing the generated TOTP code, or an `anyhow::Error` if unlock fails or the
/// item lacks a valid TOTP secret.
pub(crate) fn totp_cli_item(cli: &Cli, id: &Uuid, code_only: bool) -> anyhow::Result<()> {
    if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
        match request_with_item_step_up_retry(cli, &client, |step_up_auth| {
            DaemonRequest::GenerateTotp {
                id: *id,
                step_up_auth,
            }
        })? {
            DaemonResponse::TotpCode {
                ref code,
                seconds_remaining,
                ..
            } => {
                if code_only {
                    println!("{}", code.as_str());
                } else {
                    println!(
                        "TOTP: {} (expires in {}s)",
                        code.as_str(),
                        seconds_remaining
                    );
                }
                return Ok(());
            }
            _ => bail!("unexpected TOTP response from daemon"),
        }
    }
    let session = unlock_session(cli)?;
    let snapshot = session.vault.generate_totp(id)?;
    if code_only {
        println!("{}", snapshot.code.as_str());
    } else {
        println!(
            "TOTP: {} (expires in {}s)",
            snapshot.code.as_str(),
            snapshot.seconds_remaining
        );
    }
    Ok(())
}

/// Displays or clears the encrypted password history of item `id`, redacting historical passwords
/// unless `reveal` is `true` and delegating both reads and `clear` to an unlocked `coyoted`
/// session when active.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `id` - UUID of the target vault item.
/// * `reveal` - When `true`, prints historical passwords (terminal-sanitized) instead of `[REDACTED]`.
/// * `clear` - When `true`, permanently clears all historical passwords on `id`.
///
/// # Returns
/// `Ok(())` after printing or clearing the item's password history, or an `anyhow::Error` on
/// unlock, missing-item, sync, or IPC failure.
pub(crate) fn history_cli_item(
    cli: &Cli,
    id: &Uuid,
    reveal: bool,
    clear: bool,
) -> anyhow::Result<()> {
    if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
        if clear {
            if let DaemonResponse::ItemUpdated { revision } =
                request_with_item_step_up_retry(cli, &client, |step_up_auth| {
                    DaemonRequest::ClearPasswordHistory {
                        id: *id,
                        step_up_auth,
                    }
                })?
            {
                println!("Cleared password history for {id} at revision {revision}");
            }
            return Ok(());
        }
        if reveal {
            match request_with_item_step_up_retry(cli, &client, |step_up_auth| {
                DaemonRequest::GetPasswordHistory {
                    id: *id,
                    step_up_auth,
                }
            })? {
                DaemonResponse::PasswordHistory { ref entries } => {
                    println!("Password history: {} previous entry(s)", entries.len());
                    for entry in entries {
                        println!(
                            "{} | {}",
                            entry.replaced_at_unix,
                            sanitize_terminal_line(entry.password.as_str())
                        );
                    }
                    return Ok(());
                }
                _ => bail!("unexpected password history response from daemon"),
            }
        }
        // When `reveal == false`, inspect `GetPasswordHistory` only when `password_history_count > 0`
        // so `0`-entry history checks never charge a Velocity Guard slot.
        let count = match request_with_item_step_up_retry(cli, &client, |step_up_auth| {
            DaemonRequest::GetItem {
                id: *id,
                reveal: false,
                step_up_auth,
            }
        })? {
            DaemonResponse::Item { ref item } => item.password_history_count,
            _ => bail!("unexpected item response from daemon"),
        };
        if count == 0 {
            println!("Password history: 0 previous entry(s)");
            return Ok(());
        }
        match request_with_item_step_up_retry(cli, &client, |step_up_auth| {
            DaemonRequest::GetPasswordHistory {
                id: *id,
                step_up_auth,
            }
        })? {
            DaemonResponse::PasswordHistory { ref entries } => {
                println!("Password history: {} previous entry(s)", entries.len());
                for entry in entries {
                    println!("{} | [REDACTED — pass --reveal]", entry.replaced_at_unix);
                }
                return Ok(());
            }
            _ => bail!("unexpected password history response from daemon"),
        }
    }
    let mut session = unlock_session(cli)?;
    if clear {
        let revision = session.vault.clear_password_history(id)?;
        flush_cli_mutation_to_data_dir(&mut session)?;
        println!("Cleared password history for {id} at revision {revision}");
        return Ok(());
    }
    let record = session.vault.get_item(id)?;
    println!(
        "Password history: {} previous entry(s)",
        record.password_history.len()
    );
    for entry in &record.password_history {
        if reveal {
            println!(
                "{} | {}",
                entry.replaced_at_unix,
                sanitize_terminal_line(&entry.password)
            );
        } else {
            println!("{} | [REDACTED — pass --reveal]", entry.replaced_at_unix);
        }
    }
    Ok(())
}

/// Prints a `"<label>: <value>"` line to `stdout` with both label and optional value sanitized
/// against terminal control and bidirectional escape sequences.
///
/// # Arguments
/// * `label` - Field name prefix to display.
/// * `value` - Optional field text (`None` prints an empty value after the colon).
///
/// # Returns
/// `()` after writing the sanitized line to `stdout`.
pub(crate) fn print_optional(label: &str, value: Option<&str>) {
    println!(
        "{}: {}",
        sanitize_terminal_line(label),
        sanitize_terminal_line(value.unwrap_or(""))
    );
}

/// Prints a sensitive optional field to `stdout`, revealing the terminal-sanitized value only when
/// `reveal` is `true` and printing `[REDACTED]` whenever a non-empty value is concealed.
///
/// # Arguments
/// * `label` - Field label to display.
/// * `value` - Optional secret value (`None` prints an empty value).
/// * `reveal` - Whether secret contents may be written to `stdout`.
///
/// # Returns
/// `()` after writing the redacted or revealed field line to `stdout`.
pub(crate) fn print_optional_secret(label: &str, value: Option<&str>, reveal: bool) {
    match value {
        Some(value) if reveal => print_optional(label, Some(value)),
        Some(_) => println!("{}: [REDACTED]", sanitize_terminal_line(label)),
        None => print_optional(label, None),
    }
}

/// Renders type-specific `ItemDetailsView` fields returned by `coyoted` (`PaymentCard`,
/// `Identity`, `SshKey`, or `ApiCredential`) to `stdout`, honoring `reveal` redaction rules.
///
/// # Arguments
/// * `details` - Optional `ItemDetailsView` projected by the daemon.
/// * `reveal` - Whether concealed card numbers, CVVs, PINs, ID numbers, and SSH private keys are shown.
///
/// # Returns
/// `()` after printing all applicable detail lines.
pub(crate) fn print_daemon_item_details(
    details: Option<&coyote_vault_daemon::protocol::ItemDetailsView>,
    reveal: bool,
) {
    use coyote_vault_daemon::protocol::ItemDetailsView;
    match details {
        Some(ItemDetailsView::PaymentCard(card)) => {
            print_optional("Cardholder", Some(&card.cardholder_name));
            print_optional("Brand", card.brand.as_deref());
            if let Some(number) = &card.card_number {
                print_optional("Card Number", Some(number.as_str()));
            } else if let Some(last4) = &card.card_last4 {
                println!("Card Number: •••• {last4}");
            } else if card.has_card_number {
                println!("Card Number: [REDACTED]");
            } else {
                println!("Card Number: [NOT SET]");
            }
            print_optional_secret(
                "CVV",
                card.cvv
                    .as_ref()
                    .map(|value| value.as_str())
                    .or_else(|| (!reveal && card.has_cvv).then_some("")),
                reveal,
            );
            print_optional_secret(
                "PIN",
                card.pin
                    .as_ref()
                    .map(|value| value.as_str())
                    .or_else(|| (!reveal && card.has_pin).then_some("")),
                reveal,
            );
            print_optional("Billing ZIP", card.billing_zip.as_deref());
            if let Some((month, year)) = card.expiry_month.zip(card.expiry_year) {
                println!("Expiry: {month:02}/{year}");
            }
        }
        Some(ItemDetailsView::Identity(identity)) => {
            print_optional("Full name", Some(&identity.full_name));
            print_optional("Email", identity.email.as_deref());
            print_optional("Phone", identity.phone.as_deref());
            print_optional("Company", identity.company.as_deref());
            print_optional("Address", identity.address_line1.as_deref());
            print_optional("Address 2", identity.address_line2.as_deref());
            print_optional("City", identity.city.as_deref());
            print_optional("Region", identity.state_or_region.as_deref());
            print_optional("Postal code", identity.postal_code.as_deref());
            print_optional("Country", identity.country.as_deref());
            print_optional_secret(
                "ID / Passport / SSN",
                identity
                    .id_number
                    .as_ref()
                    .map(|value| value.as_str())
                    .or_else(|| (!reveal && identity.has_id_number).then_some("")),
                reveal,
            );
        }
        Some(ItemDetailsView::SshKey(ssh)) => {
            print_optional("Key type", ssh.key_type.as_deref());
            print_optional("Fingerprint", ssh.fingerprint.as_deref());
            println!(
                "Public key: {}",
                sanitize_terminal_multiline(&ssh.public_key)
            );
            if let Some(private_key) = &ssh.private_key {
                println!(
                    "Private key: {}",
                    sanitize_terminal_multiline(private_key.as_str())
                );
            } else if ssh.has_private_key {
                println!("Private key: [REDACTED]");
            } else {
                println!("Private key: [NOT SET]");
            }
        }
        Some(ItemDetailsView::ApiCredential(api)) => {
            print_optional("Access key ID", Some(&api.access_key_id));
            print_optional("Scope", api.scope.as_deref());
            if let Some(expires_at) = api.expires_at_unix {
                println!("Expires at: {expires_at}");
            }
        }
        None => {}
    }
}

/// Renders a standalone `VaultRecord` (including structured `ItemDetails`, custom fields, live
/// TOTP code when revealed, password-history count, URL, notes, folder, and timestamp) to `stdout`.
///
/// # Arguments
/// * `vault` - Unlocked `Vault` used to compute a live TOTP snapshot when `reveal` is `true`.
/// * `id` - UUID of the item being displayed.
/// * `record` - Decrypted `VaultRecord` to format.
/// * `reveal` - When `true`, prints terminal-sanitized secrets instead of `[REDACTED]` placeholders.
///
/// # Returns
/// `Ok(())` after printing the record, or an `anyhow::Error` if live TOTP generation fails during reveal.
pub(crate) fn print_record_details(
    vault: &Vault,
    id: &Uuid,
    record: &VaultRecord,
    reveal: bool,
) -> anyhow::Result<()> {
    println!("Title: {}", sanitize_terminal_line(&record.title));
    println!("Type: {}", item_type_name(record.item_type));
    print_optional("Username", Some(&record.username));
    if reveal {
        print_optional("Password / Secret", Some(&record.password));
    } else if record.password.is_empty() {
        println!("Password / Secret: [NOT SET]");
    } else {
        println!("Password / Secret: [REDACTED — pass --reveal or --password-only]");
    }
    match &record.details {
        Some(ItemDetails::PaymentCard(card)) => {
            print_optional("Cardholder", Some(&card.cardholder_name));
            print_optional("Brand", card.brand.as_deref());
            if reveal {
                print_optional("Card Number", Some(&card.card_number));
            } else if card.card_number.is_empty() {
                println!("Card Number: [NOT SET]");
            } else if let Some(last4) = card_last4(&card.card_number) {
                println!("Card Number: •••• {last4}");
            } else {
                println!("Card Number: [REDACTED]");
            }
            print_optional_secret("CVV", card.cvv.as_deref(), reveal);
            print_optional_secret("PIN", card.pin.as_deref(), reveal);
            print_optional("Billing ZIP", card.billing_zip.as_deref());
            if let Some((month, year)) = card.expiry_month.zip(card.expiry_year) {
                println!("Expiry: {month:02}/{year}");
            }
        }
        Some(ItemDetails::Identity(identity)) => {
            print_optional("Full name", Some(&identity.full_name));
            print_optional("Email", identity.email.as_deref());
            print_optional("Phone", identity.phone.as_deref());
            print_optional("Company", identity.company.as_deref());
            print_optional("Address", identity.address_line1.as_deref());
            print_optional("Address 2", identity.address_line2.as_deref());
            print_optional("City", identity.city.as_deref());
            print_optional("Region", identity.state_or_region.as_deref());
            print_optional("Postal code", identity.postal_code.as_deref());
            print_optional("Country", identity.country.as_deref());
            print_optional_secret("ID / Passport / SSN", identity.id_number.as_deref(), reveal);
        }
        Some(ItemDetails::SshKey(ssh)) => {
            print_optional("Key type", ssh.key_type.as_deref());
            print_optional("Fingerprint", ssh.fingerprint.as_deref());
            println!(
                "Public key: {}",
                sanitize_terminal_multiline(&ssh.public_key)
            );
            if reveal {
                println!(
                    "Private key: {}",
                    sanitize_terminal_multiline(&ssh.private_key)
                );
            } else if ssh.private_key.is_empty() {
                println!("Private key: [NOT SET]");
            } else {
                println!("Private key: [REDACTED]");
            }
        }
        Some(ItemDetails::ApiCredential(api)) => {
            print_optional("Access key ID", Some(&api.access_key_id));
            print_optional("Scope", api.scope.as_deref());
            if let Some(expires_at) = api.expires_at_unix {
                println!("Expires at: {expires_at}");
            }
        }
        None => {}
    }
    for field in &record.custom_fields {
        if field.kind == CustomFieldKind::Hidden && !reveal {
            println!("{}: [REDACTED]", sanitize_terminal_line(&field.label));
        } else {
            print_optional(&field.label, Some(&field.value));
        }
    }
    if let Some(totp) = &record.totp {
        if reveal {
            let snapshot = vault.generate_totp(id)?;
            println!(
                "TOTP: {} (expires in {}s)",
                snapshot.code.as_str(),
                snapshot.seconds_remaining
            );
            println!("TOTP secret: {}", sanitize_terminal_line(totp));
        } else {
            println!("TOTP: [CONFIGURED — run 'coyote totp <ID>' or pass --reveal]");
        }
    }
    println!(
        "Password history: {} previous entry(s)",
        record.password_history.len()
    );
    print_optional("URL", record.url.as_deref());
    if record.item_type == ItemType::SecureNote && !reveal {
        if record
            .notes
            .as_deref()
            .is_some_and(|notes| !notes.is_empty())
        {
            println!("Notes: [REDACTED — pass --reveal]");
        } else {
            println!("Notes: [NOT SET]");
        }
    } else {
        println!(
            "Notes: {}",
            sanitize_terminal_multiline(record.notes.as_deref().unwrap_or(""))
        );
    }
    if let Some(folder_id) = record.folder_id {
        println!("Folder: {folder_id}");
    }
    println!("Updated at: {}", record.updated_at_unix);
    Ok(())
}

/// Fetches and renders item `id` for `coyote get` through an unlocked `coyoted` IPC session,
/// matching standalone `print_record_details` formatting and enforcing `--password-only` terminal
/// control/BiDi safety.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments used for interactive Step-Up prompts.
/// * `client` - Connected `DaemonClient` holding the unlocked target profile.
/// * `id` - UUID of the vault item to display.
/// * `reveal` - When `true`, reveals secrets and generates a live TOTP code.
/// * `password_only` - When `true`, writes only the raw password bytes to `stdout`.
///
/// # Returns
/// `Ok(())` after rendering the item, or an `anyhow::Error` on IPC or terminal safety failure.
pub(crate) fn print_daemon_item_for_cli_get(
    cli: &Cli,
    client: &DaemonClient,
    id: &Uuid,
    reveal: bool,
    password_only: bool,
) -> anyhow::Result<()> {
    let DaemonResponse::Item { ref item } =
        request_with_item_step_up_retry(cli, client, |step_up_auth| DaemonRequest::GetItem {
            id: *id,
            reveal: reveal || password_only,
            step_up_auth,
        })?
    else {
        bail!("unexpected item response from daemon");
    };
    if password_only {
        let mut stdout = std::io::stdout();
        let raw_pw = item.password.as_ref().map_or("", |pw| pw.as_str());
        if stdout.is_terminal()
            && raw_pw
                .chars()
                .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
        {
            bail!(
                "refusing to write raw control or bidirectional characters to an interactive terminal with --password-only; pipe stdout or use --reveal"
            );
        }
        stdout.write_all(raw_pw.as_bytes())?;
        stdout.flush()?;
        return Ok(());
    }
    println!("Title: {}", sanitize_terminal_line(&item.title));
    println!("Type: {}", item_type_name(item.item_type));
    print_optional("Username", Some(&item.username));
    if reveal {
        print_optional(
            "Password / Secret",
            Some(item.password.as_ref().map_or("", |pw| pw.as_str())),
        );
    } else if item.has_password && item.item_type != ItemType::SecureNote {
        println!("Password / Secret: [REDACTED — pass --reveal or --password-only]");
    } else {
        println!("Password / Secret: [NOT SET]");
    }
    print_daemon_item_details(item.details.as_ref(), reveal);
    for field in &item.custom_fields {
        if let Some(value) = &field.value {
            print_optional(&field.label, Some(value.as_str()));
        } else {
            println!("{}: [REDACTED]", sanitize_terminal_line(&field.label));
        }
    }
    if let Some(ref pk) = item.passkey {
        println!(
            "Passkey: {} ({}, {})",
            sanitize_terminal_line(&pk.rp_id),
            sanitize_terminal_line(&pk.user_name),
            sanitize_terminal_line(&pk.algorithm)
        );
    }
    if item.has_totp {
        if reveal {
            if let DaemonResponse::TotpCode {
                ref code,
                seconds_remaining,
                ..
            } = request_with_item_step_up_retry(cli, client, |step_up_auth| {
                DaemonRequest::GenerateTotp {
                    id: *id,
                    step_up_auth,
                }
            })? {
                println!("TOTP: {} (expires in {seconds_remaining}s)", code.as_str());
            }
            if let Some(totp) = &item.totp {
                println!("TOTP secret: {}", sanitize_terminal_line(totp.as_str()));
            }
        } else {
            println!("TOTP: [CONFIGURED — run 'coyote totp <ID>' or pass --reveal]");
        }
    }
    println!(
        "Password history: {} previous entry(s)",
        item.password_history_count
    );
    print_optional("URL", item.url.as_deref());
    if item.item_type == ItemType::SecureNote && !reveal {
        if item.has_password {
            println!("Notes: [REDACTED — pass --reveal]");
        } else {
            println!("Notes: [NOT SET]");
        }
    } else {
        println!(
            "Notes: {}",
            sanitize_terminal_multiline(item.notes.as_deref().unwrap_or(""))
        );
    }
    if let Some(folder_id) = item.folder_id {
        println!("Folder: {folder_id}");
    }
    println!("Updated at: {}", item.updated_at_unix);
    Ok(())
}

/// Constructs a baseline `RecordKind::Real` (`ItemType::Login`, revision `1`) `VaultRecord`
/// stamped with the current Unix timestamp from `title`, `username`, `password`, `url`, and `notes`.
///
/// # Arguments
/// * `title` - Validated item title.
/// * `username` - Validated item username.
/// * `password` - Item password or primary secret wrapped in `SecretString`.
/// * `url` - Optional primary URL.
/// * `notes` - Optional multiline notes.
///
/// # Returns
/// `Ok(VaultRecord)` initialized with default metadata fields, or an `anyhow::Error` if the
/// system clock precedes `UNIX_EPOCH` or overflows `i64`.
pub(crate) fn make_record(
    title: String,
    username: String,
    password: SecretString,
    url: Option<String>,
    notes: Option<String>,
) -> anyhow::Result<VaultRecord> {
    let updated_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?;
    Ok(VaultRecord {
        kind: RecordKind::Real,
        revision: 1,
        title,
        username,
        password: password.expose_secret().to_owned(),
        item_type: coyote_vault_core::envelope::ItemType::Login,
        totp: None,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: coyote_vault_core::sync::HlcTimestamp::default(),
        url,
        notes,
        updated_at_unix: i64::try_from(updated_at_unix.as_secs())
            .context("system timestamp exceeds supported range")?,
        folder_id: None,
        favorite: false,
        personal_folder_id: None,
        tags: Vec::new(),
        trashed_at_unix: None,
        require_step_up: false,
        hlc: coyote_vault_core::sync::HlcTimestamp::default(),
        clocks: None,
        shared_folder: None,
        file: None,
        integration_settings: None,
        emergency_policy: None,
        guardian_pass: None,
        passkey: None,
    })
}
