// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Thin `coyote` TTY command-line client for profile-backed Vault Data Folder management,
//! zero-argument-leak interactive secret entry, hardware-token enrollment, and authenticated
//! `coyoted` IPC delegation.
//!
//! Architectural purpose & zero-argument-leak CLI workflow:
//! - Coordinates both live `coyoted` local AEAD IPC execution (delegating mutations, queries,
//!   `.1pux` archive imports, `Lookout` audits, and vault exports when the daemon holds the active
//!   profile or is invoked directly) and standalone `.vault` SQLite cache + `BlindSyncPool`
//!   operations when `coyoted` is offline or locked.
//! - Never accepts Master Passwords, entry secrets, hidden custom fields, Distress PINs, FIDO2
//!   PINs, `.kdbx` passwords, or `CYQ1` recovery codes via `argv` or environment variables; secrets
//!   are prompted on echo-disabled TTYs via `rpassword` or read from bounded zeroizing `stdin`
//!   streams (`--stdin`, `--fido2-pin-stdin`), while terminal output scrubs ANSI/OSC-52 control and
//!   bidirectional spoofing characters.
//! - Binds every vault profile in `state_dir/profiles.json` to a mandatory user-selected Vault Data
//!   Folder (`<data_dir>`), stores private `.vault` caches under `state_dir/vaults/<profile_id>.vault`,
//!   enforces a permanent 512-bit (`.key`) Device Key (in the OS keychain or a `0600` file outside
//!   every Vault Data Folder), and flushes standalone deltas plus quantized `512 KiB` decoy chaff.
//! - Preserves coercion, Velocity Guard, and Step-Up invariants across standalone and IPC paths:
//!   evaluates pre-authentication Emergency Distress PIN verifiers before normal slot unlock,
//!   cold-locks any soft-locked `coyoted` capsule before standalone credential/slot/recovery/Distress
//!   mutations, requires explicit `StepUpAuth` for `Lookout`, exports, and shared-folder transitions,
//!   and hardens OS crash-dump and debugger attachment posture before parsing arguments.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
    )
)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, anyhow, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use coyote_vault_core::{
    VaultError,
    envelope::{
        ApiCredentialDetails, CardDetails, CustomField, CustomFieldKind, IdentityDetails,
        ItemDetails, ItemType, RecordKind, SshKeyDetails, VaultRecord, card_last4,
    },
    files::{
        DEFAULT_MIME_TYPE, FileMetadataPatch, MAX_FILE_BYTES, NewFileInput, validate_filename,
        validate_mime_type,
    },
    hardware::{HardwareKeyProvider, YubiKeyConfig, YubiKeyOtpSlot},
    keyfile::{
        MAX_KEYFILE_BYTES, check_keyfile_permissions, derive_keyfile_slices_factor,
        derive_keyfiles_factor, generate_keyfile_bytes,
    },
    memory::LockedKey,
    pqc::RecipientKeyBundle,
    recovery_qr::{open_recovery_qr, render_qr_unicode, seal_recovery_seed},
    sharing::{FolderInviteEnvelope, SharedFolderSyncBundle},
    storage::{
        KeySlotSummary, NewSlotEnrollment, OwnedSlotEnrollment, UnlockFactors, Vault,
        validate_folder_name, validate_slot_label,
    },
    sync::{
        CloudSyncFrame, MAX_APPLIED_OP_IDS, SYNC_CHURN_CHAFF_COUNT, derive_sync_root_key,
        new_chaff_object_with_bytes, open_cas_blob,
    },
};
use coyote_vault_daemon::{
    DaemonClient, DaemonErrorKind, DaemonRequest, DaemonResponse, ExportFormat, StepUpAuth,
    VaultProfileEntry, VaultProfileRegistry,
    biometrics::{
        BiometricProvider, SystemBiometricProvider, create_private_directory,
        enroll_biometric_slot, revoke_biometric_slot, unlock_with_biometric_slot,
    },
    hardware::SystemHardwareProvider,
    ipc::{DaemonClientError, default_runtime_dir, default_state_dir},
    keychain::{
        KeychainProvider, SystemKeychainProvider, keychain_directory, load_slot_locked_key,
    },
    profiles::{
        default_profile_cache_path, default_profile_key_path, derive_default_display_name,
        keys_directory, path_overlaps_root, paths_equal, profiles_file_path,
        reject_key_path_inside_data_dirs, resolve_connect_data_dir, resolve_with_existing_ancestor,
        validate_data_dir_isolation, validate_profile_display_name, vaults_directory,
    },
    protocol::{
        FactorCredentials, ItemQueryParams, ItemQueryScope, ItemSummaryView, MAX_QUERY_ITEMS_LIMIT,
    },
    sync_transport::{BlindSyncPool, is_invalid_peer_bundle_error, read_sync_object_for_bytes},
};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

mod cli_args;
mod cli_browser_ssh_cxf;
mod cli_emergency_distress;
mod cli_folders_drop;
mod cli_items_files;
mod secret_inject;

use crate::cli_args::*;
use crate::cli_browser_ssh_cxf::*;
use crate::cli_emergency_distress::*;
use crate::cli_folders_drop::*;
use crate::cli_items_files::*;

const NOTICE_TEXT: &str = include_str!("../NOTICE");
const UPDATE_REQUIRED_BANNER: &str =
    "This vault folder uses a newer Coyote storage format. Update Coyote to continue syncing.";
const DATA_DIR_GUIDANCE: &str = "Choose a Vault Data Folder. Pick a folder inside iCloud Drive, Dropbox, OneDrive, Syncthing, or a network drive to sync across devices and back up automatically, or pick a local folder for single-device storage.";
const FIDO2_RP_ID: &str = "coyote.local";

/// Entry point for the `coyote` binary: suppresses core dumps, parses CLI flags, dispatches the
/// requested command, and formats anti-harvesting cold-lock or format-upgrade alerts on error.
///
/// Checks `std::env::args_os()` before Clap parsing for a short-lived, zero-`DEK`
/// `--internal-parse-archive <1pux|kdbx>` invocation so standalone `cargo install coyote-vault-cli`
/// installs can spawn `coyote` itself as an isolated archive-worker subprocess without requiring
/// `coyoted` on disk.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Some(Ok(()))` or `Some(Err(...))` when `--internal-parse-archive` was requested and handled,
/// or `None` for normal interactive/CLI subcommand execution.
fn maybe_run_internal_archive_worker_from_args() -> Option<anyhow::Result<()>> {
    let args = std::env::args_os().collect::<Vec<_>>();
    let first = args.get(1).and_then(|arg| arg.to_str())?;
    if first == "--internal-parse-archive" {
        if args.len() != 3 {
            return Some(Err(anyhow!("unsupported internal archive parser format")));
        }
        let Some(kind) = args.get(2).and_then(|arg| arg.to_str()) else {
            return Some(Err(anyhow!("unsupported internal archive parser format")));
        };
        return Some(
            coyote_vault_daemon::archive_worker::run_archive_worker_stdio(kind)
                .map_err(|msg| anyhow!(msg)),
        );
    }
    if let Some(kind) = first.strip_prefix("--internal-parse-archive=") {
        if args.len() != 2 {
            return Some(Err(anyhow!("unsupported internal archive parser format")));
        }
        return Some(
            coyote_vault_daemon::archive_worker::run_archive_worker_stdio(kind)
                .map_err(|msg| anyhow!(msg)),
        );
    }
    None
}

/// Binary entry point for `coyote`: suppresses core dumps, handles isolated self-spawned archive
/// worker invocations (`--internal-parse-archive`), parses CLI arguments, and dispatches `run_cli`.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(())` when the subcommand completes cleanly, or an `anyhow::Error` (after emitting any
/// required security or upgrade banner to `stderr`) when execution fails.
fn main() -> anyhow::Result<()> {
    harden_process_at_startup()?;
    if let Some(worker_result) = maybe_run_internal_archive_worker_from_args() {
        return worker_result;
    }
    let cli = Cli::parse();
    if let Err(error) = run_cli(&cli) {
        if let Some(child_exit) = error.downcast_ref::<secret_inject::ChildExitCode>() {
            let code = child_exit.0;
            drop(error);
            std::process::exit(code);
        }
        if error
            .downcast_ref::<DaemonClientError>()
            .is_some_and(|err| err.kind() == Some(DaemonErrorKind::HarvestLocked))
        {
            const HARVEST_BANNER: &str = "Security alert: Rapid automated secret access was blocked and your vault was immediately cold-locked. Unlock with your Master Password to review affected items.";
            eprintln!("{HARVEST_BANNER}");
            bail!("{HARVEST_BANNER}");
        }
        if error
            .downcast_ref::<VaultError>()
            .is_some_and(|err| matches!(err, VaultError::UpdateRequired { .. }))
            || error
                .downcast_ref::<DaemonClientError>()
                .is_some_and(|err| err.kind() == Some(DaemonErrorKind::UpdateRequired))
        {
            eprintln!("{UPDATE_REQUIRED_BANNER}");
            bail!("{UPDATE_REQUIRED_BANNER}");
        }
        return Err(error);
    }
    Ok(())
}

/// Dispatches the parsed top-level `Cli` command to either an unlocked `coyoted` daemon over IPC
/// or a standalone `.vault` session backed by the selected profile's Vault Data Folder.
///
/// # Arguments
/// * `cli` - Parsed global flags and subcommand selection.
///
/// # Returns
/// `Ok(())` after executing and flushing the requested subcommand, or an `anyhow::Error` on
/// validation, authentication, filesystem, sync, or IPC failure.
fn run_cli(cli: &Cli) -> anyhow::Result<()> {
    match &cli.command {
        Command::Notice => {
            print!("{NOTICE_TEXT}");
            Ok(())
        }
        Command::Profiles => list_cli_profiles(cli),
        Command::Keyfile {
            command: KeyfileCommand::Generate { path },
        } => {
            if path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_none_or(|ext| !ext.eq_ignore_ascii_case("key"))
            {
                bail!("keyfile destination must end in .key");
            }
            let state_dir = cli_sync_state_dir(cli)?;
            let registry = VaultProfileRegistry::load(&state_dir)?;
            reject_key_path_inside_data_dirs(path, None, &registry)?;
            let resolved = validate_new_cli_output(path)?;
            reject_key_path_inside_data_dirs(&resolved, None, &registry)?;
            reject_protected_cli_path(cli, path, &registry, true)?;
            reject_protected_cli_path(cli, &resolved, &registry, true)?;
            generate_keyfile(&resolved)?;
            println!("Generated keyfile: {}", path.display());
            Ok(())
        }
        Command::Keyfile {
            command: KeyfileCommand::ExportBackup { out },
        } => export_keyfile_backup_cli(cli, out),
        Command::Keyfile {
            command:
                KeyfileCommand::QrExport {
                    out,
                    acknowledge_tradeoff,
                },
        } => export_recovery_qr(cli, out.as_deref(), *acknowledge_tradeoff),
        Command::ImportKdbx {
            kdbx_path,
            kdbx_key_file,
            include_recycle_bin,
            no_group_folders,
            dry_run,
        } => import_kdbx_cli(
            cli,
            kdbx_path,
            kdbx_key_file.as_deref(),
            *include_recycle_bin,
            !*no_group_folders,
            *dry_run,
        ),
        Command::Import1Pux {
            input_path,
            no_vault_folders,
            skip_archived,
            skip_trashed,
            dry_run,
        } => import_1pux_cli(
            cli,
            input_path,
            !*no_vault_folders,
            !*skip_archived,
            !*skip_trashed,
            *dry_run,
        ),
        Command::ImportCxf {
            input_path,
            dry_run,
        } => import_cxf_cli(cli, input_path, *dry_run),
        Command::Biometric { command } => biometric_command(cli, command),
        Command::Distress { command } => distress_command(cli, command),
        Command::Drop { command } => drop_command(cli, command),
        Command::SshAgent { command } => ssh_agent_command(cli, command),
        Command::Run {
            env,
            no_redact,
            command,
        } => secret_inject::run_secret_command(cli, env, *no_redact, command),
        Command::Inject { input, out, stdout } => {
            secret_inject::run_inject_command(cli, input, out.as_deref(), *stdout)
        }
        Command::Emergency { command } => emergency_command(cli, command),
        Command::Browser { command } => browser_command(cli, command),
        Command::Daemon { command } => daemon_command(cli, command),
        Command::Sync { command } => sync_command(cli, command.as_ref()),
        Command::Folder { command } => folder_command(cli, command),
        Command::PersonalFolder { command } => personal_folder_command(cli, command),
        Command::File { command } => file_command(cli, command),
        Command::Init {
            data_dir,
            name,
            label,
            generate_key_file,
            keychain,
            no_keychain,
            save_kit,
            yubikey_slot,
            yubikey_fido2,
        } => init(
            cli,
            InitCliOptions {
                data_dir,
                name: name.as_deref(),
                label,
                generate_key_file: *generate_key_file,
                explicit_keychain: *keychain,
                no_keychain: *no_keychain,
                save_kit: save_kit.as_deref(),
                yubikey_slot: *yubikey_slot,
                yubikey_fido2: *yubikey_fido2,
            },
        ),
        Command::Connect {
            data_dir,
            name,
            code_file,
            keychain,
            no_keychain,
            stdin,
        } => connect_cli(
            cli,
            ConnectCliOptions {
                data_dir,
                name: name.as_deref(),
                code_file: code_file.as_deref(),
                explicit_keychain: *keychain,
                no_keychain: *no_keychain,
                use_stdin: *stdin,
            },
        ),
        Command::Add {
            title,
            username,
            item_type,
            rich,
            url,
            notes,
            folder,
            favorite,
            tags,
            personal_folder,
            generate_ssh_key,
            ssh_key_type,
            require_step_up,
        } => add_cli_item(
            cli,
            title,
            username.as_deref(),
            *item_type,
            rich,
            url,
            notes,
            *folder,
            *favorite,
            tags,
            *personal_folder,
            *generate_ssh_key,
            ssh_key_type.core(),
            *require_step_up,
        ),
        Command::Update {
            id,
            title,
            username,
            item_type,
            rich,
            keep_password,
            clear_totp,
            url,
            notes,
            folder,
            clear_folder,
            favorite,
            tags,
            personal_folder,
            unfavorite,
            clear_personal_folder,
            clear_tags,
            link_fields,
            require_step_up,
            no_require_step_up,
        } => update_cli_item(
            cli,
            id,
            title.as_deref(),
            username.as_deref(),
            *item_type,
            rich,
            *keep_password,
            *clear_totp,
            url,
            notes,
            *folder,
            *clear_folder,
            *favorite,
            tags,
            *personal_folder,
            *unfavorite,
            *clear_personal_folder,
            *clear_tags,
            link_fields,
            if *require_step_up {
                Some(true)
            } else if *no_require_step_up {
                Some(false)
            } else {
                None
            },
        ),
        Command::List { folder, item_type } => {
            if cli.key_file.is_empty()
                && !cli.yubikey
                && cli.yubikey_serial.is_none()
                && !cli.fido2_pin_stdin
                && cli.target_slot_id.is_none()
                && let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)?
            {
                return print_daemon_paged_item_list(&client, *folder, *item_type);
            }
            let session = unlock_session(cli)?;
            for summary in session
                .vault
                .list_summaries()?
                .into_iter()
                .filter(|summary| summary.trashed_at_unix.is_none())
                .filter(|summary| folder.is_none_or(|folder| summary.folder_id == Some(folder)))
                .filter(|summary| {
                    item_type.is_none_or(|item_type| summary.item_type == item_type.core())
                })
            {
                println!(
                    "{} | rev {} | {}{}{}{} ({}){}",
                    summary.id,
                    summary.revision,
                    sanitize_terminal_line(&summary.title),
                    item_type_tag(summary.item_type),
                    if summary.has_totp { " [2fa]" } else { "" },
                    if summary.has_passkey {
                        " [passkey]"
                    } else {
                        ""
                    },
                    sanitize_terminal_line(&summary.subtitle),
                    if summary.attachment_count > 0 {
                        format!(" [files: {}]", summary.attachment_count)
                    } else {
                        String::new()
                    }
                );
            }
            Ok(())
        }
        Command::Get {
            id,
            reveal,
            password_only,
        } => {
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                return print_daemon_item_for_cli_get(cli, &client, id, *reveal, *password_only);
            }
            let session = unlock_session(cli)?;
            let record = session.vault.get_item(id)?;
            if *password_only {
                let mut stdout = std::io::stdout();
                if stdout.is_terminal()
                    && record.password.chars().any(|ch| {
                        ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch)
                    })
                {
                    bail!(
                        "refusing to write raw control or bidirectional characters to an interactive terminal with --password-only; pipe stdout or use --reveal"
                    );
                }
                stdout.write_all(record.password.as_bytes())?;
                stdout.flush()?;
                return Ok(());
            }
            print_record_details(&session.vault, id, &record, *reveal)
        }
        Command::Totp { id, code_only } => totp_cli_item(cli, id, *code_only),
        Command::History { id, reveal, clear } => history_cli_item(cli, id, *reveal, *clear),
        Command::Delete { id } => {
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                request_with_item_step_up_retry(cli, &client, |step_up_auth| {
                    DaemonRequest::DeleteItem {
                        id: *id,
                        step_up_auth,
                    }
                })?;
                println!("Deleted {id}");
                return Ok(());
            }
            let mut session = unlock_session(cli)?;
            session.vault.delete_item(id)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
            println!("Deleted {id}");
            Ok(())
        }
        Command::Trash { command } => trash_cli_command(cli, command),
        Command::RotatePassword => rotate_password(cli),
        Command::RecoveryKit => export_recovery_qr(cli, None, true),
        Command::RotateRecoveryKit => rotate_recovery_cli(cli),
        Command::Lookout { biometric } => lookout_cli(cli, *biometric),
        Command::Export {
            format,
            out,
            include_trashed,
            biometric,
        } => export_vault_cli(cli, format.into_daemon(), out, *include_trashed, *biometric),
        Command::ExportPubkey { out } => {
            if let Some(path) = out {
                validate_json_output(cli, path)?;
            }
            let bundle =
                if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                    match client.request_detailed(&DaemonRequest::ExportPubkey)? {
                        DaemonResponse::PublicKey { ref public_key } => public_key.clone(),
                        _ => bail!("unexpected public key response from daemon"),
                    }
                } else {
                    let session = unlock_session(cli)?;
                    RecipientKeyBundle::from_public_key(session.vault.public_key())
                };
            let fp = bundle.to_public_key()?.short_fingerprint();
            let grouped_fp = format_grouped_fingerprint(&fp);
            let json = serde_json::to_string_pretty(&bundle)?;
            if let Some(path) = out {
                write_json_output(path, &json)?;
                println!("Exported authenticated public key to {}", path.display());
                println!("Fingerprint: {fp} ({grouped_fp})");
            } else {
                println!("{json}");
                eprintln!("Fingerprint: {fp} ({grouped_fp})");
            }
            Ok(())
        }
        Command::Slot {
            command: SlotCommand::List,
        } => {
            if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
                match client.request_detailed(&DaemonRequest::ListSlots)? {
                    DaemonResponse::Slots { ref slots } => {
                        for slot in slots {
                            let mut factors = vec!["password".to_owned()];
                            if slot.requires_keyfile {
                                factors.push("keyfile".into());
                            }
                            if let Some(ref yk_label) = slot.yubikey_factor_label {
                                factors.push(yk_label.clone());
                            } else if slot.has_yubikey {
                                factors.push("yubikey".into());
                            }
                            let active_marker = if slot.active { " [ACTIVE]" } else { "" };
                            println!(
                                "{} | {} | factors: {} | created {}{}",
                                slot.slot_id,
                                sanitize_terminal_line(&slot.label),
                                factors.join(" + "),
                                slot.created_at_unix,
                                active_marker
                            );
                        }
                        return Ok(());
                    }
                    _ => bail!("unexpected slot list response from daemon"),
                }
            }
            let session = unlock_session(cli)?;
            let active = session.vault.unlocked_via_slot_id();
            for slot in session.vault.list_slots()? {
                print_slot(&slot, active);
            }
            Ok(())
        }
        Command::Slot {
            command:
                SlotCommand::Add {
                    label,
                    new_key_files,
                    generate_key_file,
                    reuse_current_keyfiles,
                    yubikey_slot,
                    new_yubikey_serial,
                    yubikey_fido2,
                },
        } => slot_add(
            cli,
            NewSlotOptions {
                label,
                new_key_files,
                generate_key_file: generate_key_file.as_deref(),
                reuse_current_keyfiles: *reuse_current_keyfiles,
                yubikey_slot: *yubikey_slot,
                new_yubikey_serial: *new_yubikey_serial,
                yubikey_fido2: *yubikey_fido2,
            },
        ),
        Command::Slot {
            command:
                SlotCommand::Revoke {
                    slot_id,
                    allow_active,
                },
        } => {
            if probe_unlocked_daemon_for_cli_profile(cli)?.is_some() {
                bail!(
                    "coyoted currently has this vault profile unlocked; lock coyoted first ('coyote daemon lock') before modifying unlock slots from the standalone CLI"
                );
            }
            let mut session = unlock_session(cli)?;
            cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;
            let active = session.vault.unlocked_via_slot_id();
            if *slot_id == active && !*allow_active {
                bail!(
                    "refusing to revoke the currently active unlock slot ({slot_id}); unlock with another slot first or pass --allow-active"
                );
            }
            let state_dir = cli.state_dir.clone().or_else(|| default_state_dir().ok());
            let slots = session.vault.list_slots()?;
            let target = slots
                .iter()
                .find(|slot| &slot.slot_id == slot_id)
                .ok_or(VaultError::SlotNotFound(*slot_id))?;
            let target_is_biometric = target.label.starts_with("biometric:")
                || state_dir.as_ref().is_some_and(|dir| {
                    coyote_vault_daemon::biometrics::biometric_file(dir, slot_id).is_file()
                });
            if !target_is_biometric {
                let remaining_human = slots
                    .iter()
                    .filter(|slot| {
                        &slot.slot_id != slot_id
                            && !slot.label.starts_with("biometric:")
                            && state_dir.as_ref().is_none_or(|dir| {
                                !coyote_vault_daemon::biometrics::biometric_file(dir, &slot.slot_id)
                                    .is_file()
                            })
                    })
                    .count();
                if remaining_human == 0 {
                    return Err(VaultError::LastUnlockSlot.into());
                }
            }
            let factors = UnlockFactors {
                master_password: &session.master_password,
                keyfile_factor: &session.keyfile_factor,
                hardware_provider: session
                    .hardware_provider
                    .as_ref()
                    .map(|provider| provider as &dyn HardwareKeyProvider),
                target_slot_id: Some(active),
            };
            let biometric_os_secret_removed = if target_is_biometric && state_dir.is_some() {
                let dir = state_dir.as_ref().ok_or_else(|| {
                    anyhow!("biometric state directory is unavailable for slot revocation")
                })?;
                let had_local_file =
                    coyote_vault_daemon::biometrics::biometric_file(dir, slot_id).is_file();
                let biometric = SystemBiometricProvider::new(dir.clone());
                revoke_biometric_slot(&mut session.vault, factors, dir, &biometric, slot_id)?;
                had_local_file || biometric.delete_biometric_secret(slot_id).is_ok()
            } else {
                session.vault.revoke_slot(factors, slot_id)?;
                false
            };
            if let Ok(keychain) = system_keychain(cli) {
                let os_secret_removed = if target_is_biometric {
                    biometric_os_secret_removed
                } else {
                    keychain.delete_slot_key(slot_id).is_ok()
                };
                if os_secret_removed && let Some(ref dir) = state_dir {
                    coyote_vault_daemon::distress::unregister_revoked_slot(
                        dir,
                        &keychain,
                        &session.profile.cache_vault_path,
                        slot_id,
                    );
                }
            }
            println!("Revoked unlock slot {slot_id}");
            Ok(())
        }
    }
}

/// Loads `profiles.json` from the CLI state directory and prints every registered vault profile
/// in recency order with terminal-sanitized display names and Vault Data Folder paths.
///
/// # Arguments
/// * `cli` - Parsed CLI flags providing an optional `--state-dir` override.
///
/// # Returns
/// `Ok(())` after printing the profile table, or an `anyhow::Error` if the state directory or
/// registry cannot be loaded.
fn list_cli_profiles(cli: &Cli) -> anyhow::Result<()> {
    let state_dir = cli_sync_state_dir(cli)?;
    let registry = VaultProfileRegistry::load(&state_dir)?;
    for entry in registry.ordered() {
        println!(
            "{} | {} | {} | opened {}",
            entry.profile_id,
            sanitize_terminal_line(&entry.display_name),
            sanitize_terminal_line(&entry.data_dir.display().to_string()),
            entry.last_opened_unix
        );
    }
    Ok(())
}

/// Resolves the target `VaultProfileEntry` from `--profile`, `--cache-path`, or the most recently
/// opened entry in `profiles.json`, applying any explicit `--cache-path` override.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments containing profile and cache overrides.
///
/// # Returns
/// `Ok(VaultProfileEntry)` for the selected profile, or an `anyhow::Error` if no profile is
/// registered or the selector matches nothing.
fn resolve_cli_profile(cli: &Cli) -> anyhow::Result<VaultProfileEntry> {
    let state_dir = cli_sync_state_dir(cli)?;
    let registry = VaultProfileRegistry::load(&state_dir)?;
    let mut entry = if let Some(selector) = cli.profile.as_deref() {
        registry
            .find_by_selector(selector)
            .cloned()
            .ok_or_else(|| anyhow!("no registered vault profile matches '{selector}'"))?
    } else if let Some(cache_path) = cli.cache_path.as_deref() {
        registry
            .find_by_cache_path(cache_path)
            .cloned()
            .ok_or_else(|| {
                anyhow!(
                    "no registered vault profile matches cache path {}",
                    cache_path.display()
                )
            })?
    } else {
        registry.most_recent().cloned().ok_or_else(|| {
            anyhow!(
                "no vault profile configured yet; run 'coyote init --data-dir <DIR>' or 'coyote connect --data-dir <DIR>'"
            )
        })?
    };
    if let Some(cache_override) = cli.cache_path.as_ref() {
        let Some(owner) = registry.find_by_cache_path(cache_override) else {
            bail!(
                "no registered vault profile matches cache path {}",
                cache_override.display()
            );
        };
        if owner.profile_id != entry.profile_id {
            bail!(
                "--cache-path {} belongs to registered profile '{}' and conflicts with --profile '{}'",
                cache_override.display(),
                sanitize_terminal_line(&owner.display_name),
                sanitize_terminal_line(&entry.display_name)
            );
        }
        entry.cache_vault_path = resolve_with_existing_ancestor(cache_override)?;
    }
    Ok(entry)
}

/// Dispatches a `DaemonRequest` for a vault item and, if `coyoted` responds with
/// `DaemonErrorKind::StepUpRequired`, prompts the user for Step-Up verification once and retries.
///
/// # Arguments
/// * `cli` - Parsed global CLI options for interactive Step-Up collection.
/// * `client` - Authenticated `DaemonClient` connection to `coyoted`.
/// * `build_req` - Closure constructing the `DaemonRequest` with an optional `StepUpAuth`.
///
/// # Returns
/// `DaemonResponse` from the initial or retried call, or an `anyhow::Error` on failure.
fn request_with_item_step_up_retry(
    cli: &Cli,
    client: &DaemonClient,
    mut build_req: impl FnMut(Option<StepUpAuth>) -> DaemonRequest,
) -> anyhow::Result<DaemonResponse> {
    match client.request_detailed(&build_req(None)) {
        Ok(resp) => Ok(resp),
        Err(err)
            if err.kind()
                == Some(coyote_vault_daemon::protocol::DaemonErrorKind::StepUpRequired) =>
        {
            let auth = collect_daemon_step_up_auth(cli, client, false)?;
            Ok(client.request_detailed(&build_req(Some(auth)))?)
        }
        Err(err) => Err(err.into()),
    }
}

/// Normalizes all user-supplied `--key-file` paths into absolute filesystem paths before sending
/// them to `coyoted`, which may run with a different working directory.
///
/// # Arguments
/// * `cli` - Parsed CLI flags containing zero or more `--key-file` paths.
///
/// # Returns
/// A `Vec<PathBuf>` of canonicalized or current-directory-joined absolute `.key` paths.
fn daemon_keyfile_paths(cli: &Cli) -> Vec<PathBuf> {
    cli.key_file
        .iter()
        .map(|path| absolute_path(path))
        .collect()
}

/// Constructs a `SystemKeychainProvider` rooted at the CLI's resolved `state_dir`.
///
/// # Arguments
/// * `cli` - Parsed CLI flags providing an optional `--state-dir` override.
///
/// # Returns
/// `Ok(SystemKeychainProvider)` for the active state directory, or an `anyhow::Error` if the
/// platform default state directory cannot be determined.
fn system_keychain(cli: &Cli) -> anyhow::Result<SystemKeychainProvider> {
    let state_dir = cli
        .state_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_state_dir)?;
    Ok(SystemKeychainProvider::new(state_dir))
}

/// Resolves the default per-profile `.key` file under `state_dir/keys/<profile_id>.key` when no
/// explicit `--key-file` flags were supplied and the default file exists on disk.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `profile_id` - Optional target profile UUID; falls back to the most recent registered profile when `None`.
///
/// # Returns
/// `Some(PathBuf)` pointing to the existing default `.key` file, or `None` when explicit keyfiles
/// were passed, no profile exists, or the profile uses OS keychain storage.
fn daemon_default_keyfile_path(cli: &Cli, profile_id: Option<Uuid>) -> Option<PathBuf> {
    if !cli.key_file.is_empty() {
        return None;
    }
    let state_dir = cli_sync_state_dir(cli).ok()?;
    let target_id = profile_id.or_else(|| {
        VaultProfileRegistry::load(&state_dir)
            .ok()
            .and_then(|reg| reg.most_recent().map(|entry| entry.profile_id))
    })?;
    let path = default_profile_key_path(&state_dir, &target_id);
    path.is_file().then_some(path)
}

/// Converts `path` into an absolute `PathBuf`, preferring `fs::canonicalize` when `path` exists
/// and falling back to joining relative paths against `std::env::current_dir()`.
///
/// # Arguments
/// * `path` - Relative or absolute filesystem path to normalize.
///
/// # Returns
/// An absolute `PathBuf` suitable for cross-process daemon IPC requests.
fn absolute_path(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .map(|directory| directory.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// Verifies that a candidate `coyoted` binary path is a regular non-symlink file and, on Unix,
/// is neither group-writable nor world-writable (`mode & 0o022 == 0`).
///
/// # Arguments
/// * `path` - Candidate filesystem path to the `coyoted` executable.
///
/// # Returns
/// `Ok(())` when the executable metadata is safe to spawn, or an `anyhow::Error` if missing, a
/// symlink, not a regular file, or writable by other users.
fn validate_daemon_executable(path: &Path) -> anyhow::Result<()> {
    let link_meta = fs::symlink_metadata(path)
        .with_context(|| format!("cannot inspect coyoted binary {}", path.display()))?;
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        bail!(
            "coyoted path must be a regular non-symlink file: {}",
            path.display()
        );
    }
    if !coyote_vault_daemon::archive_worker::is_trusted_worker_binary(path) {
        bail!(
            "refusing to execute untrusted or group/world-writable coyoted binary or directory: {}",
            path.display()
        );
    }
    Ok(())
}

/// Locates and validates the `coyoted` daemon binary from `COYOTED_BIN` (if set) or as a sibling
/// executable next to the running `coyote` binary.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(PathBuf)` pointing to a permission-validated `coyoted` binary, or an `anyhow::Error` if
/// missing or fails executable permission checks.
fn locate_coyoted() -> anyhow::Result<PathBuf> {
    if let Some(path) = std::env::var_os("COYOTED_BIN").map(PathBuf::from) {
        if !path.is_absolute() {
            bail!(
                "COYOTED_BIN must be an absolute path to a trusted coyoted binary: {}",
                path.display()
            );
        }
        validate_daemon_executable(&path)?;
        return Ok(path);
    }
    let executable = std::env::current_exe().context("cannot locate current executable")?;
    let name = if cfg!(windows) {
        "coyoted.exe"
    } else {
        "coyoted"
    };
    let mut exe_candidates = vec![executable.clone()];
    if let Ok(canonical) = fs::canonicalize(&executable)
        && canonical != executable
    {
        exe_candidates.push(canonical);
    }
    let mut last_err: Option<anyhow::Error> = None;
    for candidate in &exe_candidates {
        if let Some(sibling) = candidate.parent().map(|parent| parent.join(name))
            && sibling.symlink_metadata().is_ok()
        {
            match validate_daemon_executable(&sibling) {
                Ok(()) => return Ok(sibling),
                Err(err) => last_err = Some(err),
            }
        }
    }
    if let Some(err) = last_err {
        return Err(err);
    }
    bail!("coyoted binary not found next to coyote; set COYOTED_BIN for development")
}

/// Zero-wipes (up to `64 MiB`) and unlinks a `.vault` SQLite cache file along with its `-wal`,
/// `-shm`, and `-journal` sidecars during failed initialization/bootstrap rollback or cache replacement.
///
/// # Arguments
/// * `vault_path` - Filesystem path to the target `.vault` SQLite database file.
///
/// # Returns
/// `()` after best-effort zero-wiping and removal of the database and its SQLite sidecar paths.
fn cleanup_cache_and_sidecars(vault_path: &Path) {
    zero_wipe_and_remove(vault_path);
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = vault_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        zero_wipe_and_remove(&PathBuf::from(sidecar));
    }
}

/// Prompts for the Master Password on the interactive TTY and unlocks a standalone CLI `Session`
/// for the selected vault profile.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments selecting the profile, keyfiles, and YubiKey flags.
///
/// # Returns
/// `Ok(Session)` containing the unlocked `Vault` and verified human/hardware factors, or an
/// `anyhow::Error` if TTY input fails, Distress PIN triggers, or authentication fails.
fn unlock_session(cli: &Cli) -> anyhow::Result<Session> {
    unlock_session_with_password(cli, read_password("Master Password: ")?)
}

/// Evaluates the pre-authentication Emergency Distress PIN verifier before attempting standalone
/// slot unlock, destroying local keychain/biometric/`.key` credentials, bricking local SQLite cache
/// unlock headers, and signaling any running `coyoted` instance if the candidate matches.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments providing state and runtime directory overrides.
/// * `profile` - Target `VaultProfileEntry` being unlocked.
/// * `master_password` - Candidate secret entered at the Master Password prompt.
/// * `requested_keyfile_paths` - Explicit `--key-file` paths passed on the CLI.
/// * `default_keyfile_path` - Optional default per-profile `.key` path when no `--key-file` was supplied.
///
/// # Returns
/// `Ok(())` when no Distress PIN matched, or an `anyhow::Error` wrapping opaque
/// `VaultError::AuthenticationFailed` after executing local credential and header destruction.
fn check_cli_distress(
    cli: &Cli,
    profile: &VaultProfileEntry,
    master_password: &SecretString,
    requested_keyfile_paths: &[PathBuf],
    default_keyfile_path: Option<&Path>,
) -> anyhow::Result<()> {
    let state_dir = cli_sync_state_dir(cli)?;
    let runtime_dir = cli
        .runtime_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)?;
    let keychain = SystemKeychainProvider::new(state_dir.clone());
    let biometric = SystemBiometricProvider::new(state_dir.clone());
    let runtime = coyote_vault_daemon::distress::DistressRuntime {
        state_dir: &state_dir,
        keychain: &keychain,
        biometric: &biometric,
        watcher_paused: None,
        external_runtime_dir: Some(runtime_dir.as_path()),
    };
    let mut session = coyote_vault_daemon::session::Session::with_all_providers(
        state_dir.clone(),
        std::sync::Arc::new(SystemBiometricProvider::new(state_dir.clone())),
        Duration::from_secs(1),
        Duration::from_secs(1),
        false,
        std::sync::Arc::new(coyote_vault_daemon::hardware::SystemHardwareProviderFactory),
        std::sync::Arc::new(SystemKeychainProvider::new(state_dir.clone())),
    );
    let _ = coyote_vault_daemon::distress::check_and_execute_distress(
        &runtime,
        &mut session,
        &profile.cache_vault_path,
        Some(profile.data_dir.as_path()),
        Some(profile.profile_id),
        master_password.expose_secret(),
        requested_keyfile_paths,
        default_keyfile_path,
        std::time::Instant::now(),
    )?;
    Ok(())
}

/// Unlocks a standalone CLI `Session` for the selected profile using `master_password`, running
/// pre-authentication Distress PIN evaluation first and trying explicit `--key-file` paths, OS
/// keychain Device Keys, or the default per-profile `.key` file alongside any YubiKey factor.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `master_password` - Master Password supplied by the user.
///
/// # Returns
/// `Ok(Session)` with the open `Vault`, profile metadata, and verified factors, or an
/// `anyhow::Error` if path checks, Distress execution, or factor authentication fail.
fn unlock_session_with_password(
    cli: &Cli,
    master_password: SecretString,
) -> anyhow::Result<Session> {
    let state_dir = cli_sync_state_dir(cli)?;
    let registry = VaultProfileRegistry::load(&state_dir)?;
    let mut profile = resolve_cli_profile(cli)?;
    for path in &cli.key_file {
        reject_key_path_inside_data_dirs(path, Some(&profile.data_dir), &registry)?;
    }
    let default_key_path = default_profile_key_path(&state_dir, &profile.profile_id);
    check_cli_distress(
        cli,
        &profile,
        &master_password,
        &cli.key_file,
        cli.key_file
            .is_empty()
            .then_some(default_key_path.as_path()),
    )?;
    let explicit_keyfile = if cli.key_file.is_empty() {
        None
    } else {
        let path_refs: Vec<&Path> = cli.key_file.iter().map(PathBuf::as_path).collect();
        for path in &path_refs {
            warn_if_insecure(path)?;
        }
        Some(derive_keyfiles_factor(&path_refs)?)
    };
    let hardware_provider = if cli.yubikey || cli.yubikey_serial.is_some() || cli.fido2_pin_stdin {
        let fido2_pin = if cli.fido2_pin_stdin {
            read_cli_fido2_pin(cli)?.map(|pin| Zeroizing::new(pin.as_str().to_owned()))
        } else {
            None
        };
        Some(SystemHardwareProvider::with_fido2_pin(
            cli.yubikey_serial,
            fido2_pin,
        ))
    } else {
        None
    };
    if explicit_keyfile.is_none() {
        let keychain = system_keychain(cli)?;
        if keychain.is_available() {
            for slot in Vault::inspect_preauth_slots(&profile.cache_vault_path)?
                .into_iter()
                .filter(|slot| {
                    slot.requires_keyfile
                        && cli
                            .target_slot_id
                            .is_none_or(|target| target == slot.slot_id)
                        && keychain.has_slot_key(&slot.slot_id)
                })
            {
                let Ok((factor, material)) = load_slot_locked_key(&keychain, &slot.slot_id) else {
                    continue;
                };
                let Ok(mut vault) = Vault::open_with_factors(
                    &profile.cache_vault_path,
                    UnlockFactors {
                        master_password: &master_password,
                        keyfile_factor: &factor,
                        hardware_provider: hardware_provider
                            .as_ref()
                            .map(|provider| provider as &dyn HardwareKeyProvider),
                        target_slot_id: Some(slot.slot_id),
                    },
                ) else {
                    continue;
                };
                record_standalone_cli_password_verified(cli, &state_dir, &mut profile, &mut vault);
                return Ok(Session {
                    vault,
                    profile,
                    master_password,
                    keyfile_factor: factor,
                    raw_keyfile_material: Some(material),
                    hardware_provider,
                });
            }
        }
    }
    let auto_keyfile = if cli.key_file.is_empty()
        && default_key_path.symlink_metadata().is_ok_and(|metadata| {
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && (1..=MAX_KEYFILE_BYTES).contains(&metadata.len())
        }) {
        derive_keyfiles_factor(&[default_key_path.as_path()]).ok()
    } else {
        None
    };
    let used_auto_keyfile = explicit_keyfile.is_none() && auto_keyfile.is_some();
    let keyfile = explicit_keyfile
        .or(auto_keyfile)
        .ok_or(VaultError::AuthenticationFailed)?;
    let mut vault = Vault::open_with_factors(
        &profile.cache_vault_path,
        UnlockFactors {
            master_password: &master_password,
            keyfile_factor: &keyfile,
            hardware_provider: hardware_provider
                .as_ref()
                .map(|provider| provider as &dyn HardwareKeyProvider),
            target_slot_id: cli.target_slot_id,
        },
    )?;
    if vault.unlocked_slot_requires_keyfile() && used_auto_keyfile {
        warn_if_insecure(&default_key_path)?;
    }
    record_standalone_cli_password_verified(cli, &state_dir, &mut profile, &mut vault);
    Ok(Session {
        vault,
        profile,
        master_password,
        keyfile_factor: keyfile,
        raw_keyfile_material: None,
        hardware_provider,
    })
}

/// Updates `profiles.json` `last_opened_unix` (only when `VaultProfileRegistry::load` succeeds so a
/// transient load error never wipes `profiles.json`), and whenever mandatory Master Password
/// lockout or periodic cadence expiry was active on a standalone CLI unlock, records fresh Master
/// Password verification in SQLite and clears `force_master_password_unlock` in `profiles.json`.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `state_dir` - Private Coyote state directory containing `profiles.json`.
/// * `profile` - Mutable resolved [`VaultProfileEntry`] updated in place on schedule refresh.
/// * `vault` - Mutable unlocked [`Vault`] handle authenticated via human Master Password + `.key`.
///
/// # Returns
/// `()` after best-effort metadata and cadence persistence.
fn record_standalone_cli_password_verified(
    cli: &Cli,
    state_dir: &Path,
    profile: &mut VaultProfileEntry,
    vault: &mut Vault,
) {
    let Ok(now_unix) = current_unix_seconds() else {
        return;
    };
    let daemon_holds_profile_unlocked = probe_unlocked_daemon_for_cli_profile(cli)
        .ok()
        .flatten()
        .is_some();
    let needs_schedule_refresh = !daemon_holds_profile_unlocked
        && (profile.force_master_password_unlock
            || profile
                .master_password_due_at_unix
                .is_some_and(|due| now_unix >= due)
            || vault
                .security_state()
                .is_ok_and(|sec| sec.is_master_password_overdue(now_unix)));
    let refreshed_due = if needs_schedule_refresh {
        vault.record_master_password_verified(now_unix).ok()
    } else {
        None
    };
    if let Ok(mut reg) = VaultProfileRegistry::load(state_dir)
        && reg.get(&profile.profile_id).is_some_and(|registered| {
            paths_equal(&registered.cache_vault_path, &profile.cache_vault_path)
        })
    {
        reg.touch_opened(&profile.profile_id, now_unix);
        if let Some(due_at) = refreshed_due {
            reg.set_master_password_schedule(&profile.profile_id, Some(due_at), false);
            profile.master_password_due_at_unix = Some(due_at);
            profile.force_master_password_unlock = false;
        }
        let _ = reg.save(state_dir);
    }
}

/// Enforces pre-prompt mandatory Master Password lockout and periodic cadence deadlines before
/// standalone CLI biometric authentication can run, consulting both `profiles.json` and any live
/// `coyoted` status on the target profile.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `profile` - Target [`VaultProfileEntry`] being unlocked via biometrics.
///
/// # Returns
/// `Ok(now_unix)` when biometric unlock is permitted, or `Err(anyhow::Error)` when human Master
/// Password verification is currently mandatory.
fn ensure_cli_biometric_unlock_permitted(
    cli: &Cli,
    profile: &VaultProfileEntry,
) -> anyhow::Result<i64> {
    let now_unix = current_unix_seconds()?;
    if profile.force_master_password_unlock
        || profile
            .master_password_due_at_unix
            .is_some_and(|due| now_unix >= due)
    {
        bail!(
            "Master Password verification is required before biometric authentication can be used for this vault"
        );
    }
    if let Ok(client) = connect_cli_daemon(cli)
        && let Ok(DaemonResponse::VaultInspection { ref inspection }) =
            client.request_detailed(&DaemonRequest::InspectProfile {
                profile_id: Some(profile.profile_id),
            })
        && inspection.master_password_required
    {
        bail!(
            "Master Password verification is required before biometric authentication can be used for this vault"
        );
    }
    Ok(now_unix)
}

/// Verifies inside the `DEK`-authenticated `SlotsManifest.security_state` immediately after
/// unwrapping a standalone CLI biometric slot that periodic Master Password verification is not
/// overdue (persisting `force_master_password_unlock = true` to `profiles.json` if overdue).
///
/// # Arguments
/// * `vault` - Newly opened [`Vault`] unwrapped via a biometric split-secret slot.
/// * `state_dir` - Private Coyote state directory containing `profiles.json`.
/// * `profile` - Target [`VaultProfileEntry`] whose cache path is verified before updating `profiles.json`.
/// * `fallback_now_unix` - Pre-unlock Unix timestamp used if the system clock read fails.
///
/// # Returns
/// `Ok(())` when the vault's periodic Master Password schedule is still valid, or
/// `Err(anyhow::Error)` when overdue.
fn verify_cli_biometric_vault_not_overdue(
    vault: &Vault,
    state_dir: &Path,
    profile: &VaultProfileEntry,
    fallback_now_unix: i64,
) -> anyhow::Result<()> {
    let now_unix = current_unix_seconds().unwrap_or(fallback_now_unix);
    let sec_state = vault.security_state()?;
    if sec_state.is_master_password_overdue(now_unix) {
        if let Ok(mut reg) = VaultProfileRegistry::load(state_dir)
            && reg.get(&profile.profile_id).is_some_and(|registered| {
                paths_equal(&registered.cache_vault_path, &profile.cache_vault_path)
            })
        {
            reg.set_master_password_schedule(
                &profile.profile_id,
                Some(sec_state.master_password_due_at_unix()),
                true,
            );
            let _ = reg.save(state_dir);
        }
        bail!(
            "periodic Master Password verification is overdue; unlock with your Master Password first"
        );
    }
    Ok(())
}

/// Extracts and cryptographically verifies the raw 512-bit Device Key bytes backing `session`
/// (from OS keychain material or the active `.key` file) so backup or slot-keyfile generation
/// never exports unverified bytes.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `session` - Active unlocked standalone `Session` holding `keyfile_factor`.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the verified Device Key bytes, or an `anyhow::Error` if the
/// source file is invalid or its derived factor does not match `session.keyfile_factor`.
fn cli_backup_keyfile_bytes(cli: &Cli, session: &Session) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let state_dir = cli_sync_state_dir(cli)?;
    let bytes = if let Some(material) = &session.raw_keyfile_material {
        Zeroizing::new(material.as_bytes().to_vec())
    } else {
        let path =
            cli.key_file.first().cloned().unwrap_or_else(|| {
                default_profile_key_path(&state_dir, &session.profile.profile_id)
            });
        let metadata = path.symlink_metadata()?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() == 0
            || metadata.len() > 4096
        {
            bail!("backup source must be a regular device-key file");
        }
        Zeroizing::new(std::fs::read(path)?)
    };
    let factor = derive_keyfile_slices_factor(&[bytes.as_slice()])?;
    if factor.expose() != session.keyfile_factor.expose() {
        bail!("backup source does not match the active device key");
    }
    Ok(bytes)
}

/// Replaces Unicode control characters (including newlines, tabs, ANSI CSI, and OSC-52 escapes)
/// and bidirectional formatting characters with `U+FFFD` for safe single-line terminal display.
///
/// # Arguments
/// * `input` - Untrusted string slice to render on a single terminal line.
///
/// # Returns
/// A terminal-safe `String` with all control and bidirectional characters replaced by `\u{FFFD}`.
fn sanitize_terminal_line(input: &str) -> String {
    input
        .chars()
        .map(|ch| {
            if ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch) {
                '\u{FFFD}'
            } else {
                ch
            }
        })
        .collect()
}

/// Replaces Unicode control characters other than `\n` and `\t`, as well as bidirectional override
/// characters, with `U+FFFD` for safe multiline terminal output.
///
/// # Arguments
/// * `input` - Untrusted multiline string slice (such as item notes or OpenSSH public/private keys).
///
/// # Returns
/// A terminal-safe `String` preserving line breaks and tabs while neutralizing escape/spoofing bytes.
fn sanitize_terminal_multiline(input: &str) -> String {
    input
        .chars()
        .map(|ch| {
            if (ch.is_control() && ch != '\n' && ch != '\t')
                || coyote_vault_core::envelope::is_bidi_control(ch)
            {
                '\u{FFFD}'
            } else {
                ch
            }
        })
        .collect()
}

/// Prompts for a single hidden line on an interactive TTY with terminal echo disabled and wraps
/// the response in `Zeroizing<String>`.
///
/// # Arguments
/// * `prompt` - Prompt text displayed on the terminal before reading hidden input.
///
/// # Returns
/// `Ok(Zeroizing<String>)` with the entered line, or an `anyhow::Error` if standard input is not
/// a terminal or `rpassword` fails.
fn read_tty_line_hidden(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    if !std::io::stdin().is_terminal() {
        bail!("failed to read input from TTY: standard input is not a terminal");
    }
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|error| anyhow!("failed to read input from TTY: {error}"))
}

/// Prompts for a secret password on an interactive TTY with echo disabled and returns it wrapped
/// in a `SecretString`.
///
/// # Arguments
/// * `prompt` - Prompt text displayed on the terminal.
///
/// # Returns
/// `Ok(SecretString)` containing the entered secret, or an `anyhow::Error` if standard input is
/// not a terminal or TTY reading fails.
fn read_password(prompt: &str) -> anyhow::Result<SecretString> {
    if !std::io::stdin().is_terminal() {
        bail!("failed to read password from TTY: standard input is not a terminal");
    }
    let password = rpassword::prompt_password(prompt)
        .map_err(|error| anyhow!("failed to read password from TTY: {error}"))?;
    Ok(SecretString::from(password))
}

/// Prompts twice on an interactive TTY for a new password and verifies that both entries match
/// and are non-empty.
///
/// # Arguments
/// * `first_prompt` - Initial password prompt string.
/// * `confirmation_prompt` - Confirmation password prompt string.
///
/// # Returns
/// `Ok(SecretString)` with the confirmed non-empty password, or an `anyhow::Error` if TTY input
/// fails, the entries differ, or the password is empty.
fn confirm_master_password(
    first_prompt: &str,
    confirmation_prompt: &str,
) -> anyhow::Result<SecretString> {
    let first = read_password(first_prompt)?;
    let second = read_password(confirmation_prompt)?;
    if first.expose_secret() != second.expose_secret() {
        bail!("master passwords do not match");
    }
    if first.expose_secret().is_empty() {
        bail!("master password cannot be empty");
    }
    Ok(first)
}

/// Generates fresh 512-bit Device Key material inside Zone-1 private machine-local state
/// (`state_dir/keys/<profile_id>.key`, `create_new(true)`, mode `0600` on Unix, strict NTFS DACL
/// required on Windows) with `sync_all()` durability.
///
/// # Arguments
/// * `path` - Destination filesystem path inside `state_dir/keys/`.
///
/// # Returns
/// `Ok(())` once the private Device Key file is durably created, or an `anyhow::Error` if CSPRNG
/// generation fails, `path` already exists, NTFS DACL hardening fails, or disk I/O fails.
fn generate_private_state_keyfile(path: &Path) -> anyhow::Result<()> {
    let material = generate_keyfile_bytes()?;
    coyote_vault_daemon::biometrics::create_new_private_file_sync(path, material.as_bytes())
        .with_context(|| format!("failed to create keyfile {}", path.display()))
}

/// Generates fresh 512-bit Device Key material at a Zone-3 user-selected external path
/// (`create_new(true)`, mode `0600` on Unix, NTFS/ReFS DACL hardening with `FAT32`/`exFAT`
/// removable-drive compatibility on Windows) with `sync_all()` durability.
///
/// # Arguments
/// * `path` - User-selected destination filesystem path for the new `.key` file.
///
/// # Returns
/// `Ok(())` once the Device Key file is durably created, or an `anyhow::Error` if CSPRNG
/// generation fails, `path` already exists, or disk I/O fails.
fn generate_keyfile(path: &Path) -> anyhow::Result<()> {
    let material = generate_keyfile_bytes()?;
    coyote_vault_daemon::biometrics::create_new_external_user_file_sync(path, material.as_bytes())
        .with_context(|| format!("failed to create keyfile {}", path.display()))
}

/// Returns the four filesystem paths belonging to a SQLite database family (`<path>`, `<path>-wal`,
/// `<path>-shm`, and `<path>-journal`) for overlap checks.
///
/// # Arguments
/// * `path` - Base path to a `.vault` SQLite database file.
///
/// # Returns
/// An array `[PathBuf; 4]` covering the main SQLite file and its three journal/WAL sidecars.
fn sqlite_path_family(path: &Path) -> [PathBuf; 4] {
    ["", "-wal", "-shm", "-journal"].map(|suffix| {
        let mut path = path.as_os_str().to_os_string();
        path.push(suffix);
        PathBuf::from(path)
    })
}

/// Rejects `candidate` if it overlaps Coyote's `state_dir`, `runtime_dir`, keychain/biometric/Distress
/// subdirectories, `.key` files, `--cache-path` SQLite family, or registered blind sync channels
/// (and full `data_dir` roots when `include_data_dirs` is `true`).
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments providing directory and keyfile overrides.
/// * `candidate` - User-supplied input or output path to check.
/// * `registry` - Loaded `VaultProfileRegistry` listing all registered profiles and Vault Data Folders.
/// * `include_data_dirs` - When `true`, forbids `candidate` anywhere under any registered `data_dir`.
///
/// # Returns
/// `Ok(())` when `candidate` is disjoint from all protected Coyote paths, or an `anyhow::Error` on overlap.
fn reject_protected_cli_path(
    cli: &Cli,
    candidate: &Path,
    registry: &VaultProfileRegistry,
    include_data_dirs: bool,
) -> anyhow::Result<()> {
    let state_dir = cli_sync_state_dir(cli)?;
    let runtime_dir = cli
        .runtime_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)?;
    for root in [
        state_dir.clone(),
        runtime_dir,
        coyote_vault_daemon::biometrics::biometric_directory(&state_dir),
        keychain_directory(&state_dir),
        state_dir.join("distress"),
        vaults_directory(&state_dir),
        keys_directory(&state_dir),
    ] {
        if path_overlaps_root(candidate, &root) {
            bail!("path overlaps vault or keyfile material");
        }
    }

    let mut protected_files = vec![
        state_dir.join("desktop-prefs.json"),
        state_dir.join("preferences.json"),
        state_dir.join("coyote.key"),
        profiles_file_path(&state_dir),
    ];
    protected_files.extend(cli.key_file.iter().cloned());
    if let Some(cache) = &cli.cache_path {
        protected_files.extend(sqlite_path_family(cache));
    }
    for profile in &registry.profiles {
        protected_files.extend(sqlite_path_family(&profile.cache_vault_path));
        protected_files.push(default_profile_key_path(&state_dir, &profile.profile_id));
    }
    for protected in protected_files {
        if paths_equal(candidate, &protected) {
            bail!("path overlaps vault or keyfile material");
        }
    }
    for profile in &registry.profiles {
        let channel_dir = profile.data_dir.join(&profile.blind_channel_id);
        if path_overlaps_root(candidate, &channel_dir)
            || (include_data_dirs && path_overlaps_root(candidate, &profile.data_dir))
        {
            bail!("path overlaps a protected Vault Data Folder");
        }
    }
    Ok(())
}

/// Validates a newly generated user-chosen `.key` Device Key destination in `coyote init` or
/// `coyote connect`: enforces the `.key` extension, existing parent directory, non-existence on
/// disk, and complete disjointness from `data_dir`, Zone-1 `state_dir` / `runtime_dir` roots, and
/// registered `.vault` SQLite families without self-rejecting `cli.key_file`.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments supplying `state_dir`, `runtime_dir`, and `cache_path`.
/// * `candidate` - Proposed new `.key` file path supplied via `--key-file`.
/// * `active_data_dir` - Optional active Vault Data Folder being initialized or connected.
/// * `registry` - Loaded [`VaultProfileRegistry`] of registered vault profiles.
///
/// # Returns
/// `Ok(PathBuf)` containing the validated ancestor-resolved `.key` path, or an `anyhow::Error` on violation.
fn validate_generated_cli_keyfile_output(
    cli: &Cli,
    candidate: &Path,
    active_data_dir: Option<&Path>,
    registry: &VaultProfileRegistry,
) -> anyhow::Result<PathBuf> {
    reject_key_path_inside_data_dirs(candidate, active_data_dir, registry)?;
    validate_parent_dir(candidate)?;
    if candidate.symlink_metadata().is_ok() {
        bail!(
            "device key destination already exists: {}",
            candidate.display()
        );
    }
    let resolved = resolve_with_existing_ancestor(candidate)?;
    reject_key_path_inside_data_dirs(&resolved, active_data_dir, registry)?;
    if resolved.symlink_metadata().is_ok() {
        bail!(
            "device key destination already exists: {}",
            resolved.display()
        );
    }
    if candidate
        .extension()
        .and_then(|ext| ext.to_str())
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("key"))
        || resolved
            .extension()
            .and_then(|ext| ext.to_str())
            .is_none_or(|ext| !ext.eq_ignore_ascii_case("key"))
    {
        bail!("keyfile destination must end in .key");
    }
    let state_dir = resolve_with_existing_ancestor(&cli_sync_state_dir(cli)?)?;
    let runtime_dir = resolve_with_existing_ancestor(
        &cli.runtime_dir
            .clone()
            .map(Ok)
            .unwrap_or_else(default_runtime_dir)?,
    )?;
    for check in [candidate, resolved.as_path()] {
        for root in [
            state_dir.as_path(),
            runtime_dir.as_path(),
            coyote_vault_daemon::biometrics::biometric_directory(&state_dir).as_path(),
            keychain_directory(&state_dir).as_path(),
            state_dir.join("distress").as_path(),
            vaults_directory(&state_dir).as_path(),
            keys_directory(&state_dir).as_path(),
        ] {
            if path_overlaps_root(check, root) {
                bail!("keyfile destination must be outside Coyote state and runtime directories");
            }
        }
        let mut protected_files = vec![
            state_dir.join("desktop-prefs.json"),
            state_dir.join("preferences.json"),
            state_dir.join("coyote.key"),
            profiles_file_path(&state_dir),
        ];
        if let Some(cache) = &cli.cache_path {
            protected_files.extend(sqlite_path_family(cache));
        }
        for profile in &registry.profiles {
            protected_files.extend(sqlite_path_family(&profile.cache_vault_path));
            protected_files.push(default_profile_key_path(&state_dir, &profile.profile_id));
        }
        for protected in protected_files {
            if paths_equal(check, &protected) {
                bail!("keyfile destination overlaps protected vault material");
            }
        }
    }
    Ok(resolved)
}

/// Validates an explicit `--cache-path` SQLite `.vault` destination in `coyote init` or
/// `coyote connect`, ensuring its parent directory exists, it does not overwrite an existing path,
/// and it never overlaps Vault Data Folders, `runtime_dir`, non-vault secret subdirectories under
/// `state_dir`, or any registered `.vault` SQLite family.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments supplying `state_dir` and `runtime_dir`.
/// * `candidate` - Proposed `--cache-path` destination.
/// * `active_data_dir` - Optional active Vault Data Folder being initialized or connected.
/// * `registry` - Loaded [`VaultProfileRegistry`] of registered vault profiles.
///
/// # Returns
/// `Ok(PathBuf)` containing the validated ancestor-resolved cache path, or an `anyhow::Error` on violation.
fn validate_cli_override_cache_output(
    cli: &Cli,
    candidate: &Path,
    active_data_dir: Option<&Path>,
    registry: &VaultProfileRegistry,
) -> anyhow::Result<PathBuf> {
    validate_parent_dir(candidate)?;
    reject_key_path_inside_data_dirs(candidate, active_data_dir, registry)?;
    if candidate.symlink_metadata().is_ok() {
        bail!("vault cache path already exists: {}", candidate.display());
    }
    let resolved = resolve_with_existing_ancestor(candidate)?;
    reject_key_path_inside_data_dirs(&resolved, active_data_dir, registry)?;
    if resolved.symlink_metadata().is_ok() {
        bail!("vault cache path already exists: {}", resolved.display());
    }
    let state_dir = resolve_with_existing_ancestor(&cli_sync_state_dir(cli)?)?;
    let runtime_dir = resolve_with_existing_ancestor(
        &cli.runtime_dir
            .clone()
            .map(Ok)
            .unwrap_or_else(default_runtime_dir)?,
    )?;
    for check in [candidate, resolved.as_path()] {
        for forbidden_root in [
            runtime_dir.as_path(),
            coyote_vault_daemon::biometrics::biometric_directory(&state_dir).as_path(),
            keychain_directory(&state_dir).as_path(),
            state_dir.join("distress").as_path(),
            keys_directory(&state_dir).as_path(),
        ] {
            if path_overlaps_root(check, forbidden_root) {
                bail!("vault cache path overlaps protected runtime or credential material");
            }
        }
        let mut protected_files = vec![
            state_dir.join("desktop-prefs.json"),
            state_dir.join("preferences.json"),
            state_dir.join("coyote.key"),
            profiles_file_path(&state_dir),
        ];
        for profile in &registry.profiles {
            protected_files.extend(sqlite_path_family(&profile.cache_vault_path));
            protected_files.push(default_profile_key_path(&state_dir, &profile.profile_id));
        }
        for protected in protected_files {
            if paths_equal(check, &protected) {
                bail!("vault cache path overlaps protected vault material");
            }
        }
    }
    Ok(resolved)
}

/// Validates that an output path for exported JSON, saved files, or recovery sheets has an
/// existing parent directory, does not already exist, does not use a protected Coyote file
/// extension, and does not overlap any protected state, runtime, or Vault Data Folder root.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `path` - Proposed output file path.
///
/// # Returns
/// `Ok(())` when `path` is safe to create exclusively, or an `anyhow::Error` if it exists, uses a
/// reserved extension, or overlaps protected material.
fn validate_json_output(cli: &Cli, path: &Path) -> anyhow::Result<()> {
    validate_parent_dir(path)?;
    if path.symlink_metadata().is_ok() {
        bail!("refusing to overwrite existing file: {}", path.display());
    }
    let resolved = resolve_with_existing_ancestor(path)?;
    if resolved.symlink_metadata().is_ok() {
        bail!("refusing to overwrite existing file: {}", path.display());
    }
    for candidate in [path, resolved.as_path()] {
        if candidate
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| {
                [
                    "vault",
                    "vault-wal",
                    "vault-shm",
                    "vault-journal",
                    "key",
                    "bio",
                    "dpapi",
                    "kdbx",
                    "auth",
                    "sock",
                ]
                .iter()
                .any(|protected| extension.eq_ignore_ascii_case(protected))
            })
        {
            bail!("output path overlaps vault or keyfile material");
        }
    }
    let state_dir = cli_sync_state_dir(cli)?;
    let registry = VaultProfileRegistry::load(&state_dir)?;
    reject_protected_cli_path(cli, path, &registry, true)?;
    reject_protected_cli_path(cli, &resolved, &registry, true)
}

/// Rejects input paths bearing reserved Coyote credential, SQLite cache, biometric, DPAPI, or IPC
/// extensions (`.vault`, `.vault-wal`, `.vault-shm`, `.vault-journal`, `.key`, `.bio`, `.dpapi`,
/// `.auth`, `.sock`) so secrets cannot be ingested as vault attachments.
///
/// # Arguments
/// * `path` - Candidate input file path whose extension is checked case-insensitively.
///
/// # Returns
/// `Ok(())` when the extension is permitted, or an `anyhow::Error` if it matches a protected suffix.
fn reject_protected_extension(path: &Path) -> anyhow::Result<()> {
    if path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|extension| {
            [
                "vault",
                "vault-wal",
                "vault-shm",
                "vault-journal",
                "key",
                "bio",
                "dpapi",
                "auth",
                "sock",
            ]
            .iter()
            .any(|protected| extension.eq_ignore_ascii_case(protected))
        })
    {
        bail!("input path uses a protected file extension");
    }
    Ok(())
}

/// Reads an untrusted input file up to `MAX_FILE_BYTES` (`12 MiB`) into a `Zeroizing<Vec<u8>>`
/// buffer while rejecting symlinks, protected extensions, protected Coyote paths, and Unix
/// mid-open `dev`/`ino` replacement.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments used for protected-path resolution.
/// * `path` - Filesystem path to the user input file.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the file's bytes, or an `anyhow::Error` if validation,
/// size bounds, TOCTOU checks, or reading fail.
fn read_file_input(cli: &Cli, path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let pre_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("cannot access input file {}", path.display()))?;
    if pre_metadata.file_type().is_symlink()
        || !pre_metadata.is_file()
        || pre_metadata.len() > MAX_FILE_BYTES as u64
    {
        bail!("input must be a regular file no larger than 12 MiB");
    }
    reject_protected_extension(path)?;
    let canonical_path = resolve_with_existing_ancestor(path)?;
    reject_protected_extension(&canonical_path)?;
    let registry = match cli.state_dir.clone().or_else(|| default_state_dir().ok()) {
        Some(state_dir) => VaultProfileRegistry::load(&state_dir)?,
        None => VaultProfileRegistry::default(),
    };
    reject_protected_cli_path(cli, path, &registry, true)?;
    reject_protected_cli_path(cli, &canonical_path, &registry, true)?;
    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES as u64 {
        bail!("input must be a regular file no larger than 12 MiB");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre_metadata.dev() != metadata.dev() || pre_metadata.ino() != metadata.ino() {
            bail!("input file changed during open");
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FILE_BYTES {
        bail!("input exceeds 12 MiB after reading");
    }
    Ok(bytes)
}

/// Creates a brand-new file (`create_new(true)`, mode `0600` on Unix), writes `bytes`, and flushes
/// data and metadata via `sync_all()`.
///
/// # Arguments
/// * `path` - Destination path that must not already exist and must have a valid parent directory.
/// * `bytes` - Byte slice to write to the newly created file.
///
/// # Returns
/// `Ok(())` once `bytes` are durably written, or an `anyhow::Error` if the parent directory is
/// missing, the file already exists, or disk I/O fails.
fn write_bytes_new(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    validate_parent_dir(path)?;
    coyote_vault_daemon::biometrics::create_new_external_user_file_sync(path, bytes)
        .with_context(|| format!("failed to create {}", path.display()))
}

/// Returns the current wall-clock UTC time in seconds since `UNIX_EPOCH` as a signed 64-bit integer.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(i64)` with the current Unix timestamp, or an `anyhow::Error` if the system clock precedes
/// `UNIX_EPOCH` or overflows `i64`.
fn current_unix_seconds() -> anyhow::Result<i64> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    i64::try_from(seconds).context("system timestamp exceeds supported range")
}

/// Reads a bounded non-empty regular UTF-8 file up to `max_bytes` into a `Zeroizing<String>`
/// buffer with symlink/protected-path rejection and Unix `dev`/`ino` TOCTOU verification.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments used to reject protected Coyote paths.
/// * `path` - Filesystem path to the UTF-8 input file.
/// * `max_bytes` - Strict upper bound on accepted byte length.
///
/// # Returns
/// `Ok(Zeroizing<String>)` containing the file text, or an `anyhow::Error` if the file is
/// missing, a symlink, overlaps protected state, empty, exceeds `max_bytes`, invalid UTF-8, or
/// swapped during open.
fn read_bounded_utf8_input(
    cli: &Cli,
    path: &Path,
    max_bytes: u64,
) -> anyhow::Result<Zeroizing<String>> {
    let pre_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("cannot access input file {}", path.display()))?;
    if pre_metadata.file_type().is_symlink()
        || !pre_metadata.is_file()
        || pre_metadata.len() == 0
        || pre_metadata.len() > max_bytes
    {
        bail!("input must be a non-empty regular file no larger than {max_bytes} bytes");
    }
    reject_protected_extension(path)?;
    let resolved = resolve_with_existing_ancestor(path)?;
    reject_protected_extension(&resolved)?;
    let registry = match cli.state_dir.clone().or_else(|| default_state_dir().ok()) {
        Some(state_dir) => VaultProfileRegistry::load(&state_dir)?,
        None => VaultProfileRegistry::default(),
    };
    reject_protected_cli_path(cli, path, &registry, true)?;
    reject_protected_cli_path(cli, &resolved, &registry, true)?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| format!("cannot access input file {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > max_bytes {
        bail!("input must be a non-empty regular file no larger than {max_bytes} bytes");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre_metadata.dev() != metadata.dev() || pre_metadata.ino() != metadata.ino() {
            bail!("input file changed during open");
        }
    }
    let capacity = usize::try_from(metadata.len()).context("input exceeds address space")?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        bail!("input is empty or exceeds {max_bytes} bytes after reading");
    }
    let text =
        String::from_utf8(std::mem::take(&mut *bytes)).context("input file is not valid UTF-8")?;
    Ok(Zeroizing::new(text))
}

/// Reads a non-empty regular JSON file up to `128 MiB` into a `Zeroizing<Vec<u8>>` buffer with
/// symlink/protected-path rejection and Unix `dev`/`ino` TOCTOU verification for shared-folder
/// public-key, invite, and bundle files.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments used to reject protected Coyote paths.
/// * `path` - Filesystem path to the JSON input file.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the raw JSON bytes, or an `anyhow::Error` if the file is
/// missing, a symlink, overlaps protected state, empty, larger than `128 MiB`, or swapped during open.
fn read_json_input(cli: &Cli, path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let pre_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("cannot access input file {}", path.display()))?;
    if pre_metadata.file_type().is_symlink()
        || !pre_metadata.is_file()
        || pre_metadata.len() == 0
        || pre_metadata.len() > 128 * 1024 * 1024
    {
        bail!("input must be a non-empty regular file no larger than 128 MiB");
    }
    reject_protected_extension(path)?;
    let resolved = resolve_with_existing_ancestor(path)?;
    reject_protected_extension(&resolved)?;
    let registry = match cli.state_dir.clone().or_else(|| default_state_dir().ok()) {
        Some(state_dir) => VaultProfileRegistry::load(&state_dir)?,
        None => VaultProfileRegistry::default(),
    };
    reject_protected_cli_path(cli, path, &registry, true)?;
    reject_protected_cli_path(cli, &resolved, &registry, true)?;
    let file = fs::File::open(path)
        .with_context(|| format!("cannot access input file {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 128 * 1024 * 1024 {
        bail!("input must be a non-empty regular file no larger than 128 MiB");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre_metadata.dev() != metadata.dev() || pre_metadata.ino() != metadata.ino() {
            bail!("input file changed during open");
        }
    }
    let capacity = usize::try_from(metadata.len()).context("input exceeds address space")?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(128 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > 128 * 1024 * 1024 {
        bail!("input is empty or exceeds 128 MiB after reading");
    }
    Ok(bytes)
}

/// Creates a new `0600` file exclusively (`create_new(true)`), writes `json` followed by a
/// trailing newline, and calls `sync_all()`.
///
/// # Arguments
/// * `path` - Destination path for the JSON artifact.
/// * `json` - Serialized JSON string to persist.
///
/// # Returns
/// `Ok(())` on durable creation, or an `anyhow::Error` if `path` already exists or writing fails.
fn write_json_output(path: &Path, json: &str) -> anyhow::Result<()> {
    let mut payload = Zeroizing::new(Vec::with_capacity(json.len().saturating_add(1)));
    payload.extend_from_slice(json.as_bytes());
    payload.push(b'\n');
    coyote_vault_daemon::biometrics::create_new_external_user_file_sync(path, &payload)
        .with_context(|| format!("failed to create {}", path.display()))
}

/// Confirms that any non-empty parent component of `path` exists on disk and is a directory.
///
/// # Arguments
/// * `path` - Candidate filesystem path whose parent directory is checked.
///
/// # Returns
/// `Ok(())` when `path` has a valid existing parent directory (or is a bare relative filename),
/// or an `anyhow::Error` if the parent does not exist or is not a directory.
fn validate_parent_dir(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let metadata = fs::metadata(parent)
            .with_context(|| format!("parent directory is unavailable: {}", parent.display()))?;
        if !metadata.is_dir() {
            bail!("parent path is not a directory: {}", parent.display());
        }
    }
    Ok(())
}

/// Verifies that an existing `--key-file` path refers to a non-empty regular file no larger than
/// `MAX_KEYFILE_BYTES` (`64 MiB`).
///
/// # Arguments
/// * `path` - Filesystem path to an existing Device Key or keyfile factor.
///
/// # Returns
/// `Ok(())` if `path` is a non-empty regular file within `64 MiB`, or an `anyhow::Error` otherwise.
fn validate_existing_keyfile(path: &Path) -> anyhow::Result<()> {
    let metadata =
        fs::metadata(path).with_context(|| format!("cannot access keyfile {}", path.display()))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_KEYFILE_BYTES {
        bail!(
            "keyfile must be a non-empty regular file no larger than 64 MiB: {}",
            path.display()
        );
    }
    Ok(())
}

/// Checks filesystem permissions on `path` and prints a `chmod 600` warning to `stderr` if group
/// or world access bits are set on Unix.
///
/// # Arguments
/// * `path` - Filesystem path to the keyfile being inspected.
///
/// # Returns
/// `Ok(())` after inspecting permissions (and emitting any advisory warning), or an `anyhow::Error`
/// if metadata inspection fails.
fn warn_if_insecure(path: &Path) -> anyhow::Result<()> {
    if !check_keyfile_permissions(path)? {
        eprintln!(
            "Warning: keyfile {} is accessible by group or other users; chmod 600 is recommended",
            path.display()
        );
    }
    Ok(())
}

/// Overwrites a regular file up to `4 GiB` in-place with `64 KiB` zero chunks, flushes with
/// `sync_all()`, and unlinks `path` on a best-effort basis (retrying transient Windows share locks).
///
/// # Arguments
/// * `path` - Filesystem path to scrub and unlink.
///
/// # Returns
/// `()` after attempting zero-overwrite and removal.
fn zero_wipe_and_remove(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.is_file()
    {
        #[cfg(not(unix))]
        if meta.permissions().readonly() {
            let mut perms = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        let max_wipe: u64 = 4 * 1024 * 1024 * 1024;
        if meta.len() <= max_wipe {
            let mut opened = None;
            for attempt in 0..20u8 {
                match OpenOptions::new().write(true).open(path) {
                    Ok(handle) => {
                        opened = Some(handle);
                        break;
                    }
                    Err(_) if cfg!(windows) && attempt < 19 => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
            if let Some(mut file) = opened {
                let zeros = [0u8; 65_536];
                let mut remaining = meta.len();
                while remaining > 0 {
                    let chunk = usize::try_from(remaining.min(zeros.len() as u64)).unwrap_or(0);
                    let Some(slice) = zeros.get(..chunk) else {
                        break;
                    };
                    if file.write_all(slice).is_err() {
                        break;
                    }
                    remaining = remaining.saturating_sub(chunk as u64);
                }
                let _ = file.sync_all();
            }
        }
    }
    for attempt in 0..20u8 {
        match fs::remove_file(path) {
            Ok(()) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error)
                if cfg!(windows)
                    && attempt < 19
                    && (error.kind() == std::io::ErrorKind::PermissionDenied
                        || matches!(error.raw_os_error(), Some(5 | 32 | 303))) =>
            {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break,
        }
    }
}

/// Zero-wipes and removes every path in `paths` during rollback of failed multi-file operations.
///
/// # Arguments
/// * `paths` - Slice of filesystem paths to scrub and unlink.
///
/// # Returns
/// `()` after running `zero_wipe_and_remove` on each entry.
fn cleanup_files(paths: &[PathBuf]) {
    for path in paths {
        zero_wipe_and_remove(path);
    }
}

/// Reads an optional YubiKey FIDO2 PIN either as a single bounded (`<= 4 KiB`) zeroized line from
/// `stdin` when `--fido2-pin-stdin` is set or via an echo-disabled TTY prompt.
///
/// # Arguments
/// * `cli` - Parsed global CLI options indicating whether `--fido2-pin-stdin` was requested.
///
/// # Returns
/// `Ok(Some(SensitiveString))` when a non-empty PIN was provided, `Ok(None)` when left blank, or
/// an `anyhow::Error` if `stdin` exceeds `4 KiB` or TTY prompting fails.
fn read_cli_fido2_pin(
    cli: &Cli,
) -> anyhow::Result<Option<coyote_vault_daemon::protocol::SensitiveString>> {
    let raw_pin = if cli.fido2_pin_stdin {
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().take(4096 + 1).read_to_string(&mut line)?;
        if line.len() > 4096 {
            bail!("FIDO2 PIN input exceeds the size limit");
        }
        let first = line.lines().next().unwrap_or_default();
        Zeroizing::new(first.strip_suffix('\r').unwrap_or(first).to_owned())
    } else {
        read_tty_line_hidden("YubiKey FIDO2 PIN (leave empty if none): ")?
    };
    Ok((!raw_pin.is_empty())
        .then(|| coyote_vault_daemon::protocol::SensitiveString::new(raw_pin.as_str())))
}

/// Queries `coyoted` with `DaemonRequest::InspectProfile` to obtain pre-authentication slot,
/// YubiKey, FIDO2, and biometric capabilities for `profile_id`.
///
/// # Arguments
/// * `client` - Connected `DaemonClient`.
/// * `profile_id` - Optional target profile UUID (`None` inspects the daemon's default/recent profile).
///
/// # Returns
/// `Ok(VaultInspectionView)` describing the profile's unlock posture, or an `anyhow::Error` if
/// the IPC call fails or returns an unexpected variant.
fn inspect_daemon_profile_for_cli(
    client: &DaemonClient,
    profile_id: Option<Uuid>,
) -> anyhow::Result<coyote_vault_daemon::protocol::VaultInspectionView> {
    match client.request_detailed(&DaemonRequest::InspectProfile { profile_id })? {
        DaemonResponse::VaultInspection { ref inspection } => Ok(inspection.clone()),
        _ => bail!("unexpected daemon profile inspection response"),
    }
}

/// Checks whether `coyoted` is currently running with `SessionState::Unlocked` on the exact vault
/// profile (and cache file) selected by `cli` (returning `Ok(None)` whenever `--cache-path` points
/// to a different cache file or the daemon is offline, locked, or unlocked on another profile).
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
///
/// # Returns
/// `Ok(Some((DaemonClient, VaultProfileEntry)))` when `coyoted` has the target profile unlocked,
/// `Ok(None)` when standalone mode should be used, or an `anyhow::Error` if profile resolution fails.
fn probe_unlocked_daemon_for_cli_profile(
    cli: &Cli,
) -> anyhow::Result<Option<(DaemonClient, VaultProfileEntry)>> {
    let runtime_dir = match cli
        .runtime_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)
    {
        Ok(dir) => dir,
        Err(_) => return Ok(None),
    };
    let Ok((client, status)) = DaemonClient::probe_status(&runtime_dir, Duration::from_secs(2))
    else {
        return Ok(None);
    };
    if status.state != coyote_vault_daemon::protocol::SessionState::Unlocked {
        return Ok(None);
    }
    let target = resolve_cli_profile(cli)?;
    if status.active_profile_id == Some(target.profile_id) {
        Ok(Some((client, target)))
    } else {
        Ok(None)
    }
}

/// Sends a hard `Lock { hard: true }` request to `coyoted` if the daemon is currently `SoftLocked`
/// on `profile_id` (or without an active profile) so standalone credential, slot, recovery, or
/// Distress mutations never leave a stale `SoftCapsule` in daemon RAM.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments providing runtime directory overrides.
/// * `profile_id` - UUID of the vault profile about to undergo a standalone mutation.
///
/// # Returns
/// `Ok(())` when `coyoted` is offline, unaffected, or transitioned to `ColdLocked`, or an
/// `anyhow::Error` if the hard-lock IPC request fails.
fn cold_lock_soft_locked_daemon_for_cli_profile(cli: &Cli, profile_id: Uuid) -> anyhow::Result<()> {
    let runtime_dir = match cli
        .runtime_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)
    {
        Ok(dir) => dir,
        Err(_) => return Ok(()),
    };
    let Ok((client, status)) = DaemonClient::probe_status(&runtime_dir, Duration::from_secs(2))
    else {
        return Ok(());
    };
    if status.state == coyote_vault_daemon::protocol::SessionState::SoftLocked
        && (status.active_profile_id.is_none() || status.active_profile_id == Some(profile_id))
    {
        let _ = client.request_detailed(&DaemonRequest::Lock { hard: true })?;
    }
    Ok(())
}

/// Compares two UTF-8 secret strings without short-circuiting on mismatched bytes once lengths match.
///
/// # Arguments
/// * `left` - First secret string slice.
/// * `right` - Second secret string slice.
///
/// # Returns
/// `true` if `left` and `right` have identical lengths and byte sequences; `false` otherwise.
fn constant_time_str_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&lhs, &rhs) in left.as_bytes().iter().zip(right.as_bytes().iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}

/// Connects an authenticated `DaemonClient` using the `coyoted.auth` bootstrap capability in the
/// CLI's resolved `runtime_dir`.
///
/// # Arguments
/// * `cli` - Parsed global CLI options providing an optional `--runtime-dir` override.
///
/// # Returns
/// `Ok(DaemonClient)` bound to the running `coyoted` endpoint, or an `anyhow::Error` if the
/// runtime directory cannot be resolved or `coyoted` is unavailable.
fn connect_cli_daemon(cli: &Cli) -> anyhow::Result<DaemonClient> {
    let runtime_dir = cli
        .runtime_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)?;
    DaemonClient::connect(&runtime_dir)
        .map_err(|_| anyhow!("coyoted is not running or its runtime capability is invalid"))
}

/// Ensures `coyoted` is unlocked on the CLI's target profile, inspecting pre-authentication slot
/// metadata and prompting on TTY for the Master Password (and FIDO2 PIN if required) when locked
/// or unlocked on a different profile.
///
/// # Arguments
/// * `cli` - Parsed global CLI options selecting profile, keyfiles, and YubiKey options.
/// * `client` - Connected `DaemonClient` used to inspect status and send `UnlockWithFactors`.
///
/// # Returns
/// `Ok(())` once `coyoted` has the target profile unlocked, or an `anyhow::Error` if status
/// inspection, TTY prompting, or factor unlock fails.
fn unlock_cli_daemon(cli: &Cli, client: &DaemonClient) -> anyhow::Result<()> {
    let status = match client.request_detailed(&DaemonRequest::Status)? {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => bail!("unexpected daemon status response"),
    };
    let requested_profile_id = if cli.profile.is_some()
        || cli.cache_path.is_some()
        || status.active_profile_id.is_none()
    {
        Some(resolve_cli_profile(cli)?.profile_id)
    } else {
        status.active_profile_id
    };
    if status.state == coyote_vault_daemon::protocol::SessionState::Unlocked
        && status.active_profile_id == requested_profile_id
    {
        return Ok(());
    }
    let inspection = inspect_daemon_profile_for_cli(client, requested_profile_id)?;
    let use_yubikey =
        cli.yubikey || cli.yubikey_serial.is_some() || inspection.password_only_yubikey;
    let password = read_password("Master Password: ")?;
    let fido2_pin = if cli.fido2_pin_stdin || (use_yubikey && inspection.has_fido2_slot) {
        read_cli_fido2_pin(cli)?
    } else {
        None
    };
    client.request_detailed(&DaemonRequest::UnlockWithFactors {
        profile_id: requested_profile_id,
        credentials: FactorCredentials {
            master_password: coyote_vault_daemon::protocol::SensitiveString::new(
                password.expose_secret(),
            ),
            keyfile_paths: daemon_keyfile_paths(cli),
            default_keyfile_path: daemon_default_keyfile_path(cli, requested_profile_id),
            use_yubikey,
            yubikey_serial: cli.yubikey_serial,
            fido2_pin,
        },
        target_slot_id: cli.target_slot_id,
    })?;
    Ok(())
}

/// Collects explicit `StepUpAuth` (`StepUpAuth::Biometric` or `StepUpAuth::HumanCredentials`) for
/// privileged daemon IPC operations (`Lookout`, vault export, and shared-folder boundary changes),
/// unlocking `coyoted` on the target profile first if currently locked or on another profile.
///
/// # Arguments
/// * `cli` - Parsed global CLI flags.
/// * `client` - Connected `DaemonClient`.
/// * `biometric` - When `true`, uses biometric split-secret step-up (with optional FIDO2 PIN); otherwise prompts for human credentials.
///
/// # Returns
/// `Ok(StepUpAuth)` ready to attach to the privileged `DaemonRequest`, or an `anyhow::Error` if
/// inspection, TTY prompting, or initial unlock fails.
fn collect_daemon_step_up_auth(
    cli: &Cli,
    client: &DaemonClient,
    biometric: bool,
) -> anyhow::Result<StepUpAuth> {
    let status = match client.request_detailed(&DaemonRequest::Status)? {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => bail!("unexpected daemon status response"),
    };
    let requested_profile_id = if cli.profile.is_some()
        || cli.cache_path.is_some()
        || status.active_profile_id.is_none()
    {
        Some(resolve_cli_profile(cli)?.profile_id)
    } else {
        status.active_profile_id
    };
    let needs_unlock = status.state != coyote_vault_daemon::protocol::SessionState::Unlocked
        || status.active_profile_id != requested_profile_id;
    let inspection = inspect_daemon_profile_for_cli(client, requested_profile_id)?;

    if biometric {
        if inspection.master_password_required {
            bail!(
                "Master Password verification is required before biometric authentication can be used for this vault"
            );
        }
        let fido2_pin = if cli.fido2_pin_stdin || inspection.biometric_requires_fido2 {
            read_cli_fido2_pin(cli)?
        } else {
            None
        };
        if needs_unlock {
            client.request_detailed(&DaemonRequest::UnlockWithBiometric {
                profile_id: requested_profile_id,
                slot_id: cli.target_slot_id,
                yubikey_serial: cli.yubikey_serial,
                fido2_pin: fido2_pin.clone(),
            })?;
        }
        return Ok(StepUpAuth::Biometric {
            yubikey_serial: cli.yubikey_serial,
            fido2_pin,
        });
    }

    let active_slot_uses_yubikey = if !needs_unlock
        && let Ok(DaemonResponse::Slots { ref slots }) =
            client.request_detailed(&DaemonRequest::ListSlots)
    {
        slots
            .iter()
            .find(|slot| slot.active && !slot.label.starts_with("biometric:"))
            .is_some_and(|slot| slot.has_yubikey)
    } else {
        false
    };
    let credentials = collect_daemon_human_credentials_inner(
        cli,
        client,
        requested_profile_id,
        needs_unlock,
        &inspection,
        active_slot_uses_yubikey,
    )?;
    Ok(StepUpAuth::HumanCredentials { credentials })
}

/// Collects verified non-biometric `FactorCredentials` (Master Password, `.key` paths, and any
/// required YubiKey/FIDO2 factor) for human-only daemon security mutations such as Master Password
/// or `CYQ1` Recovery Kit rotation, unlocking `coyoted` first if needed.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `client` - Connected `DaemonClient`.
///
/// # Returns
/// `Ok(FactorCredentials)` populated from interactive TTY prompts and active slot inspection, or
/// an `anyhow::Error` on IPC or TTY failure.
fn collect_daemon_human_credentials(
    cli: &Cli,
    client: &DaemonClient,
) -> anyhow::Result<FactorCredentials> {
    let status = match client.request_detailed(&DaemonRequest::Status)? {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => bail!("unexpected daemon status response"),
    };
    let requested_profile_id = if cli.profile.is_some()
        || cli.cache_path.is_some()
        || status.active_profile_id.is_none()
    {
        Some(resolve_cli_profile(cli)?.profile_id)
    } else {
        status.active_profile_id
    };
    let needs_unlock = status.state != coyote_vault_daemon::protocol::SessionState::Unlocked
        || status.active_profile_id != requested_profile_id;
    let inspection = inspect_daemon_profile_for_cli(client, requested_profile_id)?;
    let active_slot_uses_yubikey = if !needs_unlock
        && let Ok(DaemonResponse::Slots { ref slots }) =
            client.request_detailed(&DaemonRequest::ListSlots)
    {
        slots
            .iter()
            .find(|slot| slot.active && !slot.label.starts_with("biometric:"))
            .is_some_and(|slot| slot.has_yubikey)
    } else {
        false
    };
    collect_daemon_human_credentials_inner(
        cli,
        client,
        requested_profile_id,
        needs_unlock,
        &inspection,
        active_slot_uses_yubikey,
    )
}

/// Prompts for the Master Password (and optional FIDO2 PIN) to build `FactorCredentials`, and
/// unlocks `coyoted` on `requested_profile_id` when `needs_unlock` is `true`.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `client` - Connected `DaemonClient`.
/// * `requested_profile_id` - Optional target profile UUID to unlock or re-verify against.
/// * `needs_unlock` - `true` when `coyoted` is not yet unlocked on `requested_profile_id`.
/// * `inspection` - Pre-authentication `VaultInspectionView` for hardware/FIDO2 detection.
/// * `active_slot_uses_yubikey` - `true` when the currently active human daemon slot requires a YubiKey.
///
/// # Returns
/// `Ok(FactorCredentials)` containing the freshly prompted human and hardware credentials, or an
/// `anyhow::Error` if TTY input or daemon unlock fails.
fn collect_daemon_human_credentials_inner(
    cli: &Cli,
    client: &DaemonClient,
    requested_profile_id: Option<Uuid>,
    needs_unlock: bool,
    inspection: &coyote_vault_daemon::protocol::VaultInspectionView,
    active_slot_uses_yubikey: bool,
) -> anyhow::Result<FactorCredentials> {
    let use_yubikey = cli.yubikey
        || cli.yubikey_serial.is_some()
        || inspection.password_only_yubikey
        || active_slot_uses_yubikey;
    let prompt = if needs_unlock {
        "Master Password: "
    } else {
        "Confirm Master Password: "
    };
    let password = read_password(prompt)?;
    let fido2_pin = if cli.fido2_pin_stdin || (use_yubikey && inspection.has_fido2_slot) {
        read_cli_fido2_pin(cli)?
    } else {
        None
    };
    let credentials = FactorCredentials {
        master_password: coyote_vault_daemon::protocol::SensitiveString::new(
            password.expose_secret(),
        ),
        keyfile_paths: daemon_keyfile_paths(cli),
        default_keyfile_path: daemon_default_keyfile_path(cli, requested_profile_id),
        use_yubikey,
        yubikey_serial: cli.yubikey_serial,
        fido2_pin: fido2_pin.clone(),
    };
    if needs_unlock {
        let unlock_creds = FactorCredentials {
            master_password: coyote_vault_daemon::protocol::SensitiveString::new(
                password.expose_secret(),
            ),
            keyfile_paths: daemon_keyfile_paths(cli),
            default_keyfile_path: daemon_default_keyfile_path(cli, requested_profile_id),
            use_yubikey,
            yubikey_serial: cli.yubikey_serial,
            fido2_pin,
        };
        client.request_detailed(&DaemonRequest::UnlockWithFactors {
            profile_id: requested_profile_id,
            credentials: unlock_creds,
            target_slot_id: cli.target_slot_id,
        })?;
    }
    Ok(credentials)
}

/// Unlocks a standalone `Vault` with explicit step-up verification—either cryptographically
/// re-deriving an enrolled biometric split-secret slot (plus optional YubiKey) when `biometric`
/// is `true`, or prompting for the human Master Password + Device Key (+ YubiKey) via `unlock_session`.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `biometric` - When `true`, unlocks via `unlock_with_biometric_slot` instead of human password prompt.
/// * `reason` - Human-readable description of the privileged action requesting step-up.
///
/// # Returns
/// `Ok(Vault)` unlocked via verified cryptographic factors, or an `anyhow::Error` if biometrics
/// are unavailable or authentication fails.
fn unlock_standalone_vault_with_step_up(
    cli: &Cli,
    biometric: bool,
    reason: &str,
) -> anyhow::Result<Vault> {
    if biometric {
        let state_dir = cli_sync_state_dir(cli)?;
        let profile = resolve_cli_profile(cli)?;
        let pre_now_unix = ensure_cli_biometric_unlock_permitted(cli, &profile)?;
        let bio = SystemBiometricProvider::new(state_dir.clone());
        if !bio.is_available() {
            bail!("biometric authentication is unavailable on this device");
        }
        let fido2_pin = if cli.fido2_pin_stdin {
            read_cli_fido2_pin(cli)?.map(|pin| Zeroizing::new(pin.as_str().to_owned()))
        } else {
            None
        };
        let hardware = SystemHardwareProvider::with_fido2_pin(cli.yubikey_serial, fido2_pin);
        let hardware_ref: Option<&dyn HardwareKeyProvider> = Some(&hardware);
        let _ = reason;
        let vault = unlock_with_biometric_slot(
            &profile.cache_vault_path,
            &state_dir,
            &bio,
            cli.target_slot_id,
            hardware_ref,
        )?;
        verify_cli_biometric_vault_not_overdue(&vault, &state_dir, &profile, pre_now_unix)?;
        return Ok(vault);
    }
    Ok(unlock_session(cli)?.vault)
}

/// Detects whether the current Linux binary is executing inside a confined Snap package where
/// clearing `PR_SET_DUMPABLE` would prevent AppArmor/Polkit/D-Bus peer credential inspection.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `true` when `/proc/self/exe` canonicalizes beneath `/snap/` or `/var/lib/snapd/snap/` AND
/// `/proc/self/cgroup` places the process inside a `snap.*.scope` or `snap.*.service` cgroup;
/// `false` otherwise.
#[cfg(all(target_os = "linux", not(debug_assertions)))]
fn is_confined_linux_snap() -> bool {
    std::fs::canonicalize("/proc/self/exe")
        .is_ok_and(|exe| exe.starts_with("/snap/") || exe.starts_with("/var/lib/snapd/snap/"))
        && std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|cg| {
            cg.lines().any(|line| {
                line.splitn(3, ':').nth(2).is_some_and(|path| {
                    path.split('/').any(|seg| {
                        seg.starts_with("snap.")
                            && (seg.ends_with(".scope") || seg.ends_with(".service"))
                    })
                })
            })
        })
}

/// Hardens the `coyote` CLI process against crash dumps and unprivileged debugger attachment at
/// startup before parsing arguments or reading interactive secrets.
///
/// Sets soft and hard `RLIMIT_CORE = 0` on Unix (failing closed if rejected), applies release
/// `PT_DENY_ATTACH` on macOS and non-Snap `PR_SET_DUMPABLE = 0` on Linux, and disables Windows Error
/// Reporting UI and crash snapshots via `SetErrorMode` and `WerSetFlags`.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(())` when startup process hardening succeeds, or an `anyhow::Error` wrapping the OS error
/// if `setrlimit` fails.
fn harden_process_at_startup() -> anyhow::Result<()> {
    #[cfg(all(target_os = "linux", not(debug_assertions)))]
    let skip_dumpable = is_confined_linux_snap();
    #[cfg(windows)]
    use windows_sys::Win32::System::{
        Diagnostics::Debug::{
            SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
        },
        ErrorReporting::{
            WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH, WER_FAULT_REPORTING_NO_UI, WerSetFlags,
        },
    };
    #[cfg(all(windows, not(debug_assertions)))]
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_ACCESS_DENIED, ERROR_SUCCESS, HANDLE, LocalFree},
        Security::Authorization::{
            EXPLICIT_ACCESS_W, SE_KERNEL_OBJECT, SET_ACCESS, SetEntriesInAclW, SetSecurityInfo,
            TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
        },
        Security::{
            ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetTokenInformation,
            NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_MAX_SID_SIZE,
            TOKEN_QUERY, TOKEN_USER, TokenUser, WinCreatorOwnerRightsSid, WinLocalSystemSid,
        },
        System::Threading::{
            GetCurrentProcess, OpenProcessToken, PROCESS_ALL_ACCESS,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        },
    };

    unsafe {
        #[cfg(unix)]
        {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed to disable core dumps");
            }
        }
        #[cfg(all(target_os = "macos", not(debug_assertions)))]
        {
            let _ = libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
        }
        #[cfg(all(target_os = "linux", not(debug_assertions)))]
        if !skip_dumpable {
            let _ = libc::prctl(
                libc::PR_SET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            );
        }
        #[cfg(windows)]
        {
            let _ = SetErrorMode(
                SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX,
            );
            let _ =
                WerSetFlags(WER_FAULT_REPORTING_NO_UI | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH);
            #[cfg(not(debug_assertions))]
            {
                let process = GetCurrentProcess();
                let mut system_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
                let mut system_sid_len = SECURITY_MAX_SID_SIZE;
                let mut owner_rights_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
                let mut owner_rights_len = SECURITY_MAX_SID_SIZE;

                let sids_ok = CreateWellKnownSid(
                    WinLocalSystemSid,
                    std::ptr::null_mut(),
                    system_sid.as_mut_ptr().cast(),
                    &mut system_sid_len,
                ) != 0
                    && CreateWellKnownSid(
                        WinCreatorOwnerRightsSid,
                        std::ptr::null_mut(),
                        owner_rights_sid.as_mut_ptr().cast(),
                        &mut owner_rights_len,
                    ) != 0;

                if sids_ok {
                    let mut token_handle: HANDLE = std::ptr::null_mut();
                    let mut token_user_aligned = [0u64; 32];
                    let mut user_sid_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
                    if OpenProcessToken(process, TOKEN_QUERY, &mut token_handle) != 0
                        && !token_handle.is_null()
                    {
                        let mut ret_len = 0u32;
                        let buf_bytes = u32::try_from(std::mem::size_of_val(&token_user_aligned))
                            .unwrap_or(256);
                        if GetTokenInformation(
                            token_handle,
                            TokenUser,
                            token_user_aligned.as_mut_ptr().cast(),
                            buf_bytes,
                            &mut ret_len,
                        ) != 0
                        {
                            let token_user = &*(token_user_aligned.as_ptr().cast::<TOKEN_USER>());
                            user_sid_ptr = token_user.User.Sid;
                        }
                        let _ = CloseHandle(token_handle);
                    }

                    let restricted_owner_access =
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
                    let make_entry =
                        |sid: *mut core::ffi::c_void, permissions: u32| EXPLICIT_ACCESS_W {
                            grfAccessPermissions: permissions,
                            grfAccessMode: SET_ACCESS,
                            grfInheritance: NO_INHERITANCE,
                            Trustee: TRUSTEE_W {
                                pMultipleTrustee: std::ptr::null_mut(),
                                MultipleTrusteeOperation: 0,
                                TrusteeForm: TRUSTEE_IS_SID,
                                TrusteeType: TRUSTEE_IS_UNKNOWN,
                                ptstrName: sid.cast(),
                            },
                        };

                    let entries = [
                        make_entry(system_sid.as_mut_ptr().cast(), PROCESS_ALL_ACCESS),
                        make_entry(
                            owner_rights_sid.as_mut_ptr().cast(),
                            restricted_owner_access,
                        ),
                        make_entry(user_sid_ptr, restricted_owner_access),
                    ];
                    let entry_count: u32 = if user_sid_ptr.is_null() { 2 } else { 3 };
                    let mut new_dacl: *mut ACL = std::ptr::null_mut();
                    let acl_rc = SetEntriesInAclW(
                        entry_count,
                        entries.as_ptr(),
                        std::ptr::null(),
                        &mut new_dacl,
                    );
                    if acl_rc == ERROR_SUCCESS && !new_dacl.is_null() {
                        let sec_rc = SetSecurityInfo(
                            process,
                            SE_KERNEL_OBJECT,
                            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            new_dacl,
                            std::ptr::null(),
                        );
                        let _ = LocalFree(new_dacl.cast());
                        if sec_rc != ERROR_SUCCESS && sec_rc != ERROR_ACCESS_DENIED {
                            return Err(std::io::Error::from_raw_os_error(
                                i32::try_from(sec_rc).unwrap_or(5),
                            ))
                            .context("failed to apply protected Windows process DACL");
                        }
                    } else {
                        if !new_dacl.is_null() {
                            let _ = LocalFree(new_dacl.cast());
                        }
                        return Err(std::io::Error::from_raw_os_error(
                            i32::try_from(acl_rc).unwrap_or(5),
                        ))
                        .context("failed to construct Windows process DACL");
                    }
                } else {
                    return Err(std::io::Error::last_os_error())
                        .context("failed to initialize well-known SIDs for Windows process DACL");
                }
            }
        }
    }
    Ok(())
}

// ============================================================================
// Trusted Contact Emergency Recovery CLI (`ADR-036`)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::{sanitize_terminal_line, sanitize_terminal_multiline};

    #[test]
    fn terminal_lines_replace_ansi_and_osc52_control_bytes() {
        assert_eq!(
            sanitize_terminal_line("\x1b[31mRed\x1b[0m"),
            "\u{FFFD}[31mRed\u{FFFD}[0m"
        );
        assert_eq!(
            sanitize_terminal_line("\x1b]52;c;YWJj\x07"),
            "\u{FFFD}]52;c;YWJj\u{FFFD}"
        );
    }

    #[test]
    fn terminal_multiline_preserves_newlines_and_tabs() {
        assert_eq!(
            sanitize_terminal_multiline("\x1b[31mFirst\nSecond\tThird\x07"),
            "\u{FFFD}[31mFirst\nSecond\tThird\u{FFFD}"
        );
    }

    #[test]
    fn cli_credential_rotation_cold_locks_soft_locked_daemon_capsule() {
        use std::sync::Arc;

        use coyote_vault_daemon::{
            DaemonClient, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig,
            biometrics::SimulatedBiometricProvider,
            protocol::{FactorCredentials, SensitiveString, SessionState},
        };
        use secrecy::SecretString;
        use tempfile::TempDir;

        let directory = TempDir::new().unwrap();
        let state_dir = directory.path().join("state");
        let runtime_dir = directory.path().join("runtime");
        let data_dir = directory.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();

        let mut config = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
        config.set_kdf_costs(19_456, 1, 1).unwrap();
        let _server =
            DaemonServer::start(config, Arc::new(SimulatedBiometricProvider::new())).unwrap();
        let client = DaemonClient::connect(&runtime_dir).unwrap();

        let keyfile_path = directory.path().join("device.key");
        let created = client
            .request(&DaemonRequest::CreateVault {
                display_name: "Rotation Test".into(),
                data_dir,
                master_password: SensitiveString::new("old-master-passphrase"),
                label: "primary".into(),
                keyfile_path: Some(keyfile_path.clone()),
                remember_in_keychain: false,
                enroll_biometric: true,
            })
            .unwrap();
        let profile_id = match created {
            DaemonResponse::VaultCreated {
                ref profile,
                biometric_enrolled,
                ..
            } => {
                assert!(biometric_enrolled);
                profile.profile_id
            }
            _ => unreachable!(),
        };

        // Soft-lock the daemon so it holds an active SoftCapsule in RAM.
        match client
            .request(&DaemonRequest::Lock { hard: false })
            .unwrap()
        {
            DaemonResponse::Locked { state } => assert_eq!(state, SessionState::SoftLocked),
            _ => unreachable!(),
        }

        // Run standalone CLI password rotation while `coyoted` is SoftLocked.
        let cli = super::Cli {
            profile: Some(profile_id.to_string()),
            cache_path: None,
            key_file: vec![keyfile_path.clone()],
            yubikey: false,
            yubikey_serial: None,
            fido2_pin_stdin: false,
            target_slot_id: None,
            runtime_dir: Some(runtime_dir.clone()),
            state_dir: Some(state_dir),
            command: super::Command::RotatePassword,
        };
        super::rotate_password_standalone_with_inputs(
            &cli,
            SecretString::from("old-master-passphrase".to_owned()),
            || Ok(SecretString::from("new-master-passphrase".to_owned())),
        )
        .unwrap();

        // Daemon SoftCapsule must now be ColdLocked (dropped & zeroized), not SoftLocked.
        match client.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => {
                assert_eq!(status.state, SessionState::ColdLocked);
            }
            _ => unreachable!(),
        }

        // Old password fails; new password unlocks cleanly.
        assert!(
            client
                .request(&DaemonRequest::UnlockWithFactors {
                    profile_id: Some(profile_id),
                    credentials: FactorCredentials {
                        master_password: SensitiveString::new("old-master-passphrase"),
                        keyfile_paths: vec![keyfile_path.clone()],
                        default_keyfile_path: None,
                        use_yubikey: false,
                        yubikey_serial: None,
                        fido2_pin: None,
                    },
                    target_slot_id: None,
                })
                .is_err()
        );
        assert!(
            client
                .request(&DaemonRequest::UnlockWithFactors {
                    profile_id: Some(profile_id),
                    credentials: FactorCredentials {
                        master_password: SensitiveString::new("new-master-passphrase"),
                        keyfile_paths: vec![keyfile_path],
                        default_keyfile_path: None,
                        use_yubikey: false,
                        yubikey_serial: None,
                        fido2_pin: None,
                    },
                    target_slot_id: None,
                })
                .is_ok()
        );
    }
}

#[cfg(test)]
mod daemon_path_tests {
    #[test]
    fn paths_are_absolute_even_when_daemon_has_another_working_directory() {
        let relative = super::absolute_path(std::path::Path::new("coyote.key"));
        assert!(relative.is_absolute());
        assert!(relative.ends_with("coyote.key"));
        let absolute = std::env::current_dir().unwrap().join("custom.vault");
        assert_eq!(super::absolute_path(&absolute), absolute);
    }

    #[test]
    fn standalone_flush_and_two_phase_recovery_rotation_handle_post_commit_warnings_cleanly() {
        use std::sync::Arc;

        use coyote_vault_core::failpoints::{CoreFailpoint, FailpointAction, install_failpoint};
        use coyote_vault_daemon::{
            DaemonClient, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig,
            VaultProfileRegistry, biometrics::SimulatedBiometricProvider,
            protocol::SensitiveString,
        };
        use secrecy::SecretString;
        use tempfile::TempDir;

        let directory = TempDir::new().unwrap();
        let runtime_dir = directory.path().join("rt");
        let state_dir = directory.path().join("state");
        let data_dir = directory.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let keyfile_path = directory.path().join("device.key");

        let mut config = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
        config.set_kdf_costs(19_456, 3, 4).unwrap();
        let mut server =
            DaemonServer::start(config, Arc::new(SimulatedBiometricProvider::new())).unwrap();
        let client = DaemonClient::connect(&runtime_dir).unwrap();
        let (profile_id, old_channel) = match client
            .request(&DaemonRequest::CreateVault {
                display_name: "Standalone CLI Resilience".into(),
                data_dir: data_dir.clone(),
                master_password: SensitiveString::new("standalone-resilience-passphrase!"),
                label: "primary".into(),
                keyfile_path: Some(keyfile_path.clone()),
                remember_in_keychain: false,
                enroll_biometric: false,
            })
            .unwrap()
        {
            DaemonResponse::VaultCreated { ref profile, .. } => {
                (profile.profile_id, profile.blind_channel_id.clone())
            }
            _ => unreachable!(),
        };
        server.stop();

        let cli = super::Cli {
            profile: Some(profile_id.to_string()),
            cache_path: None,
            key_file: vec![keyfile_path],
            yubikey: false,
            yubikey_serial: None,
            fido2_pin_stdin: false,
            target_slot_id: None,
            runtime_dir: Some(runtime_dir),
            state_dir: Some(state_dir.clone()),
            command: super::Command::RotateRecoveryKit,
        };

        // Install a post-commit WAL checkpoint failpoint and run standalone two-phase recovery rotation:
        // must still succeed, commit the new channel, purge `old_channel`, and update `profiles.json`!
        let cache_db = VaultProfileRegistry::load(&state_dir)
            .unwrap()
            .get(&profile_id)
            .unwrap()
            .cache_vault_path
            .clone();
        let _guard = install_failpoint(
            Some(cache_db),
            CoreFailpoint::WalCheckpoint,
            FailpointAction::IoErrorAlways("synthetic CLI post-commit checkpoint failure"),
        );

        super::rotate_recovery_standalone_with_password(
            &cli,
            SecretString::from("standalone-resilience-passphrase!".to_owned()),
        )
        .unwrap();

        let updated = VaultProfileRegistry::load(&state_dir)
            .unwrap()
            .get(&profile_id)
            .unwrap()
            .clone();
        assert_ne!(updated.blind_channel_id, old_channel);
        assert!(data_dir.join(&updated.blind_channel_id).is_dir());
        assert!(!data_dir.join(&old_channel).exists());
    }

    #[test]
    fn unlocked_daemon_routes_cli_reads_files_slots_distress_folder_members_unshare_and_update_without_tty()
     {
        use std::sync::Arc;

        use coyote_vault_core::envelope::ItemType;
        use coyote_vault_daemon::{
            DaemonClient, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig,
            biometrics::SimulatedBiometricProvider, protocol::SensitiveString,
        };
        use tempfile::TempDir;

        let directory = TempDir::new().unwrap();
        let runtime_dir = directory.path().join("rt");
        let state_dir = directory.path().join("state");
        let data_dir = directory.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let keyfile_path = directory.path().join("device.key");

        let mut config = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
        config.set_kdf_costs(19_456, 1, 1).unwrap();
        let mut server =
            DaemonServer::start(config, Arc::new(SimulatedBiometricProvider::new())).unwrap();
        let client = DaemonClient::connect(&runtime_dir).unwrap();

        let profile_id = match client
            .request(&DaemonRequest::CreateVault {
                display_name: "CLI Daemon Parity".into(),
                data_dir,
                master_password: SensitiveString::new("cli-daemon-parity-passphrase!2026"),
                label: "primary".into(),
                keyfile_path: Some(keyfile_path),
                remember_in_keychain: false,
                enroll_biometric: false,
            })
            .unwrap()
        {
            DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
            _ => unreachable!(),
        };

        let make_cli = |command: super::Command| super::Cli {
            profile: Some(profile_id.to_string()),
            cache_path: None,
            key_file: Vec::new(),
            yubikey: false,
            yubikey_serial: None,
            fido2_pin_stdin: false,
            target_slot_id: None,
            runtime_dir: Some(runtime_dir.clone()),
            state_dir: Some(state_dir.clone()),
            command,
        };

        // Seed a shared folder, a shared Login item with TOTP, and an attached encrypted file.
        let folder_id = match client
            .request(&DaemonRequest::CreateSharedFolder {
                name: "Team Infra".into(),
            })
            .unwrap()
        {
            DaemonResponse::FolderCreated { folder_id } => folder_id,
            _ => unreachable!(),
        };
        let shared_item_id = match client
            .request(&DaemonRequest::AddItem {
                title: "Shared Bastion".into(),
                username: "ops@example.com".into(),
                password: SensitiveString::new("InitialSharedSecret!1"),
                item_type: ItemType::Login,
                totp: Some(SensitiveString::new("JBSWY3DPEHPK3PXP")),
                details: None,
                custom_fields: Vec::new(),
                url: Some("https://bastion.example.com".into()),
                notes: Some("Runbook notes".into()),
                folder_id: Some(folder_id),
                favorite: false,
                personal_folder_id: None,
                tags: vec!["prod".into()],
                require_step_up: false,
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => unreachable!(),
        };
        let input_file = directory.path().join("cert.pem");
        std::fs::write(&input_file, b"-----BEGIN CERTIFICATE-----\ntest\n").unwrap();
        let file_id = match client
            .request(&DaemonRequest::AddFileFromPath {
                input_path: input_file,
                filename: "cert.pem".into(),
                mime_type: "application/x-pem-file".into(),
                notes: Some("Bastion cert".into()),
                folder_id: Some(folder_id),
                parent_id: Some(shared_item_id),
            })
            .unwrap()
        {
            DaemonResponse::FileAdded { id } => id,
            _ => unreachable!(),
        };

        // All unlocked CLI reads & metadata updates succeed with ZERO TTY prompts!
        super::run_cli(&make_cli(super::Command::Get {
            id: shared_item_id,
            reveal: true,
            password_only: false,
        }))
        .unwrap();
        super::run_cli(&make_cli(super::Command::Totp {
            id: shared_item_id,
            code_only: true,
        }))
        .unwrap();
        super::run_cli(&make_cli(super::Command::History {
            id: shared_item_id,
            reveal: true,
            clear: false,
        }))
        .unwrap();
        let pubkey_out = directory.path().join("owner.coyote-contact");
        super::run_cli(&make_cli(super::Command::ExportPubkey {
            out: Some(pubkey_out.clone()),
        }))
        .unwrap();
        assert!(pubkey_out.is_file());
        super::run_cli(&make_cli(super::Command::Slot {
            command: super::SlotCommand::List,
        }))
        .unwrap();
        super::run_cli(&make_cli(super::Command::File {
            command: super::FileCommand::List {
                folder: Some(folder_id),
                attached_to: Some(shared_item_id),
            },
        }))
        .unwrap();
        super::run_cli(&make_cli(super::Command::File {
            command: super::FileCommand::Info { file_id },
        }))
        .unwrap();
        super::run_cli(&make_cli(super::Command::Distress {
            command: super::DistressCommand::Status,
        }))
        .unwrap();
        super::run_cli(&make_cli(super::Command::Folder {
            command: super::FolderCommand::Members { folder_id },
        }))
        .unwrap();

        // Metadata-only `coyote update --title ...` keeps existing password without prompting on TTY!
        super::run_cli(&make_cli(super::Command::Update {
            id: shared_item_id,
            title: Some("Shared Bastion Updated".into()),
            username: None,
            item_type: None,
            rich: super::RichItemOptions::default(),
            keep_password: false,
            clear_totp: false,
            url: None,
            notes: None,
            folder: None,
            clear_folder: false,
            favorite: true,
            tags: Vec::new(),
            personal_folder: None,
            unfavorite: false,
            clear_personal_folder: false,
            clear_tags: false,
            link_fields: Vec::new(),
            require_step_up: false,
            no_require_step_up: false,
        }))
        .unwrap();

        // `coyote update <shared_id> --clear-folder` fails immediately BEFORE prompting for Entry Password!
        let clear_err = super::run_cli(&make_cli(super::Command::Update {
            id: shared_item_id,
            title: None,
            username: None,
            item_type: None,
            rich: super::RichItemOptions::default(),
            keep_password: false,
            clear_totp: false,
            url: None,
            notes: None,
            folder: None,
            clear_folder: true,
            favorite: false,
            tags: Vec::new(),
            personal_folder: None,
            unfavorite: false,
            clear_personal_folder: false,
            clear_tags: false,
            link_fields: Vec::new(),
            require_step_up: false,
            no_require_step_up: false,
        }))
        .expect_err("expected --clear-folder on shared item to bail before password prompt");
        assert!(
            clear_err.to_string().contains("unshare-item"),
            "unexpected error: {clear_err}"
        );

        // `coyote folder unshare-item <shared_id>` clones the item + attachment to personal vault
        // (`folder_id = None`) and deletes/tombstones `shared_item_id`!
        super::run_cli(&make_cli(super::Command::Folder {
            command: super::FolderCommand::UnshareItem { id: shared_item_id },
        }))
        .unwrap();
        assert!(
            client
                .request(&DaemonRequest::GetItem {
                    id: shared_item_id,
                    reveal: false,
                    step_up_auth: None,
                })
                .is_err(),
            "old shared item UUID must be tombstoned"
        );
        match client
            .request(&DaemonRequest::ListItems { folder_id: None })
            .unwrap()
        {
            DaemonResponse::Items { ref items } => {
                assert_eq!(items.len(), 1);
                assert_ne!(items[0].id, shared_item_id);
                assert_eq!(items[0].folder_id, None);
                assert_eq!(items[0].title, "Shared Bastion Updated");
                assert_eq!(items[0].attachment_count, 1);
            }
            _ => unreachable!(),
        }

        server.stop();
    }
}
