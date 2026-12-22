// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#[cfg(feature = "kdbx-import")]
mod import_kdbx;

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
#[cfg(feature = "kdbx-import")]
use coyote_vault_core::storage::EntryWithAttachments;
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
        MAX_KEYFILE_BYTES, check_keyfile_permissions, derive_keyfiles_factor,
        generate_keyfile_bytes,
    },
    memory::LockedKey,
    pqc::RecipientKeyBundle,
    recovery_qr::{open_recovery_qr, render_qr_unicode},
    sharing::{FolderInviteEnvelope, SharedFolderSyncBundle},
    storage::{
        KeySlotSummary, NewSlotEnrollment, OwnedSlotEnrollment, UnlockFactors, Vault,
        validate_folder_name, validate_slot_label,
    },
};
use coyote_vault_daemon::{
    DaemonClient, DaemonRequest, DaemonResponse,
    biometrics::{
        BiometricProvider, SystemBiometricProvider, enroll_biometric_slot, revoke_biometric_slot,
        unlock_with_biometric_slot,
    },
    hardware::SystemHardwareProvider,
    ipc::{default_runtime_dir, default_state_dir},
    keychain::{
        KeychainProvider, SystemKeychainProvider, keychain_directory, load_slot_locked_key,
    },
    protocol::FactorCredentials,
    sync_transport::{
        BlindSyncPool, is_invalid_peer_bundle_error, load_auto_sync_settings,
        store_auto_sync_settings,
    },
};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;
use zeroize::Zeroizing;

const NOTICE_TEXT: &str = include_str!("../NOTICE");
const DEFAULT_KEYFILE: &str = "coyote.key";
const FIDO2_RP_ID: &str = "coyote.local";

#[derive(Debug, Parser)]
#[command(
    name = "coyote",
    version,
    author = "Mashariq Khan and Coyote Contributors",
    about = "Zero-knowledge hybrid post-quantum password vault",
    after_help = NOTICE_TEXT
)]
struct Cli {
    #[arg(long, global = true, default_value = "coyote.vault")]
    vault: PathBuf,
    #[arg(short = 'k', long, global = true)]
    key_file: Vec<PathBuf>,
    #[arg(long, global = true)]
    yubikey: bool,
    #[arg(long, global = true, value_parser = clap::value_parser!(u32).range(1..))]
    yubikey_serial: Option<u32>,
    #[arg(long, global = true)]
    target_slot_id: Option<Uuid>,
    #[arg(long, global = true)]
    runtime_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum ItemTypeArg {
    #[default]
    Login,
    SecureNote,
    PaymentCard,
    Identity,
    SshKey,
    ApiCredential,
}

impl ItemTypeArg {
    fn core(self) -> ItemType {
        match self {
            Self::Login => ItemType::Login,
            Self::SecureNote => ItemType::SecureNote,
            Self::PaymentCard => ItemType::PaymentCard,
            Self::Identity => ItemType::Identity,
            Self::SshKey => ItemType::SshKey,
            Self::ApiCredential => ItemType::ApiCredential,
        }
    }
}

#[derive(Debug, Default, Args)]
struct RichItemOptions {
    #[arg(long)]
    totp: bool,
    #[arg(long)]
    cardholder: Option<String>,
    #[arg(long)]
    brand: Option<String>,
    #[arg(long)]
    exp_month: Option<u8>,
    #[arg(long)]
    exp_year: Option<u16>,
    #[arg(long)]
    billing_zip: Option<String>,
    #[arg(long)]
    full_name: Option<String>,
    #[arg(long)]
    email: Option<String>,
    #[arg(long)]
    phone: Option<String>,
    #[arg(long)]
    company: Option<String>,
    #[arg(long)]
    address: Option<String>,
    #[arg(long)]
    city: Option<String>,
    #[arg(long)]
    region: Option<String>,
    #[arg(long)]
    postal_code: Option<String>,
    #[arg(long)]
    country: Option<String>,
    #[arg(long)]
    public_key_file: Option<PathBuf>,
    #[arg(long)]
    private_key_file: Option<PathBuf>,
    #[arg(long)]
    fingerprint: Option<String>,
    #[arg(long)]
    key_type: Option<String>,
    #[arg(long)]
    access_key_id: Option<String>,
    #[arg(long)]
    scope: Option<String>,
    #[arg(long)]
    expires_unix: Option<i64>,
    #[arg(long = "field")]
    fields: Vec<String>,
    #[arg(long = "secret-field")]
    secret_fields: Vec<String>,
    #[arg(long = "url-field")]
    url_fields: Vec<String>,
    #[arg(long)]
    prompt_password: bool,
    #[arg(long)]
    prompt_secrets: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
    Notice,
    Init {
        #[arg(long, default_value = "primary")]
        label: String,
        #[arg(long)]
        generate_key_file: bool,
        #[arg(long, conflicts_with_all = ["key_file", "generate_key_file"])]
        keychain: bool,
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=2))]
        yubikey_slot: Option<u8>,
        #[arg(long, conflicts_with = "yubikey_slot")]
        yubikey_fido2: bool,
    },
    Keyfile {
        #[command(subcommand)]
        command: KeyfileCommand,
    },
    ImportKdbx {
        kdbx_path: PathBuf,
        #[arg(long)]
        kdbx_key_file: Option<PathBuf>,
        #[arg(long)]
        include_recycle_bin: bool,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(name = "import-1pux")]
    Import1Pux {
        input_path: PathBuf,
        #[arg(long)]
        no_vault_folders: bool,
        #[arg(long)]
        skip_archived: bool,
        #[arg(long)]
        skip_trashed: bool,
        #[arg(long)]
        dry_run: bool,
    },
    Slot {
        #[command(subcommand)]
        command: SlotCommand,
    },
    Sync {
        #[command(subcommand)]
        command: SyncCommand,
    },
    Folder {
        #[command(subcommand)]
        command: FolderCommand,
    },
    PersonalFolder {
        #[command(subcommand)]
        command: PersonalFolderCommand,
    },
    File {
        #[command(subcommand)]
        command: FileCommand,
    },
    Biometric {
        #[command(subcommand)]
        command: BiometricCommand,
    },
    Distress {
        #[command(subcommand)]
        command: DistressCommand,
    },
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
    Add {
        #[arg(long)]
        title: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long, default_value = "login")]
        item_type: ItemTypeArg,
        #[command(flatten)]
        rich: RichItemOptions,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        folder: Option<Uuid>,
        #[arg(long)]
        favorite: bool,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        personal_folder: Option<Uuid>,
        #[arg(long)]
        generate_ssh_key: bool,
    },
    Update {
        id: Uuid,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        item_type: Option<ItemTypeArg>,
        #[command(flatten)]
        rich: RichItemOptions,
        #[arg(long)]
        keep_password: bool,
        #[arg(long, conflicts_with = "totp")]
        clear_totp: bool,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long, conflicts_with = "clear_folder")]
        folder: Option<Uuid>,
        #[arg(long)]
        clear_folder: bool,
        #[arg(long)]
        favorite: bool,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        personal_folder: Option<Uuid>,
        #[arg(long, conflicts_with = "favorite")]
        unfavorite: bool,
        #[arg(long, conflicts_with = "personal_folder")]
        clear_personal_folder: bool,
        #[arg(long, conflicts_with = "tags")]
        clear_tags: bool,
        #[arg(long = "link-field")]
        link_fields: Vec<String>,
    },
    List {
        #[arg(long)]
        folder: Option<Uuid>,
        #[arg(long)]
        item_type: Option<ItemTypeArg>,
    },
    Get {
        id: Uuid,
        #[arg(long)]
        reveal: bool,
        #[arg(long, conflicts_with = "reveal")]
        password_only: bool,
    },
    Totp {
        id: Uuid,
        #[arg(long)]
        code_only: bool,
    },
    History {
        id: Uuid,
        #[arg(long)]
        reveal: bool,
        #[arg(long, conflicts_with = "reveal")]
        clear: bool,
    },
    Delete {
        id: Uuid,
    },
    Trash {
        #[command(subcommand)]
        command: TrashCommand,
    },
    RotatePassword,
    RecoveryKit,
    RotateRecoveryKit,
    ExportPubkey {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum TrashCommand {
    List,
    Item { id: Uuid },
    Restore { id: Uuid },
    Empty,
}

#[derive(Debug, Subcommand)]
enum KeyfileCommand {
    Generate {
        path: PathBuf,
    },
    QrExport {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        acknowledge_tradeoff: bool,
    },
    QrRecover {
        #[arg(long)]
        code_file: Option<PathBuf>,
        #[arg(long, default_value = DEFAULT_KEYFILE, conflicts_with = "keychain")]
        restore_out: Option<PathBuf>,
        #[arg(long)]
        keychain: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PersonalFolderCommand {
    Create { name: String },
    List,
    Rename { folder_id: Uuid, name: String },
    Delete { folder_id: Uuid },
}

#[derive(Debug, Subcommand)]
enum SlotCommand {
    List,
    Add {
        #[arg(long, default_value = "backup")]
        label: String,
        #[arg(long = "new-key-file")]
        new_key_files: Vec<PathBuf>,
        #[arg(long)]
        generate_key_file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["new_key_files", "generate_key_file"])]
        reuse_current_keyfiles: bool,
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=2))]
        yubikey_slot: Option<u8>,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        new_yubikey_serial: Option<u32>,
        #[arg(long, conflicts_with_all = ["yubikey_slot", "new_yubikey_serial"])]
        yubikey_fido2: bool,
    },
    Revoke {
        slot_id: Uuid,
        #[arg(long)]
        allow_active: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SyncCommand {
    Init {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        save_kit: Option<PathBuf>,
        #[arg(long)]
        no_auto_sync: bool,
        #[arg(long)]
        password_stdin: bool,
    },
    Bootstrap {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        no_keychain: bool,
        #[arg(long)]
        no_auto_sync: bool,
        #[arg(long)]
        stdin: bool,
    },
    Dir {
        dir: PathBuf,
    },
    Compact {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum FolderCommand {
    Create {
        #[arg(long)]
        name: String,
    },
    List,
    Invite {
        folder_id: Uuid,
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        label: String,
        #[arg(long)]
        out: PathBuf,
    },
    Accept {
        path: PathBuf,
    },
    RevokeMember {
        folder_id: Uuid,
        #[arg(long)]
        fingerprint: String,
        #[arg(long)]
        out: PathBuf,
    },
    SyncOut {
        folder_id: Uuid,
        #[arg(long)]
        out: PathBuf,
    },
    SyncIn {
        path: PathBuf,
    },
    SyncDir {
        folder_id: Uuid,
        #[arg(long)]
        dir: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum FileCommand {
    Add {
        input: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        mime: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        folder: Option<Uuid>,
        #[arg(long)]
        attach: Option<Uuid>,
    },
    List {
        #[arg(long)]
        folder: Option<Uuid>,
        #[arg(long)]
        attached_to: Option<Uuid>,
    },
    Info {
        file_id: Uuid,
    },
    Save {
        file_id: Uuid,
        #[arg(long)]
        out: PathBuf,
    },
    Update {
        file_id: Uuid,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        mime: Option<String>,
        #[arg(long, conflicts_with = "clear_notes")]
        notes: Option<String>,
        #[arg(long)]
        clear_notes: bool,
        #[arg(long, conflicts_with = "detach")]
        attach: Option<Uuid>,
        #[arg(long)]
        detach: bool,
        #[arg(long, conflicts_with = "clear_folder")]
        folder: Option<Uuid>,
        #[arg(long)]
        clear_folder: bool,
    },
    Replace {
        file_id: Uuid,
        input: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        mime: Option<String>,
    },
    Delete {
        file_id: Uuid,
    },
}

#[derive(Debug, Subcommand)]
enum BiometricCommand {
    Status,
    Enroll {
        #[arg(long, default_value = "this-device")]
        label: String,
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=2))]
        yubikey_slot: Option<u8>,
        #[arg(long, conflicts_with = "yubikey_slot")]
        yubikey_fido2: bool,
    },
    Unlock,
    Revoke {
        slot_id: Uuid,
        #[arg(long)]
        allow_active: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DistressCommand {
    Status,
    Set {
        #[arg(long)]
        shred_vault_headers: bool,
    },
    Clear,
}

#[derive(Debug, Subcommand)]
enum DaemonCommand {
    Start {
        #[arg(long)]
        foreground: bool,
        #[arg(long, default_value_t = coyote_vault_daemon::DEFAULT_IDLE_TIMEOUT_SECS)]
        idle_timeout_secs: u64,
        #[arg(long, default_value_t = coyote_vault_daemon::DEFAULT_MAX_LIFETIME_SECS)]
        max_lifetime_secs: u64,
        #[arg(long)]
        no_soft_biometric: bool,
    },
    Status,
    AutoSync {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        disable: bool,
        #[command(subcommand)]
        command: Option<AutoSyncCommand>,
    },
    Unlock {
        #[arg(long)]
        biometric: bool,
        #[arg(long)]
        yubikey_fido2: bool,
    },
    Lock {
        #[arg(long)]
        hard: bool,
    },
    Stop,
    List {
        #[arg(long)]
        folder: Option<Uuid>,
        #[arg(long)]
        item_type: Option<ItemTypeArg>,
    },
    Get {
        id: Uuid,
        #[arg(long)]
        reveal: bool,
        #[arg(long, conflicts_with = "reveal")]
        password_only: bool,
    },
    Totp {
        id: Uuid,
        #[arg(long)]
        code_only: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AutoSyncCommand {
    Status,
}

struct NewSlotOptions<'a> {
    label: &'a str,
    new_key_files: &'a [PathBuf],
    generate_key_file: Option<&'a Path>,
    reuse_current_keyfiles: bool,
    yubikey_slot: Option<u8>,
    new_yubikey_serial: Option<u32>,
    yubikey_fido2: bool,
}

struct Session {
    vault: Vault,
    master_password: SecretString,
    keyfile_factor: LockedKey,
    raw_keyfile_material: Option<Zeroizing<String>>,
    hardware_provider: Option<SystemHardwareProvider>,
}

fn main() -> anyhow::Result<()> {
    disable_core_dumps()?;
    let cli = Cli::parse();
    match &cli.command {
        Command::Notice => {
            print!("{NOTICE_TEXT}");
            Ok(())
        }
        Command::Keyfile {
            command: KeyfileCommand::Generate { path },
        } => {
            validate_parent_dir(path)?;
            generate_keyfile(path)?;
            println!("Generated keyfile: {}", path.display());
            Ok(())
        }
        Command::Keyfile {
            command:
                KeyfileCommand::QrExport {
                    out,
                    acknowledge_tradeoff,
                },
        } => export_recovery_qr(&cli, out.as_deref(), *acknowledge_tradeoff),
        Command::Keyfile {
            command:
                KeyfileCommand::QrRecover {
                    code_file,
                    restore_out,
                    keychain,
                },
        } => recover_recovery_qr(
            &cli,
            code_file.as_deref(),
            restore_out.as_deref(),
            *keychain,
        ),
        Command::ImportKdbx {
            kdbx_path,
            kdbx_key_file,
            include_recycle_bin,
            dry_run,
        } => {
            #[cfg(not(feature = "kdbx-import"))]
            {
                let _ = (kdbx_path, kdbx_key_file, include_recycle_bin, dry_run);
                bail!(
                    "KDBX import requires building with --features kdbx-import (enabled by default)"
                );
            }
            #[cfg(feature = "kdbx-import")]
            {
                import_kdbx::validate_kdbx_paths(
                    kdbx_path,
                    kdbx_key_file.as_deref(),
                    &cli.vault,
                    &cli.key_file,
                )?;
                if !*dry_run {
                    let metadata = fs::metadata(&cli.vault).with_context(|| {
                        format!("vault does not exist: {}", cli.vault.display())
                    })?;
                    if !metadata.is_file() {
                        bail!("vault path is not a regular file: {}", cli.vault.display());
                    }
                }
                let batch = import_kdbx::extract_kdbx_interactive(
                    kdbx_path,
                    kdbx_key_file.as_deref(),
                    *include_recycle_bin,
                )?;
                if batch.skipped_oversized_attachments > 0 {
                    eprintln!(
                        "Warning: skipped {} attachment(s) over 4 MiB; retain your .kdbx backup for those files",
                        batch.skipped_oversized_attachments
                    );
                }
                if batch.skipped_excess_attachments > 0 {
                    eprintln!(
                        "Warning: kept the first 8 attachments per entry and skipped {} excess attachment(s)",
                        batch.skipped_excess_attachments
                    );
                }
                if batch.truncated_fields > 0 {
                    eprintln!(
                        "Warning: truncated {} imported field(s) to Coyote's storage limits",
                        batch.truncated_fields
                    );
                }
                if *dry_run {
                    println!(
                        "Dry run: found {} importable entries and {} attachments (skipped {} recycle-bin entries, {} oversized attachments); vault unchanged",
                        batch.records.len(),
                        batch.imported_attachments,
                        batch.skipped_recycle_bin,
                        batch.skipped_oversized_attachments
                    );
                    return Ok(());
                }
                let mut session = unlock_session(&cli)?;
                let imported_count = batch.records.len();
                let imported_attachments = batch.imported_attachments;
                let skipped_recycle_bin = batch.skipped_recycle_bin;
                let entries: Vec<EntryWithAttachments> = batch
                    .records
                    .iter()
                    .cloned()
                    .zip(batch.attachments)
                    .collect();
                session.vault.import_entries_with_attachments(&entries)?;
                println!(
                    "Imported {} entries and {} attachments (skipped {} recycle-bin entries)",
                    imported_count, imported_attachments, skipped_recycle_bin
                );
                Ok(())
            }
        }
        Command::Import1Pux {
            input_path,
            no_vault_folders,
            skip_archived,
            skip_trashed,
            dry_run,
        } => import_1pux_cli(
            &cli,
            input_path,
            !*no_vault_folders,
            !*skip_archived,
            !*skip_trashed,
            *dry_run,
        ),
        Command::Biometric { command } => biometric_command(&cli, command),
        Command::Distress { command } => distress_command(&cli, command),
        Command::Daemon { command } => daemon_command(&cli, command),
        Command::Sync { command } => sync_command(&cli, command),
        Command::Folder { command } => folder_command(&cli, command),
        Command::PersonalFolder { command } => personal_folder_command(&cli, command),
        Command::File { command } => file_command(&cli, command),
        Command::Init {
            label,
            generate_key_file,
            keychain,
            yubikey_slot,
            yubikey_fido2,
        } => init(
            &cli,
            label,
            *generate_key_file,
            *keychain,
            *yubikey_slot,
            *yubikey_fido2,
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
        } => add_cli_item(
            &cli,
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
        } => update_cli_item(
            &cli,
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
        ),
        Command::List { folder, item_type } => {
            let session = unlock_session(&cli)?;
            for summary in session
                .vault
                .list_summaries()?
                .into_iter()
                .filter(|summary| folder.is_none_or(|folder| summary.folder_id == Some(folder)))
                .filter(|summary| {
                    item_type.is_none_or(|item_type| summary.item_type == item_type.core())
                })
            {
                println!(
                    "{} | rev {} | {}{}{} ({}){}",
                    summary.id,
                    summary.revision,
                    sanitize_terminal_line(&summary.title),
                    item_type_tag(summary.item_type),
                    if summary.has_totp { " [2fa]" } else { "" },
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
            let session = unlock_session(&cli)?;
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
        Command::Totp { id, code_only } => totp_cli_item(&cli, id, *code_only),
        Command::History { id, reveal, clear } => history_cli_item(&cli, id, *reveal, *clear),
        Command::Delete { id } => {
            let mut session = unlock_session(&cli)?;
            session.vault.delete_item(id)?;
            println!("Deleted {id}");
            Ok(())
        }
        Command::Trash { command } => trash_cli_command(&cli, command),
        Command::RotatePassword => rotate_password(&cli),
        Command::RecoveryKit => export_recovery_qr(&cli, None, true),
        Command::RotateRecoveryKit => rotate_recovery_cli(&cli),
        Command::ExportPubkey { out } => {
            if let Some(path) = out {
                validate_json_output(&cli, path)?;
            }
            let session = unlock_session(&cli)?;
            let bundle = RecipientKeyBundle::from_public_key(session.vault.public_key());
            let json = serde_json::to_string_pretty(&bundle)?;
            if let Some(path) = out {
                write_json_output(path, &json)?;
                println!("Exported authenticated public key to {}", path.display());
            } else {
                println!("{json}");
            }
            Ok(())
        }
        Command::Slot {
            command: SlotCommand::List,
        } => {
            let session = unlock_session(&cli)?;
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
            &cli,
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
            let mut session = unlock_session(&cli)?;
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
            if target_is_biometric && state_dir.is_some() {
                let dir = state_dir.as_ref().ok_or_else(|| {
                    anyhow!("biometric state directory is unavailable for slot revocation")
                })?;
                let biometric = SystemBiometricProvider::new(dir.clone());
                revoke_biometric_slot(&mut session.vault, factors, dir, &biometric, slot_id)?;
            } else {
                session.vault.revoke_slot(factors, slot_id)?;
            }
            if !target_is_biometric && let Ok(keychain) = system_keychain(&cli) {
                let _ = keychain.delete_slot_key(slot_id);
            }
            println!("Revoked unlock slot {slot_id}");
            Ok(())
        }
    }
}

fn distress_command(cli: &Cli, command: &DistressCommand) -> anyhow::Result<()> {
    let state_dir = cli_sync_state_dir(cli)?;
    let keychain = SystemKeychainProvider::new(state_dir.clone());
    let session = unlock_session(cli)?;
    match command {
        DistressCommand::Status => {
            let (configured, shreds) = coyote_vault_daemon::distress::configuration_status(
                &state_dir, &keychain, &cli.vault,
            )?;
            println!("Distress PIN configured: {configured}");
            println!("Irrevocably shred vault headers: {shreds}");
        }
        DistressCommand::Set {
            shred_vault_headers,
        } => {
            let pin = read_tty_line_hidden("Distress PIN: ")?;
            let confirmation = read_tty_line_hidden("Confirm Distress PIN: ")?;
            if pin.as_str() != confirmation.as_str() {
                bail!("distress PINs do not match");
            }
            let slot_ids = session
                .vault
                .list_slots()?
                .into_iter()
                .map(|slot| slot.slot_id)
                .collect();
            let mut keyfile_paths = cli.key_file.clone();
            if keyfile_paths.is_empty() {
                let default = PathBuf::from(DEFAULT_KEYFILE);
                if default.is_file() {
                    keyfile_paths.push(default);
                }
            }
            coyote_vault_daemon::distress::set_distress_pin(
                &state_dir,
                &keychain,
                &cli.vault,
                session.master_password.expose_secret(),
                pin.as_str(),
                *shred_vault_headers,
                coyote_vault_core::crypto::KdfParams::new_default()?,
                slot_ids,
                keyfile_paths,
            )?;
            println!("Distress PIN configured");
        }
        DistressCommand::Clear => {
            coyote_vault_daemon::distress::clear_distress_pin(&state_dir, &keychain, &cli.vault)?;
            println!("Distress PIN cleared");
        }
    }
    Ok(())
}

fn biometric_command(cli: &Cli, command: &BiometricCommand) -> anyhow::Result<()> {
    let state_dir = cli
        .state_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_state_dir)?;
    if state_dir.symlink_metadata().is_ok() && !state_dir.is_dir() {
        bail!("state path is not a directory: {}", state_dir.display());
    }
    let biometric = SystemBiometricProvider::new(state_dir.clone());
    match command {
        BiometricCommand::Status => {
            println!("Backend: {}", biometric.backend_name());
            println!("Available: {}", biometric.is_available());
            println!("Device factors: {}", state_dir.join("biometrics").display());
            Ok(())
        }
        BiometricCommand::Enroll {
            label,
            yubikey_slot,
            yubikey_fido2,
        } => {
            if label.is_empty()
                || label.chars().count() > 54
                || label
                    .chars()
                    .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
            {
                bail!("invalid biometric device label");
            }
            let mut session = unlock_session(cli)?;
            let new_pin = if *yubikey_fido2 {
                Some(read_tty_line_hidden(
                    "New YubiKey FIDO2 PIN (leave empty if none): ",
                )?)
            } else {
                None
            };
            let new_provider = SystemHardwareProvider::with_fido2_pin(cli.yubikey_serial, new_pin);
            let config = hardware_config(&new_provider, *yubikey_slot, *yubikey_fido2)?;
            let active = session.vault.unlocked_via_slot_id();
            let slot_id = enroll_biometric_slot(
                &mut session.vault,
                UnlockFactors {
                    master_password: &session.master_password,
                    keyfile_factor: &session.keyfile_factor,
                    hardware_provider: session
                        .hardware_provider
                        .as_ref()
                        .map(|provider| provider as &dyn HardwareKeyProvider),
                    target_slot_id: Some(active),
                },
                &state_dir,
                &biometric,
                label,
                config
                    .as_ref()
                    .map(|config| (config, &new_provider as &dyn HardwareKeyProvider)),
                coyote_vault_core::crypto::KdfParams::new_default()?,
            )?;
            println!("Enrolled biometric unlock slot {slot_id}");
            Ok(())
        }
        BiometricCommand::Unlock => {
            let provider = SystemHardwareProvider::new(cli.yubikey_serial);
            let vault = unlock_with_biometric_slot(
                &cli.vault,
                &state_dir,
                &biometric,
                cli.target_slot_id,
                Some(&provider),
            )?;
            println!("Unlocked slot: {}", vault.unlocked_via_slot_id());
            println!("Items: {}", vault.list_summaries()?.len());
            Ok(())
        }
        BiometricCommand::Revoke {
            slot_id,
            allow_active,
        } => {
            let mut session = unlock_session(cli)?;
            let active = session.vault.unlocked_via_slot_id();
            if slot_id == &active && !allow_active {
                bail!("revoking the active slot requires --allow-active");
            }
            revoke_biometric_slot(
                &mut session.vault,
                UnlockFactors {
                    master_password: &session.master_password,
                    keyfile_factor: &session.keyfile_factor,
                    hardware_provider: session
                        .hardware_provider
                        .as_ref()
                        .map(|provider| provider as &dyn HardwareKeyProvider),
                    target_slot_id: Some(active),
                },
                &state_dir,
                &biometric,
                slot_id,
            )?;
            println!("Revoked biometric unlock slot {slot_id}");
            Ok(())
        }
    }
}

fn daemon_command(cli: &Cli, command: &DaemonCommand) -> anyhow::Result<()> {
    let vault_path = absolute_path(&cli.vault);
    let runtime_dir = cli
        .runtime_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)?;
    if runtime_dir.symlink_metadata().is_ok() && !runtime_dir.is_dir() {
        bail!("runtime path is not a directory: {}", runtime_dir.display());
    }
    if let DaemonCommand::Start {
        foreground,
        idle_timeout_secs,
        max_lifetime_secs,
        no_soft_biometric,
    } = command
    {
        if *idle_timeout_secs == 0 || *max_lifetime_secs == 0 {
            bail!("session timeouts must be greater than zero");
        }
        if DaemonClient::probe_status(&runtime_dir, Duration::from_secs(2)).is_ok() {
            bail!("coyoted is already running");
        }
        let daemon = locate_coyoted()?;
        let state_dir = cli
            .state_dir
            .clone()
            .map(Ok)
            .unwrap_or_else(default_state_dir)?;
        if state_dir.symlink_metadata().is_ok() && !state_dir.is_dir() {
            bail!("state path is not a directory: {}", state_dir.display());
        }
        let mut process = ProcessCommand::new(daemon);
        process
            .arg("--runtime-dir")
            .arg(&runtime_dir)
            .arg("--state-dir")
            .arg(state_dir)
            .arg("--idle-timeout-secs")
            .arg(idle_timeout_secs.to_string())
            .arg("--max-lifetime-secs")
            .arg(max_lifetime_secs.to_string());
        if *no_soft_biometric {
            process.arg("--no-soft-biometric");
        }
        if *foreground {
            let status = process.status().context("failed to run coyoted")?;
            if !status.success() {
                bail!("coyoted exited with {status}");
            }
            return Ok(());
        }
        let mut child = process
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("failed to start coyoted")?;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if let Ok((_client, status)) =
                DaemonClient::probe_status(&runtime_dir, Duration::from_millis(500))
            {
                println!("coyoted running: {:?}", status.state);
                return Ok(());
            }
            if let Some(status) = child.try_wait()? {
                bail!("coyoted exited before readiness: {status}");
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        bail!("coyoted did not create its runtime capability within 5 seconds");
    }

    let client = DaemonClient::connect(&runtime_dir)
        .map_err(|_| anyhow!("coyoted is not running or its runtime capability is invalid"))?;
    match command {
        DaemonCommand::Status => {
            if let DaemonResponse::Status { ref status } =
                client.request_detailed(&DaemonRequest::Status)?
            {
                println!("State: {:?}", status.state);
                println!(
                    "Biometric backend: {}",
                    sanitize_terminal_line(&status.biometric_backend)
                );
                println!("Biometric available: {}", status.biometric_available);
                if let Some(slot) = status.unlocked_slot_id {
                    println!("Slot: {slot}");
                }
                if let Some(path) = &status.vault_path {
                    println!(
                        "Vault: {}",
                        sanitize_terminal_line(&path.display().to_string())
                    );
                }
                if let Some(count) = status.item_count {
                    println!("Items: {count}");
                }
                if let Some(fingerprint) = &status.public_key_fingerprint {
                    println!(
                        "Public key fingerprint: {}",
                        sanitize_terminal_line(fingerprint)
                    );
                }
            }
            Ok(())
        }
        DaemonCommand::AutoSync {
            dir,
            disable,
            command,
        } => auto_sync_cli(cli, dir.as_ref(), *disable, command.as_ref()),
        DaemonCommand::Unlock {
            biometric,
            yubikey_fido2,
        } => {
            let pin = if *yubikey_fido2 {
                let raw_pin = read_tty_line_hidden("YubiKey FIDO2 PIN (leave empty if none): ")?;
                Some(coyote_vault_daemon::protocol::SensitiveString::new(
                    raw_pin.as_str(),
                ))
            } else {
                None
            };
            let request = if *biometric {
                DaemonRequest::UnlockWithBiometric {
                    vault_path: vault_path.clone(),
                    slot_id: cli.target_slot_id,
                    yubikey_serial: cli.yubikey_serial,
                    fido2_pin: pin,
                }
            } else {
                let password = read_password("Master Password: ")?;
                let keyfile_paths = daemon_keyfile_paths(cli);
                DaemonRequest::UnlockWithFactors {
                    vault_path: vault_path.clone(),
                    credentials: FactorCredentials {
                        master_password: coyote_vault_daemon::protocol::SensitiveString::new(
                            password.expose_secret(),
                        ),
                        keyfile_paths,
                        default_keyfile_path: daemon_default_keyfile_path(cli),
                        use_yubikey: cli.yubikey || *yubikey_fido2,
                        yubikey_serial: cli.yubikey_serial,
                        fido2_pin: pin,
                    },
                    target_slot_id: cli.target_slot_id,
                }
            };
            if let DaemonResponse::Unlocked {
                slot_id,
                item_count,
                ..
            } = client.request_detailed(&request)?
            {
                println!("Unlocked slot {slot_id}; {item_count} item(s)");
            }
            Ok(())
        }
        DaemonCommand::Lock { hard } => {
            if let DaemonResponse::Locked { state } =
                client.request_detailed(&DaemonRequest::Lock { hard: *hard })?
            {
                println!("State: {state:?}");
            }
            Ok(())
        }
        DaemonCommand::Stop => {
            client.request_detailed(&DaemonRequest::Shutdown)?;
            println!("coyoted stopped");
            Ok(())
        }
        DaemonCommand::List { folder, item_type } => {
            if let DaemonResponse::Items { ref items } =
                client.request_detailed(&DaemonRequest::ListItems { folder_id: *folder })?
            {
                for item in items.iter().filter(|item| {
                    item_type.is_none_or(|item_type| item.item_type == item_type.core())
                }) {
                    println!(
                        "{} | rev {} | {}{}{} ({}){}",
                        item.id,
                        item.revision,
                        sanitize_terminal_line(&item.title),
                        item_type_tag(item.item_type),
                        if item.has_totp { " [2fa]" } else { "" },
                        sanitize_terminal_line(&item.subtitle),
                        if item.attachment_count > 0 {
                            format!(" [files: {}]", item.attachment_count)
                        } else {
                            String::new()
                        }
                    );
                }
            }
            Ok(())
        }
        DaemonCommand::Get {
            id,
            reveal,
            password_only,
        } => {
            if let DaemonResponse::Item { ref item } =
                client.request_detailed(&DaemonRequest::GetItem {
                    id: *id,
                    reveal: *reveal || *password_only,
                })?
            {
                if *password_only {
                    let mut stdout = std::io::stdout();
                    if let Some(password) = &item.password {
                        if stdout.is_terminal()
                            && password.as_str().chars().any(|ch| {
                                ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch)
                            })
                        {
                            bail!(
                                "refusing to write raw control or bidirectional characters to an interactive terminal with --password-only; pipe stdout or use --reveal"
                            );
                        }
                        stdout.write_all(password.as_str().as_bytes())?;
                        stdout.flush()?;
                    }
                    return Ok(());
                }
                println!("Title: {}", sanitize_terminal_line(&item.title));
                println!("Type: {}", item_type_name(item.item_type));
                println!("Details: {}", sanitize_terminal_line(&item.subtitle));
                println!("Username: {}", sanitize_terminal_line(&item.username));
                if let Some(password) = &item.password {
                    println!("Password: {}", sanitize_terminal_line(password.as_str()));
                } else if item.has_password {
                    println!("Password: [REDACTED — pass --reveal or --password-only]");
                } else {
                    println!("Password: [NOT SET]");
                }
                print_daemon_item_details(item.details.as_ref(), *reveal);
                println!(
                    "URL: {}",
                    sanitize_terminal_line(item.url.as_deref().unwrap_or(""))
                );
                println!(
                    "Notes: {}",
                    sanitize_terminal_multiline(item.notes.as_deref().unwrap_or(""))
                );
                for field in &item.custom_fields {
                    if let Some(value) = &field.value {
                        print_optional(&field.label, Some(value.as_str()));
                    } else {
                        println!("{}: [REDACTED]", sanitize_terminal_line(&field.label));
                    }
                }
                if item.has_totp {
                    if *reveal {
                        if let Some(totp) = &item.totp {
                            println!("TOTP secret: {}", sanitize_terminal_line(totp.as_str()));
                        }
                        if let DaemonResponse::TotpCode {
                            ref code,
                            seconds_remaining,
                            ..
                        } = client.request_detailed(&DaemonRequest::GenerateTotp { id: *id })?
                        {
                            println!("TOTP: {} (expires in {seconds_remaining}s)", code.as_str());
                        }
                    } else {
                        println!(
                            "TOTP: [CONFIGURED — run 'coyote daemon totp <ID>' or pass --reveal]"
                        );
                    }
                }
                println!(
                    "Password history: {} previous entry(s)",
                    item.password_history_count
                );
                if let Some(folder) = item.folder_id {
                    println!("Folder: {folder}");
                }
                println!("Updated at: {}", item.updated_at_unix);
            }
            Ok(())
        }
        DaemonCommand::Totp { id, code_only } => {
            if let DaemonResponse::TotpCode {
                ref code,
                seconds_remaining,
                ..
            } = client.request_detailed(&DaemonRequest::GenerateTotp { id: *id })?
            {
                if *code_only {
                    println!("{}", code.as_str());
                } else {
                    println!("TOTP: {} (expires in {seconds_remaining}s)", code.as_str());
                }
            }
            Ok(())
        }
        DaemonCommand::Start { .. } => Ok(()),
    }
}

fn daemon_keyfile_paths(cli: &Cli) -> Vec<PathBuf> {
    cli.key_file
        .iter()
        .map(|path| absolute_path(path))
        .collect()
}

fn system_keychain(cli: &Cli) -> anyhow::Result<SystemKeychainProvider> {
    let state_dir = cli
        .state_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_state_dir)?;
    Ok(SystemKeychainProvider::new(state_dir))
}

fn daemon_default_keyfile_path(cli: &Cli) -> Option<PathBuf> {
    let default = PathBuf::from(DEFAULT_KEYFILE);
    if cli.key_file.is_empty() && default.is_file() {
        Some(absolute_path(&default))
    } else {
        None
    }
}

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

fn resolve_with_existing_ancestor(path: &Path) -> anyhow::Result<PathBuf> {
    if let Ok(canonical) = fs::canonicalize(path) {
        return Ok(canonical);
    }
    let absolute = absolute_path(path);
    let mut ancestor = absolute.as_path();
    let mut trailing = Vec::new();
    loop {
        if ancestor.exists() {
            if !ancestor.is_dir() {
                bail!("protected path ancestor is not a directory");
            }
            let mut resolved = fs::canonicalize(ancestor)?;
            for component in trailing.iter().rev() {
                resolved.push(component);
            }
            return Ok(resolved);
        }
        if let Some(component) = ancestor.file_name() {
            trailing.push(component.to_os_string());
        }
        ancestor = ancestor
            .parent()
            .context("protected path has no existing ancestor")?;
    }
}

fn validate_daemon_executable(path: &Path) -> anyhow::Result<()> {
    let link_meta = fs::symlink_metadata(path)
        .with_context(|| format!("cannot inspect coyoted binary {}", path.display()))?;
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        bail!(
            "coyoted path must be a regular non-symlink file: {}",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if link_meta.permissions().mode() & 0o022 != 0 {
            bail!(
                "refusing to execute group- or world-writable coyoted binary: {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn locate_coyoted() -> anyhow::Result<PathBuf> {
    if let Some(path) = std::env::var_os("COYOTED_BIN").map(PathBuf::from) {
        validate_daemon_executable(&path)?;
        return Ok(path);
    }
    let executable = std::env::current_exe().context("cannot locate current executable")?;
    let name = if cfg!(windows) {
        "coyoted.exe"
    } else {
        "coyoted"
    };
    let sibling = executable
        .parent()
        .map(|parent| parent.join(name))
        .context("cannot locate executable directory")?;
    if sibling.symlink_metadata().is_ok() {
        validate_daemon_executable(&sibling)?;
        Ok(sibling)
    } else {
        bail!("coyoted binary not found next to coyote; set COYOTED_BIN for development")
    }
}

fn file_command(cli: &Cli, command: &FileCommand) -> anyhow::Result<()> {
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
            println!("{file_id}");
            Ok(())
        }
        FileCommand::List {
            folder,
            attached_to,
        } => {
            let session = unlock_session(cli)?;
            for file in session.vault.list_files()?.into_iter().filter(|file| {
                folder.is_none_or(|folder| file.folder_id == Some(folder))
                    && attached_to.is_none_or(|parent| file.parent_id == Some(parent))
            }) {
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
            let session = unlock_session(cli)?;
            let file = session
                .vault
                .list_files()?
                .into_iter()
                .find(|file| &file.id == file_id)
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
            let session = unlock_session(cli)?;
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
            let mut session = unlock_session(cli)?;
            let existing = session
                .vault
                .list_files()?
                .into_iter()
                .find(|file| &file.id == file_id)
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
            let mut session = unlock_session(cli)?;
            let revision = session.vault.replace_file(
                file_id,
                &bytes,
                name.clone(),
                mime.clone(),
                current_unix_seconds()?,
            )?;
            println!("Replaced {file_id} at revision {revision}");
            Ok(())
        }
        FileCommand::Delete { file_id } => {
            let mut session = unlock_session(cli)?;
            session.vault.delete_file(file_id)?;
            println!("Deleted file {file_id}");
            Ok(())
        }
    }
}

fn validate_sync_root_cli(cli: &Cli, directory: &Path) -> anyhow::Result<PathBuf> {
    let metadata = fs::symlink_metadata(directory)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("sync root must be a real existing directory");
    }
    let root = fs::canonicalize(directory)?;
    let state_dir = cli
        .state_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_state_dir)?;
    let runtime_dir = cli
        .runtime_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)?;
    let vault = fs::canonicalize(&cli.vault).unwrap_or_else(|_| absolute_path(&cli.vault));
    for protected in [
        state_dir.clone(),
        runtime_dir,
        coyote_vault_daemon::biometrics::biometric_directory(&state_dir),
        keychain_directory(&state_dir),
    ] {
        if root.starts_with(resolve_with_existing_ancestor(&protected)?) {
            bail!("sync directory overlaps protected daemon state");
        }
    }
    if root == vault {
        bail!("sync directory cannot be the active vault file");
    }
    Ok(root)
}

fn sync_shared_pool_cli(session: &mut Session, root: &Path, folder_id: Uuid) -> anyhow::Result<()> {
    let transport = BlindSyncPool::new(root.to_path_buf())?;
    let channel = session
        .vault
        .shared_folder_sync_channel_id(&folder_id)?
        .to_hex();
    let discovery = session.vault.shared_folder_discovery_key(&folder_id)?;
    let frames = transport.shared_frames(&channel, &discovery, &folder_id)?;
    let mut inserted = 0usize;
    let mut merged = 0usize;
    let mut unchanged = 0usize;
    let mut skipped = 0usize;
    match coyote_vault_core::sync::open_shared_folder_objects(&discovery, &folder_id, &frames) {
        Ok(objects) => {
            let mut objects = objects;
            objects.sort_by_key(|object| {
                (
                    object.bundle.recipient_grants.is_empty(),
                    object.bundle.key_epoch,
                )
            });
            for object in objects {
                match session.vault.merge_shared_folder_bundle(&object.bundle) {
                    Ok(report) => {
                        inserted = inserted.saturating_add(report.inserted);
                        merged = merged.saturating_add(report.merged);
                        unchanged = unchanged.saturating_add(report.unchanged);
                    }
                    Err(error) if is_invalid_peer_bundle_error(&error) => {
                        skipped = skipped.saturating_add(1);
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Err(_) => skipped = skipped.saturating_add(1),
    }
    let bundle = session.vault.export_shared_folder_bundle(&folder_id)?;
    let group_id = coyote_vault_core::sync::random_object_id()?;
    for frame in
        coyote_vault_core::sync::seal_shared_folder_objects(&discovery, &group_id, &bundle, false)?
    {
        transport.write_object(&channel, &frame)?;
    }
    transport.quantize(&channel)?;
    println!("Directory sync: {inserted} inserted, {merged} merged, {unchanged} unchanged");
    if skipped > 0 {
        println!("Skipped {skipped} invalid or stale peer object(s)");
    }
    Ok(())
}

fn sync_directory(cli: &Cli, directory: &Path, folder_id: Option<Uuid>) -> anyhow::Result<()> {
    let root = validate_sync_root_cli(cli, directory)?;
    let mut session = unlock_session(cli)?;
    match folder_id {
        Some(folder_id) => sync_shared_pool_cli(&mut session, &root, folder_id),
        None => sync_pool_cli(&mut session, &root),
    }
}

fn cli_sync_state_dir(cli: &Cli) -> anyhow::Result<PathBuf> {
    Ok(cli
        .state_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_state_dir)?)
}

fn sync_pool_cli(session: &mut Session, root: &Path) -> anyhow::Result<()> {
    let transport = BlindSyncPool::new(root.to_path_buf())?;
    if session.vault.pending_sync_capsule()?.is_some() {
        compact_cli_pool(&mut session.vault, &transport, None)?;
    }
    let state = session.vault.sync_state()?;
    let channel = state
        .channel
        .as_ref()
        .ok_or_else(|| anyhow!("cloud sync has not been initialized"))?;
    let channel_id = channel.blind_channel_id_hex()?;
    let frames = transport.personal_frames(channel)?;
    let pending = session.vault.sync_pending_blob_ids()?;
    let blobs = transport.read_blobs(&channel_id, &pending)?;
    let report = session.vault.merge_sync_frames(&frames, &blobs)?;
    let pending = session.vault.sync_pending_blob_ids()?;
    let blobs = transport.read_blobs(&channel_id, &pending)?;
    let has_empty_pending = session
        .vault
        .sync_state()?
        .pending_file_manifests
        .values()
        .any(|manifest| manifest.total_size == 0);
    if !blobs.is_empty() || has_empty_pending {
        session.vault.retry_pending_files(&blobs)?;
    }
    if let Some(export) = session.vault.export_sync_delta()? {
        for blob in &export.blobs {
            transport.write_object(&channel_id, &blob.frame)?;
        }
        for frame in &export.frames {
            transport.write_object(&channel_id, frame)?;
        }
        session.vault.commit_sync_delta(&export.token)?;
    }
    transport.quantize(&channel_id)?;
    println!(
        "Directory sync: {} inserted, {} merged, {} unchanged",
        report.inserted, report.merged, report.unchanged
    );
    Ok(())
}

fn write_cli_checkpoint(
    vault: &mut Vault,
    transport: &BlindSyncPool,
    channel: &str,
    superseded: &[[u8; 16]],
) -> anyhow::Result<(
    coyote_vault_core::sync::SyncCheckpointExport,
    BTreeSet<[u8; 16]>,
)> {
    let (export, referenced) = vault.export_sync_checkpoint_skipping_blobs(
        superseded,
        &transport.existing_blob_ids(channel)?,
    )?;
    for blob in &export.blobs {
        transport.write_object(channel, &blob.frame)?;
    }
    for frame in &export.frames {
        transport.write_object(channel, frame)?;
    }
    vault.commit_sync_checkpoint(&export)?;
    Ok((export, referenced))
}

fn compact_cli_pool(
    vault: &mut Vault,
    transport: &BlindSyncPool,
    prepared: Option<coyote_vault_core::sync::PendingSyncCapsule>,
) -> anyhow::Result<()> {
    let state = vault.sync_state()?;
    let channel = state
        .channel
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?
        .blind_channel_id_hex()?;
    let applied = state.applied_op_ids.clone();
    let candidates = transport
        .object_ids(&channel)?
        .into_iter()
        .filter(|id| *id != state.capsule_object_id && applied.contains(id))
        .collect::<Vec<_>>();
    let (export, referenced) = write_cli_checkpoint(vault, transport, &channel, &candidates)?;
    let pending = match prepared {
        Some(capsule) => Some(capsule),
        None => vault.pending_sync_capsule()?,
    };
    let mut protected = transport.object_ids(&channel)?;
    for id in &candidates {
        protected.remove(id);
    }
    protected.extend(referenced);
    protected.extend(export.token.object_ids.iter().copied());
    transport.delete_objects(&channel, &candidates)?;
    transport.garbage_collect_blobs(&channel, &protected, Duration::from_secs(86_400))?;
    if let Some(capsule) = pending {
        transport.rotate_capsule(&channel, &state.capsule_object_id, &capsule, &protected)?;
        vault.commit_pending_sync_capsule(&capsule)?;
    } else {
        transport.quantize(&channel)?;
    }
    Ok(())
}

fn display_recovery_kit(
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
        validate_json_output_path_for_sync(path)?;
        let kit = Zeroizing::new(format!(
            "Coyote Sync Recovery Kit\n\n{recovery_key}\n\n{}\nKeep this file separate from your vault and cloud sync folder.\n",
            qr.as_str()
        ));
        write_bytes_new(path, kit.as_bytes())?;
        println!("Saved Sync Recovery Kit: {}", path.display());
    } else {
        println!("Sync Recovery Key: {recovery_key}");
        println!("{}", qr.as_str());
    }
    Ok(())
}

fn validate_json_output_path_for_sync(path: &Path) -> anyhow::Result<()> {
    validate_parent_dir(path)?;
    if path.symlink_metadata().is_ok() {
        bail!("refusing to overwrite existing recovery kit");
    }
    Ok(())
}

fn read_sync_stdin(expected_lines: usize) -> anyhow::Result<Vec<Zeroizing<String>>> {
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

fn session_factors(session: &Session, target_slot_id: Option<Uuid>) -> UnlockFactors<'_> {
    UnlockFactors {
        master_password: &session.master_password,
        keyfile_factor: &session.keyfile_factor,
        hardware_provider: session
            .hardware_provider
            .as_ref()
            .map(|provider| provider as &dyn HardwareKeyProvider),
        target_slot_id,
    }
}

fn sync_init_cli(
    cli: &Cli,
    dir: &Path,
    save_kit: Option<&Path>,
    no_auto_sync: bool,
    password_stdin: bool,
) -> anyhow::Result<()> {
    if let Some(path) = save_kit {
        validate_json_output(cli, path)?;
    }
    let root = validate_sync_root_cli(cli, dir)?;
    let mut session = if password_stdin {
        let lines = read_sync_stdin(1)?;
        let password = lines.first().ok_or_else(|| anyhow!("missing password"))?;
        unlock_session_with_password(cli, SecretString::from(password.as_str().to_owned()))?
    } else {
        unlock_session(cli)?
    };
    let active = session.vault.unlocked_via_slot_id();
    let factors = UnlockFactors {
        master_password: &session.master_password,
        keyfile_factor: &session.keyfile_factor,
        hardware_provider: session
            .hardware_provider
            .as_ref()
            .map(|provider| provider as &dyn HardwareKeyProvider),
        target_slot_id: Some(active),
    };
    let capsule = session.vault.init_sync_with_profile(
        factors,
        coyote_vault_core::sync::BootstrapKdfProfile::Production,
    )?;
    let transport = BlindSyncPool::new(root)?;
    let channel = session.vault.sync_channel_id_hex()?;
    transport.write_object(&channel, &capsule)?;
    write_cli_checkpoint(&mut session.vault, &transport, &channel, &[])?;
    transport.quantize(&channel)?;
    let settings = coyote_vault_daemon::sync_transport::AutoSyncSettings {
        enabled: !no_auto_sync,
        sync_dir: Some(transport.root().to_path_buf()),
    };
    store_auto_sync_settings(&cli_sync_state_dir(cli)?, &settings)?;
    if let Some(path) = save_kit {
        let bundle = session.vault.export_recovery_qr(session_factors(
            &session,
            Some(session.vault.unlocked_via_slot_id()),
        ))?;
        display_recovery_kit(&bundle, Some(path))?;
    }
    println!(
        "Initialized blind cloud sync: {channel}; your existing CYQ1 Recovery Kit pairs new devices"
    );
    Ok(())
}

fn sync_bootstrap_cli(
    cli: &Cli,
    dir: &Path,
    no_keychain: bool,
    no_auto_sync: bool,
    use_stdin: bool,
) -> anyhow::Result<()> {
    let root = validate_sync_root_cli(cli, dir)?;
    validate_parent_dir(&cli.vault)?;
    if cli.vault.symlink_metadata().is_ok() {
        bail!("vault path already exists");
    }
    let (recovery, password) = if use_stdin {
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
        (
            read_tty_line_hidden("Sync Recovery Key: ")?,
            read_password("Master Password: ")?,
        )
    };
    let transport = BlindSyncPool::new(root)?;
    let recovery_seed = open_recovery_qr(&recovery)?;
    let channel =
        coyote_vault_core::sync::SyncChannelSecrets::from_recovery_seed(recovery_seed.expose())?;
    let capsule = transport.read_capsule(&channel.sync_root_key)?;
    let params = coyote_vault_core::crypto::KdfParams::new_default()?;
    let keychain = (!no_keychain).then(|| system_keychain(cli)).transpose()?;
    if keychain
        .as_ref()
        .is_some_and(|provider| !provider.is_available())
    {
        bail!("OS keychain is unavailable; retry with --no-keychain");
    }
    let keyfile_path = cli.vault.with_extension("key");
    if no_keychain {
        validate_parent_dir(&keyfile_path)?;
        if keyfile_path.symlink_metadata().is_ok() {
            bail!("device key path already exists");
        }
    }
    let generated = generate_keyfile_bytes()?;
    let factor = coyote_vault_core::keyfile::derive_keyfile_slices_factor(&[generated.as_bytes()])?;
    let mut vault = Vault::create_from_bootstrap_capsule_with_profile(
        &cli.vault,
        password.expose_secret().as_bytes(),
        &recovery_seed,
        &capsule,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: params,
            keyfile_factor: &factor,
            profile: coyote_vault_core::sync::BootstrapKdfProfile::Production,
        },
    )?;
    let enroll_result = if let Some(keychain) = &keychain {
        keychain.store_slot_key(&vault.unlocked_via_slot_id(), generated.as_str())
    } else {
        write_bytes_new(&keyfile_path, generated.as_bytes())
            .map_err(|error| VaultError::Io(std::io::Error::other(error.to_string())))
    };
    if let Err(error) = enroll_result {
        for path in
            std::iter::once(cli.vault.clone()).chain(["-wal", "-shm", "-journal"].map(|suffix| {
                let mut path = cli.vault.as_os_str().to_os_string();
                path.push(suffix);
                PathBuf::from(path)
            }))
        {
            let _ = std::fs::remove_file(path);
        }
        return Err(error.into());
    }
    let state = vault.sync_state()?;
    let channel = state
        .channel
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    let channel_id = channel.blind_channel_id_hex()?;
    let frames = transport.personal_frames(channel)?;
    let blobs = BTreeMap::new();
    let report = vault.merge_sync_frames(&frames, &blobs)?;
    let pending = vault.sync_pending_blob_ids()?;
    let blobs = transport.read_blobs(&channel_id, &pending)?;
    vault.retry_pending_files(&blobs)?;
    let files = vault.list_files()?.len();
    let items = vault.list_summaries()?.len();
    let settings = coyote_vault_daemon::sync_transport::AutoSyncSettings {
        enabled: !no_auto_sync,
        sync_dir: Some(transport.root().to_path_buf()),
    };
    store_auto_sync_settings(&cli_sync_state_dir(cli)?, &settings)?;
    println!(
        "Bootstrapped {} item(s) and {} file(s); merged {} encrypted record(s)",
        items,
        files,
        report.inserted.saturating_add(report.merged)
    );
    if no_keychain {
        println!("Device keyfile: {}", keyfile_path.display());
    }
    Ok(())
}

fn sync_compact_cli(cli: &Cli, dir: Option<&Path>) -> anyhow::Result<()> {
    let configured = load_auto_sync_settings(&cli_sync_state_dir(cli)?)?.sync_dir;
    let path = dir
        .map(Path::to_path_buf)
        .or(configured)
        .ok_or_else(|| anyhow!("compact requires --dir or a configured automatic sync folder"))?;
    let root = validate_sync_root_cli(cli, &path)?;
    let mut session = unlock_session(cli)?;
    sync_pool_cli(&mut session, &root)?;
    let transport = BlindSyncPool::new(root)?;
    let capsule = session.vault.prepare_sync_capsule_compaction()?;
    compact_cli_pool(&mut session.vault, &transport, Some(capsule))?;
    println!("Compacted the blind sync pool and rotated its bootstrap capsule");
    Ok(())
}

fn rotate_recovery_cli(cli: &Cli) -> anyhow::Result<()> {
    let mut session = unlock_session(cli)?;
    let old_channel = session.vault.sync_channel_id_hex()?;
    let root = load_auto_sync_settings(&cli_sync_state_dir(cli)?)?
        .sync_dir
        .ok_or_else(|| anyhow!("configure a sync directory before rotating recovery"))?;
    let root = validate_sync_root_cli(cli, &root)?;
    let rotation = session.vault.rotate_recovery_kit(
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
    let new_channel = session.vault.sync_channel_id_hex()?;
    let transport = BlindSyncPool::new(root)?;
    if let Some(capsule) = &rotation.capsule {
        transport.write_object(&new_channel, capsule)?;
    }
    write_cli_checkpoint(&mut session.vault, &transport, &new_channel, &[])?;
    transport.quantize(&new_channel)?;
    if old_channel != new_channel {
        transport.purge_channel(&old_channel)?;
    }
    display_recovery_kit(&rotation.recovery_qr, None)?;
    println!("Rotated Recovery Kit and blind sync channel: {new_channel}");
    Ok(())
}

fn sync_command(cli: &Cli, command: &SyncCommand) -> anyhow::Result<()> {
    match command {
        SyncCommand::Init {
            dir,
            save_kit,
            no_auto_sync,
            password_stdin,
        } => sync_init_cli(
            cli,
            dir,
            save_kit.as_deref(),
            *no_auto_sync,
            *password_stdin,
        ),
        SyncCommand::Bootstrap {
            dir,
            no_keychain,
            no_auto_sync,
            stdin,
        } => sync_bootstrap_cli(cli, dir, *no_keychain, *no_auto_sync, *stdin),
        SyncCommand::Dir { dir } => sync_directory(cli, dir, None),
        SyncCommand::Compact { dir } => sync_compact_cli(cli, dir.as_deref()),
    }
}

fn personal_folder_command(cli: &Cli, command: &PersonalFolderCommand) -> anyhow::Result<()> {
    let mut session = unlock_session(cli)?;
    match command {
        PersonalFolderCommand::Create { name } => {
            let id = session.vault.create_personal_folder(name)?;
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
            println!("Renamed personal folder {folder_id} at revision {revision}");
        }
        PersonalFolderCommand::Delete { folder_id } => {
            session.vault.delete_personal_folder(folder_id)?;
            println!("Deleted personal folder {folder_id}; items were unfiled safely");
        }
    }
    Ok(())
}

fn folder_command(cli: &Cli, command: &FolderCommand) -> anyhow::Result<()> {
    match command {
        FolderCommand::Create { name } => {
            validate_folder_name(name)?;
            let mut session = unlock_session(cli)?;
            let folder_id = session.vault.create_shared_folder(name)?;
            println!("{folder_id}");
            Ok(())
        }
        FolderCommand::List => {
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
        FolderCommand::Invite {
            folder_id,
            pubkey,
            label,
            out,
        } => {
            validate_slot_label(label)?;
            let bytes = read_json_input(pubkey)?;
            let recipient: RecipientKeyBundle = serde_json::from_slice(&bytes)?;
            validate_json_output(cli, out)?;
            let mut session = unlock_session(cli)?;
            let invite = session
                .vault
                .invite_folder_member(folder_id, label, &recipient)?;
            let json = Zeroizing::new(serde_json::to_string_pretty(&invite)?);
            write_json_output(out, &json)?;
            println!("Wrote encrypted folder invite: {}", out.display());
            Ok(())
        }
        FolderCommand::Accept { path } => {
            let bytes = read_json_input(path)?;
            let invite: FolderInviteEnvelope = serde_json::from_slice(&bytes)?;
            let mut session = unlock_session(cli)?;
            let folder_id = session.vault.accept_folder_invite(&invite)?;
            println!("Accepted folder invite: {folder_id}");
            Ok(())
        }
        FolderCommand::RevokeMember {
            folder_id,
            fingerprint,
            out,
        } => {
            validate_json_output(cli, out)?;
            let mut session = unlock_session(cli)?;
            let bundle = session.vault.revoke_folder_member(folder_id, fingerprint)?;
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
        FolderCommand::SyncDir { folder_id, dir } => sync_directory(cli, dir, Some(*folder_id)),
        FolderCommand::SyncIn { path } => {
            let bytes = read_json_input(path)?;
            let bundle: SharedFolderSyncBundle = serde_json::from_slice(&bytes)?;
            let mut session = unlock_session(cli)?;
            let report = session.vault.merge_shared_folder_bundle(&bundle)?;
            println!(
                "Merged shared folder: {} inserted, {} updated, {} unchanged",
                report.inserted, report.merged, report.unchanged
            );
            Ok(())
        }
    }
}

fn validate_human_slot_label(label: &str) -> anyhow::Result<()> {
    validate_slot_label(label)?;
    if label
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("biometric:"))
    {
        bail!("human unlock slot labels cannot start with 'biometric:'");
    }
    Ok(())
}

fn init(
    cli: &Cli,
    label: &str,
    generate_key_file: bool,
    use_keychain: bool,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
) -> anyhow::Result<()> {
    validate_human_slot_label(label)?;
    validate_parent_dir(&cli.vault)?;
    if cli.key_file.is_empty() && !use_keychain {
        validate_parent_dir(Path::new(DEFAULT_KEYFILE))?;
    }
    for path in &cli.key_file {
        if path.symlink_metadata().is_err() {
            validate_parent_dir(path)?;
        }
    }
    if cli.vault.symlink_metadata().is_ok() {
        bail!("vault path already exists: {}", cli.vault.display());
    }
    if cli.key_file.iter().any(|path| path == &cli.vault) {
        bail!("vault and keyfile paths must be different");
    }
    let mut unique_paths = BTreeSet::new();
    if cli.key_file.iter().any(|path| !unique_paths.insert(path)) {
        bail!("duplicate keyfile paths supplied");
    }
    if generate_key_file
        && cli
            .key_file
            .iter()
            .any(|path| path.symlink_metadata().is_ok())
    {
        bail!("--generate-key-file requires all explicit keyfile paths to be new");
    }
    for path in &cli.key_file {
        if path.symlink_metadata().is_ok() {
            validate_existing_keyfile(path)?;
        }
    }

    let default_keyfile = PathBuf::from(DEFAULT_KEYFILE);
    if cli.key_file.is_empty()
        && !use_keychain
        && (default_keyfile.symlink_metadata().is_ok() || default_keyfile == cli.vault)
    {
        bail!("default keyfile path already exists or overlaps the vault");
    }
    if use_keychain && !system_keychain(cli)?.is_available() {
        bail!("system keychain is unavailable; omit --keychain to use a disk keyfile");
    }
    let master_password =
        confirm_master_password("Master Password: ", "Confirm Master Password: ")?;
    let provider = SystemHardwareProvider::new(cli.yubikey_serial);
    let mut generated_paths = Vec::new();
    let outcome = (|| -> anyhow::Result<(Vault, Vec<PathBuf>)> {
        let keychain_material = if use_keychain {
            Some(generate_keyfile_bytes()?)
        } else {
            None
        };
        let keyfile_paths = if use_keychain {
            Vec::new()
        } else if cli.key_file.is_empty() {
            generate_keyfile(&default_keyfile)?;
            generated_paths.push(default_keyfile.clone());
            vec![default_keyfile]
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
            Some(coyote_vault_core::keyfile::derive_keyfile_slices_factor(
                &[material.as_bytes()],
            )?)
        } else if path_refs.is_empty() {
            None
        } else {
            Some(derive_keyfiles_factor(&path_refs)?)
        };
        let kdf_params = coyote_vault_core::crypto::KdfParams::new_default()?;
        let yubikey_config = hardware_config(&provider, yubikey_slot, yubikey_fido2)?;
        let keyfile_factor = keyfile_factor.ok_or(VaultError::AuthenticationFailed)?;
        let enrollment = NewSlotEnrollment {
            label: label.to_owned(),
            master_password: &master_password,
            keyfile_factor: &keyfile_factor,
            yubikey: yubikey_config
                .as_ref()
                .map(|config| (config, &provider as &dyn HardwareKeyProvider)),
            kdf_params,
        };
        let vault = Vault::init_with_enrollment(&cli.vault, enrollment)?;
        if let Some(material) = &keychain_material {
            system_keychain(cli)?
                .store_slot_key(&vault.unlocked_via_slot_id(), material.as_str())?;
        }
        Ok((vault, keyfile_paths))
    })();
    let (vault, keyfile_paths) = match outcome {
        Ok(initialized) => initialized,
        Err(error) => {
            cleanup_files(&generated_paths);
            if use_keychain {
                cleanup_files(std::slice::from_ref(&cli.vault));
            }
            return Err(error);
        }
    };
    println!("Vault: {}", cli.vault.display());
    if use_keychain {
        println!("Device key: {}", system_keychain(cli)?.backend_name());
    }
    for path in &keyfile_paths {
        println!("Key file: {}", path.display());
    }
    println!(
        "Public key fingerprint: {}",
        vault.public_key().short_fingerprint()
    );
    println!("Unlock slot: {}", vault.unlocked_via_slot_id());
    Ok(())
}

fn unlock_session(cli: &Cli) -> anyhow::Result<Session> {
    unlock_session_with_password(cli, read_password("Master Password: ")?)
}

fn check_cli_distress(
    cli: &Cli,
    master_password: &SecretString,
    requested_keyfile_paths: &[PathBuf],
    default_keyfile_path: Option<&Path>,
) -> anyhow::Result<()> {
    let state_dir = cli_sync_state_dir(cli)?;
    let keychain = SystemKeychainProvider::new(state_dir.clone());
    let biometric = SystemBiometricProvider::new(state_dir.clone());
    let auto_sync = std::sync::Mutex::new(load_auto_sync_settings(&state_dir)?);
    let runtime = coyote_vault_daemon::distress::DistressRuntime {
        state_dir: &state_dir,
        keychain: &keychain,
        biometric: &biometric,
        auto_sync: &auto_sync,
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
        &cli.vault,
        master_password.expose_secret(),
        requested_keyfile_paths,
        default_keyfile_path,
        std::time::Instant::now(),
    )?;
    Ok(())
}

fn unlock_session_with_password(
    cli: &Cli,
    master_password: SecretString,
) -> anyhow::Result<Session> {
    check_cli_distress(
        cli,
        &master_password,
        &cli.key_file,
        cli.key_file
            .is_empty()
            .then_some(Path::new(DEFAULT_KEYFILE)),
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
    let hardware_provider = if cli.yubikey || cli.yubikey_serial.is_some() {
        Some(SystemHardwareProvider::new(cli.yubikey_serial))
    } else {
        None
    };
    if explicit_keyfile.is_none() {
        let keychain = system_keychain(cli)?;
        if keychain.is_available() {
            for slot in Vault::inspect_preauth_slots(&cli.vault)?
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
                let Ok(vault) = Vault::open_with_factors(
                    &cli.vault,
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
                return Ok(Session {
                    vault,
                    master_password,
                    keyfile_factor: factor,
                    raw_keyfile_material: Some(material),
                    hardware_provider,
                });
            }
        }
    }
    let default_path = Path::new(DEFAULT_KEYFILE);
    let auto_keyfile = if cli.key_file.is_empty()
        && default_path.symlink_metadata().is_ok_and(|metadata| {
            metadata.is_file() && (1..=MAX_KEYFILE_BYTES).contains(&metadata.len())
        }) {
        derive_keyfiles_factor(&[default_path]).ok()
    } else {
        None
    };
    let used_auto_keyfile = explicit_keyfile.is_none() && auto_keyfile.is_some();
    let keyfile = explicit_keyfile
        .or(auto_keyfile)
        .ok_or(VaultError::AuthenticationFailed)?;
    let vault = Vault::open_with_factors(
        &cli.vault,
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
        warn_if_insecure(default_path)?;
    }
    let session_keyfile = keyfile;
    Ok(Session {
        vault,
        master_password,
        keyfile_factor: session_keyfile,
        raw_keyfile_material: None,
        hardware_provider,
    })
}

fn cli_backup_keyfile_bytes(cli: &Cli, session: &Session) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let bytes = if let Some(material) = &session.raw_keyfile_material {
        Zeroizing::new(material.as_bytes().to_vec())
    } else {
        let path = cli
            .key_file
            .first()
            .cloned()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_KEYFILE));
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
    let factor = coyote_vault_core::keyfile::derive_keyfile_slices_factor(&[bytes.as_slice()])?;
    if factor.expose() != session.keyfile_factor.expose() {
        bail!("backup source does not match the active device key");
    }
    Ok(bytes)
}

fn slot_add(cli: &Cli, options: NewSlotOptions<'_>) -> anyhow::Result<()> {
    validate_human_slot_label(options.label)?;
    let has_explicit_factor = !options.new_key_files.is_empty()
        || options.generate_key_file.is_some()
        || options.reuse_current_keyfiles
        || options.yubikey_slot.is_some()
        || options.yubikey_fido2;
    if !has_explicit_factor {
        bail!("slot add requires an explicit new-slot possession factor");
    }
    if let Some(path) = options.generate_key_file {
        validate_parent_dir(path)?;
        if path.symlink_metadata().is_ok()
            || path == cli.vault
            || options.new_key_files.contains(&path.to_path_buf())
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

    let mut session = unlock_session(cli)?;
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
            let keyfile_factor = if options.reuse_current_keyfiles {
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
    if options.reuse_current_keyfiles
        && options.generate_key_file.is_none()
        && options.new_key_files.is_empty()
        && let Some(material) = &session.raw_keyfile_material
    {
        system_keychain(cli)?.store_slot_key(&slot_id, material.as_str())?;
    }
    println!("Added unlock slot {slot_id}");
    Ok(())
}

fn rotate_password(cli: &Cli) -> anyhow::Result<()> {
    let mut session = unlock_session(cli)?;
    let active = session.vault.unlocked_via_slot_id();
    let slots = session.vault.list_slots()?;
    let current = slots
        .iter()
        .find(|slot| slot.slot_id == active)
        .ok_or(VaultError::AuthenticationFailed)?;
    let fingerprint_before = session.vault.public_key().short_fingerprint();
    let new_password =
        confirm_master_password("New Master Password: ", "Confirm New Master Password: ")?;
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
        &cli_sync_state_dir(cli)?,
        &SystemKeychainProvider::new(cli_sync_state_dir(cli)?),
        &cli.vault,
        new_password.expose_secret(),
    )?;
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
    let fingerprint_after = session.vault.public_key().short_fingerprint();
    if fingerprint_before != fingerprint_after {
        bail!("hybrid public key changed unexpectedly");
    }
    println!("Master password rotated; hybrid public key unchanged: {fingerprint_after}");
    Ok(())
}

fn hardware_config(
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

fn print_slot(slot: &KeySlotSummary, active: Uuid) {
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

fn read_tty_line_hidden(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    if !std::io::stdin().is_terminal() {
        bail!("failed to read input from TTY: standard input is not a terminal");
    }
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|error| anyhow!("failed to read input from TTY: {error}"))
}

fn read_password(prompt: &str) -> anyhow::Result<SecretString> {
    if !std::io::stdin().is_terminal() {
        bail!("failed to read password from TTY: standard input is not a terminal");
    }
    let password = rpassword::prompt_password(prompt)
        .map_err(|error| anyhow!("failed to read password from TTY: {error}"))?;
    Ok(SecretString::from(password))
}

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

fn print_recovery_tradeoffs() {
    eprintln!("CYQ1 contains your recovery seed, but no password-derived material.");
    eprintln!(
        "Use the same kit with your current Master Password for local and Cloud Sync recovery."
    );
    eprintln!("Changing your Master Password does not change or invalidate the printed kit.");
    eprintln!(
        "Protect the printed sheet like a recovery key and store it separately from your vault."
    );
}

fn export_recovery_qr(
    cli: &Cli,
    out: Option<&Path>,
    acknowledge_tradeoff: bool,
) -> anyhow::Result<()> {
    if let Some(path) = out {
        validate_json_output(cli, path)?;
    }
    let session = unlock_session(cli)?;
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
    let qr = render_qr_unicode(&bundle.qr_modules, bundle.qr_size)?;
    if let Some(path) = out {
        let sheet = Zeroizing::new(format!(
            "Coyote Immutable Recovery Kit (CYQ1)\n\n{qr}\n{}\n\nContains the recovery seed and no password-derived material. Use with your current Master Password. Store separately from your .vault file.\n",
            bundle.grouped_code,
        ));
        write_bytes_new(path, sheet.as_bytes())?;
        println!("Recovery sheet: {}", path.display());
    } else {
        print!("{qr}");
        println!("{}", bundle.grouped_code);
    }
    Ok(())
}

fn recover_recovery_qr(
    cli: &Cli,
    code_file: Option<&Path>,
    restore_out: Option<&Path>,
    enroll_in_keychain: bool,
) -> anyhow::Result<()> {
    let restore_out = restore_out.unwrap_or_else(|| Path::new(DEFAULT_KEYFILE));
    if enroll_in_keychain {
        if !system_keychain(cli)?.is_available() {
            bail!("system keychain is unavailable; restore to a new .key file instead");
        }
    } else {
        validate_parent_dir(restore_out)?;
        if restore_out.symlink_metadata().is_ok() || restore_out == cli.vault {
            bail!("recovery destination exists or overlaps the vault");
        }
        if restore_out
            .extension()
            .and_then(|extension| extension.to_str())
            .is_none_or(|extension| !extension.eq_ignore_ascii_case("key"))
        {
            bail!("recovery destination must use the .key extension");
        }
    }
    let code = match code_file {
        Some(path) => {
            let text = read_text_file(cli, path)?;
            let extracted = coyote_vault_daemon::extract_valid_recovery_qr(text.as_str())
                .ok_or_else(|| {
                    anyhow!("no valid CYQ1 recovery code found in {}", path.display())
                })?;
            Zeroizing::new(extracted.as_str().to_owned())
        }
        None => read_tty_line_hidden("Recovery QR code: ")?,
    };
    let master_password = read_password("Master Password: ")?;
    let distress_keyfile_paths = if enroll_in_keychain {
        Vec::new()
    } else {
        vec![restore_out.to_path_buf()]
    };
    check_cli_distress(cli, &master_password, &distress_keyfile_paths, None)?;
    let generated = generate_keyfile_bytes()?;
    let factor = coyote_vault_core::keyfile::derive_keyfile_slices_factor(&[generated.as_bytes()])?;
    let vault = Vault::recover_local_with_recovery_qr(
        &cli.vault,
        &master_password,
        &code,
        NewSlotEnrollment {
            label: "recovered-device".into(),
            master_password: &master_password,
            keyfile_factor: &factor,
            yubikey: None,
            kdf_params: coyote_vault_core::crypto::KdfParams::new_default()?,
        },
    )?;
    if enroll_in_keychain {
        system_keychain(cli)?.store_slot_key(&vault.unlocked_via_slot_id(), generated.as_str())?;
        println!("Authenticated recovery and enrolled a fresh device key in the OS keychain");
    } else {
        write_bytes_new(restore_out, generated.as_bytes())?;
        println!(
            "Authenticated recovery and restored a fresh keyfile: {}",
            restore_out.display()
        );
    }
    Ok(())
}

fn generate_keyfile(path: &Path) -> anyhow::Result<()> {
    let material = generate_keyfile_bytes()?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("failed to create keyfile {}", path.display()))?;
    file.write_all(material.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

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
    let state_dir = cli
        .state_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_state_dir)?;
    let runtime_dir = cli
        .runtime_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)?;
    let mut protected_files = vec![cli.vault.clone(), PathBuf::from(DEFAULT_KEYFILE)];
    protected_files.extend(cli.key_file.iter().cloned());
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = cli.vault.as_os_str().to_os_string();
        sidecar.push(suffix);
        protected_files.push(PathBuf::from(sidecar));
    }
    protected_files.extend(
        ["desktop-prefs.json", "coyote.key"]
            .iter()
            .map(|name| state_dir.join(name)),
    );
    for protected in protected_files {
        if resolved == resolve_with_existing_ancestor(&protected)? {
            bail!("output path overlaps vault or keyfile material");
        }
    }
    for directory in [
        runtime_dir,
        coyote_vault_daemon::biometrics::biometric_directory(&state_dir),
        keychain_directory(&state_dir),
    ] {
        if resolved.starts_with(resolve_with_existing_ancestor(&directory)?) {
            bail!("output path overlaps vault or keyfile material");
        }
    }
    Ok(())
}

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

fn read_file_input(cli: &Cli, path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let pre_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("cannot access input file {}", path.display()))?;
    if pre_metadata.file_type().is_symlink()
        || !pre_metadata.is_file()
        || pre_metadata.len() > MAX_FILE_BYTES as u64
    {
        bail!("input must be a regular file no larger than 4 MiB");
    }
    reject_protected_extension(path)?;
    let canonical_path = fs::canonicalize(path)
        .with_context(|| format!("cannot resolve input file {}", path.display()))?;
    reject_protected_extension(&canonical_path)?;
    let state_dir = cli.state_dir.clone().or_else(|| default_state_dir().ok());
    let runtime_dir = cli
        .runtime_dir
        .clone()
        .or_else(|| default_runtime_dir().ok());
    let biometric_dir = state_dir
        .as_ref()
        .map(|dir| coyote_vault_daemon::biometrics::biometric_directory(dir));
    let keychain_dir = state_dir.as_ref().map(|dir| keychain_directory(dir));
    for directory in [biometric_dir, runtime_dir, keychain_dir]
        .into_iter()
        .flatten()
    {
        if (path.starts_with(&directory) && directory.symlink_metadata().is_ok())
            || (directory.symlink_metadata().is_ok()
                && fs::canonicalize(&directory)
                    .is_ok_and(|directory| canonical_path.starts_with(directory)))
        {
            bail!("input file overlaps protected daemon material");
        }
    }
    let overlaps = cli.key_file.iter().any(|key| key == path)
        || path == cli.vault
        || path == Path::new(DEFAULT_KEYFILE);
    let canonical_overlap = fs::canonicalize(&cli.vault).is_ok_and(|vault| vault == canonical_path)
        || fs::canonicalize(DEFAULT_KEYFILE).is_ok_and(|key| key == canonical_path)
        || cli
            .key_file
            .iter()
            .any(|key| fs::canonicalize(key).is_ok_and(|key| key == canonical_path))
        || state_dir.as_ref().is_some_and(|directory| {
            ["desktop-prefs.json", "coyote.key"].iter().any(|name| {
                resolve_with_existing_ancestor(&directory.join(name))
                    .is_ok_and(|protected| protected == canonical_path)
            })
        });
    if overlaps || canonical_overlap {
        bail!("input file overlaps vault or keyfile material");
    }
    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES as u64 {
        bail!("input must be a regular file no larger than 4 MiB");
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
        bail!("input exceeds 4 MiB after reading");
    }
    Ok(bytes)
}

fn write_bytes_new(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    validate_parent_dir(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn current_unix_seconds() -> anyhow::Result<i64> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    i64::try_from(seconds).context("system timestamp exceeds supported range")
}

fn read_json_input(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let pre_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("cannot access input file {}", path.display()))?;
    if !pre_metadata.is_file() || pre_metadata.len() == 0 || pre_metadata.len() > 128 * 1024 * 1024
    {
        bail!("input must be a non-empty regular file no larger than 128 MiB");
    }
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

fn write_json_output(path: &Path, json: &str) -> anyhow::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    file.write_all(json.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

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

fn warn_if_insecure(path: &Path) -> anyhow::Result<()> {
    if !check_keyfile_permissions(path)? {
        eprintln!(
            "Warning: keyfile {} is accessible by group or other users; chmod 600 is recommended",
            path.display()
        );
    }
    Ok(())
}

fn zero_wipe_and_remove(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.is_file()
        && let Ok(len) = usize::try_from(meta.len())
        && len <= 64 * 1024 * 1024
        && let Ok(mut file) = OpenOptions::new().write(true).open(path)
    {
        let zeros = vec![0u8; len.min(65_536)];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(zeros.len());
            if file.write_all(&zeros[..chunk]).is_err() {
                break;
            }
            remaining -= chunk;
        }
        let _ = file.sync_all();
    }
    let _ = fs::remove_file(path);
}

fn cleanup_files(paths: &[PathBuf]) {
    for path in paths {
        zero_wipe_and_remove(path);
    }
}

fn item_type_tag(item_type: ItemType) -> &'static str {
    match item_type {
        ItemType::Login => "",
        ItemType::SecureNote => " [note]",
        ItemType::PaymentCard => " [card]",
        ItemType::Identity => " [identity]",
        ItemType::SshKey => " [ssh]",
        ItemType::ApiCredential => " [api]",
    }
}

fn item_type_name(item_type: ItemType) -> &'static str {
    match item_type {
        ItemType::Login => "Login",
        ItemType::SecureNote => "Secure note",
        ItemType::PaymentCard => "Payment card",
        ItemType::Identity => "Identity",
        ItemType::SshKey => "SSH key",
        ItemType::ApiCredential => "API credential",
    }
}

fn rich_metadata_requested(options: &RichItemOptions) -> bool {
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

fn read_text_file(cli: &Cli, path: &Path) -> anyhow::Result<Zeroizing<String>> {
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

fn prompted_or_existing(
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

fn build_details(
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

fn build_custom_fields(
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

fn valid_cli_text(value: &str, maximum: usize, allow_empty: bool, multiline: bool) -> bool {
    (allow_empty || !value.is_empty())
        && value.chars().count() <= maximum
        && value.chars().all(|character| {
            !coyote_vault_core::envelope::is_bidi_control(character)
                && (!character.is_control() || (multiline && matches!(character, '\n' | '\t')))
        })
}

fn validate_cli_item_text(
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

fn validate_rich_item_inputs(cli: &Cli, options: &RichItemOptions) -> anyhow::Result<()> {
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

#[allow(clippy::too_many_arguments)]
fn add_cli_item(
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
) -> anyhow::Result<()> {
    validate_rich_item_inputs(cli, options)?;
    validate_tag_list(tags)?;
    validate_cli_item_text(Some(title), username, url.as_deref(), notes.as_deref())?;
    let item_type = item_type.core();
    if generate_ssh_key && item_type != ItemType::SshKey {
        bail!("--generate-ssh-key requires --item-type ssh-key");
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
        let generated = coyote_vault_core::ssh::generate_ed25519_openssh_keypair(Some(title))?;
        generated_public = Some((generated.public_key.clone(), generated.fingerprint.clone()));
        Some(ItemDetails::SshKey(SshKeyDetails {
            public_key: generated.public_key,
            private_key: generated.private_key.as_str().to_owned(),
            fingerprint: Some(generated.fingerprint),
            key_type: Some(generated.key_type),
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
    let id = session.vault.add_item(&record)?;
    println!("{id}");
    if let Some((public_key, fingerprint)) = generated_public {
        println!("Public key: {public_key}");
        println!("Fingerprint: {fingerprint}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn update_cli_item(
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
) -> anyhow::Result<()> {
    validate_rich_item_inputs(cli, options)?;
    validate_tag_list(tags)?;
    let links = parse_link_fields(link_fields)?;
    validate_cli_item_text(title, username, url.as_deref(), notes.as_deref())?;
    let mut session = unlock_session(cli)?;
    let existing = session.vault.get_item(id)?;
    let item_type_supplied = item_type.is_some();
    let item_type = item_type
        .map(ItemTypeArg::core)
        .unwrap_or(existing.item_type);
    let password = if keep_password
        || (existing.password.is_empty()
            && !options.prompt_password
            && matches!(
                item_type,
                ItemType::SecureNote | ItemType::PaymentCard | ItemType::Identity
            )) {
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
            options.prompt_secrets || item_type_supplied,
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
    } else {
        personal_folder.or(existing.personal_folder_id)
    };
    record.tags = if clear_tags {
        Vec::new()
    } else if tags.is_empty() {
        existing.tags.clone()
    } else {
        tags.to_vec()
    };
    record.trashed_at_unix = existing.trashed_at_unix;
    let revision = session.vault.update_item(id, &record)?;
    println!("Updated {id} to revision {revision}");
    Ok(())
}

fn validate_tag_list(tags: &[String]) -> anyhow::Result<()> {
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

fn parse_link_fields(inputs: &[String]) -> anyhow::Result<Vec<CustomField>> {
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

fn trash_cli_command(cli: &Cli, command: &TrashCommand) -> anyhow::Result<()> {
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
            println!("Moved {id} to Trash at revision {revision}");
        }
        TrashCommand::Restore { id } => {
            let revision = session.vault.restore_item(id)?;
            println!("Restored {id} at revision {revision}");
        }
        TrashCommand::Empty => {
            let purged = session.vault.empty_trash()?;
            println!("Permanently purged {purged} trashed record(s)");
        }
    }
    Ok(())
}

fn connect_cli_daemon(cli: &Cli) -> anyhow::Result<DaemonClient> {
    let runtime_dir = cli
        .runtime_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(default_runtime_dir)?;
    DaemonClient::connect(&runtime_dir)
        .map_err(|_| anyhow!("coyoted is not running or its runtime capability is invalid"))
}

fn unlock_cli_daemon(cli: &Cli, client: &DaemonClient) -> anyhow::Result<()> {
    let status = match client.request_detailed(&DaemonRequest::Status)? {
        DaemonResponse::Status { ref status } => status.state,
        _ => bail!("unexpected daemon status response"),
    };
    if status == coyote_vault_daemon::protocol::SessionState::Unlocked {
        return Ok(());
    }
    let password = read_password("Master Password: ")?;
    client.request_detailed(&DaemonRequest::UnlockWithFactors {
        vault_path: absolute_path(&cli.vault),
        credentials: FactorCredentials {
            master_password: coyote_vault_daemon::protocol::SensitiveString::new(
                password.expose_secret(),
            ),
            keyfile_paths: daemon_keyfile_paths(cli),
            default_keyfile_path: daemon_default_keyfile_path(cli),
            use_yubikey: cli.yubikey,
            yubikey_serial: cli.yubikey_serial,
            fido2_pin: None,
        },
        target_slot_id: cli.target_slot_id,
    })?;
    Ok(())
}

fn import_1pux_cli(
    cli: &Cli,
    input_path: &Path,
    create_vault_folders: bool,
    include_archived: bool,
    include_trashed: bool,
    dry_run: bool,
) -> anyhow::Result<()> {
    let metadata = fs::symlink_metadata(input_path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > coyote_vault_daemon::import_1pux::MAX_1PUX_ARCHIVE_BYTES as u64
    {
        bail!("input must be a regular .1pux file no larger than 256 MiB");
    }
    let client = connect_cli_daemon(cli)?;
    unlock_cli_daemon(cli, &client)?;
    let report = match client.request_detailed(&DaemonRequest::Import1PuxFromPath {
        input_path: absolute_path(input_path),
        include_archived,
        include_trashed,
        create_vault_folders,
        dry_run,
    })? {
        DaemonResponse::OnePuxImported { ref report } => report.clone(),
        _ => bail!("unexpected 1PUX import response"),
    };
    println!(
        "{} {} item(s), {} folder(s), {} linked relationship(s), and {} attachment(s)",
        if dry_run { "Preview:" } else { "Imported" },
        report.imported_items,
        report.created_folders,
        report.resolved_links,
        report.imported_attachments
    );
    if report.unresolved_links > 0 {
        println!(
            "Unresolved links retained as text: {}",
            report.unresolved_links
        );
    }
    if report.passkey_notes_count > 0 {
        println!(
            "Passkey re-enrollment reminders: {}",
            report.passkey_notes_count
        );
    }
    if report.skipped_oversized_attachments > 0
        || report.skipped_excess_attachments > 0
        || report.truncated_fields > 0
    {
        eprintln!(
            "Skipped {} oversized and {} excess attachment(s); truncated {} field(s)",
            report.skipped_oversized_attachments,
            report.skipped_excess_attachments,
            report.truncated_fields
        );
    }
    println!("Security: securely delete the plaintext .1pux export after verifying the import.");
    Ok(())
}

fn auto_sync_cli(
    cli: &Cli,
    dir: Option<&PathBuf>,
    disable: bool,
    command: Option<&AutoSyncCommand>,
) -> anyhow::Result<()> {
    let client = connect_cli_daemon(cli)?;
    if command.is_some() {
        if dir.is_some() || disable {
            bail!("auto-sync status does not accept --dir or --disable");
        }
    } else {
        if !disable && dir.is_none() {
            bail!("enabling auto-sync requires --dir <DIR>");
        }
        unlock_cli_daemon(cli, &client)?;
    }
    let response = client.request_detailed(&if command.is_some() {
        DaemonRequest::GetAutoSyncStatus
    } else {
        DaemonRequest::ConfigureAutoSync {
            sync_dir: dir.cloned(),
            enabled: !disable,
        }
    })?;
    if let DaemonResponse::AutoSyncConfigured {
        enabled,
        ref sync_dir,
        last_synced_unix,
        ref last_error,
    } = response
    {
        println!(
            "Automatic background sync: {}",
            if enabled { "enabled" } else { "disabled" }
        );
        if let Some(path) = sync_dir {
            println!(
                "Directory: {}",
                sanitize_terminal_line(&path.display().to_string())
            );
        }
        if let Some(timestamp) = last_synced_unix {
            println!("Last synced: {timestamp}");
        }
        if let Some(error) = last_error {
            println!("Last sync issue: {}", sanitize_terminal_line(error));
        }
    }
    Ok(())
}

fn totp_cli_item(cli: &Cli, id: &Uuid, code_only: bool) -> anyhow::Result<()> {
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

fn history_cli_item(cli: &Cli, id: &Uuid, reveal: bool, clear: bool) -> anyhow::Result<()> {
    let mut session = unlock_session(cli)?;
    if clear {
        let revision = session.vault.clear_password_history(id)?;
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

fn print_optional(label: &str, value: Option<&str>) {
    println!(
        "{}: {}",
        sanitize_terminal_line(label),
        sanitize_terminal_line(value.unwrap_or(""))
    );
}

fn print_optional_secret(label: &str, value: Option<&str>, reveal: bool) {
    match value {
        Some(value) if reveal => print_optional(label, Some(value)),
        Some(_) => println!("{}: [REDACTED]", sanitize_terminal_line(label)),
        None => print_optional(label, None),
    }
}

fn print_daemon_item_details(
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

fn print_record_details(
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
    println!(
        "Notes: {}",
        sanitize_terminal_multiline(record.notes.as_deref().unwrap_or(""))
    );
    if let Some(folder_id) = record.folder_id {
        println!("Folder: {folder_id}");
    }
    println!("Updated at: {}", record.updated_at_unix);
    Ok(())
}

fn make_record(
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
        hlc: coyote_vault_core::sync::HlcTimestamp::default(),
        clocks: None,
        shared_folder: None,
        file: None,
    })
}

#[cfg(unix)]
fn disable_core_dumps() -> anyhow::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let result = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("failed to disable core dumps");
    }
    Ok(())
}

#[cfg(not(unix))]
fn disable_core_dumps() -> anyhow::Result<()> {
    Ok(())
}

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
}
