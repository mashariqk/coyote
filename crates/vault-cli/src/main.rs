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

mod secret_inject;

const NOTICE_TEXT: &str = include_str!("../NOTICE");
const UPDATE_REQUIRED_BANNER: &str =
    "This vault folder uses a newer Coyote storage format. Update Coyote to continue syncing.";
const DATA_DIR_GUIDANCE: &str = "Choose a Vault Data Folder. Pick a folder inside iCloud Drive, Dropbox, OneDrive, Syncthing, or a network drive to sync across devices and back up automatically, or pick a local folder for single-device storage.";
const FIDO2_RP_ID: &str = "coyote.local";

/// Top-level `coyote` command-line parser and global vault selection options.
#[derive(Debug, Parser)]
#[command(
    name = "coyote",
    version,
    author = "Mashariq Khan and Coyote Contributors",
    about = "Zero-knowledge hybrid post-quantum password vault",
    after_help = NOTICE_TEXT
)]
struct Cli {
    /// Vault profile name, UUID, or Vault Data Folder path (defaults to most recently opened).
    #[arg(short = 'p', long, global = true)]
    profile: Option<String>,
    /// Optional explicit SQLite cache file override for headless integration testing.
    #[arg(long, global = true, hide = true)]
    cache_path: Option<PathBuf>,
    #[arg(short = 'k', long, global = true)]
    key_file: Vec<PathBuf>,
    #[arg(long, global = true)]
    yubikey: bool,
    #[arg(long, global = true, value_parser = clap::value_parser!(u32).range(1..))]
    yubikey_serial: Option<u32>,
    /// Read the YubiKey FIDO2 PIN as a single zeroized line from standard input.
    #[arg(long, global = true)]
    fido2_pin_stdin: bool,
    #[arg(long, global = true)]
    target_slot_id: Option<Uuid>,
    #[arg(long, global = true)]
    runtime_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

/// Vault item category selector accepted by CLI item creation, update, and filter flags.
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum ItemTypeArg {
    /// Website, application, or service login credential.
    #[default]
    Login,
    /// Encrypted free-form note without structured login fields.
    SecureNote,
    /// Credit, debit, or payment card record.
    PaymentCard,
    /// Personal identity, address, and government ID record.
    Identity,
    /// OpenSSH public and private keypair credential.
    SshKey,
    /// API token or machine access key with optional scope and expiry.
    ApiCredential,
}

impl ItemTypeArg {
    /// Maps the CLI item-type flag variant to its `coyote_vault_core::envelope::ItemType` counterpart.
    ///
    /// # Arguments
    /// * `self` - Parsed CLI item-type variant.
    ///
    /// # Returns
    /// The corresponding `ItemType` stored in encrypted `VaultRecord` envelopes.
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

/// OpenSSH key generation algorithm selector for `coyote add --generate-ssh-key`.
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum SshKeyAlgorithmArg {
    /// Ed25519 signing keypair (`ssh-ed25519`).
    #[default]
    Ed25519,
    /// NIST P-256 ECDSA keypair (`ecdsa-sha2-nistp256`).
    EcdsaP256,
    /// NIST P-384 ECDSA keypair (`ecdsa-sha2-nistp384`).
    EcdsaP384,
}

impl SshKeyAlgorithmArg {
    /// Converts the CLI SSH algorithm flag into `coyote_vault_core::ssh::SshKeyAlgorithm`.
    ///
    /// # Arguments
    /// * `self` - Parsed CLI SSH key algorithm variant.
    ///
    /// # Returns
    /// The core `SshKeyAlgorithm` enum value used by `generate_openssh_keypair`.
    fn core(self) -> coyote_vault_core::ssh::SshKeyAlgorithm {
        match self {
            Self::Ed25519 => coyote_vault_core::ssh::SshKeyAlgorithm::Ed25519,
            Self::EcdsaP256 => coyote_vault_core::ssh::SshKeyAlgorithm::EcdsaP256,
            Self::EcdsaP384 => coyote_vault_core::ssh::SshKeyAlgorithm::EcdsaP384,
        }
    }
}

/// Output archive format selector for `coyote export`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum ExportFormatArg {
    /// Unencrypted 1Password `.1pux` archive including items, folders, and attachments.
    #[value(name = "1pux")]
    OnePux,
    /// Encrypted KeePass `.kdbx` v4.0 database protected by an export password.
    Kdbx,
    /// Unencrypted `.csv` credential table (excludes attachments and password history).
    Csv,
    /// Encrypted FIDO Alliance `CXF` v1.0 passkey bundle (`.coyote-cxf`, Argon2id + XChaCha20-Poly1305).
    #[value(name = "cxf-encrypted")]
    CxfEncrypted,
    /// Unencrypted FIDO Alliance `CXF` v1.0 passkey JSON (`.cxf`).
    #[value(name = "cxf")]
    Cxf,
}

impl ExportFormatArg {
    /// Converts the CLI export format argument into the daemon/exporter `ExportFormat` enum.
    ///
    /// # Arguments
    /// * `self` - Parsed CLI export format variant.
    ///
    /// # Returns
    /// The matching `coyote_vault_daemon::ExportFormat` value.
    fn into_daemon(self) -> ExportFormat {
        match self {
            Self::OnePux => ExportFormat::OnePux,
            Self::Kdbx => ExportFormat::Kdbx,
            Self::Csv => ExportFormat::Csv,
            Self::CxfEncrypted => ExportFormat::CxfEncrypted,
            Self::Cxf => ExportFormat::CxfJson,
        }
    }
}

/// Structured item detail flags and custom-field arguments shared by `coyote add` and `coyote update`.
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
    #[arg(long, conflicts_with = "no_ssh_agent")]
    ssh_agent: bool,
    #[arg(long, conflicts_with = "ssh_agent")]
    no_ssh_agent: bool,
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

/// Primary subcommands supported by the `coyote` CLI.
#[derive(Debug, Subcommand)]
enum Command {
    /// Print third-party open-source attribution notices.
    Notice,
    /// List registered local vault profiles and their Vault Data Folders.
    Profiles,
    /// Create a new vault backed by a Vault Data Folder.
    #[command(
        about = "Create a new vault backed by a Vault Data Folder",
        long_about = DATA_DIR_GUIDANCE
    )]
    Init {
        #[arg(long, help = DATA_DIR_GUIDANCE)]
        data_dir: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "primary")]
        label: String,
        #[arg(long)]
        generate_key_file: bool,
        #[arg(long, conflicts_with_all = ["key_file", "generate_key_file", "no_keychain"])]
        keychain: bool,
        #[arg(long, conflicts_with = "keychain")]
        no_keychain: bool,
        #[arg(long)]
        save_kit: Option<PathBuf>,
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=2))]
        yubikey_slot: Option<u8>,
        #[arg(long, conflicts_with = "yubikey_slot")]
        yubikey_fido2: bool,
    },
    /// Connect an existing Vault Data Folder or recover this device with `CYQ1` and Master Password.
    #[command(
        about = "Connect an existing Vault Data Folder or recover this device with CYQ1 + Master Password"
    )]
    Connect {
        #[arg(long, help = DATA_DIR_GUIDANCE)]
        data_dir: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        code_file: Option<PathBuf>,
        #[arg(long, conflicts_with = "no_keychain")]
        keychain: bool,
        #[arg(long, conflicts_with = "keychain")]
        no_keychain: bool,
        #[arg(long)]
        stdin: bool,
    },
    /// Generate or back up 512-bit Device Keys and export `CYQ1` recovery sheets.
    Keyfile {
        #[command(subcommand)]
        command: KeyfileCommand,
    },
    /// Import entries and attachments from a KeePass or KeePassXC `.kdbx` archive.
    ImportKdbx {
        kdbx_path: PathBuf,
        #[arg(long)]
        kdbx_key_file: Option<PathBuf>,
        #[arg(long)]
        include_recycle_bin: bool,
        #[arg(long)]
        no_group_folders: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Import items, folders, links, and attachments from an unencrypted 1Password `.1pux` export.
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
    /// Import passkeys from a FIDO Alliance `CXF` v1.0 (`.cxf` or encrypted `.coyote-cxf`) bundle.
    #[command(name = "import-cxf")]
    ImportCxf {
        input_path: PathBuf,
        #[arg(long)]
        dry_run: bool,
    },
    /// List, add, or revoke vault unlock slots.
    Slot {
        #[command(subcommand)]
        command: SlotCommand,
    },
    /// Synchronize or compact the blind sync pool in the Vault Data Folder.
    Sync {
        #[command(subcommand)]
        command: Option<SyncCommand>,
    },
    /// Manage post-quantum shared folders, member invites, revocations, and sync bundles.
    Folder {
        #[command(subcommand)]
        command: FolderCommand,
    },
    /// Create, list, rename, or delete private personal folders.
    PersonalFolder {
        #[command(subcommand)]
        command: PersonalFolderCommand,
    },
    /// Store, inspect, update, save, or delete encrypted vault files and attachments.
    File {
        #[command(subcommand)]
        command: FileCommand,
    },
    /// Check status, enroll, test unlock, or revoke device biometric split-secret slots.
    Biometric {
        #[command(subcommand)]
        command: BiometricCommand,
    },
    /// Configure, verify, inspect, or clear the local Emergency Distress PIN.
    Distress {
        #[command(subcommand)]
        command: DistressCommand,
    },
    /// Create or open serverless post-quantum / passphrase Coyote Drop tokens (`CYDP1-`).
    Drop {
        #[command(subcommand)]
        command: DropCommand,
    },
    /// Configure and authorize the built-in zero-knowledge OpenSSH agent (`ssh-agent`).
    SshAgent {
        #[command(subcommand)]
        command: SshAgentCommand,
    },
    /// Execute a command with `coyote://` vault secrets injected solely into child environment variables.
    Run {
        #[arg(long = "env", value_name = "VAR=coyote://...", required = true)]
        env: Vec<String>,
        #[arg(long)]
        no_redact: bool,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<std::ffi::OsString>,
    },
    /// Render a template replacing `{{ coyote://... }}` placeholders in a single non-recursive pass.
    Inject {
        #[arg(long = "in", value_name = "TEMPLATE_PATH")]
        input: PathBuf,
        #[arg(long = "out", value_name = "OUTPUT_PATH")]
        out: Option<PathBuf>,
        #[arg(long)]
        stdout: bool,
    },
    /// Start, stop, lock, unlock, and query the local `coyoted` background daemon.
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
    /// Add a new encrypted item to the vault.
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
        #[arg(long, value_enum, default_value_t = SshKeyAlgorithmArg::Ed25519)]
        ssh_key_type: SshKeyAlgorithmArg,
        #[arg(long)]
        require_step_up: bool,
    },
    /// Update fields, secrets, folders, tags, or links on an existing vault item.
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
        #[arg(long, conflicts_with = "no_require_step_up")]
        require_step_up: bool,
        #[arg(long, conflicts_with = "require_step_up")]
        no_require_step_up: bool,
    },
    /// List non-trashed vault item summaries with optional folder or item-type filters.
    List {
        #[arg(long)]
        folder: Option<Uuid>,
        #[arg(long)]
        item_type: Option<ItemTypeArg>,
    },
    /// Display an encrypted vault item, redacting secrets unless `--reveal` or `--password-only` is set.
    Get {
        id: Uuid,
        #[arg(long)]
        reveal: bool,
        #[arg(long, conflicts_with = "reveal")]
        password_only: bool,
    },
    /// Generate the current TOTP verification code for a vault item.
    Totp {
        id: Uuid,
        #[arg(long)]
        code_only: bool,
    },
    /// Inspect or clear previous passwords recorded in an item's password history.
    History {
        id: Uuid,
        #[arg(long)]
        reveal: bool,
        #[arg(long, conflicts_with = "reveal")]
        clear: bool,
    },
    /// Permanently delete a vault item immediately.
    Delete { id: Uuid },
    /// Move items to Trash, list trashed records, restore items, or empty Trash.
    Trash {
        #[command(subcommand)]
        command: TrashCommand,
    },
    /// Rotate the active unlock slot's Master Password while keeping the printed `CYQ1` kit valid.
    RotatePassword,
    /// Display the vault's immutable `CYQ1` Recovery Kit QR code and grouped text key.
    RecoveryKit,
    /// Rotate the `CYQ1` Recovery Kit seed and migrate the Vault Data Folder to a new blind sync channel.
    RotateRecoveryKit,
    /// Run a step-up authenticated full-vault Lookout security scan.
    #[command(about = "Run a step-up authenticated full-vault Lookout security scan")]
    Lookout {
        #[arg(long)]
        biometric: bool,
    },
    /// Export the full vault in 1Password (`.1pux`), KeePass (`.kdbx`), or CSV (`.csv`) format.
    #[command(
        about = "Export the full vault in 1Password (.1pux), KeePass (.kdbx), or CSV (.csv) format"
    )]
    Export {
        #[arg(long)]
        format: ExportFormatArg,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        include_trashed: bool,
        #[arg(long)]
        biometric: bool,
    },
    /// Export this vault's authenticated hybrid post-quantum recipient public key bundle as JSON.
    ExportPubkey {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Configure Trusted Contact Emergency Recovery (`2-of-3` / `1-of-1`), manage Contact Passes, or recover a lost vault.
    Emergency {
        #[command(subcommand)]
        command: EmergencyCommand,
    },
    /// Pair Chrome or Firefox browser extensions, list or revoke pairings, and install Native Messaging manifests.
    Browser {
        #[command(subcommand)]
        command: BrowserCommand,
    },
}

/// Subcommands for managing encrypted Trash items and files.
#[derive(Debug, Subcommand)]
enum TrashCommand {
    /// List all items and files currently in Trash.
    List,
    /// Move an item into Trash by UUID.
    Item { id: Uuid },
    /// Restore a trashed item back to active vault listings.
    Restore { id: Uuid },
    /// Permanently purge all items and files currently in Trash.
    Empty,
}

/// Subcommands for generating and backing up Device Keys and `CYQ1` recovery kits.
#[derive(Debug, Subcommand)]
enum KeyfileCommand {
    /// Generate a new 512-bit Device Key file outside any Vault Data Folder.
    Generate { path: PathBuf },
    /// Export a verified `.key` backup copy of the active Device Key.
    ExportBackup {
        #[arg(long)]
        out: PathBuf,
    },
    /// Render or save the vault's immutable `CYQ1` Recovery Kit QR sheet.
    QrExport {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        acknowledge_tradeoff: bool,
    },
}

/// Subcommands for creating and opening serverless `CYDP1-` Coyote Drop shares.
#[derive(Debug, Subcommand)]
enum DropCommand {
    /// Seal a single vault item into a `CYDP1-` Coyote Drop token or `.coyote-drop` file.
    Create {
        item_id: Uuid,
        #[arg(long, conflicts_with = "passphrase")]
        to_contact: Option<PathBuf>,
        #[arg(long, conflicts_with = "to_contact")]
        passphrase: bool,
        #[arg(long, default_value = "24h")]
        ttl: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Decrypt and display an inline `CYDP1-` token or `.coyote-drop` file.
    Open {
        token_or_file: String,
        #[arg(long)]
        save: bool,
    },
}

/// Subcommands for configuring and authorizing the built-in zero-knowledge `ssh-agent`.
#[derive(Debug, Subcommand)]
enum SshAgentCommand {
    /// Display `ssh-agent` configuration, listener state, and `SSH_AUTH_SOCK` endpoint.
    Status,
    /// Enable the built-in `ssh-agent` listener (optionally toggling per-sign Step-Up prompts).
    Enable {
        #[arg(long, conflicts_with = "no_confirm_every_sign")]
        confirm_every_sign: bool,
        #[arg(long, conflicts_with = "confirm_every_sign")]
        no_confirm_every_sign: bool,
    },
    /// Disable and stop the built-in `ssh-agent` listener.
    Disable,
    /// Print the shell `export SSH_AUTH_SOCK=...` line for this daemon.
    Env,
    /// Grant a `60s` `(profile_id, unlock_epoch, item_id)` Step-Up signing lease for an SSH key item.
    Authorize { item_id: Uuid },
}

/// Subcommands for organizing items with private personal folders.
#[derive(Debug, Subcommand)]
enum PersonalFolderCommand {
    /// Create a new personal folder.
    Create { name: String },
    /// List all personal folders in the vault.
    List,
    /// Rename an existing personal folder.
    Rename { folder_id: Uuid, name: String },
    /// Delete a personal folder and safely unfile its items.
    Delete { folder_id: Uuid },
}

/// Subcommands for inspecting, enrolling, and revoking vault unlock slots.
#[derive(Debug, Subcommand)]
enum SlotCommand {
    /// List enrolled unlock slots and their required authentication factors.
    List,
    /// Enroll an additional human or YubiKey-protected unlock slot.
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
    /// Revoke an unlock slot while preserving at least one human unlock slot.
    Revoke {
        slot_id: Uuid,
        #[arg(long)]
        allow_active: bool,
    },
}

/// Subcommands for synchronizing and compacting the Vault Data Folder blind pool.
#[derive(Debug, Subcommand)]
enum SyncCommand {
    /// Merge peer sync frames and flush pending local deltas to the Vault Data Folder.
    Now,
    /// Compact superseded sync shards, rotate the Setup Capsule, and churn local decoy chaff.
    Compact,
}

/// Subcommands for hybrid post-quantum shared folders and member key management.
#[derive(Debug, Subcommand)]
enum FolderCommand {
    /// Create a new shared folder owned by this vault.
    Create {
        #[arg(long)]
        name: String,
    },
    /// List shared folders, key epochs, and member counts.
    List,
    /// List all members of a shared folder with roles and fingerprints.
    Members { folder_id: Uuid },
    /// Move a shared item out to a personal copy (`folder_id = None`) and tombstone the shared UUID.
    UnshareItem { id: Uuid },
    /// Move a shared file out to a standalone personal copy (`folder_id = None`, `parent_id = None`).
    UnshareFile { file_id: Uuid },
    /// Seal a post-quantum shared-folder invitation for a recipient public key bundle.
    Invite {
        folder_id: Uuid,
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        label: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Accept an encrypted shared-folder invitation file.
    Accept { path: PathBuf },
    /// Revoke a member by public-key fingerprint, rotate the folder key epoch, and write a sync bundle.
    RevokeMember {
        folder_id: Uuid,
        #[arg(long)]
        fingerprint: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Export an encrypted shared-folder sync bundle to a JSON file.
    SyncOut {
        folder_id: Uuid,
        #[arg(long)]
        out: PathBuf,
    },
    /// Merge an encrypted shared-folder sync bundle file into the local vault.
    SyncIn { path: PathBuf },
    /// Synchronize a shared folder through the blind sync pool directory.
    SyncDir {
        folder_id: Uuid,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

/// Subcommands for adding, listing, saving, updating, replacing, and deleting encrypted vault files.
#[derive(Debug, Subcommand)]
enum FileCommand {
    /// Encrypt and add a file (up to `12 MiB`) to the vault or attach it to an item.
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
    /// List non-trashed encrypted files with optional folder or parent-item filters.
    List {
        #[arg(long)]
        folder: Option<Uuid>,
        #[arg(long)]
        attached_to: Option<Uuid>,
    },
    /// Display metadata for an encrypted vault file without writing its contents to disk.
    Info { file_id: Uuid },
    /// Decrypt, verify, and write a vault file to a new destination path.
    Save {
        file_id: Uuid,
        #[arg(long)]
        out: PathBuf,
    },
    /// Update filename, MIME type, notes, attachment parent, or shared folder on a vault file.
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
    /// Replace the encrypted binary payload of an existing vault file.
    Replace {
        file_id: Uuid,
        input: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        mime: Option<String>,
    },
    /// Permanently delete an encrypted file from the vault.
    Delete { file_id: Uuid },
}

/// Subcommands for device biometric split-secret slot enrollment and management.
#[derive(Debug, Subcommand)]
enum BiometricCommand {
    /// Display platform biometric backend availability and factor directory status.
    Status,
    /// Enroll a biometric split-secret unlock slot on this device.
    Enroll {
        #[arg(long, default_value = "this-device")]
        label: String,
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=2))]
        yubikey_slot: Option<u8>,
        #[arg(long, conflicts_with = "yubikey_slot")]
        yubikey_fido2: bool,
    },
    /// Test unlocking the selected vault profile via an enrolled biometric slot.
    Unlock,
    /// Revoke an enrolled biometric unlock slot and wipe its local split secrets.
    Revoke {
        slot_id: Uuid,
        #[arg(long)]
        allow_active: bool,
    },
}

/// Subcommands for local Emergency Distress PIN management and non-destructive verification.
#[derive(Debug, Subcommand)]
enum DistressCommand {
    /// Report whether an Emergency Distress PIN is configured for the selected vault.
    Status,
    /// Set or replace the keychain-peppered Argon2id Emergency Distress PIN verifier.
    Set,
    /// Non-destructively test whether a candidate PIN matches the active Distress PIN enrollment.
    Verify,
    /// Remove the configured Emergency Distress PIN verifier for the selected vault.
    Clear,
}

/// Subcommands for Trusted Contact Emergency Recovery (`ADR-036`) across owner, contact, and clean-device roles.
#[derive(Debug, Subcommand)]
enum EmergencyCommand {
    /// Show the owner's Trusted Contact Emergency Recovery policy status and enrolled contacts.
    Status,
    /// Export this vault's post-quantum Contact Card (`.coyote-contact`) to give to an owner enrolling you.
    ExportContact {
        #[arg(long)]
        out: PathBuf,
    },
    /// Configure or update Trusted Contact Emergency Recovery (`2-of-3` default or `1-of-1` partner mode).
    Setup {
        #[arg(long, default_value = "2-of-3")]
        mode: String,
        #[arg(long)]
        threshold: Option<u8>,
        #[arg(long, default_value_t = coyote_vault_core::emergency::DEFAULT_COOLDOWN_HOURS)]
        cooldown_hours: u16,
        #[arg(long)]
        question: Option<String>,
        #[arg(long)]
        owner_name: Option<String>,
        #[arg(long = "contact", required = true)]
        contacts: Vec<String>,
        #[arg(long)]
        invite_dir: Option<PathBuf>,
        #[arg(long)]
        stdin: bool,
    },
    /// Disable Trusted Contact Emergency Recovery and unlink the `0x07` Emergency Capsule from the Vault Data Folder.
    Disable {
        #[arg(long)]
        stdin: bool,
    },
    /// Accept a `.coyote-guardian` Guardian Invite file into this vault.
    AcceptInvite { path: PathBuf },
    /// List all Trusted Contact Passes (`GuardianPass`) held in this vault.
    Passes,
    /// Delete a Trusted Contact Pass (`GuardianPass`) held in this vault.
    DeletePass { pass_id: Uuid },
    /// Inspect a `CYER1-...` recovery request (from `--request-file` or TTY/stdin) and display its 4-Word Safety Phrase.
    InspectRequest {
        #[arg(long)]
        pass_id: Option<Uuid>,
        #[arg(long)]
        request_file: Option<PathBuf>,
    },
    /// Verify Master Password and start the waiting timer (`0/24/48/72h`) for a `CYER1-...` recovery request.
    StartClaim {
        pass_id: Uuid,
        #[arg(long)]
        request_file: Option<PathBuf>,
        #[arg(long)]
        stdin: bool,
    },
    /// Export the Step-1 `CYEL1-...` Locator Token after the waiting period elapses (starts claim automatically when `cooldown = 0h`).
    ApproveLocator {
        pass_id: Uuid,
        #[arg(long)]
        request_file: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        stdin: bool,
    },
    /// Approve a Step-2 `CYEC1-...` Contact Challenge Ticket and issue a `CYRS1-...` Share Reply after the waiting period elapses.
    ApproveShare {
        pass_id: Uuid,
        #[arg(long)]
        challenge_file: Option<PathBuf>,
        #[arg(long)]
        request_file: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        stdin: bool,
    },
    /// Immediately cancel a suspicious or unwanted active recovery claim on `<pass_id>`.
    CancelClaim { pass_id: Uuid },
    /// Run or resume a clean-device Trusted Contact recovery ceremony against a Vault Data Folder.
    Recover {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        request_out: Option<PathBuf>,
        #[arg(long)]
        locator_file: Option<PathBuf>,
        #[arg(long)]
        challenges_dir: Option<PathBuf>,
        #[arg(long = "reply-file")]
        reply_files: Vec<PathBuf>,
        #[arg(long, conflicts_with = "no_keychain")]
        keychain: bool,
        #[arg(long)]
        no_keychain: bool,
        #[arg(long)]
        key_out: Option<PathBuf>,
        #[arg(long)]
        save_kit: Option<PathBuf>,
        #[arg(long)]
        cancel: bool,
        #[arg(long)]
        stdin: bool,
    },
}

/// Subcommands for controlling and querying the local `coyoted` IPC daemon.
#[derive(Debug, Subcommand)]
enum DaemonCommand {
    /// Start the `coyoted` daemon in the background or foreground.
    Start {
        #[arg(long)]
        foreground: bool,
        #[arg(long, default_value_t = coyote_vault_daemon::DEFAULT_IDLE_TIMEOUT_SECS)]
        idle_timeout_secs: u64,
        #[arg(long, default_value_t = coyote_vault_daemon::DEFAULT_MAX_LIFETIME_SECS)]
        max_lifetime_secs: u64,
        #[arg(long)]
        no_soft_biometric: bool,
        #[arg(long)]
        no_lock_on_screen_lock: bool,
    },
    /// Query `coyoted` session lock posture, active profile, and security advisories.
    Status,
    /// List registered vault profiles reported by `coyoted`.
    Profiles,
    /// Unlock a vault profile inside `coyoted` using human/YubiKey factors or biometrics.
    Unlock {
        #[arg(long)]
        biometric: bool,
        #[arg(long)]
        yubikey_fido2: bool,
    },
    /// Soft-lock, cold-lock, or force-password-lock the active `coyoted` session.
    Lock {
        #[arg(long)]
        hard: bool,
        #[arg(long)]
        require_password: bool,
    },
    /// Shut down the running `coyoted` daemon cleanly.
    Stop,
    /// List active vault items from an unlocked `coyoted` session over IPC.
    List {
        #[arg(long)]
        folder: Option<Uuid>,
        #[arg(long)]
        item_type: Option<ItemTypeArg>,
    },
    /// Fetch and display a single item from an unlocked `coyoted` session over IPC.
    Get {
        id: Uuid,
        #[arg(long)]
        reveal: bool,
        #[arg(long, conflicts_with = "reveal")]
        password_only: bool,
    },
    /// Generate a TOTP verification code through an unlocked `coyoted` session.
    Totp {
        id: Uuid,
        #[arg(long)]
        code_only: bool,
    },
}

/// Subcommands for managing Chrome and Firefox WebExtension pairings and Native Messaging manifests.
#[derive(Debug, Subcommand)]
enum BrowserCommand {
    /// Generate a 120-second one-time 4-word pairing code from an unlocked `coyoted` session.
    Pair {
        #[arg(long, default_value = "Browser Extension")]
        label: String,
    },
    /// List all paired browser extensions registered with `coyoted`.
    List,
    /// Revoke an existing browser extension pairing by UUID.
    Revoke { pairing_id: Uuid },
    /// Install per-user Chrome/Chromium/Brave/Edge and Firefox Native Messaging host manifests.
    InstallHost {
        /// Allowlisted 32-character Chrome/Chromium extension ID (`a`–`p`). Repeatable.
        #[arg(long = "chrome-extension-id")]
        chrome_extension_ids: Vec<String>,
        /// Allowlisted Firefox Gecko add-on ID (defaults to `security@coyotevault.com`). Repeatable.
        #[arg(long = "firefox-extension-id")]
        firefox_extension_ids: Vec<String>,
        /// Optional explicit path to the `coyote-nm-host` executable.
        #[arg(long)]
        host_binary: Option<PathBuf>,
    },
}

/// Borrowed parameters describing a new human or YubiKey-bound unlock slot for `coyote slot add`.
struct NewSlotOptions<'a> {
    label: &'a str,
    new_key_files: &'a [PathBuf],
    generate_key_file: Option<&'a Path>,
    reuse_current_keyfiles: bool,
    yubikey_slot: Option<u8>,
    new_yubikey_serial: Option<u32>,
    yubikey_fido2: bool,
}

/// Unlocked standalone CLI vault session holding verified factors for subsequent slot or sync operations.
struct Session {
    vault: Vault,
    profile: VaultProfileEntry,
    master_password: SecretString,
    keyfile_factor: LockedKey,
    raw_keyfile_material: Option<Zeroizing<String>>,
    hardware_provider: Option<SystemHardwareProvider>,
}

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

/// Parses a CLI Coyote Drop TTL string (`1h`, `24h`, `7d`, `30d`).
///
/// # Arguments
/// * `raw` - Raw TTL flag value.
///
/// # Returns
/// Matching `CoyoteDropTtl` variant, or an `anyhow::Error` for unrecognized values.
fn parse_drop_ttl(raw: &str) -> anyhow::Result<coyote_vault_core::drop_share::CoyoteDropTtl> {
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
/// characters when stdout is an interactive terminal.
///
/// # Arguments
/// * `label` - Human-readable field prefix (e.g., `"Password"`).
/// * `value` - Decrypted field string value to print.
///
/// # Returns
/// `Ok(())` when printed safely, or an `anyhow::Error` if terminal safety checks reject control/BiDi chars.
fn print_drop_field(label: &str, value: &str) -> anyhow::Result<()> {
    if std::io::stdout().is_terminal()
        && value.chars().any(|ch| {
            (ch.is_control() && ch != '\n') || coyote_vault_core::envelope::is_bidi_control(ch)
        })
    {
        bail!(
            "refusing to write control or bidirectional characters in {label} to an interactive terminal; pipe stdout to inspect safely"
        );
    }
    println!("{label}: {value}");
    Ok(())
}

/// Handles `coyote ssh-agent status|enable|disable|env|authorize <id>`.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `command` - Selected [`SshAgentCommand`] variant.
///
/// # Returns
/// `Ok(())` on success, or an error if daemon IPC or Step-Up authorization fails.
fn ssh_agent_command(cli: &Cli, command: &SshAgentCommand) -> anyhow::Result<()> {
    let client = connect_cli_daemon(cli)?;
    match command {
        SshAgentCommand::Status => match client.request(&DaemonRequest::GetSshAgentStatus)? {
            DaemonResponse::SshAgentStatus {
                enabled,
                listening,
                confirm_every_sign,
                ref socket_path,
            } => {
                println!("enabled: {enabled}");
                println!("listening: {listening}");
                println!("confirm_every_sign: {confirm_every_sign}");
                println!("socket_path: {socket_path}");
                Ok(())
            }
            _ => anyhow::bail!("unexpected daemon response for ssh-agent status"),
        },
        SshAgentCommand::Enable {
            confirm_every_sign,
            no_confirm_every_sign,
        } => {
            let confirm = if *no_confirm_every_sign {
                false
            } else if *confirm_every_sign {
                true
            } else {
                match client.request(&DaemonRequest::GetSshAgentStatus)? {
                    DaemonResponse::SshAgentStatus {
                        confirm_every_sign: prev,
                        ..
                    } => prev,
                    _ => true,
                }
            };
            match client.request(&DaemonRequest::SetSshAgentConfig {
                enabled: true,
                confirm_every_sign: confirm,
            })? {
                DaemonResponse::SshAgentStatus {
                    enabled,
                    listening,
                    confirm_every_sign,
                    ref socket_path,
                } => {
                    println!(
                        "ssh-agent enabled={enabled} listening={listening} confirm_every_sign={confirm_every_sign}"
                    );
                    println!("SSH_AUTH_SOCK={socket_path}");
                    Ok(())
                }
                _ => anyhow::bail!("unexpected daemon response for ssh-agent enable"),
            }
        }
        SshAgentCommand::Disable => {
            let confirm = match client.request(&DaemonRequest::GetSshAgentStatus)? {
                DaemonResponse::SshAgentStatus {
                    confirm_every_sign: prev,
                    ..
                } => prev,
                _ => true,
            };
            match client.request(&DaemonRequest::SetSshAgentConfig {
                enabled: false,
                confirm_every_sign: confirm,
            })? {
                DaemonResponse::SshAgentStatus { .. } => {
                    println!("ssh-agent disabled");
                    Ok(())
                }
                _ => anyhow::bail!("unexpected daemon response for ssh-agent disable"),
            }
        }
        SshAgentCommand::Env => match client.request(&DaemonRequest::GetSshAgentStatus)? {
            DaemonResponse::SshAgentStatus {
                ref socket_path, ..
            } => {
                #[cfg(windows)]
                println!("$env:SSH_AUTH_SOCK = \"{socket_path}\"");
                #[cfg(not(windows))]
                println!("export SSH_AUTH_SOCK=\"{socket_path}\"");
                Ok(())
            }
            _ => anyhow::bail!("unexpected daemon response for ssh-agent env"),
        },
        SshAgentCommand::Authorize { item_id } => {
            let step_up_auth = collect_daemon_step_up_auth(cli, &client, false)?;
            match client.request_detailed(&DaemonRequest::AuthorizeSshAgentKey {
                item_id: *item_id,
                step_up_auth,
            })? {
                DaemonResponse::Ack => {
                    println!("Authorized SSH key {item_id} for 60 seconds.");
                    Ok(())
                }
                _ => anyhow::bail!("unexpected daemon response for ssh-agent authorize"),
            }
        }
    }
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
fn drop_command(cli: &Cli, command: &DropCommand) -> anyhow::Result<()> {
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
            print_drop_field("Title", &payload.title)?;
            print_drop_field("Username", &payload.username)?;
            print_drop_field("Password", &payload.password)?;
            if let Some(ref url) = payload.url {
                print_drop_field("URL", url)?;
            }
            if let Some(ref note) = payload.notes {
                print_drop_field("Notes", note)?;
            }
            if let Some(ref sender_note) = payload.sender_note {
                print_drop_field("Sender note", sender_note)?;
            }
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
                        details: payload.details.as_ref().map(core_details_to_daemon_input),
                        custom_fields: payload
                            .custom_fields
                            .iter()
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
                    rec.details = payload.details.clone();
                    rec.custom_fields = payload.custom_fields.clone();
                    let saved_id = session.vault.add_item(&rec)?;
                    flush_cli_mutation_to_data_dir(&mut session)?;
                    println!("Saved as {saved_id}");
                }
            }
            Ok(())
        }
    }
}

/// Executes `coyote distress` subcommands (configure, verify, status, clear) against `coyoted` or
/// standalone local state.
///
/// # Arguments
/// * `cli` - Parsed global CLI flags for profile, keyfile, runtime, and state-directory resolution.
/// * `command` - Requested `DistressCommand` action.
///
/// # Returns
/// `Ok(())` on success (or exits with status `1` on a `Verify` mismatch), or an `anyhow::Error`
/// if TTY PIN prompting, unlock verification, or Distress artifact updates fail.
fn distress_command(cli: &Cli, command: &DistressCommand) -> anyhow::Result<()> {
    if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
        match command {
            DistressCommand::Status => {
                match client.request_detailed(&DaemonRequest::GetDistressStatus)? {
                    DaemonResponse::DistressStatus { configured } => {
                        println!("Distress PIN configured: {configured}");
                        return Ok(());
                    }
                    _ => bail!("unexpected daemon response"),
                }
            }
            DistressCommand::Set => {
                let current = collect_daemon_human_credentials(cli, &client)?;
                let pin = read_tty_line_hidden("Distress PIN: ")?;
                let confirmation = read_tty_line_hidden("Confirm Distress PIN: ")?;
                if !constant_time_str_eq(pin.as_str(), confirmation.as_str()) {
                    bail!("distress PINs do not match");
                }
                client.request_detailed(&DaemonRequest::SetDistressPin {
                    current,
                    distress_pin: coyote_vault_daemon::protocol::SensitiveString::new(pin.as_str()),
                })?;
                println!("Distress PIN configured");
                return Ok(());
            }
            DistressCommand::Verify => {
                let candidate = read_tty_line_hidden("Distress PIN to verify: ")?;
                match client.request_detailed(&DaemonRequest::VerifyDistressPin {
                    candidate_pin: coyote_vault_daemon::protocol::SensitiveString::new(
                        candidate.as_str(),
                    ),
                })? {
                    DaemonResponse::DistressPinVerified { matches } => {
                        if matches {
                            println!("Distress PIN verified: matches active enrollment");
                        } else {
                            println!("Distress PIN mismatch: does not match active enrollment");
                            std::process::exit(1);
                        }
                        return Ok(());
                    }
                    _ => bail!("unexpected daemon response"),
                }
            }
            DistressCommand::Clear => {
                let current = collect_daemon_human_credentials(cli, &client)?;
                client.request_detailed(&DaemonRequest::ClearDistressPin { current })?;
                println!("Distress PIN cleared");
                return Ok(());
            }
        }
    }
    let state_dir = cli_sync_state_dir(cli)?;
    let keychain = SystemKeychainProvider::new(state_dir.clone());
    let session = unlock_session(cli)?;
    if !matches!(command, DistressCommand::Status | DistressCommand::Verify) {
        cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;
    }
    let vault_path = &session.profile.cache_vault_path;
    match command {
        DistressCommand::Status => {
            let configured = coyote_vault_daemon::distress::configuration_status(
                &state_dir, &keychain, vault_path,
            )?;
            println!("Distress PIN configured: {configured}");
        }
        DistressCommand::Set => {
            let pin = read_tty_line_hidden("Distress PIN: ")?;
            let confirmation = read_tty_line_hidden("Confirm Distress PIN: ")?;
            if !constant_time_str_eq(pin.as_str(), confirmation.as_str()) {
                bail!("distress PINs do not match");
            }
            let slot_ids = session
                .vault
                .list_slots()?
                .into_iter()
                .map(|slot| slot.slot_id)
                .collect();
            let mut keyfile_paths = daemon_keyfile_paths(cli);
            let default_key = default_profile_key_path(&state_dir, &session.profile.profile_id);
            if default_key.is_file() {
                keyfile_paths.push(default_key);
            }
            keyfile_paths.sort();
            keyfile_paths.dedup();
            coyote_vault_daemon::distress::set_distress_pin(
                &state_dir,
                &keychain,
                vault_path,
                session.master_password.expose_secret(),
                pin.as_str(),
                coyote_vault_core::crypto::KdfParams::new_default()?,
                slot_ids,
                keyfile_paths,
            )?;
            println!("Distress PIN configured");
        }
        DistressCommand::Verify => {
            let candidate = read_tty_line_hidden("Distress PIN to verify: ")?;
            let matches = coyote_vault_daemon::distress::verify_remembered_distress_pin(
                &state_dir,
                &keychain,
                vault_path,
                candidate.as_str(),
            )?;
            if matches {
                println!("Distress PIN verified: matches active enrollment");
            } else {
                println!("Distress PIN mismatch: does not match active enrollment");
                std::process::exit(1);
            }
        }
        DistressCommand::Clear => {
            coyote_vault_daemon::distress::clear_distress_pin(&state_dir, &keychain, vault_path)?;
            println!("Distress PIN cleared");
        }
    }
    Ok(())
}

/// Executes `coyote biometric` subcommands (`status`, `enroll`, `unlock`, `revoke`) against the
/// platform `SystemBiometricProvider` while cold-locking any soft-locked daemon session on mutations.
///
/// # Arguments
/// * `cli` - Parsed global CLI flags for profile, hardware serial, target slot, and state directory.
/// * `command` - Requested `BiometricCommand` subcommand.
///
/// # Returns
/// `Ok(())` when the biometric query, enrollment, test unlock, or revocation succeeds, or an
/// `anyhow::Error` on invalid labels, active unlocked `coyoted` conflict, or auth failure.
fn biometric_command(cli: &Cli, command: &BiometricCommand) -> anyhow::Result<()> {
    let state_dir = cli_sync_state_dir(cli)?;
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
            if probe_unlocked_daemon_for_cli_profile(cli)?.is_some() {
                bail!(
                    "coyoted currently has this vault profile unlocked; lock coyoted first ('coyote daemon lock') before enrolling biometric slots from the standalone CLI"
                );
            }
            let mut session = unlock_session(cli)?;
            cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;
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
            if let Ok(keychain) = system_keychain(cli) {
                coyote_vault_daemon::distress::register_enrolled_slot_and_paths(
                    &state_dir,
                    &keychain,
                    &session.profile.cache_vault_path,
                    Some(slot_id),
                    &[],
                );
            }
            println!("Enrolled biometric unlock slot {slot_id}");
            Ok(())
        }
        BiometricCommand::Unlock => {
            let profile = resolve_cli_profile(cli)?;
            let pre_now_unix = ensure_cli_biometric_unlock_permitted(cli, &profile)?;
            let fido2_pin = if cli.fido2_pin_stdin {
                read_cli_fido2_pin(cli)?.map(|pin| Zeroizing::new(pin.as_str().to_owned()))
            } else {
                None
            };
            let provider = SystemHardwareProvider::with_fido2_pin(cli.yubikey_serial, fido2_pin);
            let vault = unlock_with_biometric_slot(
                &profile.cache_vault_path,
                &state_dir,
                &biometric,
                cli.target_slot_id,
                Some(&provider),
            )?;
            verify_cli_biometric_vault_not_overdue(&vault, &state_dir, &profile, pre_now_unix)?;
            println!("Unlocked slot: {}", vault.unlocked_via_slot_id());
            println!("Items: {}", vault.item_count()?);
            Ok(())
        }
        BiometricCommand::Revoke {
            slot_id,
            allow_active,
        } => {
            if probe_unlocked_daemon_for_cli_profile(cli)?.is_some() {
                bail!(
                    "coyoted currently has this vault profile unlocked; lock coyoted first ('coyote daemon lock') before revoking biometric slots from the standalone CLI"
                );
            }
            let mut session = unlock_session(cli)?;
            cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;
            let active = session.vault.unlocked_via_slot_id();
            if slot_id == &active && !allow_active {
                bail!("revoking the active slot requires --allow-active");
            }
            let had_local_file =
                coyote_vault_daemon::biometrics::biometric_file(&state_dir, slot_id).is_file();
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
            let os_secret_removed =
                had_local_file || biometric.delete_biometric_secret(slot_id).is_ok();
            if os_secret_removed && let Ok(keychain) = system_keychain(cli) {
                coyote_vault_daemon::distress::unregister_revoked_slot(
                    &state_dir,
                    &keychain,
                    &session.profile.cache_vault_path,
                    slot_id,
                );
            }
            println!("Revoked biometric unlock slot {slot_id}");
            Ok(())
        }
    }
}

/// Executes `coyote daemon` subcommands to spawn `coyoted` (waiting for its authenticated runtime
/// capability) or to query, unlock, lock, stop, and read items/TOTP codes over local AEAD IPC.
///
/// # Arguments
/// * `cli` - Parsed global CLI options supplying runtime/state directory, profile, and hardware flags.
/// * `command` - Requested `DaemonCommand` variant.
///
/// # Returns
/// `Ok(())` when the daemon lifecycle action or IPC request completes, or an `anyhow::Error` if
/// bounds fail, `coyoted` fails readiness, or the IPC request returns an error.
fn daemon_command(cli: &Cli, command: &DaemonCommand) -> anyhow::Result<()> {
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
        no_lock_on_screen_lock,
    } = command
    {
        if *idle_timeout_secs > 86_400 * 7 || *max_lifetime_secs > 86_400 * 30 {
            bail!("session timeouts exceed maximum bounds");
        }
        if DaemonClient::probe_status(&runtime_dir, Duration::from_secs(2)).is_ok() {
            bail!("coyoted is already running");
        }
        let daemon = locate_coyoted()?;
        let state_dir = cli_sync_state_dir(cli)?;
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
        if *no_lock_on_screen_lock {
            process.arg("--no-lock-on-screen-lock");
        }
        if *foreground {
            let status = process.status().context("failed to run coyoted")?;
            if !status.success() {
                bail!("coyoted exited with {status}");
            }
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            process.process_group(0);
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
                if let Some(name) = &status.active_profile_name {
                    println!("Profile: {}", sanitize_terminal_line(name));
                }
                if let Some(dir) = &status.data_dir {
                    println!(
                        "Vault Data Folder: {}",
                        sanitize_terminal_line(&dir.display().to_string())
                    );
                }
                if let Some(slot) = status.unlocked_slot_id {
                    println!("Slot: {slot}");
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
                if status.update_required_bytes.is_some() {
                    println!("{UPDATE_REQUIRED_BANNER}");
                }
                if !status.unacknowledged_harvest_incidents.is_empty() {
                    println!(
                        "Security alert: {} unacknowledged anti-harvesting cold-lock incident(s); review and rotate listed items.",
                        status.unacknowledged_harvest_incidents.len()
                    );
                }
                if status.lookout_scan_overdue {
                    println!(
                        "Advisory: Full Lookout checkup recommended (last scan over 6 months ago; run `coyote lookout`)."
                    );
                }
                if status.master_password_warning_due
                    && let Some(due_at) = status.master_password_due_at_unix
                {
                    println!(
                        "Advisory: Periodic Master Password verification due by unix timestamp {due_at}."
                    );
                }
            }
            Ok(())
        }
        DaemonCommand::Profiles => {
            if let DaemonResponse::Profiles { ref profiles } =
                client.request_detailed(&DaemonRequest::ListProfiles)?
            {
                for profile in profiles {
                    println!(
                        "{} | {} | {}{}",
                        profile.profile_id,
                        sanitize_terminal_line(&profile.display_name),
                        sanitize_terminal_line(&profile.data_dir.display().to_string()),
                        if profile.active { " [ACTIVE]" } else { "" }
                    );
                }
            }
            Ok(())
        }
        DaemonCommand::Unlock {
            biometric,
            yubikey_fido2,
        } => {
            let requested_profile_id = if cli.profile.is_some() || cli.cache_path.is_some() {
                Some(resolve_cli_profile(cli)?.profile_id)
            } else {
                None
            };
            let pin = if *yubikey_fido2 || cli.fido2_pin_stdin {
                read_cli_fido2_pin(cli)?
            } else {
                None
            };
            let request = if *biometric {
                DaemonRequest::UnlockWithBiometric {
                    profile_id: requested_profile_id,
                    slot_id: cli.target_slot_id,
                    yubikey_serial: cli.yubikey_serial,
                    fido2_pin: pin,
                }
            } else {
                let password = read_password("Master Password: ")?;
                let keyfile_paths = daemon_keyfile_paths(cli);
                DaemonRequest::UnlockWithFactors {
                    profile_id: requested_profile_id,
                    credentials: FactorCredentials {
                        master_password: coyote_vault_daemon::protocol::SensitiveString::new(
                            password.expose_secret(),
                        ),
                        keyfile_paths,
                        default_keyfile_path: daemon_default_keyfile_path(
                            cli,
                            requested_profile_id,
                        ),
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
        DaemonCommand::Lock {
            hard,
            require_password,
        } => {
            let req = if *require_password {
                DaemonRequest::LockRequireMasterPassword
            } else {
                DaemonRequest::Lock { hard: *hard }
            };
            if let DaemonResponse::Locked { state } = client.request_detailed(&req)? {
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
            print_daemon_paged_item_list(&client, *folder, *item_type)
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
                    step_up_auth: None,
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
                if let Some(password) = &item.password
                    && (!password.as_str().is_empty() || item.item_type != ItemType::SecureNote)
                {
                    println!("Password: {}", sanitize_terminal_line(password.as_str()));
                } else if item.has_password && item.item_type != ItemType::SecureNote {
                    println!("Password: [REDACTED — pass --reveal or --password-only]");
                } else {
                    println!("Password: [NOT SET]");
                }
                print_daemon_item_details(item.details.as_ref(), *reveal);
                println!(
                    "URL: {}",
                    sanitize_terminal_line(item.url.as_deref().unwrap_or(""))
                );
                if let Some(notes) = &item.notes {
                    println!("Notes: {}", sanitize_terminal_multiline(notes));
                } else if item.item_type == ItemType::SecureNote && item.has_password {
                    println!("Notes: [REDACTED — pass --reveal]");
                } else {
                    println!("Notes:");
                }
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
                        } = client.request_detailed(&DaemonRequest::GenerateTotp {
                            id: *id,
                            step_up_auth: None,
                        })? {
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
            } = request_with_item_step_up_retry(cli, &client, |step_up_auth| {
                DaemonRequest::GenerateTotp {
                    id: *id,
                    step_up_auth,
                }
            })? {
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
fn validate_sync_root_cli(cli: &Cli, directory: &Path) -> anyhow::Result<PathBuf> {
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
fn drain_cli_vault_warning(vault: &mut Vault) {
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
fn flush_cli_mutation_to_data_dir(session: &mut Session) -> anyhow::Result<()> {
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
fn flush_cli_mutation_to_data_dir_inner(session: &mut Session) -> anyhow::Result<()> {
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
enum CliSharedPushMode {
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
fn sync_shared_pool_cli_inner(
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
fn sync_shared_pool_cli(session: &mut Session, root: &Path, folder_id: Uuid) -> anyhow::Result<()> {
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
fn sync_directory(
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
fn cli_sync_state_dir(cli: &Cli) -> anyhow::Result<PathBuf> {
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
fn sync_pool_cli(session: &mut Session, root: &Path) -> anyhow::Result<()> {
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
fn compact_cli_pool(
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
fn display_recovery_kit(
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

/// Borrowed command-line options for `coyote connect` bootstrap and device recovery.
struct ConnectCliOptions<'a> {
    data_dir: &'a Path,
    name: Option<&'a str>,
    code_file: Option<&'a Path>,
    explicit_keychain: bool,
    no_keychain: bool,
    use_stdin: bool,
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
fn overwrite_cli_private_key(destination: &Path, bytes: &[u8]) -> anyhow::Result<()> {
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
fn connect_cli(cli: &Cli, options: ConnectCliOptions<'_>) -> anyhow::Result<()> {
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
fn sync_compact_cli(cli: &Cli) -> anyhow::Result<()> {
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
fn rotate_recovery_cli(cli: &Cli) -> anyhow::Result<()> {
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
fn rotate_recovery_standalone_with_password(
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
fn sync_command(cli: &Cli, command: Option<&SyncCommand>) -> anyhow::Result<()> {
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
fn personal_folder_command(cli: &Cli, command: &PersonalFolderCommand) -> anyhow::Result<()> {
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
fn folder_command(cli: &Cli, command: &FolderCommand) -> anyhow::Result<()> {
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

/// Borrowed command-line options for `coyote init` vault creation and initial slot enrollment.
struct InitCliOptions<'a> {
    data_dir: &'a Path,
    name: Option<&'a str>,
    label: &'a str,
    generate_key_file: bool,
    explicit_keychain: bool,
    no_keychain: bool,
    save_kit: Option<&'a Path>,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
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
fn init(cli: &Cli, options: InitCliOptions<'_>) -> anyhow::Result<()> {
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
fn export_keyfile_backup_cli(cli: &Cli, out: &Path) -> anyhow::Result<()> {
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
fn rotate_password(cli: &Cli) -> anyhow::Result<()> {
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
fn rotate_password_standalone_with_inputs<F>(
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

/// Formats and prints a single `KeySlotSummary` row including its UUID, sanitized label, required
/// factor chain, creation timestamp, and `[ACTIVE]` marker when matching `active`.
///
/// # Arguments
/// * `slot` - Unlock slot summary read from the unlocked `Vault`.
/// * `active` - UUID of the slot used to unlock the current session.
///
/// # Returns
/// `()` after writing the formatted slot summary line to `stdout`.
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

/// Prints security guidance to `stderr` explaining that `CYQ1` recovery sheets store only the
/// recovery seed (no password-derived material), survive Master Password rotation, and must be
/// stored separately from devices and Vault Data Folders.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `()` after writing the four advisory lines to `stderr`.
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
fn export_recovery_qr(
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

/// Returns the bracketed display suffix (such as `" [note]"` or `" [ssh]"`, or `""` for `Login`)
/// appended to compact CLI item summary lines.
///
/// # Arguments
/// * `item_type` - Core `ItemType` of the vault record.
///
/// # Returns
/// A static `&'static str` tag suitable for compact summary listings.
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

/// Returns the human-readable category label (such as `"Login"` or `"SSH key"`) printed in
/// detailed `coyote get` and `coyote daemon get` views.
///
/// # Arguments
/// * `item_type` - Core `ItemType` of the vault record.
///
/// # Returns
/// A static `&'static str` display name for `item_type`.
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

/// Reports whether any structured Payment Card, Identity, SSH Key, or API Credential flag on
/// `RichItemOptions` was explicitly supplied on the command line.
///
/// # Arguments
/// * `options` - Parsed `RichItemOptions` flags from `coyote add` or `coyote update`.
///
/// # Returns
/// `true` if at least one type-specific metadata or key-file option is `Some`, or `false` otherwise.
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
fn valid_cli_text(value: &str, maximum: usize, allow_empty: bool, multiline: bool) -> bool {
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

/// Pre-validates `RichItemOptions` card expiry ranges, structured attribute lengths, custom-field
/// `LABEL=VALUE` syntax, and SSH key input files before running expensive vault unlock or KDF work.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments used to validate SSH key file paths.
/// * `options` - Structured `RichItemOptions` from `coyote add` or `coyote update`.
///
/// # Returns
/// `Ok(())` if every supplied rich field and key file is valid, or an `anyhow::Error` otherwise.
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

/// Parses `--link-field LABEL=TARGET_UUID` arguments into `CustomFieldKind::ItemLink` custom
/// fields after validating the label and requiring canonical lowercase UUID formatting.
///
/// # Arguments
/// * `inputs` - Slice of raw `LABEL=TARGET_UUID` strings passed on the CLI.
///
/// # Returns
/// `Ok(Vec<CustomField>)` containing validated `ItemLink` fields, or an `anyhow::Error` on
/// missing `=`, invalid labels, or non-canonical target UUIDs.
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
fn stream_daemon_query_items(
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
fn print_daemon_paged_item_list(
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
fn trash_cli_command(cli: &Cli, command: &TrashCommand) -> anyhow::Result<()> {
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
fn build_daemon_update_details(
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

/// Drop-zeroizing guard for `(Uuid, String)` folder lists received from `archive_worker`.
struct ZeroizeCliFolderList(Vec<(Uuid, String)>);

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
struct ZeroizeCliNameMap(BTreeMap<String, Uuid>);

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

/// Validates `.kdbx` database and optional `.kdbx` keyfile paths for `coyote import-kdbx`,
/// ensuring both are bounded regular non-symlink files disjoint from Coyote state, runtime,
/// Vault Data Folders, `.vault` SQLite caches, and `.key` Device Keys.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `kdbx_path` - Source `.kdbx` archive path.
/// * `kdbx_keyfile` - Optional KeePass keyfile path.
/// * `vault_path` - Target Coyote `.vault` SQLite cache path.
///
/// # Returns
/// `Ok((PathBuf, Option<PathBuf>))` with ancestor-resolved `.kdbx` and keyfile paths, or an
/// `anyhow::Error` on missing/symlink/oversized files or protected-path overlap.
#[cfg(feature = "kdbx-import")]
fn validate_cli_kdbx_paths(
    cli: &Cli,
    kdbx_path: &Path,
    kdbx_keyfile: Option<&Path>,
    vault_path: &Path,
) -> anyhow::Result<(PathBuf, Option<PathBuf>)> {
    let check_regular = |candidate: &Path| -> anyhow::Result<()> {
        let meta = fs::symlink_metadata(candidate)
            .with_context(|| format!("cannot access input file {}", candidate.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!(
                "input is not a regular file or is a symbolic link: {}",
                candidate.display()
            );
        }
        if meta.len() == 0 || meta.len() > coyote_vault_daemon::import_kdbx::MAX_KDBX_BYTES {
            bail!(
                "input file is empty or exceeds 256 MiB: {}",
                candidate.display()
            );
        }
        Ok(())
    };
    check_regular(kdbx_path)?;
    let resolved_kdbx = resolve_with_existing_ancestor(kdbx_path)?;
    check_regular(&resolved_kdbx)?;
    let registry = VaultProfileRegistry::load(&cli_sync_state_dir(cli)?)?;
    reject_protected_cli_path(cli, kdbx_path, &registry, true)?;
    reject_protected_cli_path(cli, &resolved_kdbx, &registry, true)?;
    for protected in sqlite_path_family(vault_path) {
        if paths_equal(kdbx_path, &protected) || paths_equal(&resolved_kdbx, &protected) {
            bail!("KDBX input must not overlap the Coyote vault");
        }
    }
    for coyote_keyfile in &cli.key_file {
        if paths_equal(kdbx_path, coyote_keyfile) || paths_equal(&resolved_kdbx, coyote_keyfile) {
            bail!("KDBX input must not overlap a Coyote keyfile");
        }
    }
    let resolved_keyfile = if let Some(keyfile) = kdbx_keyfile {
        check_regular(keyfile)?;
        let resolved_kf = resolve_with_existing_ancestor(keyfile)?;
        check_regular(&resolved_kf)?;
        reject_protected_cli_path(cli, keyfile, &registry, true)?;
        reject_protected_cli_path(cli, &resolved_kf, &registry, true)?;
        for protected in sqlite_path_family(vault_path) {
            if paths_equal(keyfile, &protected) || paths_equal(&resolved_kf, &protected) {
                bail!("KDBX keyfile overlaps the Coyote vault");
            }
        }
        if paths_equal(&resolved_kf, &resolved_kdbx) {
            bail!("KDBX keyfile must differ from its database");
        }
        for coyote_keyfile in &cli.key_file {
            if paths_equal(keyfile, coyote_keyfile) || paths_equal(&resolved_kf, coyote_keyfile) {
                bail!("KDBX keyfile must not overlap a Coyote keyfile");
            }
        }
        Some(resolved_kf)
    } else {
        None
    };
    Ok((resolved_kdbx, resolved_keyfile))
}

/// Executes `coyote import-kdbx`, pre-validating `.kdbx` file bounds and outer KDF safety ceilings
/// before TTY prompting, delegating to `coyoted`'s `ImportKdbxFromPath` IPC handler when running
/// without `--cache-path` or parsing inside an isolated `coyoted --internal-parse-archive` subprocess
/// **before** unlocking `Vault` in standalone mode.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `kdbx_path` - Filesystem path to the source `.kdbx` database.
/// * `kdbx_key_file` - Optional filesystem path to a KeePass keyfile.
/// * `include_recycle_bin` - When `true`, imports entries inside the `.kdbx` Recycle Bin group.
/// * `create_group_folders` - When `true` (`!--no-group-folders`), maps `.kdbx` groups into Personal Folders.
/// * `dry_run` - When `true`, validates and previews counts without modifying the vault.
///
/// # Returns
/// `Ok(())` after printing the dry-run or committed import report, or an `anyhow::Error` if the
/// feature is disabled, pre-validation fails, worker parsing fails, or commit/sync fails.
fn import_kdbx_cli(
    cli: &Cli,
    kdbx_path: &Path,
    kdbx_key_file: Option<&Path>,
    include_recycle_bin: bool,
    create_group_folders: bool,
    dry_run: bool,
) -> anyhow::Result<()> {
    #[cfg(not(feature = "kdbx-import"))]
    {
        let _ = (
            cli,
            kdbx_path,
            kdbx_key_file,
            include_recycle_bin,
            create_group_folders,
            dry_run,
        );
        bail!("KDBX import requires building with --features kdbx-import (enabled by default)");
    }
    #[cfg(feature = "kdbx-import")]
    {
        if let Some(cache_override) = cli.cache_path.as_deref()
            && let Ok(metadata) = fs::metadata(cache_override)
            && !metadata.is_file()
        {
            bail!(
                "vault path is not a regular file: {}",
                cache_override.display()
            );
        }
        let preliminary_vault_path = cli
            .cache_path
            .clone()
            .or_else(|| {
                resolve_cli_profile(cli)
                    .ok()
                    .map(|profile| profile.cache_vault_path)
            })
            .unwrap_or_else(|| PathBuf::from(".coyote-dry-run.vault"));
        let (mut resolved_kdbx, mut resolved_keyfile) =
            validate_cli_kdbx_paths(cli, kdbx_path, kdbx_key_file, &preliminary_vault_path)?;
        let daemon_client = if cli.cache_path.is_none() {
            connect_cli_daemon(cli).ok()
        } else {
            None
        };
        if !dry_run && daemon_client.is_none() {
            let profile = resolve_cli_profile(cli)?;
            let metadata = fs::metadata(&profile.cache_vault_path).with_context(|| {
                format!(
                    "vault cache does not exist: {}",
                    profile.cache_vault_path.display()
                )
            })?;
            if !metadata.is_file() {
                bail!(
                    "vault path is not a regular file: {}",
                    profile.cache_vault_path.display()
                );
            }
            (resolved_kdbx, resolved_keyfile) =
                validate_cli_kdbx_paths(cli, kdbx_path, kdbx_key_file, &profile.cache_vault_path)?;
        }
        coyote_vault_daemon::import_kdbx::validate_kdbx_file_pre_prompt(
            &resolved_kdbx,
            resolved_keyfile.as_deref(),
        )?;
        if let Some(ref kf) = resolved_keyfile
            && !check_keyfile_permissions(kf)?
        {
            eprintln!(
                "Warning: KDBX keyfile {} is accessible by group or other users; chmod 600 is recommended",
                kf.display()
            );
        }
        if !std::io::stdin().is_terminal() {
            bail!("failed to read KDBX password from TTY: standard input is not a terminal");
        }
        let kdbx_password = SecretString::from(rpassword::prompt_password(
            "KeePassXC (.kdbx) Password (leave empty if none): ",
        )?);

        let report = if let Some(client) = daemon_client {
            unlock_cli_daemon(cli, &client)?;
            match client.request_detailed(&DaemonRequest::ImportKdbxFromPath {
                input_path: resolved_kdbx,
                kdbx_password: Some(coyote_vault_daemon::protocol::SensitiveString::new(
                    kdbx_password.expose_secret(),
                )),
                keyfile_path: resolved_keyfile,
                include_recycle_bin,
                create_group_folders,
                dry_run,
            })? {
                DaemonResponse::KdbxImported { ref report } => *report,
                _ => bail!("unexpected KDBX import response from daemon"),
            }
        } else {
            if !dry_run && probe_unlocked_daemon_for_cli_profile(cli)?.is_some() {
                bail!(
                    "coyoted currently has this vault profile unlocked; lock coyoted first ('coyote daemon lock') before running direct KDBX cache import"
                );
            }
            // Parse the untrusted `.kdbx` archive inside an isolated `coyoted --internal-parse-archive`
            // subprocess BEFORE unlocking `Vault` so zero vault DEK material exists in process RAM
            // during archive parsing.
            let (created_raw, entries_raw, mut report) =
                coyote_vault_daemon::archive_worker::parse_kdbx_in_worker(
                    None,
                    Vec::new(),
                    resolved_kdbx,
                    Some(kdbx_password.expose_secret()),
                    resolved_keyfile,
                    coyote_vault_daemon::import_kdbx::KdbxImportOptions {
                        include_recycle_bin,
                        create_group_folders,
                        dry_run,
                    },
                )?;
            let created_folders = ZeroizeCliFolderList(created_raw);
            let mut entries =
                coyote_vault_daemon::archive_worker::ZeroizePreparedGuard(entries_raw);
            if !dry_run {
                let mut session = unlock_session(cli)?;
                if probe_unlocked_daemon_for_cli_profile(cli)?.is_some() {
                    bail!(
                        "coyoted currently has this vault profile unlocked; lock coyoted first ('coyote daemon lock') before running direct KDBX cache import"
                    );
                }
                cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;
                let existing_by_lower = ZeroizeCliNameMap(
                    session
                        .vault
                        .list_personal_folders()?
                        .into_iter()
                        .map(|folder| (folder.name.to_ascii_lowercase(), folder.folder_id))
                        .collect(),
                );
                let mut remap: BTreeMap<Uuid, Uuid> = BTreeMap::new();
                let mut net_new_raw = Vec::with_capacity(created_folders.0.len());
                for (planned_id, name) in &created_folders.0 {
                    let key = Zeroizing::new(name.to_ascii_lowercase());
                    if let Some(&existing_id) = existing_by_lower.0.get(key.as_str()) {
                        remap.insert(*planned_id, existing_id);
                    } else {
                        net_new_raw.push((*planned_id, name.clone()));
                    }
                }
                let net_new_folders = ZeroizeCliFolderList(net_new_raw);
                if !remap.is_empty() {
                    for (_, record, _) in &mut entries.0 {
                        if let Some(pid) = record.personal_folder_id
                            && let Some(&mapped) = remap.get(&pid)
                        {
                            record.personal_folder_id = Some(mapped);
                        }
                    }
                }
                report.created_folders = net_new_folders.0.len();
                let _ = session
                    .vault
                    .import_prepared_entries_with_folders(&net_new_folders.0, &entries.0)?;
                flush_cli_mutation_to_data_dir(&mut session)?;
            }
            report
        };

        if report.skipped_oversized_attachments > 0 {
            eprintln!(
                "Warning: skipped {} attachment(s) over 12 MiB; retain your .kdbx backup for those files",
                report.skipped_oversized_attachments
            );
        }
        if report.skipped_excess_attachments > 0 {
            eprintln!(
                "Warning: kept the first 8 attachments per entry and skipped {} excess attachment(s)",
                report.skipped_excess_attachments
            );
        }
        if report.truncated_fields > 0 {
            eprintln!(
                "Warning: truncated {} imported field(s) to Coyote's storage limits",
                report.truncated_fields
            );
        }
        if dry_run {
            println!(
                "Dry run: found {} importable entries, {} folders, and {} attachments (skipped {} recycle-bin entries, {} oversized attachments); vault unchanged",
                report.imported_items,
                report.created_folders,
                report.imported_attachments,
                report.skipped_recycle_bin,
                report.skipped_oversized_attachments
            );
        } else {
            println!(
                "Imported {} entries, {} folders, and {} attachments (skipped {} recycle-bin entries)",
                report.imported_items,
                report.created_folders,
                report.imported_attachments,
                report.skipped_recycle_bin
            );
        }
        Ok(())
    }
}

/// Validates a CLI-supplied FIDO `CXF` (`.cxf` or `.coyote-cxf`) path, ensuring it is a non-empty
/// regular non-symlink file within `MAX_ENCRYPTED_CXF_BYTES` and disjoint from protected vault,
/// keyfile, state, and runtime paths.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `input_path` - Untrusted `.cxf` or `.coyote-cxf` path provided on the command line.
/// * `vault_path` - Active Coyote `.vault` SQLite cache path.
///
/// # Returns
/// `Ok(PathBuf)` with the ancestor-resolved CXF path, or an `anyhow::Error` on validation failure.
fn validate_cli_cxf_path(
    cli: &Cli,
    input_path: &Path,
    vault_path: &Path,
) -> anyhow::Result<PathBuf> {
    let max_bytes = coyote_vault_core::cxf::MAX_ENCRYPTED_CXF_BYTES as u64;
    let check_regular = |candidate: &Path| -> anyhow::Result<()> {
        let meta = fs::symlink_metadata(candidate)
            .with_context(|| format!("cannot access input file {}", candidate.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!(
                "input is not a regular file or is a symbolic link: {}",
                candidate.display()
            );
        }
        if meta.len() == 0 || meta.len() > max_bytes {
            bail!(
                "input file is empty or exceeds the FIDO CXF size limit: {}",
                candidate.display()
            );
        }
        Ok(())
    };
    check_regular(input_path)?;
    let resolved = resolve_with_existing_ancestor(input_path)?;
    check_regular(&resolved)?;
    if resolved
        .extension()
        .and_then(|ext| ext.to_str())
        .is_none_or(|ext| {
            !ext.eq_ignore_ascii_case("cxf") && !ext.eq_ignore_ascii_case("coyote-cxf")
        })
    {
        bail!("input must be a .cxf or .coyote-cxf file");
    }
    let registry = VaultProfileRegistry::load(&cli_sync_state_dir(cli)?)?;
    reject_protected_cli_path(cli, input_path, &registry, true)?;
    reject_protected_cli_path(cli, &resolved, &registry, true)?;
    for protected in sqlite_path_family(vault_path) {
        if paths_equal(input_path, &protected) || paths_equal(&resolved, &protected) {
            bail!("FIDO CXF input must not overlap the Coyote vault");
        }
    }
    for coyote_keyfile in &cli.key_file {
        if paths_equal(input_path, coyote_keyfile) || paths_equal(&resolved, coyote_keyfile) {
            bail!("FIDO CXF input must not overlap a Coyote keyfile");
        }
    }
    Ok(resolved)
}

/// Executes `coyote import-cxf`, validating the `.cxf` or `.coyote-cxf` input path, probing the
/// 7-byte `CYCXF1\x01` magic prefix to prompt for a passphrase only when encrypted, and routing
/// through `coyoted`'s `ImportCxfFromPath` IPC handler or the isolated `--internal-parse-archive cxf`
/// worker subprocess in standalone mode.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `input_path` - Path to the `.cxf` or `.coyote-cxf` file.
/// * `dry_run` - When `true`, validates and previews counts without modifying the vault.
///
/// # Returns
/// `Ok(())` after printing the dry-run or committed passkey import report, or an `anyhow::Error`
/// on validation, authentication, parsing, or vault commit failure.
fn import_cxf_cli(cli: &Cli, input_path: &Path, dry_run: bool) -> anyhow::Result<()> {
    let preliminary_vault_path = cli
        .cache_path
        .clone()
        .or_else(|| {
            resolve_cli_profile(cli)
                .ok()
                .map(|profile| profile.cache_vault_path)
        })
        .unwrap_or_else(|| PathBuf::from(".coyote-dry-run.vault"));
    let mut resolved_cxf = validate_cli_cxf_path(cli, input_path, &preliminary_vault_path)?;
    let daemon_client = if cli.cache_path.is_none() {
        connect_cli_daemon(cli).ok()
    } else {
        None
    };
    if daemon_client.is_none() {
        let profile = resolve_cli_profile(cli)?;
        if !profile.cache_vault_path.exists() {
            bail!(
                "vault cache {} does not exist yet; run `coyote init` or `coyote connect` first",
                profile.cache_vault_path.display()
            );
        }
        resolved_cxf = validate_cli_cxf_path(cli, input_path, &profile.cache_vault_path)?;
    }

    let mut header = [0u8; 7];
    let header_len = {
        let mut file = fs::File::open(&resolved_cxf)
            .with_context(|| format!("cannot open {}", resolved_cxf.display()))?;
        let mut filled = 0usize;
        while filled < header.len() {
            let Some(tail) = header.get_mut(filled..) else {
                break;
            };
            match file.read(tail) {
                Ok(0) => break,
                Ok(n) => filled = filled.saturating_add(n),
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("cannot read {}", resolved_cxf.display()));
                }
            }
        }
        filled
    };
    let is_encrypted = header_len == 7 && coyote_vault_core::cxf::is_encrypted_cxf_payload(&header);
    let is_coyote_cxf_ext = resolved_cxf
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("coyote-cxf"));
    if is_coyote_cxf_ext && !is_encrypted {
        bail!("invalid encrypted FIDO CXF header");
    }
    let passphrase = if is_encrypted {
        if !std::io::stdin().is_terminal() {
            bail!("failed to read CXF passphrase from TTY: standard input is not a terminal");
        }
        let pw = SecretString::from(rpassword::prompt_password("Encrypted CXF Passphrase: ")?);
        Some(coyote_vault_daemon::protocol::SensitiveString::new(
            pw.expose_secret(),
        ))
    } else {
        None
    };

    let report = if let Some(client) = daemon_client {
        unlock_cli_daemon(cli, &client)?;
        match client.request_detailed(&DaemonRequest::ImportCxfFromPath {
            input_path: resolved_cxf,
            passphrase,
            dry_run,
        })? {
            DaemonResponse::CxfImported { ref report } => *report,
            _ => bail!("unexpected FIDO CXF import response from daemon"),
        }
    } else {
        if !dry_run && probe_unlocked_daemon_for_cli_profile(cli)?.is_some() {
            bail!(
                "coyoted currently has this vault profile unlocked; lock coyoted first ('coyote daemon lock') before running direct CXF cache import"
            );
        }
        let now_unix = current_unix_seconds()?;
        let (entries_raw, mut report) = coyote_vault_daemon::archive_worker::parse_cxf_in_worker(
            None,
            Vec::new(),
            resolved_cxf,
            passphrase
                .as_ref()
                .map(coyote_vault_daemon::protocol::SensitiveString::as_str),
            false,
            dry_run,
            now_unix,
        )?;
        let mut entries = coyote_vault_daemon::archive_worker::ZeroizePreparedGuard(entries_raw);
        if !dry_run {
            let mut session = unlock_session(cli)?;
            if probe_unlocked_daemon_for_cli_profile(cli)?.is_some() {
                bail!(
                    "coyoted currently has this vault profile unlocked; lock coyoted first ('coyote daemon lock') before running direct CXF cache import"
                );
            }
            cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;
            let summaries = session.vault.list_summaries()?;
            let passkey_ids: Vec<Uuid> = summaries
                .iter()
                .filter(|s| s.has_passkey && s.trashed_at_unix.is_none())
                .map(|s| s.id)
                .collect();
            let mut existing = std::collections::BTreeSet::new();
            for chunk in passkey_ids.chunks(1024) {
                for (_, rec) in session.vault.get_items_batch(chunk)? {
                    if let Some(ref pk) = rec.passkey {
                        existing.insert((
                            pk.rp_id.to_ascii_lowercase(),
                            pk.credential_id_b64url.clone(),
                        ));
                    }
                }
            }
            let mut filtered =
                coyote_vault_daemon::archive_worker::ZeroizePreparedGuard(Vec::new());
            let mut extra_dups = 0usize;
            for (id, rec, atts) in std::mem::take(&mut entries.0) {
                if let Some(ref pk) = rec.passkey {
                    let key = (
                        pk.rp_id.to_ascii_lowercase(),
                        pk.credential_id_b64url.clone(),
                    );
                    if !existing.insert(key) {
                        extra_dups = extra_dups.saturating_add(1);
                        continue;
                    }
                }
                filtered.0.push((id, rec, atts));
            }
            for (mut rp, mut cid) in existing {
                rp.zeroize();
                cid.zeroize();
            }
            if extra_dups > 0 {
                report.imported_items = report.imported_items.saturating_sub(extra_dups);
                report.skipped_duplicates = report.skipped_duplicates.saturating_add(extra_dups);
            }
            if !filtered.0.is_empty() {
                let _ = session
                    .vault
                    .import_prepared_entries_with_folders(&[], &filtered.0)?;
                flush_cli_mutation_to_data_dir(&mut session)?;
            }
        }
        report
    };

    if dry_run {
        println!(
            "Dry run: found {} importable passkey(s) (skipped {} duplicate(s), {} non-passkey item(s)); vault unchanged",
            report.imported_items, report.skipped_duplicates, report.skipped_non_passkey_items
        );
    } else {
        println!(
            "Imported {} passkey(s) (skipped {} duplicate(s), {} non-passkey item(s))",
            report.imported_items, report.skipped_duplicates, report.skipped_non_passkey_items
        );
    }
    Ok(())
}

/// Converts core `ItemDetails` into daemon IPC `ItemDetailsInput`, wrapping sensitive card,
/// identity, and SSH private-key strings in zeroizing `SensitiveString` fields.
///
/// # Arguments
/// * `details` - Core `ItemDetails` value assembled from CLI flags and TTY prompts.
///
/// # Returns
/// The corresponding `coyote_vault_daemon::protocol::ItemDetailsInput` payload for IPC requests.
fn core_details_to_daemon_input(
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
fn core_custom_field_to_daemon_input(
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

/// Validates a regular non-symlink `.1pux` archive path (`22 B..=512 MiB`, disjoint from protected
/// Coyote paths) and executes `Import1PuxFromPath` via `coyoted` (or standalone isolated
/// `coyoted --internal-parse-archive` subprocess when `--cache-path` is set or `coyoted` is offline).
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `input_path` - Filesystem path to the 1Password `.1pux` export archive.
/// * `create_vault_folders` - When `true`, maps `.1pux` vaults into Coyote personal folders.
/// * `include_archived` - When `true`, imports archived `.1pux` items.
/// * `include_trashed` - When `true`, imports trashed `.1pux` items.
/// * `dry_run` - When `true`, previews counts without committing records to the vault.
///
/// # Returns
/// `Ok(())` after printing the import or preview summary and shredding reminder, or an
/// `anyhow::Error` if path bounds fail, unlock fails, or import fails.
fn import_1pux_cli(
    cli: &Cli,
    input_path: &Path,
    create_vault_folders: bool,
    include_archived: bool,
    include_trashed: bool,
    dry_run: bool,
) -> anyhow::Result<()> {
    if !input_path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("1pux"))
    {
        bail!("input path must have the .1pux extension");
    }
    let metadata = fs::symlink_metadata(input_path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() < 22
        || metadata.len() > coyote_vault_daemon::import_1pux::MAX_1PUX_ARCHIVE_BYTES as u64
    {
        bail!("input must be a non-empty regular .1pux file no larger than 512 MiB");
    }
    let resolved_input = resolve_with_existing_ancestor(input_path)?;
    let resolved_meta = fs::symlink_metadata(&resolved_input)?;
    if resolved_meta.file_type().is_symlink()
        || !resolved_meta.is_file()
        || resolved_meta.len() < 22
        || resolved_meta.len() > coyote_vault_daemon::import_1pux::MAX_1PUX_ARCHIVE_BYTES as u64
    {
        bail!("input must be a non-empty regular .1pux file no larger than 512 MiB");
    }
    let registry = VaultProfileRegistry::load(&cli_sync_state_dir(cli)?)?;
    reject_protected_cli_path(cli, input_path, &registry, true)?;
    reject_protected_cli_path(cli, &resolved_input, &registry, true)?;
    let daemon_client = if cli.cache_path.is_none() {
        connect_cli_daemon(cli).ok()
    } else {
        None
    };
    let report = if let Some(client) = daemon_client {
        unlock_cli_daemon(cli, &client)?;
        match client.request_detailed(&DaemonRequest::Import1PuxFromPath {
            input_path: resolved_input,
            include_archived,
            include_trashed,
            create_vault_folders,
            dry_run,
        })? {
            DaemonResponse::OnePuxImported { ref report } => report.clone(),
            _ => bail!("unexpected 1PUX import response"),
        }
    } else {
        if !dry_run && probe_unlocked_daemon_for_cli_profile(cli)?.is_some() {
            bail!(
                "coyoted currently has this vault profile unlocked; lock coyoted first ('coyote daemon lock') before running direct 1PUX cache import"
            );
        }
        let (created_raw, entries_raw, mut report) =
            coyote_vault_daemon::archive_worker::parse_1pux_in_worker(
                None,
                Vec::new(),
                resolved_input,
                coyote_vault_daemon::import_1pux::OnePuxImportOptions {
                    include_archived,
                    include_trashed,
                    create_vault_folders,
                    dry_run,
                },
            )?;
        let created_folders = ZeroizeCliFolderList(created_raw);
        let mut entries = coyote_vault_daemon::archive_worker::ZeroizePreparedGuard(entries_raw);
        if !dry_run {
            let mut session = unlock_session(cli)?;
            if probe_unlocked_daemon_for_cli_profile(cli)?.is_some() {
                bail!(
                    "coyoted currently has this vault profile unlocked; lock coyoted first ('coyote daemon lock') before running direct 1PUX cache import"
                );
            }
            cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;
            let existing_by_lower = ZeroizeCliNameMap(
                session
                    .vault
                    .list_personal_folders()?
                    .into_iter()
                    .map(|folder| (folder.name.to_ascii_lowercase(), folder.folder_id))
                    .collect(),
            );
            let mut remap: BTreeMap<Uuid, Uuid> = BTreeMap::new();
            let mut net_new_raw = Vec::with_capacity(created_folders.0.len());
            for (planned_id, name) in &created_folders.0 {
                let key = Zeroizing::new(name.to_ascii_lowercase());
                if let Some(&existing_id) = existing_by_lower.0.get(key.as_str()) {
                    remap.insert(*planned_id, existing_id);
                } else {
                    net_new_raw.push((*planned_id, name.clone()));
                }
            }
            let net_new_folders = ZeroizeCliFolderList(net_new_raw);
            if !remap.is_empty() {
                for (_, record, _) in &mut entries.0 {
                    if let Some(pid) = record.personal_folder_id
                        && let Some(&mapped) = remap.get(&pid)
                    {
                        record.personal_folder_id = Some(mapped);
                    }
                }
            }
            report.created_folders = net_new_folders.0.len();
            let _ = session
                .vault
                .import_prepared_entries_with_folders(&net_new_folders.0, &entries.0)?;
            flush_cli_mutation_to_data_dir(&mut session)?;
        }
        report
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
fn totp_cli_item(cli: &Cli, id: &Uuid, code_only: bool) -> anyhow::Result<()> {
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
fn history_cli_item(cli: &Cli, id: &Uuid, reveal: bool, clear: bool) -> anyhow::Result<()> {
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
fn print_optional(label: &str, value: Option<&str>) {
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
fn print_optional_secret(label: &str, value: Option<&str>, reveal: bool) {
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
fn print_daemon_item_for_cli_get(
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

/// Executes a step-up authenticated full-vault `Lookout` security audit (delegating to `coyoted`
/// over IPC when running without `--cache-path`, or running standalone otherwise) and prints the
/// health score and per-item findings.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `biometric` - When `true`, performs step-up via an enrolled biometric split-secret slot.
///
/// # Returns
/// `Ok(())` after printing the `Lookout` report, or an `anyhow::Error` if step-up authentication
/// or scan execution fails.
fn lookout_cli(cli: &Cli, biometric: bool) -> anyhow::Result<()> {
    let report = if cli.cache_path.is_none()
        && let Ok(client) = connect_cli_daemon(cli)
    {
        let auth = collect_daemon_step_up_auth(cli, &client, biometric)?;
        match client.request_detailed(&DaemonRequest::AuditLookout { auth })? {
            DaemonResponse::Lookout { ref report } => report.clone(),
            _ => bail!("unexpected Lookout response from daemon"),
        }
    } else {
        let mut vault =
            unlock_standalone_vault_with_step_up(cli, biometric, "run a full Lookout scan")?;
        vault.run_full_lookout_scan(current_unix_seconds()?)?
    };

    println!("Lookout Health Score: {}/100", report.health_score);
    println!(
        "Findings: {} reused password(s), {} weak password(s), {} missing 2FA, {} expiring/expired",
        report.reused_passwords,
        report.weak_passwords,
        report.missing_two_factor,
        report.expiring_or_expired
    );
    for item in &report.items {
        let issues = item
            .issues
            .iter()
            .map(|issue| match issue {
                coyote_vault_core::lookout::LookoutIssue::ReusedPassword => "reused password",
                coyote_vault_core::lookout::LookoutIssue::WeakPassword => "weak password",
                coyote_vault_core::lookout::LookoutIssue::MissingTwoFactor => "missing 2FA",
                coyote_vault_core::lookout::LookoutIssue::ExpiringSoon => "expiring soon",
                coyote_vault_core::lookout::LookoutIssue::Expired => "expired",
            })
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            " - {} | {}{} | {}",
            item.item_id,
            sanitize_terminal_line(&item.title),
            item_type_tag(item.item_type),
            issues
        );
    }
    Ok(())
}

/// Resolves `path` via its deepest existing ancestor, verifies that the parent directory exists,
/// and rejects overwriting any existing file or symlink at either the raw or resolved path.
///
/// # Arguments
/// * `path` - Proposed new output file path.
///
/// # Returns
/// `Ok(PathBuf)` containing the ancestor-resolved destination path, or an `anyhow::Error` if the
/// parent directory is invalid or the target already exists.
fn validate_new_cli_output(path: &Path) -> anyhow::Result<PathBuf> {
    let resolved = resolve_with_existing_ancestor(path)?;
    for candidate in [path, resolved.as_path()] {
        validate_parent_dir(candidate)?;
        if candidate.symlink_metadata().is_ok() {
            bail!(
                "refusing to overwrite existing path: {}",
                candidate.display()
            );
        }
    }
    Ok(resolved)
}

/// Pre-validates a `coyote export` output path before any KDF or unlock prompt: checks the format
/// file extension, requires a non-existent path in an existing directory, and rejects overlap with
/// all protected Coyote directories, `.vault` caches, `.key` files, and Vault Data Folders.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `out_path` - User-supplied export destination path.
/// * `format` - Target `ExportFormat` (`.1pux`, `.kdbx`, or `.csv`).
///
/// # Returns
/// `Ok(PathBuf)` with the validated resolved output path, or an `anyhow::Error` on extension
/// mismatch, existing destination, or protected-path overlap.
fn validate_cli_export_destination(
    cli: &Cli,
    out_path: &Path,
    format: ExportFormat,
) -> anyhow::Result<PathBuf> {
    coyote_vault_daemon::export_vault::validate_export_extension(out_path, format)?;
    let resolved = validate_new_cli_output(out_path)?;
    let state_dir = cli_sync_state_dir(cli)?;
    let registry = VaultProfileRegistry::load(&state_dir)?;
    reject_protected_cli_path(cli, out_path, &registry, true)?;
    reject_protected_cli_path(cli, &resolved, &registry, true)?;

    if cli.profile.is_some() || cli.cache_path.is_some() {
        let profile = resolve_cli_profile(cli)?;
        if path_overlaps_root(&resolved, &profile.data_dir) {
            bail!("export path must be outside the selected Vault Data Folder");
        }
        for cache_path in sqlite_path_family(&profile.cache_vault_path) {
            if paths_equal(&resolved, &cache_path) {
                bail!("export path must not overlap the selected vault cache");
            }
        }
    }
    Ok(resolved)
}

/// Confirms via `symlink_metadata` that `path` is an existing regular non-symlink `.vault` cache file.
///
/// # Arguments
/// * `path` - Filesystem path to the expected `.vault` SQLite cache file.
///
/// # Returns
/// `Ok(())` when `path` is an existing regular file, or an `anyhow::Error` if missing, a symlink,
/// or a non-file node.
fn require_existing_vault_file(path: &Path) -> anyhow::Result<()> {
    let metadata = fs::symlink_metadata(path).context("selected vault cache is unavailable")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("selected vault cache must be an existing regular non-symlink file");
    }
    Ok(())
}

/// Validates pre-unlock export preconditions against the selected profile (via `coyoted`
/// `InspectProfile` when connected or local metadata when standalone), confirming that the vault
/// exists, biometric unlock is enrolled when `--biometric` is set, and `resolved_out` lies outside
/// the active Vault Data Folder and SQLite cache family.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `resolved_out` - Ancestor-resolved destination path returned by `validate_cli_export_destination`.
/// * `biometric` - Whether `--biometric` step-up authentication was requested.
///
/// # Returns
/// `Ok(())` when the target vault profile and biometric posture are ready for export, or an
/// `anyhow::Error` otherwise.
fn validate_export_target(cli: &Cli, resolved_out: &Path, biometric: bool) -> anyhow::Result<()> {
    let explicit_profile = if cli.profile.is_some() || cli.cache_path.is_some() {
        Some(resolve_cli_profile(cli)?)
    } else {
        None
    };
    if let Some(profile) = &explicit_profile {
        if path_overlaps_root(resolved_out, &profile.data_dir) {
            bail!("export path must be outside the selected Vault Data Folder");
        }
        for cache_path in sqlite_path_family(&profile.cache_vault_path) {
            if paths_equal(resolved_out, &cache_path) {
                bail!("export path must not overlap the selected vault cache");
            }
        }
    }

    if cli.cache_path.is_some() {
        let profile = explicit_profile
            .as_ref()
            .ok_or_else(|| anyhow!("cache-path profile resolution failed"))?;
        require_existing_vault_file(&profile.cache_vault_path)?;
        if biometric {
            let _ = ensure_cli_biometric_unlock_permitted(cli, profile)?;
            let provider = SystemBiometricProvider::new(cli_sync_state_dir(cli)?);
            if !provider.is_available() {
                bail!("biometric authentication is unavailable on this device");
            }
        }
        return Ok(());
    }

    if let Ok(client) = connect_cli_daemon(cli) {
        let status = match client.request_detailed(&DaemonRequest::Status)? {
            DaemonResponse::Status { ref status } => status.clone(),
            _ => bail!("unexpected daemon status response"),
        };
        let target_id = match explicit_profile
            .as_ref()
            .map(|profile| profile.profile_id)
            .or(status.active_profile_id)
        {
            Some(profile_id) => profile_id,
            None => resolve_cli_profile(cli)?.profile_id,
        };
        let inspection = match client.request_detailed(&DaemonRequest::InspectProfile {
            profile_id: Some(target_id),
        })? {
            DaemonResponse::VaultInspection { ref inspection } => inspection.clone(),
            _ => bail!("unexpected daemon profile inspection response"),
        };
        if !inspection.vault_exists || !inspection.valid_vault {
            bail!("selected vault profile is not ready");
        }
        if biometric && !(inspection.biometric_available && inspection.biometric_enrolled) {
            bail!("biometric unlock is unavailable or not enrolled for the selected vault");
        }
        if biometric && inspection.master_password_required {
            bail!(
                "Master Password verification is required before biometric authentication can be used for this vault"
            );
        }
        if let Some(data_dir) = status.data_dir
            && path_overlaps_root(resolved_out, &data_dir)
        {
            bail!("export path must be outside the active Vault Data Folder");
        }
        return Ok(());
    }

    let profile = match explicit_profile {
        Some(profile) => profile,
        None => resolve_cli_profile(cli)?,
    };
    require_existing_vault_file(&profile.cache_vault_path)?;
    if biometric {
        let _ = ensure_cli_biometric_unlock_permitted(cli, &profile)?;
        let provider = SystemBiometricProvider::new(cli_sync_state_dir(cli)?);
        if !provider.is_available() {
            bail!("biometric authentication is unavailable on this device");
        }
    }
    Ok(())
}

/// Runs `coyote export` for `.1pux`, `.kdbx` v4.0, or `.csv`: validates destination isolation and
/// profile readiness upfront, emits unencrypted/CSV security warnings, prompts and confirms the
/// `.kdbx` export password when applicable, requires `StepUpAuth`, writes the export via `coyoted`
/// or standalone exporter, and prints item/file/folder and formula-neutralization summaries.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `format` - Target `ExportFormat` (`OnePux`, `Kdbx`, or `Csv`).
/// * `out_path` - Destination path for the exported archive or table.
/// * `include_trashed` - When `true`, includes trashed records in the export.
/// * `biometric` - When `true`, satisfies `StepUpAuth` using an enrolled biometric split-secret slot.
///
/// # Returns
/// `Ok(())` once the export file is durably written and summarized, or an `anyhow::Error` if
/// pre-validation, password confirmation, step-up authentication, or export writing fails.
fn export_vault_cli(
    cli: &Cli,
    format: ExportFormat,
    out_path: &Path,
    include_trashed: bool,
    biometric: bool,
) -> anyhow::Result<()> {
    let resolved_out = validate_cli_export_destination(cli, out_path, format)?;
    validate_export_target(cli, &resolved_out, biometric)?;
    if !format.is_encrypted() {
        eprintln!(
            "Warning: .{} exports store decrypted credentials on disk. Store only on encrypted media and shred immediately after migration.",
            format.extension()
        );
    }
    if format == ExportFormat::Csv {
        eprintln!(
            "Note: CSV is a limited credential table, not a full backup. Attachments, encrypted files, and password history are not included; use .kdbx or .1pux for a complete export."
        );
    }
    if matches!(format, ExportFormat::CxfEncrypted | ExportFormat::CxfJson) {
        eprintln!(
            "Note: FIDO CXF exports passkey credentials only (Ed25519 / P-256). Use .kdbx or .1pux for a complete vault backup."
        );
    }
    let kdbx_password = if format == ExportFormat::Kdbx {
        let confirmed =
            confirm_master_password("KDBX Export Password: ", "Confirm KDBX Export Password: ")?;
        coyote_vault_daemon::export_vault::validate_kdbx_export_password(
            confirmed.expose_secret(),
        )?;
        Some(coyote_vault_daemon::protocol::SensitiveString::new(
            confirmed.expose_secret(),
        ))
    } else if format == ExportFormat::CxfEncrypted {
        let confirmed = confirm_master_password(
            "Encrypted CXF Export Passphrase: ",
            "Confirm Encrypted CXF Export Passphrase: ",
        )?;
        if confirmed.expose_secret().chars().count()
            < coyote_vault_core::cxf::MIN_CXF_PASSPHRASE_CHARS
        {
            bail!("encrypted CXF export passphrase must be at least 12 characters");
        }
        Some(coyote_vault_daemon::protocol::SensitiveString::new(
            confirmed.expose_secret(),
        ))
    } else {
        None
    };

    let report = if cli.cache_path.is_none()
        && let Ok(client) = connect_cli_daemon(cli)
    {
        let auth = collect_daemon_step_up_auth(cli, &client, biometric)?;
        match client.request_detailed(&DaemonRequest::ExportVaultToPath {
            auth,
            format,
            out_path: resolved_out,
            kdbx_password,
            include_trashed,
        })? {
            DaemonResponse::VaultExported { ref report } => report.clone(),
            _ => bail!("unexpected vault export response from daemon"),
        }
    } else {
        let mut vault =
            unlock_standalone_vault_with_step_up(cli, biometric, "export your Coyote vault")?;
        let kdf_params = coyote_vault_core::crypto::KdfParams::new_default()?;
        coyote_vault_daemon::export_vault::export_vault_to_path(
            &mut vault,
            coyote_vault_daemon::export_vault::ExportVaultOptions {
                format,
                out_path: &resolved_out,
                kdbx_password: kdbx_password
                    .as_ref()
                    .map(coyote_vault_daemon::protocol::SensitiveString::as_str),
                kdf_params: &kdf_params,
                include_trashed,
                now_unix: current_unix_seconds()?,
            },
        )?
    };

    println!(
        "Exported {} item(s), {} file(s), and {} folder(s) to {} ({})",
        report.exported_items,
        report.exported_files,
        report.exported_folders,
        sanitize_terminal_line(&report.path.display().to_string()),
        if report.format == ExportFormat::CxfEncrypted {
            "encrypted FIDO CXF"
        } else if report.encrypted {
            "encrypted KDBX 4.0"
        } else {
            "unencrypted archive — shred after use"
        }
    );
    if report.omitted_files > 0 || report.omitted_password_history_entries > 0 {
        println!(
            "Not included in CSV: {} file(s) and {} password-history entr{}.",
            report.omitted_files,
            report.omitted_password_history_entries,
            if report.omitted_password_history_entries == 1 {
                "y"
            } else {
                "ies"
            }
        );
    }
    if report.spreadsheet_neutralized_cells > 0 {
        println!(
            "{} descriptive cell(s) starting with =, +, -, or @ were prefixed with ' so spreadsheet apps show them as text.",
            report.spreadsheet_neutralized_cells
        );
    }
    if report.formula_like_secret_cells > 0 {
        eprintln!(
            "Warning: {} password/TOTP cell(s) start with a formula character and were kept exact. Import this CSV directly into a password manager; do not open it in a spreadsheet app.",
            report.formula_like_secret_cells
        );
    }
    Ok(())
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

/// RAII guard stopping an ephemeral in-process `DaemonServer` and deleting its private socket directory.
struct EphemeralEmergencyDaemon {
    server: Option<coyote_vault_daemon::DaemonServer>,
    runtime_dir: PathBuf,
}

impl Drop for EphemeralEmergencyDaemon {
    /// Stops the ephemeral `DaemonServer` and removes its private temporary runtime directory.
    ///
    /// # Arguments
    /// * `&mut self` - Dropping [`EphemeralEmergencyDaemon`].
    ///
    /// # Returns
    /// `()`.
    fn drop(&mut self) {
        if let Some(mut server) = self.server.take() {
            server.stop();
        }
        let _ = fs::remove_dir_all(&self.runtime_dir);
    }
}

/// Connects to the user's running `coyoted` instance if reachable, or starts a short-lived local
/// `DaemonServer` bound to `cli`'s `state_dir` so `coyote emergency` executes one canonical audited
/// code path regardless of whether `coyoted` is running in the background.
///
/// # Arguments
/// * `cli` - Parsed global CLI flags providing `--state-dir` and `--runtime-dir`.
///
/// # Returns
/// `Ok((DaemonClient, Option<EphemeralEmergencyDaemon>))` or an `anyhow::Error` on startup failure.
fn connect_or_spawn_emergency_daemon(
    cli: &Cli,
) -> anyhow::Result<(DaemonClient, Option<EphemeralEmergencyDaemon>)> {
    if cli.cache_path.is_some() {
        bail!(
            "--cache-path cannot be combined with 'coyote emergency'; use --state-dir or --profile"
        );
    }
    let state_dir = cli_sync_state_dir(cli)?;
    let can_use_default_rt = match default_state_dir() {
        Ok(def_state) => paths_equal(&state_dir, &def_state),
        Err(_) => cli.state_dir.is_none(),
    };
    let candidate_runtime_dir = if let Some(ref explicit_rt) = cli.runtime_dir {
        Some(explicit_rt.clone())
    } else if can_use_default_rt {
        default_runtime_dir().ok()
    } else {
        Some(state_dir.join("runtime"))
    };
    if let Some(runtime_dir) = candidate_runtime_dir
        && let Ok((client, _status)) =
            DaemonClient::probe_status(&runtime_dir, Duration::from_secs(2))
    {
        return Ok((client, None));
    }

    #[cfg(unix)]
    let temp_base = PathBuf::from("/tmp");
    #[cfg(not(unix))]
    let temp_base = std::env::temp_dir();
    let ephemeral_rt = temp_base.join(format!("coyote-emg-{}", Uuid::new_v4().simple()));
    coyote_vault_daemon::biometrics::create_private_directory(&ephemeral_rt)?;
    let mut guard = EphemeralEmergencyDaemon {
        server: None,
        runtime_dir: ephemeral_rt.clone(),
    };
    let mut config =
        coyote_vault_daemon::ServerConfig::new(ephemeral_rt.clone(), state_dir.clone())?;
    config.lock_on_screen_lock = false;
    let biometric = std::sync::Arc::new(SystemBiometricProvider::new(state_dir.clone()));
    let keychain = std::sync::Arc::new(SystemKeychainProvider::new(state_dir));
    let hardware =
        std::sync::Arc::new(coyote_vault_daemon::hardware::SystemHardwareProviderFactory);
    let server = coyote_vault_daemon::DaemonServer::start_with_all_providers(
        config, biometric, keychain, hardware,
    )?;
    guard.server = Some(server);
    let client = DaemonClient::connect(&ephemeral_rt)?;
    Ok((client, Some(guard)))
}

/// Synchronously flushes any pending `0x02` `GuardianPass` deltas to `<data_dir>` before an
/// [`EphemeralEmergencyDaemon`] stops on drop, emitting a non-fatal warning on sync I/O failure.
///
/// # Arguments
/// * `client` - Connected [`DaemonClient`].
/// * `guard` - Optional active [`EphemeralEmergencyDaemon`] guard (`None` when connected to a persistent `coyoted`).
///
/// # Returns
/// `()`.
fn flush_ephemeral_emergency_sync(client: &DaemonClient, guard: &Option<EphemeralEmergencyDaemon>) {
    if guard.is_some()
        && let Err(err) = client.request_detailed(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
    {
        eprintln!(
            "Warning: saved locally; Vault Data Folder sync will retry automatically ({err})"
        );
    }
}

/// Ensures `client` is unlocked on `cli`'s selected profile and returns `FactorCredentials` for a
/// human-authenticated Emergency Recovery mutation, reading the Master Password from `stdin` (when
/// `use_stdin == true`) or an echo-disabled `rpassword` TTY prompt.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `client` - Connected `DaemonClient`.
/// * `use_stdin` - When `true`, reads one password line from zeroizing `stdin`.
///
/// # Returns
/// `Ok(FactorCredentials)` after unlocking `client` if needed, or an `anyhow::Error`.
fn ensure_unlocked_and_collect_human_creds(
    cli: &Cli,
    client: &DaemonClient,
    use_stdin: bool,
) -> anyhow::Result<FactorCredentials> {
    if !use_stdin {
        return collect_daemon_human_credentials(cli, client);
    }
    let lines = read_sync_stdin(1)?;
    let pw = lines
        .first()
        .ok_or_else(|| anyhow!("missing Master Password on standard input"))?;
    ensure_unlocked_with_password_line(cli, client, pw.as_str())
}

/// Unlocks `client` on `cli`'s selected profile if currently locked, using `password_str`, and
/// constructs `FactorCredentials` for a subsequent human-authenticated security operation.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `client` - Connected `DaemonClient`.
/// * `password_str` - Master Password UTF-8 slice read from zeroizing `stdin`.
///
/// # Returns
/// `Ok(FactorCredentials)` bound to the active profile's Device Key / hardware settings.
fn ensure_unlocked_with_password_line(
    cli: &Cli,
    client: &DaemonClient,
    password_str: &str,
) -> anyhow::Result<FactorCredentials> {
    if cli.fido2_pin_stdin {
        bail!("--stdin and --fido2-pin-stdin cannot both read from standard input simultaneously");
    }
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
    let use_yubikey = cli.yubikey
        || cli.yubikey_serial.is_some()
        || inspection.password_only_yubikey
        || active_slot_uses_yubikey;
    let fido2_pin = if use_yubikey && inspection.has_fido2_slot {
        read_cli_fido2_pin(cli)?
    } else {
        None
    };
    let build_creds = || FactorCredentials {
        master_password: coyote_vault_daemon::protocol::SensitiveString::new(password_str),
        keyfile_paths: daemon_keyfile_paths(cli),
        default_keyfile_path: daemon_default_keyfile_path(cli, requested_profile_id),
        use_yubikey,
        yubikey_serial: cli.yubikey_serial,
        fido2_pin: fido2_pin.clone(),
    };
    if needs_unlock {
        client.request_detailed(&DaemonRequest::UnlockWithFactors {
            profile_id: requested_profile_id,
            credentials: build_creds(),
            target_slot_id: cli.target_slot_id,
        })?;
    }
    Ok(build_creds())
}

/// Ensures `client` is unlocked on `cli`'s selected profile, using a single zeroizing `stdin` line
/// when `!stdin().is_terminal()` or prompting on TTY via `unlock_cli_daemon`.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `client` - Connected `DaemonClient`.
///
/// # Returns
/// `Ok(())` once `client` has the target profile unlocked, or an `anyhow::Error`.
fn ensure_emergency_daemon_unlocked(cli: &Cli, client: &DaemonClient) -> anyhow::Result<()> {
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
    if !std::io::stdin().is_terminal() {
        let lines = read_sync_stdin(1)?;
        let pw = lines
            .first()
            .ok_or_else(|| anyhow!("missing Master Password on standard input"))?;
        let _ = ensure_unlocked_with_password_line(cli, client, pw.as_str())?;
        return Ok(());
    }
    unlock_cli_daemon(cli, client)
}

/// Reads an armored `CYER1`/`CYEL1`/`CYEC1`/`CYRS1` token from `file_opt` (or zeroizing TTY/stdin
/// when `file_opt` is `None`).
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments for protected-path checks.
/// * `file_opt` - Optional filesystem path containing the armored token.
/// * `prompt` - TTY prompt displayed when reading interactively.
///
/// # Returns
/// `Ok(Zeroizing<String>)` trimmed armored token, or an `anyhow::Error`.
fn read_armored_token_input(
    cli: &Cli,
    file_opt: Option<&Path>,
    prompt: &str,
) -> anyhow::Result<Zeroizing<String>> {
    if let Some(path) = file_opt {
        let text = read_text_file(cli, path)?;
        let trimmed = Zeroizing::new(text.trim().to_owned());
        if trimmed.is_empty() {
            bail!("token file is empty: {}", path.display());
        }
        return Ok(trimmed);
    }
    if std::io::stdin().is_terminal() {
        let line = read_tty_line_hidden(prompt)?;
        let trimmed = Zeroizing::new(line.trim().to_owned());
        if trimmed.is_empty() {
            bail!("token input cannot be empty");
        }
        Ok(trimmed)
    } else {
        let lines = read_sync_stdin(1)?;
        let first = lines
            .first()
            .ok_or_else(|| anyhow!("missing token on standard input"))?;
        Ok(Zeroizing::new(first.trim().to_owned()))
    }
}

/// Pre-validates that `out_path` does not exist, carries no reserved Coyote/blind-pool extension,
/// and does not overlap `state_dir`, `runtime_dir`, any registered `data_dir`, `active_data_dir`,
/// or an active `ephemeral_runtime_dir`.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `out_path` - Proposed output file path.
/// * `active_data_dir` - Optional unregistered Vault Data Folder path during clean-device recovery.
/// * `ephemeral_runtime_dir` - Optional temporary runtime directory owned by [`EphemeralEmergencyDaemon`].
///
/// # Returns
/// `Ok(PathBuf)` ancestor-resolved output path, or an `anyhow::Error` on collision or boundary overlap.
fn validate_emergency_token_output_path(
    cli: &Cli,
    out_path: &Path,
    active_data_dir: Option<&Path>,
    ephemeral_runtime_dir: Option<&Path>,
) -> anyhow::Result<PathBuf> {
    let state_dir = cli_sync_state_dir(cli)?;
    let registry = VaultProfileRegistry::load(&state_dir)?;
    reject_key_path_inside_data_dirs(out_path, active_data_dir, &registry)?;
    let resolved = validate_new_cli_output(out_path)?;
    reject_key_path_inside_data_dirs(&resolved, active_data_dir, &registry)?;
    reject_protected_cli_path(cli, out_path, &registry, true)?;
    reject_protected_cli_path(cli, &resolved, &registry, true)?;
    for candidate in [out_path, resolved.as_path()] {
        reject_protected_extension(candidate)?;
        if candidate
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("bin") || ext.eq_ignore_ascii_case("kdbx"))
        {
            bail!("output path uses a reserved vault or sync extension");
        }
        if let Some(data_root) = active_data_dir
            && path_overlaps_root(candidate, data_root)
        {
            bail!("refusing to write emergency token inside the Vault Data Folder");
        }
        if let Some(eph_rt) = ephemeral_runtime_dir
            && path_overlaps_root(candidate, eph_rt)
        {
            bail!("refusing to write emergency token inside temporary daemon runtime directory");
        }
    }
    Ok(resolved)
}

/// Validates that `dir_path` is an existing non-symlink directory strictly outside `state_dir`,
/// `runtime_dir`, registered `data_dir` roots, `active_data_dir`, and `ephemeral_runtime_dir`.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `dir_path` - Proposed output directory for per-contact `.cyec1` challenge tickets.
/// * `active_data_dir` - Optional unregistered Vault Data Folder path during clean-device recovery.
/// * `ephemeral_runtime_dir` - Optional temporary runtime directory owned by [`EphemeralEmergencyDaemon`].
///
/// # Returns
/// `Ok(PathBuf)` ancestor-resolved directory path, or an `anyhow::Error` on invalid or overlapping directory.
fn validate_emergency_challenges_dir(
    cli: &Cli,
    dir_path: &Path,
    active_data_dir: Option<&Path>,
    ephemeral_runtime_dir: Option<&Path>,
) -> anyhow::Result<PathBuf> {
    let meta = fs::symlink_metadata(dir_path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("--challenges-dir must be an existing non-symlink directory");
    }
    let resolved = resolve_with_existing_ancestor(dir_path)?;
    let state_dir = cli_sync_state_dir(cli)?;
    let registry = VaultProfileRegistry::load(&state_dir)?;
    reject_key_path_inside_data_dirs(dir_path, active_data_dir, &registry)?;
    reject_key_path_inside_data_dirs(&resolved, active_data_dir, &registry)?;
    reject_protected_cli_path(cli, dir_path, &registry, true)?;
    reject_protected_cli_path(cli, &resolved, &registry, true)?;
    for candidate in [dir_path, resolved.as_path()] {
        if let Some(data_root) = active_data_dir
            && (path_overlaps_root(candidate, data_root)
                || path_overlaps_root(data_root, candidate))
        {
            bail!("--challenges-dir must be completely separate from the Vault Data Folder");
        }
        if let Some(eph_rt) = ephemeral_runtime_dir
            && (path_overlaps_root(candidate, eph_rt) || path_overlaps_root(eph_rt, candidate))
        {
            bail!("--challenges-dir cannot overlap temporary daemon runtime directory");
        }
    }
    Ok(resolved)
}

/// Writes an armored emergency token to `out_path` as a brand-new restricted `0600` user file
/// outside all protected Coyote directories with a single trailing newline.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `out_path` - Destination path that must not already exist.
/// * `token` - Armored emergency token text.
/// * `active_data_dir` - Optional unregistered Vault Data Folder path during clean-device recovery.
/// * `ephemeral_runtime_dir` - Optional temporary runtime directory owned by [`EphemeralEmergencyDaemon`].
///
/// # Returns
/// `Ok(PathBuf)` resolved output path, or an `anyhow::Error`.
fn write_emergency_token_file(
    cli: &Cli,
    out_path: &Path,
    token: &str,
    active_data_dir: Option<&Path>,
    ephemeral_runtime_dir: Option<&Path>,
) -> anyhow::Result<PathBuf> {
    let resolved = validate_emergency_token_output_path(
        cli,
        out_path,
        active_data_dir,
        ephemeral_runtime_dir,
    )?;
    write_json_output(&resolved, token.trim())?;
    Ok(resolved)
}

/// Formats a 32-character hex fingerprint in 4-character uppercase/lowercase readable groups.
///
/// # Arguments
/// * `fp` - Hex fingerprint string.
///
/// # Returns
/// Space-grouped fingerprint string.
fn format_grouped_fingerprint(fp: &str) -> String {
    let mut out = String::with_capacity(fp.len() + 8);
    for (idx, ch) in fp.chars().enumerate() {
        if idx > 0 && idx % 4 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

/// Dispatches `coyote emergency` subcommands across owner, contact, and clean-device recovery ceremonies.
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `command` - Requested [`EmergencyCommand`] subcommand.
///
/// # Returns
/// `Ok(())` on completion, or an `anyhow::Error` on validation, authentication, timer, or I/O failure.
fn emergency_command(cli: &Cli, command: &EmergencyCommand) -> anyhow::Result<()> {
    use coyote_vault_daemon::protocol::{GuardianEnrollmentInput, SensitiveString};

    match command {
        EmergencyCommand::Status => {
            let (client, _guard) = connect_or_spawn_emergency_daemon(cli)?;
            ensure_emergency_daemon_unlocked(cli, &client)?;
            match client.request_detailed(&DaemonRequest::GetEmergencyRecoveryStatus)? {
                DaemonResponse::EmergencyRecoveryStatus { ref status } => {
                    if !status.active {
                        println!("Trusted Contact Emergency Recovery: disabled");
                    } else {
                        println!(
                            "Trusted Contact Emergency Recovery: ACTIVE ({} of {} contacts, {}h waiting period, epoch {})",
                            status.threshold,
                            status.total_guardians,
                            status.cooldown_hours,
                            status.policy_epoch
                        );
                        if let Some(ref rel) = status.relationship_id {
                            println!("Relationship ID: {rel}");
                        }
                        if let Some(ref q) = status.verification_question {
                            println!(
                                "Live-call verification prompt: {}",
                                sanitize_terminal_line(q)
                            );
                        }
                        for g in &status.guardians {
                            println!(
                                "  Contact #{}: {} ({})",
                                g.guardian_index,
                                sanitize_terminal_line(&g.label),
                                format_grouped_fingerprint(&g.fingerprint)
                            );
                        }
                    }
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
        EmergencyCommand::ExportContact { out } => {
            validate_json_output(cli, out)?;
            let (client, guard) = connect_or_spawn_emergency_daemon(cli)?;
            if let Some(ref eph) = guard
                && path_overlaps_root(&absolute_path(out), &eph.runtime_dir)
            {
                bail!("refusing to write Contact Card inside temporary daemon runtime directory");
            }
            ensure_emergency_daemon_unlocked(cli, &client)?;
            let abs_out = absolute_path(out);
            match client
                .request_detailed(&DaemonRequest::ExportContactCardToPath { out_path: abs_out })?
            {
                DaemonResponse::PathWritten { ref path } => {
                    if let DaemonResponse::PublicKey { ref public_key } =
                        client.request_detailed(&DaemonRequest::ExportPubkey)?
                        && let Ok(pk) = public_key.to_public_key()
                    {
                        println!(
                            "Exported Contact Card: {} (Fingerprint: {})",
                            path.display(),
                            format_grouped_fingerprint(&pk.short_fingerprint())
                        );
                        return Ok(());
                    }
                    println!("Exported Contact Card: {}", path.display());
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
        EmergencyCommand::Setup {
            mode,
            threshold,
            cooldown_hours,
            question,
            owner_name,
            contacts,
            invite_dir,
            stdin,
        } => {
            if !coyote_vault_core::emergency::is_allowed_cooldown_hours(*cooldown_hours) {
                bail!("--cooldown-hours must be one of: 0, 24, 48, 72");
            }
            let mut guardians = Vec::with_capacity(contacts.len());
            for spec in contacts {
                let Some((raw_label, raw_path)) = spec.split_once('=') else {
                    bail!("--contact must use '<label>=<path.coyote-contact>' syntax");
                };
                let label = raw_label.trim();
                if label.is_empty() {
                    bail!("contact label cannot be empty");
                }
                let card_path = PathBuf::from(raw_path.trim());
                let bytes = read_json_input(cli, &card_path)?;
                let bundle: RecipientKeyBundle = serde_json::from_slice(&bytes)
                    .context("invalid .coyote-contact JSON bundle")?;
                let _ = bundle.to_public_key()?;
                guardians.push(GuardianEnrollmentInput {
                    label: label.to_owned(),
                    public_key: bundle,
                });
            }
            let total = u8::try_from(guardians.len())
                .map_err(|_| anyhow!("too many contacts (maximum 8)"))?;
            let resolved_threshold = match threshold {
                Some(explicit_t) => *explicit_t,
                None => match mode.trim() {
                    "2-of-3" => {
                        if total == 1 {
                            bail!(
                                "2-of-3 mode requires 3 --contact entries (or pass --mode 1-of-1)"
                            );
                        }
                        if total == 3 {
                            2
                        } else {
                            bail!(
                                "2-of-3 mode requires exactly 3 --contact entries (or pass --threshold <t>)"
                            )
                        }
                    }
                    "1-of-1" => {
                        if total != 1 {
                            bail!("1-of-1 mode requires exactly 1 --contact entry");
                        }
                        1
                    }
                    "3-of-5" => {
                        if total != 5 {
                            bail!("3-of-5 mode requires exactly 5 --contact entries");
                        }
                        3
                    }
                    other => {
                        if let Some((m_str, n_str)) = other.split_once("-of-")
                            && let (Ok(parsed_m), Ok(parsed_n)) =
                                (m_str.parse::<u8>(), n_str.parse::<u8>())
                            && parsed_m >= 1
                            && parsed_m <= parsed_n
                            && usize::from(parsed_n)
                                <= coyote_vault_core::emergency::MAX_EMERGENCY_GUARDIANS
                        {
                            if total != parsed_n {
                                bail!("{other} mode requires exactly {parsed_n} --contact entries");
                            }
                            parsed_m
                        } else {
                            bail!(
                                "unsupported --mode '{other}'; expected '2-of-3', '1-of-1', '3-of-5', or '<M>-of-<N>'"
                            );
                        }
                    }
                },
            };
            let abs_invite_dir = invite_dir.as_ref().map(|d| absolute_path(d));
            let (client, _guard) = connect_or_spawn_emergency_daemon(cli)?;
            let current = ensure_unlocked_and_collect_human_creds(cli, &client, *stdin)?;
            match client.request_detailed(&DaemonRequest::ConfigureEmergencyRecovery {
                owner_display_name: owner_name.clone(),
                threshold: resolved_threshold,
                cooldown_hours: *cooldown_hours,
                verification_question: question.clone(),
                guardians,
                invite_out_dir: abs_invite_dir,
                current,
            })? {
                DaemonResponse::EmergencyRecoveryConfigured {
                    ref status,
                    ref invites,
                } => {
                    println!(
                        "Configured Trusted Contact Emergency Recovery ({} of {} contacts, {}h waiting period, epoch {})",
                        status.threshold,
                        status.total_guardians,
                        status.cooldown_hours,
                        status.policy_epoch
                    );
                    for inv in invites {
                        if let Some(ref saved) = inv.saved_path {
                            println!(
                                "  Contact #{} ({}) Guardian Pass written: {}",
                                inv.guardian_index,
                                sanitize_terminal_line(&inv.label),
                                saved.display()
                            );
                        } else {
                            println!(
                                "  Contact #{} ({}): {}",
                                inv.guardian_index,
                                sanitize_terminal_line(&inv.label),
                                inv.invite_token.as_str()
                            );
                        }
                    }
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
        EmergencyCommand::Disable { stdin } => {
            let (client, _guard) = connect_or_spawn_emergency_daemon(cli)?;
            let current = ensure_unlocked_and_collect_human_creds(cli, &client, *stdin)?;
            match client.request_detailed(&DaemonRequest::DisableEmergencyRecovery { current })? {
                DaemonResponse::EmergencyRecoveryStatus { .. } => {
                    println!("Disabled Trusted Contact Emergency Recovery");
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
        EmergencyCommand::AcceptInvite { path } => {
            let (client, guard) = connect_or_spawn_emergency_daemon(cli)?;
            ensure_emergency_daemon_unlocked(cli, &client)?;
            match client.request_detailed(&DaemonRequest::AcceptGuardianInviteFromPath {
                input_path: absolute_path(path),
            })? {
                DaemonResponse::GuardianPassAccepted { ref pass } => {
                    flush_ephemeral_emergency_sync(&client, &guard);
                    println!(
                        "Accepted Trusted Contact Pass {} for '{}' (Contact #{} of {}, threshold {}, {}h wait)",
                        pass.pass_id,
                        sanitize_terminal_line(&pass.owner_display_name),
                        pass.guardian_index,
                        pass.total_guardians,
                        pass.threshold,
                        pass.cooldown_hours
                    );
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
        EmergencyCommand::Passes => {
            let (client, _guard) = connect_or_spawn_emergency_daemon(cli)?;
            ensure_emergency_daemon_unlocked(cli, &client)?;
            match client.request_detailed(&DaemonRequest::ListGuardianPasses)? {
                DaemonResponse::GuardianPasses { ref passes } => {
                    if passes.is_empty() {
                        println!("No Trusted Contact Passes stored in this vault.");
                    }
                    for pass in passes {
                        let claim_summary = match &pass.active_claim {
                            None => "no active claim".to_owned(),
                            Some(claim) if claim.ready => "CLAIM READY".to_owned(),
                            Some(claim) => {
                                format!("waiting ({}s remaining)", claim.remaining_seconds)
                            }
                        };
                        println!(
                            "{} | {} | Contact #{} ({} of {}) | {}h wait | {}",
                            pass.pass_id,
                            sanitize_terminal_line(&pass.owner_display_name),
                            pass.guardian_index,
                            pass.threshold,
                            pass.total_guardians,
                            pass.cooldown_hours,
                            claim_summary
                        );
                    }
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
        EmergencyCommand::DeletePass { pass_id } => {
            let (client, guard) = connect_or_spawn_emergency_daemon(cli)?;
            ensure_emergency_daemon_unlocked(cli, &client)?;
            client.request_detailed(&DaemonRequest::DeleteGuardianPass { pass_id: *pass_id })?;
            flush_ephemeral_emergency_sync(&client, &guard);
            println!("Deleted Trusted Contact Pass {pass_id}");
            Ok(())
        }
        EmergencyCommand::InspectRequest {
            pass_id,
            request_file,
        } => {
            let req_token = read_armored_token_input(
                cli,
                request_file.as_deref(),
                "Recovery Request (CYER1-...): ",
            )?;
            let (client, _guard) = connect_or_spawn_emergency_daemon(cli)?;
            ensure_emergency_daemon_unlocked(cli, &client)?;
            match client.request_detailed(&DaemonRequest::InspectEmergencyRecoveryRequest {
                pass_id: *pass_id,
                request_token: SensitiveString::new(req_token.as_str()),
            })? {
                DaemonResponse::EmergencyRecoveryRequestInspected { ref inspection } => {
                    if let Some(ref owner) = inspection.owner_display_name {
                        println!("Owner Vault: {}", sanitize_terminal_line(owner));
                    }
                    if let (Some(t), Some(n), Some(h)) = (
                        inspection.threshold,
                        inspection.total_guardians,
                        inspection.cooldown_hours,
                    ) {
                        println!("Quorum: {t} of {n} Trusted Contacts ({h}h waiting period)");
                    }
                    println!(
                        "4-Word Safety Phrase: {} · {} · {} · {}",
                        inspection.sas_words[0],
                        inspection.sas_words[1],
                        inspection.sas_words[2],
                        inspection.sas_words[3]
                    );
                    if let Some(ref q) = inspection.verification_question {
                        println!(
                            "Personal Verification Question: {}",
                            sanitize_terminal_line(q)
                        );
                    }
                    if let Some(ref note) = inspection.requester_note {
                        println!("Requester Note: {}", sanitize_terminal_line(note));
                    }
                    if let Some(pid) = inspection.pass_id {
                        println!("Matched Pass ID: {pid}");
                    }
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
        EmergencyCommand::StartClaim {
            pass_id,
            request_file,
            stdin,
        } => {
            let (req_token, stdin_pw) = if *stdin && request_file.is_none() {
                let lines = read_sync_stdin(2)?;
                let tok = lines
                    .first()
                    .ok_or_else(|| anyhow!("missing CYER1 token"))?;
                let pw = lines
                    .get(1)
                    .ok_or_else(|| anyhow!("missing Master Password"))?;
                (
                    Zeroizing::new(tok.trim().to_owned()),
                    Some(Zeroizing::new(pw.as_str().to_owned())),
                )
            } else {
                let tok = read_armored_token_input(
                    cli,
                    request_file.as_deref(),
                    "Recovery Request (CYER1-...): ",
                )?;
                let pw = if *stdin {
                    let lines = read_sync_stdin(1)?;
                    Some(Zeroizing::new(
                        lines
                            .first()
                            .ok_or_else(|| anyhow!("missing Master Password"))?
                            .as_str()
                            .to_owned(),
                    ))
                } else {
                    None
                };
                (tok, pw)
            };
            let (client, guard) = connect_or_spawn_emergency_daemon(cli)?;
            let current = match stdin_pw {
                Some(ref pw) => ensure_unlocked_with_password_line(cli, &client, pw.as_str())?,
                None => collect_daemon_human_credentials(cli, &client)?,
            };
            match client.request_detailed(&DaemonRequest::StartGuardianRecoveryClaim {
                pass_id: *pass_id,
                request_token: SensitiveString::new(req_token.as_str()),
                current,
            })? {
                DaemonResponse::GuardianPassUpdated { ref pass } => {
                    flush_ephemeral_emergency_sync(&client, &guard);
                    if let Some(ref claim) = pass.active_claim {
                        println!(
                            "4-Word Safety Phrase: {} · {} · {} · {}",
                            claim.sas_words[0],
                            claim.sas_words[1],
                            claim.sas_words[2],
                            claim.sas_words[3]
                        );
                        if claim.ready {
                            println!(
                                "Recovery claim verified and ready immediately (0h waiting period)."
                            );
                        } else {
                            println!(
                                "Started {}h waiting timer ({}s remaining; unlocks at unix {}).",
                                pass.cooldown_hours, claim.remaining_seconds, claim.unlocks_at_unix
                            );
                        }
                    }
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
        EmergencyCommand::ApproveLocator {
            pass_id,
            request_file,
            out,
            stdin,
        } => {
            if let Some(out_path) = out {
                let _ = validate_emergency_token_output_path(cli, out_path, None, None)?;
            }
            let (req_token, stdin_pw) = if *stdin && request_file.is_none() {
                let lines = read_sync_stdin(2)?;
                let tok = lines
                    .first()
                    .ok_or_else(|| anyhow!("missing CYER1 token"))?;
                let pw = lines
                    .get(1)
                    .ok_or_else(|| anyhow!("missing Master Password"))?;
                (
                    Zeroizing::new(tok.trim().to_owned()),
                    Some(Zeroizing::new(pw.as_str().to_owned())),
                )
            } else {
                let tok = read_armored_token_input(
                    cli,
                    request_file.as_deref(),
                    "Recovery Request (CYER1-...): ",
                )?;
                let pw = if *stdin {
                    let lines = read_sync_stdin(1)?;
                    Some(Zeroizing::new(
                        lines
                            .first()
                            .ok_or_else(|| anyhow!("missing Master Password"))?
                            .as_str()
                            .to_owned(),
                    ))
                } else {
                    None
                };
                (tok, pw)
            };
            let (client, guard) = connect_or_spawn_emergency_daemon(cli)?;
            let eph_rt = guard.as_ref().map(|g| g.runtime_dir.as_path());
            if let Some(out_path) = out {
                let _ = validate_emergency_token_output_path(cli, out_path, None, eph_rt)?;
            }
            let current = match stdin_pw {
                Some(ref pw) => ensure_unlocked_with_password_line(cli, &client, pw.as_str())?,
                None => collect_daemon_human_credentials(cli, &client)?,
            };
            let clone_factor_creds = |src: &FactorCredentials| FactorCredentials {
                master_password: src.master_password.clone(),
                keyfile_paths: src.keyfile_paths.clone(),
                default_keyfile_path: src.default_keyfile_path.clone(),
                use_yubikey: src.use_yubikey,
                yubikey_serial: src.yubikey_serial,
                fido2_pin: src.fido2_pin.clone(),
            };
            // When `cooldown_hours == 0` and no claim was pre-started yet, start the 0h claim seamlessly.
            if let DaemonResponse::EmergencyRecoveryRequestInspected { ref inspection } = client
                .request_detailed(&DaemonRequest::InspectEmergencyRecoveryRequest {
                    pass_id: Some(*pass_id),
                    request_token: SensitiveString::new(req_token.as_str()),
                })?
                && !inspection.matches_active_claim
                && inspection.cooldown_hours == Some(0)
            {
                let _ = client.request_detailed(&DaemonRequest::StartGuardianRecoveryClaim {
                    pass_id: *pass_id,
                    request_token: SensitiveString::new(req_token.as_str()),
                    current: clone_factor_creds(&current),
                })?;
            }
            match client.request_detailed(&DaemonRequest::ExportGuardianLocatorToken {
                pass_id: *pass_id,
                request_token: SensitiveString::new(req_token.as_str()),
                current,
            })? {
                DaemonResponse::EmergencyTokenIssued { ref token } => {
                    flush_ephemeral_emergency_sync(&client, &guard);
                    if let Some(out_path) = out {
                        let written = write_emergency_token_file(
                            cli,
                            out_path,
                            token.as_str(),
                            None,
                            eph_rt,
                        )?;
                        println!("Wrote Locator Token (CYEL1): {}", written.display());
                    } else {
                        println!("{}", token.as_str());
                    }
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
        EmergencyCommand::ApproveShare {
            pass_id,
            challenge_file,
            request_file,
            out,
            stdin,
        } => {
            if let Some(out_path) = out {
                let _ = validate_emergency_token_output_path(cli, out_path, None, None)?;
            }
            let opt_req_token = match request_file.as_deref() {
                Some(req_path) => Some(read_armored_token_input(cli, Some(req_path), "")?),
                None => None,
            };
            if opt_req_token.is_none()
                && let Some((unlocked_client, _)) = probe_unlocked_daemon_for_cli_profile(cli)?
                && let DaemonResponse::GuardianPasses { ref passes } =
                    unlocked_client.request_detailed(&DaemonRequest::ListGuardianPasses)?
                && let Some(target_pass) = passes.iter().find(|p| p.pass_id == *pass_id)
                && target_pass.active_claim.is_none()
            {
                bail!(
                    "no active recovery claim on pass {pass_id}; pass '--request-file <CYER1>' (for 0h policies) or run 'coyote emergency start-claim {pass_id} --request-file <CYER1>' after verifying the 4-Word Safety Phrase"
                );
            }
            let (chal_token, stdin_pw) = if *stdin && challenge_file.is_none() {
                let lines = read_sync_stdin(2)?;
                let tok = lines
                    .first()
                    .ok_or_else(|| anyhow!("missing CYEC1 challenge token"))?;
                let pw = lines
                    .get(1)
                    .ok_or_else(|| anyhow!("missing Master Password"))?;
                (
                    Zeroizing::new(tok.trim().to_owned()),
                    Some(Zeroizing::new(pw.as_str().to_owned())),
                )
            } else {
                let tok = read_armored_token_input(
                    cli,
                    challenge_file.as_deref(),
                    "Contact Challenge Ticket (CYEC1-...): ",
                )?;
                let pw = if *stdin {
                    let lines = read_sync_stdin(1)?;
                    Some(Zeroizing::new(
                        lines
                            .first()
                            .ok_or_else(|| anyhow!("missing Master Password"))?
                            .as_str()
                            .to_owned(),
                    ))
                } else {
                    None
                };
                (tok, pw)
            };
            let (client, guard) = connect_or_spawn_emergency_daemon(cli)?;
            let eph_rt = guard.as_ref().map(|g| g.runtime_dir.as_path());
            if let Some(out_path) = out {
                let _ = validate_emergency_token_output_path(cli, out_path, None, eph_rt)?;
            }
            let current = match stdin_pw {
                Some(ref pw) => ensure_unlocked_with_password_line(cli, &client, pw.as_str())?,
                None => collect_daemon_human_credentials(cli, &client)?,
            };
            if let Some(ref req_tok) = opt_req_token
                && let DaemonResponse::EmergencyRecoveryRequestInspected { ref inspection } = client
                    .request_detailed(&DaemonRequest::InspectEmergencyRecoveryRequest {
                        pass_id: Some(*pass_id),
                        request_token: SensitiveString::new(req_tok.as_str()),
                    })?
                && !inspection.matches_active_claim
                && inspection.cooldown_hours == Some(0)
            {
                let start_creds = FactorCredentials {
                    master_password: current.master_password.clone(),
                    keyfile_paths: current.keyfile_paths.clone(),
                    default_keyfile_path: current.default_keyfile_path.clone(),
                    use_yubikey: current.use_yubikey,
                    yubikey_serial: current.yubikey_serial,
                    fido2_pin: current.fido2_pin.clone(),
                };
                let _ = client.request_detailed(&DaemonRequest::StartGuardianRecoveryClaim {
                    pass_id: *pass_id,
                    request_token: SensitiveString::new(req_tok.as_str()),
                    current: start_creds,
                })?;
            }
            if opt_req_token.is_none()
                && let DaemonResponse::GuardianPasses { ref passes } =
                    client.request_detailed(&DaemonRequest::ListGuardianPasses)?
                && let Some(target_pass) = passes.iter().find(|p| p.pass_id == *pass_id)
                && target_pass.active_claim.is_none()
            {
                bail!(
                    "no active recovery claim on pass {pass_id}; pass '--request-file <CYER1>' (for 0h policies) or run 'coyote emergency start-claim {pass_id} --request-file <CYER1>' after verifying the 4-Word Safety Phrase"
                );
            }
            match client.request_detailed(&DaemonRequest::ApproveGuardianRecoveryShare {
                pass_id: *pass_id,
                challenge_token: SensitiveString::new(chal_token.as_str()),
                current,
            })? {
                DaemonResponse::EmergencyTokenIssued { ref token } => {
                    flush_ephemeral_emergency_sync(&client, &guard);
                    if let Some(out_path) = out {
                        let written = write_emergency_token_file(
                            cli,
                            out_path,
                            token.as_str(),
                            None,
                            eph_rt,
                        )?;
                        println!("Wrote Share Reply (CYRS1): {}", written.display());
                    } else {
                        println!("{}", token.as_str());
                    }
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
        EmergencyCommand::CancelClaim { pass_id } => {
            let (client, guard) = connect_or_spawn_emergency_daemon(cli)?;
            ensure_emergency_daemon_unlocked(cli, &client)?;
            client.request_detailed(&DaemonRequest::CancelGuardianRecoveryClaim {
                pass_id: *pass_id,
            })?;
            flush_ephemeral_emergency_sync(&client, &guard);
            println!("Canceled active recovery claim on Trusted Contact Pass {pass_id}");
            Ok(())
        }
        EmergencyCommand::Recover {
            data_dir,
            name,
            note,
            request_out,
            locator_file,
            challenges_dir,
            reply_files,
            keychain,
            no_keychain,
            key_out,
            save_kit,
            cancel,
            stdin,
        } => emergency_recover_cli(
            cli,
            EmergencyRecoverCliOptions {
                data_dir,
                name: name.as_deref(),
                note: note.as_deref(),
                request_out: request_out.as_deref(),
                locator_file: locator_file.as_deref(),
                challenges_dir: challenges_dir.as_deref(),
                reply_files,
                explicit_keychain: *keychain,
                no_keychain: *no_keychain,
                key_out: key_out.as_deref(),
                save_kit: save_kit.as_deref(),
                cancel: *cancel,
                use_stdin: *stdin,
            },
        ),
    }
}

/// Borrowed options driving the resumable `coyote emergency recover` ceremony.
struct EmergencyRecoverCliOptions<'a> {
    data_dir: &'a Path,
    name: Option<&'a str>,
    note: Option<&'a str>,
    request_out: Option<&'a Path>,
    locator_file: Option<&'a Path>,
    challenges_dir: Option<&'a Path>,
    reply_files: &'a [PathBuf],
    explicit_keychain: bool,
    no_keychain: bool,
    key_out: Option<&'a Path>,
    save_kit: Option<&'a Path>,
    cancel: bool,
    use_stdin: bool,
}

/// Executes or resumes the pre-auth Trusted Contact Emergency Recovery ceremony on the recovering
/// device (`Begin` -> `ApplyLocator` -> `SubmitShareReply` -> `Complete` -> `FinalizeRecoveryKitRotation`).
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `opts` - [`EmergencyRecoverCliOptions`] specifying `data_dir`, token files, and new credential targets.
///
/// # Returns
/// `Ok(())` on step completion or full vault recovery, or an `anyhow::Error`.
fn emergency_recover_cli(cli: &Cli, opts: EmergencyRecoverCliOptions<'_>) -> anyhow::Result<()> {
    use coyote_vault_daemon::protocol::SensitiveString;

    let (client, guard) = connect_or_spawn_emergency_daemon(cli)?;
    if opts.cancel {
        client.request_detailed(&DaemonRequest::CancelEmergencyRecoveryCeremony)?;
        println!("Canceled active emergency recovery ceremony and wiped local ceremony state.");
        return Ok(());
    }

    let abs_data_dir = absolute_path(opts.data_dir);
    let eph_rt = guard.as_ref().map(|g| g.runtime_dir.as_path());
    if let Some(req_out) = opts.request_out {
        let _ = validate_emergency_token_output_path(
            cli,
            req_out,
            Some(abs_data_dir.as_path()),
            eph_rt,
        )?;
    }
    if let Some(chal_dir) = opts.challenges_dir {
        let resolved_chal_dir =
            validate_emergency_challenges_dir(cli, chal_dir, Some(abs_data_dir.as_path()), eph_rt)?;
        if let Some(req_out) = opts.request_out {
            for idx in 1..=coyote_vault_core::emergency::MAX_EMERGENCY_GUARDIANS {
                let candidate = resolved_chal_dir.join(format!("contact-{idx}.cyec1"));
                if paths_equal(&candidate, req_out) {
                    bail!("--request-out cannot collide with --challenges-dir ticket files");
                }
            }
        }
    }
    if let Some(kit_out) = opts.save_kit {
        let _ = validate_emergency_token_output_path(
            cli,
            kit_out,
            Some(abs_data_dir.as_path()),
            eph_rt,
        )?;
        if let Some(key_out) = opts.key_out
            && paths_equal(kit_out, key_out)
        {
            bail!("--save-kit and --key-out must specify distinct file paths");
        }
        if let Some(req_out) = opts.request_out
            && paths_equal(kit_out, req_out)
        {
            bail!("--save-kit and --request-out must specify distinct file paths");
        }
    }

    let mut ceremony = match client
        .request_detailed(&DaemonRequest::ResumeEmergencyRecoveryCeremony)?
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => (**ceremony).clone(),
        _ => bail!("unexpected daemon response"),
    };
    let same_dir = ceremony
        .data_dir
        .as_ref()
        .is_some_and(|existing| paths_equal(existing, &abs_data_dir));
    if !ceremony.active || !same_dir {
        ceremony =
            match client.request_detailed(&DaemonRequest::BeginEmergencyRecoveryCeremony {
                data_dir: abs_data_dir.clone(),
                requester_note: opts.note.map(str::to_owned),
            })? {
                DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
                    (**ceremony).clone()
                }
                _ => bail!("unexpected daemon response"),
            };
    }

    if let Some(ref sas) = ceremony.sas_words {
        println!(
            "4-Word Safety Phrase (confirm live by voice/video call): {} · {} · {} · {}",
            sas[0], sas[1], sas[2], sas[3]
        );
    }
    if let Some(ref req_tok) = ceremony.request_token {
        if let Some(req_out) = opts.request_out {
            let written = write_emergency_token_file(
                cli,
                req_out,
                req_tok.as_str(),
                Some(abs_data_dir.as_path()),
                eph_rt,
            )?;
            println!("Wrote Recovery Request (CYER1): {}", written.display());
        } else if opts.locator_file.is_none() && opts.reply_files.is_empty() {
            println!("Recovery Request (CYER1): {}", req_tok.as_str());
        }
    }

    // If the user requested Step 1 output only (`--request-out` with no locator/replies and non-interactive),
    // exit cleanly with `active.bin` persisted so they can wait out a 24-72h timer across reboots.
    if opts.request_out.is_some() && opts.locator_file.is_none() && opts.reply_files.is_empty() {
        println!(
            "Progress saved locally. Re-run 'coyote emergency recover --data-dir {}' once your contact sends a Locator Token (CYEL1).",
            opts.data_dir.display()
        );
        return Ok(());
    }

    // Step 2: Apply `CYEL1` Locator Token if provided or if interactive TTY and not yet applied.
    if let Some(loc_path) = opts.locator_file {
        let loc_tok = read_armored_token_input(cli, Some(loc_path), "")?;
        ceremony = match client.request_detailed(&DaemonRequest::ApplyEmergencyLocatorToken {
            locator_token: SensitiveString::new(loc_tok.as_str()),
        })? {
            DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
                (**ceremony).clone()
            }
            _ => bail!("unexpected daemon response"),
        };
    } else if !ceremony.locator_applied && std::io::stdin().is_terminal() && !opts.use_stdin {
        let loc_tok = read_armored_token_input(
            cli,
            None,
            "Paste Locator Token from any 1 contact (CYEL1-...): ",
        )?;
        ceremony = match client.request_detailed(&DaemonRequest::ApplyEmergencyLocatorToken {
            locator_token: SensitiveString::new(loc_tok.as_str()),
        })? {
            DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
                (**ceremony).clone()
            }
            _ => bail!("unexpected daemon response"),
        };
    }

    if ceremony.locator_applied {
        if let Some(chal_dir) = opts.challenges_dir {
            let _ = validate_emergency_challenges_dir(
                cli,
                chal_dir,
                Some(abs_data_dir.as_path()),
                eph_rt,
            )?;
            for chal in &ceremony.challenges {
                let target = chal_dir.join(format!("contact-{}.cyec1", chal.guardian_index));
                let written = write_emergency_token_file(
                    cli,
                    &target,
                    chal.challenge_token.as_str(),
                    Some(abs_data_dir.as_path()),
                    eph_rt,
                )?;
                println!(
                    "Wrote Contact #{} Challenge Ticket (CYEC1): {}",
                    chal.guardian_index,
                    written.display()
                );
            }
        } else if opts.reply_files.is_empty() && !ceremony.ready_to_complete {
            for chal in &ceremony.challenges {
                println!(
                    "Contact #{} Ticket ({}): {}",
                    chal.guardian_index,
                    format_grouped_fingerprint(&chal.recipient_fingerprint),
                    chal.challenge_token.as_str()
                );
            }
        }
    }

    if opts.challenges_dir.is_some() && opts.reply_files.is_empty() {
        return Ok(());
    }

    // Step 3: Submit `CYRS1` Share Replies.
    for reply_path in opts.reply_files {
        let reply_tok = read_armored_token_input(cli, Some(reply_path), "")?;
        ceremony = match client.request_detailed(&DaemonRequest::SubmitEmergencyShareReply {
            reply_token: SensitiveString::new(reply_tok.as_str()),
        })? {
            DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
                (**ceremony).clone()
            }
            _ => bail!("unexpected daemon response"),
        };
    }
    while ceremony.locator_applied
        && !ceremony.ready_to_complete
        && std::io::stdin().is_terminal()
        && !opts.use_stdin
    {
        let have = ceremony.collected_guardian_indices.len();
        let need = ceremony.threshold.unwrap_or(1);
        let prompt = format!("Paste Contact Share Reply ({have}/{need} collected, CYRS1-...): ");
        let reply_tok = read_armored_token_input(cli, None, &prompt)?;
        ceremony = match client.request_detailed(&DaemonRequest::SubmitEmergencyShareReply {
            reply_token: SensitiveString::new(reply_tok.as_str()),
        })? {
            DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
                (**ceremony).clone()
            }
            _ => bail!("unexpected daemon response"),
        };
    }

    if !ceremony.ready_to_complete {
        let have = ceremony.collected_guardian_indices.len();
        let need = ceremony.threshold.unwrap_or(0);
        println!(
            "Ceremony progress saved ({have} of {need} Share Replies collected). Supply remaining --reply-file tokens to finish recovery."
        );
        return Ok(());
    }

    // Step 4: Prompt for New Master Password and complete cutover.
    let new_password = if opts.use_stdin {
        let lines = read_sync_stdin(1)?;
        let pw = lines
            .first()
            .ok_or_else(|| anyhow!("missing new Master Password on standard input"))?;
        SecretString::from(pw.as_str().to_owned())
    } else {
        confirm_master_password("New Master Password: ", "Confirm New Master Password: ")?
    };

    let status = match client.request_detailed(&DaemonRequest::Status)? {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => bail!("unexpected daemon status response"),
    };
    let remember_in_keychain = if opts.explicit_keychain {
        if !status.keychain_available {
            bail!("OS keychain is unavailable; retry with --no-keychain");
        }
        true
    } else if opts.no_keychain || opts.key_out.is_some() {
        false
    } else {
        status.keychain_available
    };

    let response = client.request_detailed(&DaemonRequest::CompleteEmergencyRecovery {
        display_name: opts.name.map(str::to_owned),
        new_master_password: SensitiveString::new(new_password.expose_secret()),
        remember_in_keychain,
        keyfile_path: opts.key_out.map(absolute_path),
        enroll_biometric: false,
    })?;
    match response {
        DaemonResponse::EmergencyRecoveryCompleted {
            ref profile,
            ref recovery_qr,
            imported_items,
            imported_files,
            used_keychain,
            ref keyfile_path,
            ..
        } => {
            if let Err(err) = client.request_detailed(&DaemonRequest::FinalizeRecoveryKitRotation) {
                eprintln!("Warning: vault recovered; superseded channel purge deferred ({err})");
            }
            let mut post_commit_kit_err: Option<anyhow::Error> = None;
            if let Some(kit_out) = opts.save_kit {
                match write_emergency_token_file(
                    cli,
                    kit_out,
                    recovery_qr.grouped_code.as_str(),
                    Some(abs_data_dir.as_path()),
                    eph_rt,
                ) {
                    Ok(written) => {
                        println!("Saved new Recovery Kit (CYQ1): {}", written.display());
                    }
                    Err(err) => {
                        println!(
                            "New Recovery Kit (CYQ1): {}",
                            recovery_qr.grouped_code.as_str()
                        );
                        post_commit_kit_err = Some(err);
                    }
                }
            } else {
                let rendered = Zeroizing::new(render_qr_unicode(
                    &recovery_qr.qr_modules,
                    recovery_qr.qr_size,
                )?);
                println!(
                    "New Recovery Kit (CYQ1): {}",
                    recovery_qr.grouped_code.as_str()
                );
                println!("{}", rendered.as_str());
            }
            println!(
                "Recovered vault '{}' ({} items, {} files) and cut over to new blind channel {}",
                sanitize_terminal_line(&profile.display_name),
                imported_items,
                imported_files,
                profile.blind_channel_id
            );
            if used_keychain {
                println!("Device Key: sealed in OS Keychain");
            } else if let Some(kp) = keyfile_path {
                println!("Device Key written: {}", kp.display());
            }
            if let Some(err) = post_commit_kit_err {
                return Err(err);
            }
            Ok(())
        }
        _ => bail!("unexpected daemon response"),
    }
}

/// Dispatches `coyote browser` subcommands (`pair`, `list`, `revoke`, and `install-host`).
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments providing `--runtime-dir` when specified.
/// * `command` - Target [`BrowserCommand`] variant.
///
/// # Returns
/// * `Ok(())` on completion, or an `anyhow::Error` if `coyoted` is offline/locked or manifest installation fails.
fn browser_command(cli: &Cli, command: &BrowserCommand) -> anyhow::Result<()> {
    match command {
        BrowserCommand::InstallHost {
            chrome_extension_ids,
            firefox_extension_ids,
            host_binary,
        } => {
            let (resolved_bin, written) =
                coyote_vault_daemon::browser_bridge::install_native_messaging_manifests(
                    chrome_extension_ids,
                    firefox_extension_ids,
                    host_binary.as_deref(),
                    None,
                )?;
            println!(
                "Native Messaging host binary: {}",
                sanitize_terminal_line(&resolved_bin.display().to_string())
            );
            for manifest_path in written {
                println!(
                    "Wrote manifest: {}",
                    sanitize_terminal_line(&manifest_path.display().to_string())
                );
            }
            Ok(())
        }
        BrowserCommand::Pair { label } => {
            let runtime_dir = cli
                .runtime_dir
                .clone()
                .map(Ok)
                .unwrap_or_else(default_runtime_dir)?;
            let client = DaemonClient::connect(&runtime_dir)
                .context("failed to connect to coyoted (start and unlock coyoted first)")?;
            match client.request(&DaemonRequest::BeginBrowserPairing {
                label: label.clone(),
            })? {
                DaemonResponse::BrowserPairingTicketIssued {
                    ref pairing_code,
                    expires_at_unix,
                    ref label,
                } => {
                    println!(
                        "Browser pairing code for '{}': {}",
                        sanitize_terminal_line(label),
                        pairing_code.as_str()
                    );
                    println!(
                        "Expires at Unix {} (valid for 120 seconds; enter inside the Coyote browser extension).",
                        expires_at_unix
                    );
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
        BrowserCommand::List => {
            let runtime_dir = cli
                .runtime_dir
                .clone()
                .map(Ok)
                .unwrap_or_else(default_runtime_dir)?;
            let client = DaemonClient::connect(&runtime_dir)
                .context("failed to connect to coyoted (unlock coyoted first)")?;
            match client.request(&DaemonRequest::ListBrowserPairings)? {
                DaemonResponse::BrowserPairings { ref pairings } => {
                    if pairings.is_empty() {
                        println!("No paired browser extensions.");
                    } else {
                        for item in pairings {
                            println!(
                                "{}  [{}]  {}  ({})",
                                item.pairing_id,
                                sanitize_terminal_line(&item.browser_family),
                                sanitize_terminal_line(&item.label),
                                sanitize_terminal_line(&item.extension_origin),
                            );
                        }
                    }
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
        BrowserCommand::Revoke { pairing_id } => {
            let runtime_dir = cli
                .runtime_dir
                .clone()
                .map(Ok)
                .unwrap_or_else(default_runtime_dir)?;
            let client = DaemonClient::connect(&runtime_dir)
                .context("failed to connect to coyoted (unlock coyoted first)")?;
            match client.request(&DaemonRequest::RevokeBrowserPairing {
                pairing_id: *pairing_id,
            })? {
                DaemonResponse::Ack => {
                    println!("Revoked browser extension pairing {}", pairing_id);
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
    }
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
