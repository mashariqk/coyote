// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Command-line argument structures, subcommand enums, and option structs for the
//! `coyote` CLI client.
//!
//! Keeps Clap schema definitions, item category enums, and zero-argument-leak flag
//! descriptions cleanly separated from command execution logic.

use super::*;

/// Top-level `coyote` command-line parser and global vault selection options.
#[derive(Debug, Parser)]
#[command(
    name = "coyote",
    version,
    author = "Mashariq Khan and Coyote Contributors",
    about = "Zero-knowledge hybrid post-quantum password vault",
    after_help = NOTICE_TEXT
)]
pub(crate) struct Cli {
    /// Vault profile name, UUID, or Vault Data Folder path (defaults to most recently opened).
    #[arg(short = 'p', long, global = true)]
    pub(crate) profile: Option<String>,
    /// Optional explicit SQLite cache file override for headless integration testing.
    #[arg(long, global = true, hide = true)]
    pub(crate) cache_path: Option<PathBuf>,
    #[arg(short = 'k', long, global = true)]
    pub(crate) key_file: Vec<PathBuf>,
    #[arg(long, global = true)]
    pub(crate) yubikey: bool,
    #[arg(long, global = true, value_parser = clap::value_parser!(u32).range(1..))]
    pub(crate) yubikey_serial: Option<u32>,
    /// Read the YubiKey FIDO2 PIN as a single zeroized line from standard input.
    #[arg(long, global = true)]
    pub(crate) fido2_pin_stdin: bool,
    #[arg(long, global = true)]
    pub(crate) target_slot_id: Option<Uuid>,
    #[arg(long, global = true)]
    pub(crate) runtime_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    pub(crate) state_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Command,
}

/// Vault item category selector accepted by CLI item creation, update, and filter flags.
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub(crate) enum ItemTypeArg {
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
    pub(crate) fn core(self) -> ItemType {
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
pub(crate) enum SshKeyAlgorithmArg {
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
    pub(crate) fn core(self) -> coyote_vault_core::ssh::SshKeyAlgorithm {
        match self {
            Self::Ed25519 => coyote_vault_core::ssh::SshKeyAlgorithm::Ed25519,
            Self::EcdsaP256 => coyote_vault_core::ssh::SshKeyAlgorithm::EcdsaP256,
            Self::EcdsaP384 => coyote_vault_core::ssh::SshKeyAlgorithm::EcdsaP384,
        }
    }
}

/// Output archive format selector for `coyote export`.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum ExportFormatArg {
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
    pub(crate) fn into_daemon(self) -> ExportFormat {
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
pub(crate) struct RichItemOptions {
    #[arg(long)]
    pub(crate) totp: bool,
    #[arg(long)]
    pub(crate) cardholder: Option<String>,
    #[arg(long)]
    pub(crate) brand: Option<String>,
    #[arg(long)]
    pub(crate) exp_month: Option<u8>,
    #[arg(long)]
    pub(crate) exp_year: Option<u16>,
    #[arg(long)]
    pub(crate) billing_zip: Option<String>,
    #[arg(long)]
    pub(crate) full_name: Option<String>,
    #[arg(long)]
    pub(crate) email: Option<String>,
    #[arg(long)]
    pub(crate) phone: Option<String>,
    #[arg(long)]
    pub(crate) company: Option<String>,
    #[arg(long)]
    pub(crate) address: Option<String>,
    #[arg(long)]
    pub(crate) city: Option<String>,
    #[arg(long)]
    pub(crate) region: Option<String>,
    #[arg(long)]
    pub(crate) postal_code: Option<String>,
    #[arg(long)]
    pub(crate) country: Option<String>,
    #[arg(long)]
    pub(crate) public_key_file: Option<PathBuf>,
    #[arg(long)]
    pub(crate) private_key_file: Option<PathBuf>,
    #[arg(long)]
    pub(crate) fingerprint: Option<String>,
    #[arg(long)]
    pub(crate) key_type: Option<String>,
    #[arg(long, conflicts_with = "no_ssh_agent")]
    pub(crate) ssh_agent: bool,
    #[arg(long, conflicts_with = "ssh_agent")]
    pub(crate) no_ssh_agent: bool,
    #[arg(long)]
    pub(crate) access_key_id: Option<String>,
    #[arg(long)]
    pub(crate) scope: Option<String>,
    #[arg(long)]
    pub(crate) expires_unix: Option<i64>,
    #[arg(long = "field")]
    pub(crate) fields: Vec<String>,
    #[arg(long = "secret-field")]
    pub(crate) secret_fields: Vec<String>,
    #[arg(long = "url-field")]
    pub(crate) url_fields: Vec<String>,
    #[arg(long)]
    pub(crate) prompt_password: bool,
    #[arg(long)]
    pub(crate) prompt_secrets: bool,
}

/// Primary subcommands supported by the `coyote` CLI.
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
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
pub(crate) enum TrashCommand {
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
pub(crate) enum KeyfileCommand {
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
pub(crate) enum DropCommand {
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
pub(crate) enum SshAgentCommand {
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
pub(crate) enum PersonalFolderCommand {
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
pub(crate) enum SlotCommand {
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
pub(crate) enum SyncCommand {
    /// Merge peer sync frames and flush pending local deltas to the Vault Data Folder.
    Now,
    /// Compact superseded sync shards, rotate the Setup Capsule, and churn local decoy chaff.
    Compact,
}

/// Subcommands for hybrid post-quantum shared folders and member key management.
#[derive(Debug, Subcommand)]
pub(crate) enum FolderCommand {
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
pub(crate) enum FileCommand {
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
pub(crate) enum BiometricCommand {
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
pub(crate) enum DistressCommand {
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
pub(crate) enum EmergencyCommand {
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
pub(crate) enum DaemonCommand {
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
pub(crate) enum BrowserCommand {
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
pub(crate) struct NewSlotOptions<'a> {
    pub(crate) label: &'a str,
    pub(crate) new_key_files: &'a [PathBuf],
    pub(crate) generate_key_file: Option<&'a Path>,
    pub(crate) reuse_current_keyfiles: bool,
    pub(crate) yubikey_slot: Option<u8>,
    pub(crate) new_yubikey_serial: Option<u32>,
    pub(crate) yubikey_fido2: bool,
}

/// Unlocked standalone CLI vault session holding verified factors for subsequent slot or sync operations.
pub(crate) struct Session {
    pub(crate) vault: Vault,
    pub(crate) profile: VaultProfileEntry,
    pub(crate) master_password: SecretString,
    pub(crate) keyfile_factor: LockedKey,
    pub(crate) raw_keyfile_material: Option<Zeroizing<String>>,
    pub(crate) hardware_provider: Option<SystemHardwareProvider>,
}

/// Borrowed command-line options for `coyote connect` bootstrap and device recovery.
pub(crate) struct ConnectCliOptions<'a> {
    pub(crate) data_dir: &'a Path,
    pub(crate) name: Option<&'a str>,
    pub(crate) code_file: Option<&'a Path>,
    pub(crate) explicit_keychain: bool,
    pub(crate) no_keychain: bool,
    pub(crate) use_stdin: bool,
}

/// Borrowed command-line options for `coyote init` vault creation and initial slot enrollment.
pub(crate) struct InitCliOptions<'a> {
    pub(crate) data_dir: &'a Path,
    pub(crate) name: Option<&'a str>,
    pub(crate) label: &'a str,
    pub(crate) generate_key_file: bool,
    pub(crate) explicit_keychain: bool,
    pub(crate) no_keychain: bool,
    pub(crate) save_kit: Option<&'a Path>,
    pub(crate) yubikey_slot: Option<u8>,
    pub(crate) yubikey_fido2: bool,
}

/// Borrowed options driving the resumable `coyote emergency recover` ceremony.
pub(crate) struct EmergencyRecoverCliOptions<'a> {
    pub(crate) data_dir: &'a Path,
    pub(crate) name: Option<&'a str>,
    pub(crate) note: Option<&'a str>,
    pub(crate) request_out: Option<&'a Path>,
    pub(crate) locator_file: Option<&'a Path>,
    pub(crate) challenges_dir: Option<&'a Path>,
    pub(crate) reply_files: &'a [PathBuf],
    pub(crate) explicit_keychain: bool,
    pub(crate) no_keychain: bool,
    pub(crate) key_out: Option<&'a Path>,
    pub(crate) save_kit: Option<&'a Path>,
    pub(crate) cancel: bool,
    pub(crate) use_stdin: bool,
}
