// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, anyhow, bail};
use clap::{Parser, Subcommand};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;
use vault_core::{envelope::VaultRecord, pqc::RecipientKeyBundle, storage::Vault};
use zeroize::Zeroizing;

const NOTICE_TEXT: &str = include_str!("../NOTICE");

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
    #[arg(long, global = true, default_value = "coyote.key")]
    key_file: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Notice,
    Init,
    Add {
        #[arg(long)]
        title: String,
        #[arg(long)]
        username: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
    },
    Update {
        id: Uuid,
        #[arg(long)]
        title: String,
        #[arg(long)]
        username: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
    },
    List,
    Get {
        id: Uuid,
        #[arg(long)]
        reveal: bool,
        #[arg(long, conflicts_with = "reveal")]
        password_only: bool,
    },
    Delete {
        id: Uuid,
    },
    RotatePassword,
    ExportPubkey {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn main() -> anyhow::Result<()> {
    disable_core_dumps()?;
    let cli = Cli::parse();
    match cli.command {
        Command::Notice => {
            print!("{NOTICE_TEXT}");
            Ok(())
        }
        Command::Init => init(&cli.vault, &cli.key_file),
        Command::Add {
            title,
            username,
            url,
            notes,
        } => {
            let mut vault = unlock(&cli.vault, &cli.key_file)?;
            let password = read_password("Entry Password: ")?;
            let record = make_record(title, username, password, url, notes)?;
            let id = vault.add_item(&record)?;
            println!("{id}");
            Ok(())
        }
        Command::Update {
            id,
            title,
            username,
            url,
            notes,
        } => {
            let mut vault = unlock(&cli.vault, &cli.key_file)?;
            let password = read_password("Entry Password: ")?;
            let record = make_record(title, username, password, url, notes)?;
            let revision = vault.update_item(&id, &record)?;
            println!("Updated {id} to revision {revision}");
            Ok(())
        }
        Command::List => {
            let vault = unlock(&cli.vault, &cli.key_file)?;
            for summary in vault.list_summaries()? {
                println!(
                    "{} | rev {} | {} ({})",
                    summary.id, summary.revision, summary.title, summary.username
                );
            }
            Ok(())
        }
        Command::Get {
            id,
            reveal,
            password_only,
        } => {
            let vault = unlock(&cli.vault, &cli.key_file)?;
            let record = vault.get_item(&id)?;
            if password_only {
                let mut stdout = std::io::stdout();
                stdout.write_all(record.password.as_bytes())?;
                stdout.flush()?;
                return Ok(());
            }
            println!("Title: {}", record.title);
            println!("Username: {}", record.username);
            if reveal {
                println!("Password: {}", record.password);
            } else {
                println!("Password: [REDACTED — pass --reveal or --password-only]");
            }
            println!("URL: {}", record.url.as_deref().unwrap_or(""));
            println!("Notes: {}", record.notes.as_deref().unwrap_or(""));
            println!("Updated at: {}", record.updated_at_unix);
            Ok(())
        }
        Command::Delete { id } => {
            let mut vault = unlock(&cli.vault, &cli.key_file)?;
            vault.delete_item(&id)?;
            println!("Deleted {id}");
            Ok(())
        }
        Command::RotatePassword => {
            let mut vault = unlock(&cli.vault, &cli.key_file)?;
            let fingerprint_before = vault.public_key().short_fingerprint();
            let new_password =
                confirm_master_password("New Master Password: ", "Confirm New Master Password: ")?;
            let key_material = read_key_file(&cli.key_file)?;
            vault.rotate_master_password(key_material.trim(), &new_password)?;
            let fingerprint_after = vault.public_key().short_fingerprint();
            if fingerprint_before != fingerprint_after {
                bail!("hybrid public key changed unexpectedly");
            }
            println!("Master password rotated; hybrid public key unchanged: {fingerprint_after}");
            Ok(())
        }
        Command::ExportPubkey { out } => {
            let vault = unlock(&cli.vault, &cli.key_file)?;
            let bundle = RecipientKeyBundle::from_public_key(vault.public_key());
            let json = serde_json::to_string_pretty(&bundle)?;
            if let Some(path) = out {
                fs::write(&path, format!("{json}\n"))
                    .with_context(|| format!("failed to write {}", path.display()))?;
                println!("Exported authenticated public key to {}", path.display());
            } else {
                println!("{json}");
            }
            Ok(())
        }
    }
}

fn init(vault_path: &Path, key_path: &Path) -> anyhow::Result<()> {
    if vault_path == key_path {
        bail!("vault and key file paths must be different");
    }
    if vault_path.exists() {
        bail!("vault path already exists: {}", vault_path.display());
    }
    if key_path.exists() {
        bail!("key file path already exists: {}", key_path.display());
    }

    let master_password =
        confirm_master_password("Master Password: ", "Confirm Master Password: ")?;
    let mut key_file = reserve_key_file(key_path)?;
    let (vault, secret_key) = match Vault::init(vault_path, &master_password) {
        Ok(initialized) => initialized,
        Err(error) => {
            drop(key_file);
            let _ = fs::remove_file(key_path);
            return Err(error.into());
        }
    };
    if let Err(error) = write_reserved_key_file(&mut key_file, key_path, &secret_key) {
        drop(vault);
        drop(key_file);
        let _ = fs::remove_file(vault_path);
        let _ = fs::remove_file(key_path);
        return Err(error);
    }

    println!("Vault: {}", vault_path.display());
    println!("Key file: {}", key_path.display());
    println!(
        "Public key fingerprint: {}",
        vault.public_key().short_fingerprint()
    );
    Ok(())
}

fn unlock(vault_path: &Path, key_path: &Path) -> anyhow::Result<Vault> {
    let master_password = read_password("Master Password: ")?;
    let key_material = read_key_file(key_path)?;
    Vault::open(vault_path, &master_password, key_material.trim()).map_err(Into::into)
}

fn read_password(prompt: &str) -> anyhow::Result<SecretString> {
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

fn read_key_file(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    fs::read_to_string(path)
        .map(Zeroizing::new)
        .with_context(|| format!("failed to read key file {}", path.display()))
}

fn reserve_key_file(path: &Path) -> anyhow::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .with_context(|| format!("failed to create key file {}", path.display()))
}

fn write_reserved_key_file(file: &mut File, path: &Path, secret_key: &str) -> anyhow::Result<()> {
    file.write_all(secret_key.as_bytes())
        .with_context(|| format!("failed to write key file {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to sync key file {}", path.display()))?;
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
        title,
        username,
        password: password.expose_secret().to_owned(),
        url,
        notes,
        updated_at_unix: i64::try_from(updated_at_unix.as_secs())
            .context("system timestamp exceeds supported range")?,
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
