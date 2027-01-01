// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Browser extension pairing & Native Messaging host installation, built-in `ssh-agent`
//! controls, OS biometric slot commands, `coyoted` daemon lifecycle controls, Lookout
//! security audits, and `.kdbx`/`.1pux`/`.csv`/FIDO `CXF` import & export commands.
//!
//! Preserves thin TTY client delegation to `coyoted` IPC, protected output path checks,
//! and `--no-default-features` compatibility.

use super::*;

/// Handles `coyote ssh-agent status|enable|disable|env|authorize <id>`.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `command` - Selected [`SshAgentCommand`] variant.
///
/// # Returns
/// `Ok(())` on success, or an error if daemon IPC or Step-Up authorization fails.
pub(crate) fn ssh_agent_command(cli: &Cli, command: &SshAgentCommand) -> anyhow::Result<()> {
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
pub(crate) fn biometric_command(cli: &Cli, command: &BiometricCommand) -> anyhow::Result<()> {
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
pub(crate) fn daemon_command(cli: &Cli, command: &DaemonCommand) -> anyhow::Result<()> {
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
pub(crate) fn validate_cli_kdbx_paths(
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
pub(crate) fn import_kdbx_cli(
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
pub(crate) fn validate_cli_cxf_path(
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
pub(crate) fn import_cxf_cli(cli: &Cli, input_path: &Path, dry_run: bool) -> anyhow::Result<()> {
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
pub(crate) fn import_1pux_cli(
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
pub(crate) fn lookout_cli(cli: &Cli, biometric: bool) -> anyhow::Result<()> {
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
pub(crate) fn validate_new_cli_output(path: &Path) -> anyhow::Result<PathBuf> {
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
pub(crate) fn validate_cli_export_destination(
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
pub(crate) fn require_existing_vault_file(path: &Path) -> anyhow::Result<()> {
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
pub(crate) fn validate_export_target(
    cli: &Cli,
    resolved_out: &Path,
    biometric: bool,
) -> anyhow::Result<()> {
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
pub(crate) fn export_vault_cli(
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

/// Dispatches `coyote browser` subcommands (`pair`, `list`, `revoke`, and `install-host`).
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments providing `--runtime-dir` when specified.
/// * `command` - Target [`BrowserCommand`] variant.
///
/// # Returns
/// * `Ok(())` on completion, or an `anyhow::Error` if `coyoted` is offline/locked or manifest installation fails.
pub(crate) fn browser_command(cli: &Cli, command: &BrowserCommand) -> anyhow::Result<()> {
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
