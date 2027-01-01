// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Trusted Contact Emergency Recovery ceremonies, Guardian pass approvals, ephemeral
//! emergency daemon bootstrapping, and Emergency Distress PIN commands for `coyote`.
//!
//! Enforces non-biometric human authorization, SAS fingerprint verification, and
//! zero-leakage armored token file handling.

use super::*;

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
pub(crate) fn distress_command(cli: &Cli, command: &DistressCommand) -> anyhow::Result<()> {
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

/// RAII guard stopping an ephemeral in-process `DaemonServer` and deleting its private socket directory.
pub(crate) struct EphemeralEmergencyDaemon {
    pub(crate) server: Option<coyote_vault_daemon::DaemonServer>,
    pub(crate) runtime_dir: PathBuf,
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
pub(crate) fn connect_or_spawn_emergency_daemon(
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
pub(crate) fn flush_ephemeral_emergency_sync(
    client: &DaemonClient,
    guard: &Option<EphemeralEmergencyDaemon>,
) {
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
pub(crate) fn ensure_unlocked_and_collect_human_creds(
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
pub(crate) fn ensure_unlocked_with_password_line(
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
pub(crate) fn ensure_emergency_daemon_unlocked(
    cli: &Cli,
    client: &DaemonClient,
) -> anyhow::Result<()> {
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
pub(crate) fn read_armored_token_input(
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
pub(crate) fn validate_emergency_token_output_path(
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
pub(crate) fn validate_emergency_challenges_dir(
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
pub(crate) fn write_emergency_token_file(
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
pub(crate) fn format_grouped_fingerprint(fp: &str) -> String {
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
pub(crate) fn emergency_command(cli: &Cli, command: &EmergencyCommand) -> anyhow::Result<()> {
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

/// Executes or resumes the pre-auth Trusted Contact Emergency Recovery ceremony on the recovering
/// device (`Begin` -> `ApplyLocator` -> `SubmitShareReply` -> `Complete` -> `FinalizeRecoveryKitRotation`).
///
/// # Arguments
/// * `cli` - Parsed global CLI arguments.
/// * `opts` - [`EmergencyRecoverCliOptions`] specifying `data_dir`, token files, and new credential targets.
///
/// # Returns
/// `Ok(())` on step completion or full vault recovery, or an `anyhow::Error`.
pub(crate) fn emergency_recover_cli(
    cli: &Cli,
    opts: EmergencyRecoverCliOptions<'_>,
) -> anyhow::Result<()> {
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
