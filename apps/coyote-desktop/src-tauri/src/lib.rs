// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use coyote_vault_daemon::{
    DaemonClient, DaemonClientError, DaemonRequest, DaemonResponse,
    ipc::{default_runtime_dir, default_state_dir},
    protocol::{FactorCredentials, RecipientKeyBundle, SensitiveString},
};
use tauri::{Manager, State};
use uuid::Uuid;

const MAX_TEXT_CHARS: usize = 64 * 1024;
const MAX_SECRET_BYTES: usize = 1024 * 1024;

pub struct DesktopState {
    runtime_dir: PathBuf,
    state_dir: PathBuf,
    vault_path: PathBuf,
    start_daemon: bool,
    spawn_lock: Mutex<()>,
    client_cache: Mutex<Option<Arc<DaemonClient>>>,
    clipboard_generation: Arc<AtomicU64>,
    clipboard_active: Arc<AtomicBool>,
}

impl DesktopState {
    fn new() -> Result<Self, String> {
        let runtime_dir = default_runtime_dir().map_err(command_error)?;
        let state_dir = default_state_dir().map_err(command_error)?;
        Ok(Self {
            runtime_dir,
            vault_path: state_dir.join("coyote.vault"),
            state_dir,
            start_daemon: true,
            spawn_lock: Mutex::new(()),
            client_cache: Mutex::new(None),
            clipboard_generation: Arc::new(AtomicU64::new(0)),
            clipboard_active: Arc::new(AtomicBool::new(false)),
        })
    }

    fn client(&self) -> Result<Arc<DaemonClient>, String> {
        if let Some(client) = self.cached_client() {
            return Ok(client);
        }
        let _guard = self
            .spawn_lock
            .lock()
            .map_err(|_| "daemon startup lock is unavailable".to_owned())?;
        if let Some(client) = self.cached_client() {
            return Ok(client);
        }
        if let Ok(client) = connect_verified(&self.runtime_dir) {
            return self.cache_client(client);
        }
        if !self.start_daemon {
            return Err("coyoted is not running or is not responding".into());
        }
        let executable = locate_daemon()?;
        let mut child = Command::new(executable)
            .arg("--runtime-dir")
            .arg(&self.runtime_dir)
            .arg("--state-dir")
            .arg(&self.state_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("failed to start coyoted: {error}"))?;
        for _ in 0..30 {
            if let Ok(client) = connect_verified(&self.runtime_dir) {
                return self.cache_client(client);
            }
            if let Some(status) = child
                .try_wait()
                .map_err(|error| format!("failed to inspect coyoted: {error}"))?
            {
                return Err(format!("coyoted exited before readiness: {status}"));
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        Err("coyoted did not answer an authenticated status request within 3 seconds".into())
    }

    fn cached_client(&self) -> Option<Arc<DaemonClient>> {
        let cached = self.client_cache.lock().ok()?.clone();
        match cached {
            Some(client) if client.has_current_capability() => Some(client),
            Some(_) => {
                self.invalidate_client();
                None
            }
            None => None,
        }
    }

    fn cache_client(&self, client: DaemonClient) -> Result<Arc<DaemonClient>, String> {
        let client = Arc::new(client);
        let mut cache = self
            .client_cache
            .lock()
            .map_err(|_| "daemon client cache is unavailable".to_owned())?;
        *cache = Some(Arc::clone(&client));
        Ok(client)
    }

    fn invalidate_client(&self) {
        if let Ok(mut cache) = self.client_cache.lock() {
            *cache = None;
        }
    }

    fn send(&self, request: DaemonRequest) -> Result<DaemonResponse, String> {
        let mut channel = match self.client()?.open_channel() {
            Ok(channel) => channel,
            Err(open_error) => {
                self.invalidate_client();
                self.client()?
                    .open_channel()
                    .map_err(|retry| format!("{open_error}; reconnect attempt: {retry}"))?
            }
        };
        if let Err(error) = channel.send_request(0, &request) {
            self.invalidate_client();
            return Err(command_error(error));
        }
        match channel.read_response_detailed(0) {
            Ok(response) => Ok(response),
            Err(DaemonClientError::Remote { kind, message }) => {
                Err(command_error(DaemonClientError::Remote { kind, message }))
            }
            Err(DaemonClientError::Vault(error)) => {
                self.invalidate_client();
                Err(command_error(error))
            }
        }
    }

    fn lock_and_scrub_on_close(&self) {
        if self.clipboard_active.swap(false, Ordering::SeqCst) {
            self.clipboard_generation.fetch_add(1, Ordering::SeqCst);
            let _ = native_clipboard_write(None);
        }
        if let Some(client) = self.cached_client() {
            let _ = client.request_detailed(&DaemonRequest::Lock { hard: false });
        }
    }
}

fn connect_verified(runtime_dir: &Path) -> Result<DaemonClient, String> {
    let client = DaemonClient::connect(runtime_dir)
        .map_err(|_| "coyoted runtime capability is unavailable".to_owned())?;
    client
        .request_detailed(&DaemonRequest::Status)
        .map_err(|_| "coyoted did not answer an authenticated status request".to_owned())?;
    Ok(client)
}

fn locate_daemon() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("COYOTED_BIN").map(PathBuf::from) {
        if path.is_file() {
            return Ok(path);
        }
        return Err("COYOTED_BIN does not identify a regular file".into());
    }
    let current = std::env::current_exe().map_err(|error| error.to_string())?;
    let name = if cfg!(windows) {
        "coyoted.exe"
    } else {
        "coyoted"
    };
    current
        .parent()
        .map(|directory| directory.join(name))
        .filter(|path| path.is_file())
        .ok_or_else(|| "coyoted was not found next to the desktop executable".into())
}

fn pipe_clipboard_command(mut command: Command, input: &[u8]) -> Result<(), String> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(command_error)?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "clipboard input stream is unavailable".to_owned())?;
    stdin.write_all(input).map_err(command_error)?;
    drop(stdin);
    let status = child.wait().map_err(command_error)?;
    if status.success() {
        Ok(())
    } else {
        Err("native clipboard command failed".into())
    }
}

#[cfg(target_os = "macos")]
fn native_clipboard_write(secret: Option<SensitiveString>) -> Result<(), String> {
    let input = secret.unwrap_or_default();
    pipe_clipboard_command(Command::new("/usr/bin/pbcopy"), input.as_str().as_bytes())
}

#[cfg(target_os = "windows")]
fn native_clipboard_write(secret: Option<SensitiveString>) -> Result<(), String> {
    let input = secret.unwrap_or_default();
    let operation = if secret_is_empty(&input) {
        "[System.Windows.Forms.Clipboard]::Clear();"
    } else {
        "$text = [Console]::In.ReadToEnd(); [System.Windows.Forms.Clipboard]::SetText($text);"
    };
    let script = format!("Add-Type -AssemblyName System.Windows.Forms; {operation}");
    let mut command = Command::new("powershell.exe");
    command.args(["-NoProfile", "-NonInteractive", "-STA", "-Command", &script]);
    pipe_clipboard_command(command, input.as_str().as_bytes())
}

#[cfg(target_os = "windows")]
fn secret_is_empty(secret: &SensitiveString) -> bool {
    secret.as_str().is_empty()
}

#[cfg(any(target_os = "linux", test))]
fn linux_clipboard_candidates(
    wayland_display: Option<&std::ffi::OsStr>,
    clearing: bool,
) -> Vec<(&'static str, &'static [&'static str])> {
    let mut candidates = Vec::with_capacity(3);
    if wayland_display.is_some_and(|value| !value.is_empty()) {
        let arguments: &'static [&'static str] = if clearing { &["--clear"] } else { &[] };
        candidates.push(("wl-copy", arguments));
    }
    candidates.push(("xclip", &["-selection", "clipboard"]));
    candidates.push(("xsel", &["--clipboard", "--input"]));
    candidates
}

#[cfg(target_os = "linux")]
fn native_clipboard_write(secret: Option<SensitiveString>) -> Result<(), String> {
    let input = secret.unwrap_or_default();
    let candidates = linux_clipboard_candidates(
        std::env::var_os("WAYLAND_DISPLAY").as_deref(),
        input.as_str().is_empty(),
    );
    let mut last_error = None;
    for (program, arguments) in candidates {
        let mut command = Command::new(program);
        command.args(arguments);
        match pipe_clipboard_command(command, input.as_str().as_bytes()) {
            Ok(()) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| "no native clipboard provider is available".into()))
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn native_clipboard_write(_secret: Option<SensitiveString>) -> Result<(), String> {
    Err("native clipboard is unsupported on this platform".into())
}

#[tauri::command]
fn copy_secret(state: State<'_, DesktopState>, secret: SensitiveString) -> Result<(), String> {
    if secret.as_str().len() > MAX_SECRET_BYTES {
        return Err("secret exceeds the size boundary".into());
    }
    native_clipboard_write(Some(secret))?;
    let generation = state.clipboard_generation.fetch_add(1, Ordering::SeqCst) + 1;
    state.clipboard_active.store(true, Ordering::SeqCst);
    let generations = Arc::clone(&state.clipboard_generation);
    let active = Arc::clone(&state.clipboard_active);
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(20));
        if generations.load(Ordering::SeqCst) == generation && active.swap(false, Ordering::SeqCst)
        {
            let _ = native_clipboard_write(None);
        }
    });
    Ok(())
}

#[tauri::command]
fn clear_clipboard(state: State<'_, DesktopState>) -> Result<(), String> {
    state.clipboard_generation.fetch_add(1, Ordering::SeqCst);
    state.clipboard_active.store(false, Ordering::SeqCst);
    native_clipboard_write(None)
}

#[tauri::command]
fn choose_file() -> Result<Option<PathBuf>, String> {
    native_dialog(false, None)
}

#[tauri::command]
fn choose_save_file(default_name: Option<String>) -> Result<Option<PathBuf>, String> {
    if let Some(name) = default_name.as_deref()
        && (name.is_empty()
            || name.chars().count() > 255
            || name.chars().any(char::is_control)
            || name.contains('/')
            || name.contains('\\'))
    {
        return Err("invalid default filename".into());
    }
    native_dialog(true, default_name)
}

fn native_dialog(save: bool, default_name: Option<String>) -> Result<Option<PathBuf>, String> {
    native_dialog_for_platform(save, default_name)
}

#[cfg(target_os = "macos")]
fn native_dialog_for_platform(
    save: bool,
    default_name: Option<String>,
) -> Result<Option<PathBuf>, String> {
    let script = if save {
        r#"
ObjC.import('Foundation');
const app = Application.currentApplication();
app.includeStandardAdditions = true;
const raw = $.NSProcessInfo.processInfo.environment.objectForKey('COYOTE_DIALOG_NAME');
const defaultName = raw.isNil() ? 'coyote-output' : ObjC.unwrap(raw);
try {
    const selected = app.chooseFileName({ withPrompt: 'Choose a new Coyote destination', defaultName });
    selected.toString();
} catch (error) {
    if (error.errorNumber === -128) { ''; } else { throw error; }
}
"#
    } else {
        r#"
ObjC.import('Foundation');
const app = Application.currentApplication();
app.includeStandardAdditions = true;
try {
    const selected = app.chooseFile({ withPrompt: 'Choose a Coyote file' });
    selected.toString();
} catch (error) {
    if (error.errorNumber === -128) { ''; } else { throw error; }
}
"#
    };
    let output = Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-e", script])
        .env(
            "COYOTE_DIALOG_NAME",
            default_name.unwrap_or_else(|| "coyote-output".into()),
        )
        .output()
        .map_err(command_error)?;
    dialog_output(output)
}

#[cfg(target_os = "windows")]
fn native_dialog_for_platform(
    save: bool,
    default_name: Option<String>,
) -> Result<Option<PathBuf>, String> {
    let script = r#"
Add-Type -AssemblyName System.Windows.Forms;
[Console]::OutputEncoding = [Text.UTF8Encoding]::new();
$dialog = if ($env:COYOTE_DIALOG_SAVE -eq '1') {
    New-Object System.Windows.Forms.SaveFileDialog;
} else {
    New-Object System.Windows.Forms.OpenFileDialog;
};
if ($env:COYOTE_DIALOG_SAVE -eq '1') {
    $dialog.FileName = $env:COYOTE_DIALOG_NAME;
    $dialog.OverwritePrompt = $false;
} else {
    $dialog.CheckFileExists = $true;
};
$dialog.CheckPathExists = $true;
if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.FileName);
};
$dialog.Dispose();
"#;
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-STA", "-Command", script])
        .env("COYOTE_DIALOG_SAVE", if save { "1" } else { "0" })
        .env(
            "COYOTE_DIALOG_NAME",
            default_name.unwrap_or_else(|| "coyote-output".into()),
        )
        .output()
        .map_err(command_error)?;
    dialog_output(output)
}

#[cfg(target_os = "linux")]
fn native_dialog_for_platform(
    save: bool,
    default_name: Option<String>,
) -> Result<Option<PathBuf>, String> {
    let default_name = default_name.unwrap_or_else(|| "coyote-output".into());
    let mut zenity = Command::new("zenity");
    zenity.arg("--file-selection");
    if save {
        zenity
            .arg("--save")
            .arg(format!("--filename={default_name}"));
    }
    match zenity.output() {
        Ok(output) => dialog_output(output),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut kdialog = Command::new("kdialog");
            kdialog.arg(if save {
                "--getsavefilename"
            } else {
                "--getopenfilename"
            });
            if save {
                let default_path = std::env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("/tmp"))
                    .join(&default_name);
                kdialog.arg(default_path);
            }
            kdialog
                .output()
                .map_err(command_error)
                .and_then(dialog_output)
        }
        Err(error) => Err(command_error(error)),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn native_dialog_for_platform(
    _save: bool,
    _default_name: Option<String>,
) -> Result<Option<PathBuf>, String> {
    Err("native file dialogs are unsupported on this platform".into())
}

fn dialog_output(output: std::process::Output) -> Result<Option<PathBuf>, String> {
    if !output.status.success() {
        if output.status.code() == Some(1) {
            return Ok(None);
        }
        return Err("native file dialog failed".into());
    }
    let selected = String::from_utf8(output.stdout).map_err(command_error)?;
    let selected = selected.trim();
    if selected.is_empty() {
        Ok(None)
    } else {
        path(PathBuf::from(selected)).map(Some)
    }
}

#[tauri::command]
fn load_public_key(path: PathBuf) -> Result<RecipientKeyBundle, String> {
    let path = self::path(path)?;
    let metadata = std::fs::metadata(&path).map_err(command_error)?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 4 * 1024 * 1024 {
        return Err(
            "public-key input must be a non-empty regular file no larger than 4 MiB".into(),
        );
    }
    let bytes = std::fs::read(path).map_err(command_error)?;
    let bundle: RecipientKeyBundle = serde_json::from_slice(&bytes)
        .map_err(|_| "invalid recipient public-key JSON".to_owned())?;
    bundle.to_public_key().map_err(command_error)?;
    Ok(bundle)
}

#[tauri::command]
fn save_public_key(state: State<'_, DesktopState>, out_path: PathBuf) -> Result<PathBuf, String> {
    let out_path = path(out_path)?;
    if out_path.symlink_metadata().is_ok() {
        return Err("refusing to overwrite an existing public-key output".into());
    }
    if out_path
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
                "kdbx",
                "auth",
                "sock",
            ]
            .iter()
            .any(|protected| extension.eq_ignore_ascii_case(protected))
        })
    {
        return Err("public-key output uses a protected file extension".into());
    }
    let response = send(&state, DaemonRequest::ExportPubkey)?;
    let public_key = match &response {
        DaemonResponse::PublicKey { public_key } => public_key,
        _ => return Err("unexpected daemon response to public-key export".into()),
    };
    let mut json = serde_json::to_string_pretty(public_key).map_err(command_error)?;
    json.push('\n');
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&out_path).map_err(command_error)?;
    file.write_all(json.as_bytes()).map_err(command_error)?;
    file.sync_all().map_err(command_error)?;
    Ok(out_path)
}

fn command_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn send(state: &DesktopState, request: DaemonRequest) -> Result<DaemonResponse, String> {
    state.send(request)
}

fn required_text(value: String, field: &str, maximum: usize) -> Result<String, String> {
    if value.is_empty() || value.chars().count() > maximum {
        return Err(format!("{field} is empty or too large"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{field} contains control characters"));
    }
    Ok(value)
}

fn optional_text(value: Option<String>, maximum: usize) -> Result<Option<String>, String> {
    value
        .map(|value| {
            if value.chars().count() > maximum
                || value.chars().any(|character| {
                    character.is_control() && character != '\n' && character != '\t'
                })
            {
                Err("text field is too large or contains invalid controls".to_owned())
            } else {
                Ok(value)
            }
        })
        .transpose()
}

fn secret(value: SensitiveString, allow_empty: bool) -> Result<SensitiveString, String> {
    if value.as_str().len() > MAX_SECRET_BYTES || (!allow_empty && value.as_str().is_empty()) {
        return Err("secret is empty or exceeds the size boundary".into());
    }
    Ok(value)
}

fn path(value: PathBuf) -> Result<PathBuf, String> {
    if value.as_os_str().is_empty()
        || value
            .as_os_str()
            .to_string_lossy()
            .chars()
            .any(char::is_control)
    {
        Err("path is empty or contains control characters".into())
    } else if value.is_absolute() {
        Ok(value)
    } else {
        std::env::current_dir()
            .map(|directory| directory.join(&value))
            .map_err(|error| error.to_string())
    }
}

fn credentials(
    password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    default_keyfile_path: Option<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<FactorCredentials, String> {
    let keyfile_paths = keyfile_paths
        .into_iter()
        .map(path)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(FactorCredentials {
        master_password: secret(password, false)?,
        keyfile_paths,
        default_keyfile_path,
        use_yubikey,
        yubikey_serial,
        fido2_pin: fido2_pin.map(|pin| secret(pin, true)).transpose()?,
    })
}

fn default_keyfile_path(state: &DesktopState, keyfile_paths: &[PathBuf]) -> Option<PathBuf> {
    let default = state.state_dir.join("coyote.key");
    if keyfile_paths.is_empty() && default.is_file() {
        Some(default)
    } else {
        None
    }
}

#[tauri::command]
fn ensure_daemon(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    send(&state, DaemonRequest::Status)
}

#[tauri::command]
fn daemon_status(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    send(&state, DaemonRequest::Status)
}

#[tauri::command]
fn init_vault(
    state: State<'_, DesktopState>,
    master_password: SensitiveString,
    label: String,
    vault_path: Option<PathBuf>,
    keyfile_path: Option<PathBuf>,
    generate_keyfile: bool,
) -> Result<DaemonResponse, String> {
    let vault_path = vault_path
        .map(path)
        .transpose()?
        .unwrap_or_else(|| state.vault_path.clone());
    let keyfile_path = keyfile_path
        .map(path)
        .transpose()?
        .or_else(|| Some(state.state_dir.join("coyote.key")));
    send(
        &state,
        DaemonRequest::InitVault {
            vault_path,
            master_password: secret(master_password, false)?,
            label: required_text(label, "slot label", 64)?,
            keyfile_path,
            generate_keyfile,
        },
    )
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn unlock_vault(
    state: State<'_, DesktopState>,
    master_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    vault_path: Option<PathBuf>,
) -> Result<DaemonResponse, String> {
    let vault_path = vault_path
        .map(path)
        .transpose()?
        .unwrap_or_else(|| state.vault_path.clone());
    let default_keyfile_path = default_keyfile_path(&state, &keyfile_paths);
    let credentials = credentials(
        master_password,
        keyfile_paths,
        default_keyfile_path,
        use_yubikey,
        yubikey_serial,
        fido2_pin,
    )?;
    send(
        &state,
        DaemonRequest::UnlockWithFactors {
            vault_path,
            credentials,
            target_slot_id: None,
        },
    )
}

#[tauri::command]
fn unlock_biometric(
    state: State<'_, DesktopState>,
    slot_id: Option<Uuid>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    vault_path: Option<PathBuf>,
) -> Result<DaemonResponse, String> {
    let vault_path = vault_path
        .map(path)
        .transpose()?
        .unwrap_or_else(|| state.vault_path.clone());
    send(
        &state,
        DaemonRequest::UnlockWithBiometric {
            vault_path,
            slot_id,
            yubikey_serial,
            fido2_pin: fido2_pin.map(|pin| secret(pin, true)).transpose()?,
        },
    )
}

#[tauri::command]
fn lock_vault(state: State<'_, DesktopState>, hard: bool) -> Result<DaemonResponse, String> {
    send(&state, DaemonRequest::Lock { hard })
}

#[tauri::command]
fn list_items(
    state: State<'_, DesktopState>,
    folder_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    list_items_impl(&state, folder_id)
}

fn list_items_impl(
    state: &DesktopState,
    folder_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    send(state, DaemonRequest::ListItems { folder_id })
}

#[tauri::command]
fn get_item(
    state: State<'_, DesktopState>,
    id: Uuid,
    reveal: bool,
) -> Result<DaemonResponse, String> {
    send(&state, DaemonRequest::GetItem { id, reveal })
}

#[tauri::command]
fn add_item(
    state: State<'_, DesktopState>,
    title: String,
    username: String,
    password: SensitiveString,
    url: Option<String>,
    notes: Option<String>,
    folder_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::AddItem {
            title: required_text(title, "title", 4096)?,
            username: required_text(username, "username", 4096)?,
            password: secret(password, true)?,
            url: optional_text(url, MAX_TEXT_CHARS)?,
            notes: optional_text(notes, MAX_TEXT_CHARS)?,
            folder_id,
        },
    )
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn update_item(
    state: State<'_, DesktopState>,
    id: Uuid,
    title: String,
    username: String,
    password: SensitiveString,
    url: Option<String>,
    notes: Option<String>,
    folder_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::UpdateItem {
            id,
            title: required_text(title, "title", 4096)?,
            username: required_text(username, "username", 4096)?,
            password: secret(password, true)?,
            url: optional_text(url, MAX_TEXT_CHARS)?,
            notes: optional_text(notes, MAX_TEXT_CHARS)?,
            folder_id,
        },
    )
}

#[tauri::command]
fn delete_item(state: State<'_, DesktopState>, id: Uuid) -> Result<DaemonResponse, String> {
    send(&state, DaemonRequest::DeleteItem { id })
}

#[tauri::command]
fn list_files(
    state: State<'_, DesktopState>,
    folder_id: Option<Uuid>,
    attached_to: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::ListFiles {
            folder_id,
            attached_to,
        },
    )
}

#[tauri::command]
fn add_file(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
    filename: String,
    mime_type: Option<String>,
    notes: Option<String>,
    folder_id: Option<Uuid>,
    parent_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::AddFileFromPath {
            input_path: path(input_path)?,
            filename: required_text(filename, "filename", 255)?,
            mime_type: mime_type.unwrap_or_else(|| "application/octet-stream".into()),
            notes: optional_text(notes, MAX_TEXT_CHARS)?,
            folder_id,
            parent_id,
        },
    )
}

#[tauri::command]
fn save_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
    dest_path: PathBuf,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::SaveFileToPath {
            file_id,
            dest_path: path(dest_path)?,
        },
    )
}

#[tauri::command]
fn update_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
    filename: String,
    mime_type: String,
    notes: Option<String>,
    folder_id: Option<Uuid>,
    parent_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::UpdateFileMetadata {
            file_id,
            filename: required_text(filename, "filename", 255)?,
            mime_type: required_text(mime_type, "MIME type", 127)?,
            notes: optional_text(notes, MAX_TEXT_CHARS)?,
            folder_id,
            parent_id,
        },
    )
}

#[tauri::command]
fn replace_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
    input_path: PathBuf,
    filename: Option<String>,
    mime_type: Option<String>,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::ReplaceFileFromPath {
            file_id,
            input_path: path(input_path)?,
            filename: filename
                .map(|value| required_text(value, "filename", 255))
                .transpose()?,
            mime_type: mime_type
                .map(|value| required_text(value, "MIME type", 127))
                .transpose()?,
        },
    )
}

#[tauri::command]
fn delete_file(state: State<'_, DesktopState>, file_id: Uuid) -> Result<DaemonResponse, String> {
    send(&state, DaemonRequest::DeleteFile { file_id })
}

#[tauri::command]
fn list_folders(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    send(&state, DaemonRequest::ListSharedFolders)
}

#[tauri::command]
fn create_folder(state: State<'_, DesktopState>, name: String) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::CreateSharedFolder {
            name: required_text(name, "folder name", 256)?,
        },
    )
}

#[tauri::command]
fn invite_folder_member(
    state: State<'_, DesktopState>,
    folder_id: Uuid,
    member_label: String,
    recipient: RecipientKeyBundle,
    out_path: PathBuf,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::InviteFolderMemberToPath {
            folder_id,
            member_label: required_text(member_label, "member label", 64)?,
            recipient,
            out_path: path(out_path)?,
        },
    )
}

#[tauri::command]
fn accept_folder_invite(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::AcceptFolderInviteFromPath {
            input_path: path(input_path)?,
        },
    )
}

#[tauri::command]
fn sync_out_folder(
    state: State<'_, DesktopState>,
    folder_id: Uuid,
    out_path: PathBuf,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::SyncOutFolderToPath {
            folder_id,
            out_path: path(out_path)?,
        },
    )
}

#[tauri::command]
fn sync_in_folder(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::SyncInFolderFromPath {
            input_path: path(input_path)?,
        },
    )
}

#[tauri::command]
fn sync_export(
    state: State<'_, DesktopState>,
    out_path: PathBuf,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::SyncExportToPath {
            out_path: path(out_path)?,
        },
    )
}

#[tauri::command]
fn sync_merge(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::SyncMergeFromPath {
            input_path: path(input_path)?,
        },
    )
}

#[tauri::command]
fn list_slots(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    send(&state, DaemonRequest::ListSlots)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn enroll_biometric(
    state: State<'_, DesktopState>,
    device_label: String,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    let default_keyfile_path = default_keyfile_path(&state, &keyfile_paths);
    send(
        &state,
        DaemonRequest::EnrollBiometricSlot {
            device_label: required_text(device_label, "device label", 64)?,
            current: credentials(
                current_password,
                keyfile_paths,
                default_keyfile_path,
                use_yubikey,
                yubikey_serial,
                fido2_pin,
            )?,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            new_fido2_pin: new_fido2_pin.map(|pin| secret(pin, true)).transpose()?,
        },
    )
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn revoke_slot(
    state: State<'_, DesktopState>,
    slot_id: Uuid,
    allow_active: bool,
    biometric: bool,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    let default_keyfile_path = default_keyfile_path(&state, &keyfile_paths);
    let current = credentials(
        current_password,
        keyfile_paths,
        default_keyfile_path,
        use_yubikey,
        yubikey_serial,
        fido2_pin,
    )?;
    let request = if biometric {
        DaemonRequest::RevokeBiometricSlot {
            slot_id,
            allow_active,
            current,
        }
    } else {
        DaemonRequest::RevokeSlot {
            slot_id,
            allow_active,
            current,
        }
    };
    send(&state, request)
}

pub fn run() -> Result<(), tauri::Error> {
    let state = DesktopState::new()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::NotFound, error))?;
    let app = tauri::Builder::default()
        .manage(state)
        .setup(|app| {
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Regular);
            let window = app.get_webview_window("main").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "main window was not created")
            })?;
            let app_handle = app.app_handle().clone();
            #[cfg(target_os = "macos")]
            let event_window = window.clone();
            window.on_window_event(move |event| {
                #[cfg(target_os = "macos")]
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    app_handle.state::<DesktopState>().lock_and_scrub_on_close();
                    api.prevent_close();
                    let _ = event_window.hide();
                }
                #[cfg(not(target_os = "macos"))]
                if matches!(event, tauri::WindowEvent::CloseRequested { .. }) {
                    app_handle.state::<DesktopState>().lock_and_scrub_on_close();
                    app_handle.exit(0);
                }
            });
            window.show()?;
            window.set_focus()?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            ensure_daemon,
            choose_file,
            choose_save_file,
            load_public_key,
            save_public_key,
            copy_secret,
            clear_clipboard,
            daemon_status,
            init_vault,
            unlock_vault,
            unlock_biometric,
            lock_vault,
            list_items,
            get_item,
            add_item,
            update_item,
            delete_item,
            list_files,
            add_file,
            save_file,
            update_file,
            replace_file,
            delete_file,
            list_folders,
            create_folder,
            invite_folder_member,
            accept_folder_invite,
            sync_out_folder,
            sync_in_folder,
            sync_export,
            sync_merge,
            list_slots,
            enroll_biometric,
            revoke_slot
        ])
        .build(tauri::generate_context!())?;
    app.run(|app_handle, event| {
        #[cfg(target_os = "macos")]
        match event {
            tauri::RunEvent::Reopen { .. } => {
                if let Some(window) = app_handle.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
            tauri::RunEvent::Exit => {
                app_handle.state::<DesktopState>().lock_and_scrub_on_close();
            }
            _ => {}
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (app_handle, event);
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use coyote_vault_daemon::{DaemonServer, ServerConfig, biometrics::SimulatedBiometricProvider};
    use tempfile::TempDir;

    use super::{
        DesktopState, connect_verified, dialog_output, linux_clipboard_candidates, list_items_impl,
        optional_text, path, required_text, secret,
    };
    use coyote_vault_daemon::protocol::SensitiveString;

    #[test]
    fn input_sanitization_rejects_controls_and_oversized_fields() {
        assert!(required_text("bad\u{1b}title".into(), "title", 100).is_err());
        assert!(required_text(String::new(), "title", 100).is_err());
        assert!(required_text("x".repeat(101), "title", 100).is_err());
        assert!(optional_text(Some("line one\nline two".into()), 100).is_ok());
        assert!(optional_text(Some("bad\u{0}".into()), 100).is_err());
        assert!(secret(SensitiveString::new(""), false).is_err());
        assert!(secret(SensitiveString::new("x".repeat(1_048_577)), true).is_err());
        let resolved = path(std::path::PathBuf::from("relative.vault")).unwrap();
        assert!(resolved.is_absolute());
        assert!(resolved.ends_with("relative.vault"));
    }

    #[test]
    fn linux_clipboard_candidates_follow_wayland_and_clearing_state() {
        for candidates in [
            linux_clipboard_candidates(None, false),
            linux_clipboard_candidates(Some(std::ffi::OsStr::new("")), false),
        ] {
            assert!(!candidates.iter().any(|(program, _)| *program == "wl-copy"));
            assert_eq!(candidates.len(), 2);
        }
        let wayland = linux_clipboard_candidates(Some(std::ffi::OsStr::new("wayland-0")), true);
        assert_eq!(wayland.first(), Some(&("wl-copy", &["--clear"][..])));
        assert_eq!(wayland.len(), 3);
    }

    #[test]
    fn native_dialog_uses_the_correct_platform_output_stream() {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt;
        let stdout: &[u8] = if cfg!(windows) {
            br"C:\stdout"
        } else {
            b"/tmp/stdout"
        };
        let output = std::process::Output {
            status: ExitStatusExt::from_raw(0),
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
        };
        let selected = dialog_output(output).unwrap().unwrap();
        assert!(selected.ends_with("stdout"));
    }

    #[test]
    fn stale_auth_capability_is_not_treated_as_a_live_daemon() {
        let directory = TempDir::new().unwrap();
        let runtime = directory.path().join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        #[cfg(unix)]
        let endpoint = {
            let socket = coyote_vault_daemon::ipc::socket_path(&runtime);
            std::fs::write(&socket, b"stale socket placeholder").unwrap();
            socket.display().to_string()
        };
        #[cfg(windows)]
        let endpoint = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().to_string()
        };
        let auth = coyote_vault_daemon::protocol::AuthBootstrapFile {
            version: 1,
            pid: std::process::id(),
            endpoint,
            ipc_key_base64: "A".repeat(43),
        };
        std::fs::write(
            coyote_vault_daemon::ipc::auth_file_path(&runtime),
            serde_json::to_vec(&auth).unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                coyote_vault_daemon::ipc::auth_file_path(&runtime),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        assert!(coyote_vault_daemon::DaemonClient::connect(&runtime).is_ok());
        assert!(connect_verified(&runtime).is_err());
    }

    #[test]
    fn locked_state_errors_are_opaque() {
        let directory = TempDir::new().unwrap();
        let mut config = ServerConfig::new(
            directory.path().join("runtime"),
            directory.path().join("state"),
        )
        .unwrap();
        config.set_kdf_costs(19_456, 3, 4).unwrap();
        config.idle_timeout = Duration::from_secs(60);
        let _server =
            DaemonServer::start(config, Arc::new(SimulatedBiometricProvider::new())).unwrap();
        let state = DesktopState {
            runtime_dir: directory.path().join("runtime"),
            state_dir: directory.path().join("state"),
            vault_path: directory.path().join("test.vault"),
            start_daemon: false,
            spawn_lock: std::sync::Mutex::new(()),
            client_cache: std::sync::Mutex::new(None),
            clipboard_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            clipboard_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let error = list_items_impl(&state, None).err().unwrap();
        assert_eq!(error, "authentication failed or vault data tampered");
        assert!(!error.contains("DEK"));
    }

    #[test]
    fn sensitive_string_is_a_transparent_json_string_only() {
        let parsed: SensitiveString = serde_json::from_str("\"secret\"").unwrap();
        assert_eq!(parsed.as_str(), "secret");
        assert!(serde_json::from_str::<SensitiveString>("{\"0\":\"secret\"}").is_err());
        assert!(serde_json::from_str::<SensitiveString>("42").is_err());
        assert!(serde_json::from_str::<SensitiveString>("null").is_err());
    }

    #[test]
    fn reconnect_does_not_duplicate_a_mutating_request() {
        let directory = TempDir::new().unwrap();
        let runtime = directory.path().join("runtime");
        let state_dir = directory.path().join("state");
        let vault_path = directory.path().join("test.vault");
        let keyfile_path = directory.path().join("vault.key");
        let mut config = ServerConfig::new(runtime.clone(), state_dir.clone()).unwrap();
        config.set_kdf_costs(19_456, 3, 4).unwrap();
        config.idle_timeout = Duration::from_secs(60);
        let mut first =
            DaemonServer::start(config, Arc::new(SimulatedBiometricProvider::new())).unwrap();
        let client = coyote_vault_daemon::DaemonClient::connect(&runtime).unwrap();
        client
            .request(&coyote_vault_daemon::DaemonRequest::InitVault {
                vault_path: vault_path.clone(),
                master_password: SensitiveString::new("test master password"),
                label: "primary".into(),
                keyfile_path: Some(keyfile_path.clone()),
                generate_keyfile: true,
            })
            .unwrap();
        let state = DesktopState {
            runtime_dir: runtime.clone(),
            state_dir,
            vault_path: vault_path.clone(),
            start_daemon: false,
            spawn_lock: std::sync::Mutex::new(()),
            client_cache: std::sync::Mutex::new(None),
            clipboard_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            clipboard_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        state
            .cache_client(coyote_vault_daemon::DaemonClient::connect(&runtime).unwrap())
            .unwrap();
        first.stop();

        let mut config =
            ServerConfig::new(runtime.clone(), directory.path().join("state")).unwrap();
        config.set_kdf_costs(19_456, 3, 4).unwrap();
        config.idle_timeout = Duration::from_secs(60);
        let _second =
            DaemonServer::start(config, Arc::new(SimulatedBiometricProvider::new())).unwrap();
        coyote_vault_daemon::DaemonClient::connect(&runtime)
            .unwrap()
            .request(&coyote_vault_daemon::DaemonRequest::UnlockWithFactors {
                vault_path,
                credentials: coyote_vault_daemon::protocol::FactorCredentials {
                    master_password: SensitiveString::new("test master password"),
                    keyfile_paths: vec![keyfile_path],
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
                target_slot_id: None,
            })
            .unwrap();
        let added = state.send(coyote_vault_daemon::DaemonRequest::AddItem {
            title: "only once".into(),
            username: "alice".into(),
            password: SensitiveString::new("entry secret"),
            url: None,
            notes: None,
            folder_id: None,
        });
        match added {
            Ok(coyote_vault_daemon::DaemonResponse::ItemAdded { .. }) => {}
            Ok(_) => panic!("unexpected daemon response"),
            Err(error) => panic!("add after reconnect failed: {error}"),
        }
        let items = state.send(coyote_vault_daemon::DaemonRequest::ListItems { folder_id: None });
        assert!(matches!(
            items,
            Ok(coyote_vault_daemon::DaemonResponse::Items { ref items }) if items.len() == 1
        ));
    }
}
