// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use tauri::{Manager, State};
use uuid::Uuid;
use vault_daemon::{
    DaemonClient, DaemonClientError, DaemonRequest, DaemonResponse,
    ipc::{default_runtime_dir, default_state_dir},
    protocol::{FactorCredentials, RecipientKeyBundle, SensitiveString},
};

const MAX_TEXT_CHARS: usize = 64 * 1024;
const MAX_SECRET_BYTES: usize = 1024 * 1024;

pub struct DesktopState {
    runtime_dir: PathBuf,
    state_dir: PathBuf,
    vault_path: PathBuf,
    start_daemon: bool,
    spawn_lock: Mutex<()>,
    client_cache: Mutex<Option<Arc<DaemonClient>>>,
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
        self.client_cache.lock().ok()?.clone()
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
        "const app = Application.currentApplication(); app.includeStandardAdditions = true; const selected = app.chooseFileName({ withPrompt: 'Choose a new Coyote destination', defaultName: $.NSProcessInfo.processInfo.environment.objectForKey('COYOTE_DIALOG_NAME').js }); console.log(selected.toString());"
    } else {
        "const app = Application.currentApplication(); app.includeStandardAdditions = true; const selected = app.chooseFile({ withPrompt: 'Choose a Coyote file' }); console.log(selected.toString());"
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
                kdialog.arg(&default_name);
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
    let bytes = if cfg!(target_os = "macos") {
        output.stderr
    } else {
        output.stdout
    };
    let selected = String::from_utf8(bytes).map_err(command_error)?;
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

fn command_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn send(state: &DesktopState, request: DaemonRequest) -> Result<DaemonResponse, String> {
    let first = state.client()?.request_detailed(&request);
    match first {
        Err(DaemonClientError::Vault(error)) => {
            state.invalidate_client();
            state
                .client()?
                .request_detailed(&request)
                .map_err(command_error)
                .map_err(|retry| format!("{error}; reconnect attempt: {retry}"))
        }
        result => result.map_err(command_error),
    }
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

fn secret(value: String, allow_empty: bool) -> Result<SensitiveString, String> {
    if value.len() > MAX_SECRET_BYTES || (!allow_empty && value.is_empty()) {
        return Err("secret is empty or exceeds the size boundary".into());
    }
    Ok(SensitiveString::new(value))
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
    password: String,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<String>,
) -> Result<FactorCredentials, String> {
    Ok(FactorCredentials {
        master_password: secret(password, false)?,
        keyfile_paths: keyfile_paths
            .into_iter()
            .map(path)
            .collect::<Result<Vec<_>, _>>()?,
        use_yubikey,
        yubikey_serial,
        fido2_pin: fido2_pin.map(|pin| secret(pin, true)).transpose()?,
    })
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
    master_password: String,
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
    master_password: String,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<String>,
    vault_path: Option<PathBuf>,
) -> Result<DaemonResponse, String> {
    let vault_path = vault_path
        .map(path)
        .transpose()?
        .unwrap_or_else(|| state.vault_path.clone());
    let keyfile_paths = if keyfile_paths.is_empty() {
        let default_keyfile = state.state_dir.join("coyote.key");
        if default_keyfile.is_file() {
            vec![default_keyfile]
        } else {
            Vec::new()
        }
    } else {
        keyfile_paths
    };
    let credentials = credentials(
        master_password,
        keyfile_paths,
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
    fido2_pin: Option<String>,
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
    password: String,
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
    password: String,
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
    current_password: String,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<String>,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
) -> Result<DaemonResponse, String> {
    send(
        &state,
        DaemonRequest::EnrollBiometricSlot {
            device_label: required_text(device_label, "device label", 64)?,
            current: credentials(
                current_password,
                keyfile_paths,
                use_yubikey,
                yubikey_serial,
                fido2_pin,
            )?,
            yubikey_slot,
            yubikey_fido2,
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
    current_password: String,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<String>,
) -> Result<DaemonResponse, String> {
    let current = credentials(
        current_password,
        keyfile_paths,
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
        .setup(|app| {
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Regular);
            let window = app.get_webview_window("main").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "main window was not created")
            })?;
            let app_handle = app.app_handle().clone();
            window.on_window_event(move |event| {
                if matches!(event, tauri::WindowEvent::CloseRequested { .. }) {
                    app_handle.exit(0);
                }
            });
            window.show()?;
            window.set_focus()?;
            Ok(())
        })
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            ensure_daemon,
            choose_file,
            choose_save_file,
            load_public_key,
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
    app.run(|_app, _event| {
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen { .. } = _event
            && let Some(window) = _app.get_webview_window("main")
        {
            let _ = window.show();
            let _ = window.set_focus();
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use tempfile::TempDir;
    use vault_daemon::{DaemonServer, ServerConfig, biometrics::SimulatedBiometricProvider};

    use super::{
        DesktopState, connect_verified, dialog_output, list_items_impl, optional_text, path,
        required_text, secret,
    };

    #[test]
    fn input_sanitization_rejects_controls_and_oversized_fields() {
        assert!(required_text("bad\u{1b}title".into(), "title", 100).is_err());
        assert!(required_text(String::new(), "title", 100).is_err());
        assert!(required_text("x".repeat(101), "title", 100).is_err());
        assert!(optional_text(Some("line one\nline two".into()), 100).is_ok());
        assert!(optional_text(Some("bad\u{0}".into()), 100).is_err());
        assert!(secret(String::new(), false).is_err());
        assert!(secret("x".repeat(1_048_577), true).is_err());
        let resolved = path(std::path::PathBuf::from("relative.vault")).unwrap();
        assert!(resolved.is_absolute());
        assert!(resolved.ends_with("relative.vault"));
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
        let stderr: &[u8] = if cfg!(windows) {
            br"C:\stderr"
        } else {
            b"/tmp/stderr"
        };
        let output = std::process::Output {
            status: ExitStatusExt::from_raw(0),
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
        };
        let selected = dialog_output(output).unwrap().unwrap();
        if cfg!(target_os = "macos") {
            assert!(selected.ends_with("stderr"));
        } else {
            assert!(selected.ends_with("stdout"));
        }
    }

    #[test]
    fn stale_auth_capability_is_not_treated_as_a_live_daemon() {
        let directory = TempDir::new().unwrap();
        let runtime = directory.path().join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        #[cfg(unix)]
        let endpoint = {
            let socket = vault_daemon::ipc::socket_path(&runtime);
            std::fs::write(&socket, b"stale socket placeholder").unwrap();
            socket.display().to_string()
        };
        #[cfg(windows)]
        let endpoint = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().to_string()
        };
        let auth = vault_daemon::protocol::AuthBootstrapFile {
            version: 1,
            pid: std::process::id(),
            endpoint,
            ipc_key_base64: "A".repeat(43),
        };
        std::fs::write(
            vault_daemon::ipc::auth_file_path(&runtime),
            serde_json::to_vec(&auth).unwrap(),
        )
        .unwrap();
        assert!(vault_daemon::DaemonClient::connect(&runtime).is_ok());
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
        };
        let error = list_items_impl(&state, None).err().unwrap();
        assert_eq!(error, "authentication failed or vault data tampered");
        assert!(!error.contains("DEK"));
    }
}
