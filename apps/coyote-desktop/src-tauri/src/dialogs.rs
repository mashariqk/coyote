// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Native OS file/folder pickers, keyfile backup guards, allowlisted `reveal_in_folder`,
//! and strict raw/canonical/case-insensitive input and path validation.
//!
//! Keeps `state_dir`, `runtime_dir`, and registered `data_dir` roots isolated from exports.

use super::*;

/// Opens a native OS file-open dialog on a blocking worker thread and returns the chosen path.
///
/// # Arguments
/// * `prompt` - Optional dialog title/prompt string sanitized via [`dialog_prompt`].
///
/// # Returns
/// * `Ok(Some(PathBuf))` when the user selects a file, `Ok(None)` when cancelled, or `Err(String)`
///   if the native dialog helper fails.
#[tauri::command]
pub(super) async fn choose_file(prompt: Option<String>) -> Result<Option<PathBuf>, String> {
    run_blocking(move || native_dialog(false, None, dialog_prompt(prompt, "Select file"))).await
}

/// Validates that a suggested save-dialog filename is a single non-empty path component (`<= 255`
/// chars) free of directory separators, `"."`/`".."`, control characters, and bidi overrides.
///
/// # Arguments
/// * `name` - Proposed default filename supplied to `choose_save_file`.
///
/// # Returns
/// * `Ok(())` when `name` is a safe single-segment filename, or `Err(String)` if rejected.
pub(super) fn validate_default_save_filename(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.chars().count() > 255
        || name
            .chars()
            .any(|character| character.is_control() || is_bidi_control(character))
        || name.contains('/')
        || name.contains('\\')
    {
        return Err("invalid default filename".into());
    }
    Ok(())
}

/// Opens a native OS file-save dialog on a blocking worker thread, optionally restoring the
/// expected file extension from `default_name` if the OS save panel stripped it.
///
/// # Arguments
/// * `default_name` - Optional suggested filename validated via [`validate_default_save_filename`].
/// * `prompt` - Optional dialog title sanitized via [`dialog_prompt`].
/// * `enforce_default_extension` - When `Some(true)`, appends `default_name`'s extension via
///   [`ensure_expected_extension`] if missing on the returned path.
///
/// # Returns
/// * `Ok(Some(PathBuf))` with the chosen destination path, `Ok(None)` if cancelled, or
///   `Err(String)` on invalid `default_name` or dialog helper failure.
#[tauri::command]
pub(super) async fn choose_save_file(
    default_name: Option<String>,
    prompt: Option<String>,
    enforce_default_extension: Option<bool>,
) -> Result<Option<PathBuf>, String> {
    run_blocking(move || {
        if let Some(name) = default_name.as_deref() {
            validate_default_save_filename(name)?;
        }
        let selected = native_dialog(
            true,
            default_name.clone(),
            dialog_prompt(prompt, "Save file"),
        )?;
        Ok(selected.map(|selected| {
            if enforce_default_extension.unwrap_or(false) {
                ensure_expected_extension(selected, default_name.as_deref())
            } else {
                selected
            }
        }))
    })
    .await
}

/// Sanitizes an optional native dialog prompt by stripping control and bidirectional override
/// characters, truncating to `120` characters, and falling back to `fallback` when blank.
///
/// # Arguments
/// * `value` - Optional raw prompt string requested by the WebView.
/// * `fallback` - Default title used when `value` is `None` or empty after sanitization.
///
/// # Returns
/// * Non-empty sanitized prompt `String` safe for OS dialog titles.
pub(super) fn dialog_prompt(value: Option<String>, fallback: &str) -> String {
    let sanitized = value
        .unwrap_or_default()
        .chars()
        .filter(|character| !char::is_control(*character) && !is_bidi_control(*character))
        .take(120)
        .collect::<String>();
    let trimmed = sanitized.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Ensures `selected` ends with the file extension from `default_name` (case-insensitively),
/// appending `.<ext>` rather than calling `PathBuf::set_extension` so dotted stems such as
/// `github.com` or `coyote.2026` are never clobbered.
///
/// # Arguments
/// * `selected` - Candidate output path returned by a save dialog or caller.
/// * `default_name` - Optional template filename carrying the expected extension (e.g., `"coyote.key"`).
///
/// # Returns
/// * [`PathBuf`] guaranteed to end with `default_name`'s extension when one is present.
pub(super) fn ensure_expected_extension(
    selected: impl Into<PathBuf>,
    default_name: Option<&str>,
) -> PathBuf {
    let selected = selected.into();
    let Some(expected) = default_name
        .and_then(|name| Path::new(name).extension())
        .and_then(|extension| extension.to_str())
    else {
        return selected;
    };
    let matches = selected
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case(expected));
    if matches {
        return selected;
    }
    // Append rather than `set_extension`: macOS save panels strip the extension from names that
    // already contain dots (`github.com.pub` -> `github.com`, `coyote.2026.kdbx` ->
    // `coyote.2026`), and `set_extension` would clobber `.com` / `.2026` instead of restoring it.
    let mut appended = selected.into_os_string();
    appended.push(".");
    appended.push(expected);
    PathBuf::from(appended)
}

/// Dispatches an open or save file dialog request to the active target platform's native helper.
///
/// # Arguments
/// * `save` - `true` for a save-file panel; `false` for an existing-file open panel.
/// * `default_name` - Optional default filename pre-filled in save mode.
/// * `prompt` - Sanitized dialog prompt/title string.
///
/// # Returns
/// * `Ok(Some(PathBuf))` on selection, `Ok(None)` on user cancellation, or `Err(String)` on helper
///   failure.
pub(super) fn native_dialog(
    save: bool,
    default_name: Option<String>,
    prompt: String,
) -> Result<Option<PathBuf>, String> {
    native_dialog_for_platform(save, default_name, prompt)
}

/// Runs a native OS file/folder dialog subprocess under [`INTERACTIVE_DIALOG_TIMEOUT`] and parses
/// its captured UTF-8 `stdout` via [`dialog_output`].
///
/// # Arguments
/// * `command` - Configured dialog helper [`Command`] (`osascript`, `powershell.exe`, `zenity`, or
///   `kdialog`).
///
/// # Returns
/// * `Ok(Some(PathBuf))` on user selection, `Ok(None)` on user cancel, or `Err(String)` on timeout
///   or invalid path output.
pub(super) fn run_dialog_command(command: Command) -> Result<Option<PathBuf>, String> {
    let (status, stdout) =
        run_desktop_command_bounded(command, None, true, INTERACTIVE_DIALOG_TIMEOUT)?;
    dialog_output(std::process::Output {
        status,
        stdout: stdout.to_vec(),
        stderr: Vec::new(),
    })
}

/// Presents a macOS AppKit open or save panel via JXA (`app.chooseFile` / `app.chooseFileName`),
/// translating user cancellation (`errorNumber === -128`) into `Ok(None)`.
///
/// # Arguments
/// * `save` - `true` for `chooseFileName`; `false` for `chooseFile`.
/// * `default_name` - Optional default filename passed through `COYOTE_DIALOG_NAME`.
/// * `prompt` - Sanitized prompt string passed through `COYOTE_DIALOG_PROMPT`.
///
/// # Returns
/// * `Ok(Some(PathBuf))` with the selected POSIX path, `Ok(None)` if cancelled, or `Err(String)`
///   if `osascript` fails.
#[cfg(target_os = "macos")]
pub(super) fn native_dialog_for_platform(
    save: bool,
    default_name: Option<String>,
    prompt: String,
) -> Result<Option<PathBuf>, String> {
    let script = if save {
        r#"
ObjC.import('Foundation');
const app = Application.currentApplication();
app.includeStandardAdditions = true;
const raw = $.NSProcessInfo.processInfo.environment.objectForKey('COYOTE_DIALOG_NAME');
const defaultName = raw.isNil() ? 'coyote-output' : ObjC.unwrap(raw);
const rawPrompt = $.NSProcessInfo.processInfo.environment.objectForKey('COYOTE_DIALOG_PROMPT');
const prompt = rawPrompt.isNil() ? 'Save file' : ObjC.unwrap(rawPrompt);
try {
    const selected = app.chooseFileName({ withPrompt: prompt, defaultName });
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
const rawPrompt = $.NSProcessInfo.processInfo.environment.objectForKey('COYOTE_DIALOG_PROMPT');
const prompt = rawPrompt.isNil() ? 'Select file' : ObjC.unwrap(rawPrompt);
try {
    const selected = app.chooseFile({ withPrompt: prompt });
    selected.toString();
} catch (error) {
    if (error.errorNumber === -128) { ''; } else { throw error; }
}
"#
    };
    let mut command = Command::new("/usr/bin/osascript");
    command
        .args(["-l", "JavaScript", "-e", script])
        .env(
            "COYOTE_DIALOG_NAME",
            default_name.unwrap_or_else(|| "coyote-output".into()),
        )
        .env("COYOTE_DIALOG_PROMPT", prompt);
    run_dialog_command(command)
}

/// Presents a Windows WinForms `OpenFileDialog` or `SaveFileDialog` via STA PowerShell with
/// `OverwritePrompt = $false` so Coyote's own non-overwrite checks remain authoritative.
///
/// # Arguments
/// * `save` - `true` for `SaveFileDialog`; `false` for `OpenFileDialog`.
/// * `default_name` - Optional default filename passed via `COYOTE_DIALOG_NAME`.
/// * `prompt` - Sanitized dialog title passed via `COYOTE_DIALOG_PROMPT`.
///
/// # Returns
/// * `Ok(Some(PathBuf))` when the user confirms a path, `Ok(None)` when cancelled, or
///   `Err(String)` if PowerShell is unavailable or fails.
#[cfg(target_os = "windows")]
pub(super) fn native_dialog_for_platform(
    save: bool,
    default_name: Option<String>,
    prompt: String,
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
$dialog.Title = $env:COYOTE_DIALOG_PROMPT;
if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.FileName);
};
$dialog.Dispose();
"#;
    let mut command = Command::new(windows_powershell_path()?);
    command
        .args(["-NoProfile", "-STA", "-Command", script])
        .env("COYOTE_DIALOG_SAVE", if save { "1" } else { "0" })
        .env(
            "COYOTE_DIALOG_NAME",
            default_name.unwrap_or_else(|| "coyote-output".into()),
        )
        .env("COYOTE_DIALOG_PROMPT", prompt);
    run_dialog_command(command)
}

/// Presents a Linux native file open or save dialog using a verified `zenity` or `kdialog` binary
/// resolved strictly from [`TRUSTED_LINUX_CLIPBOARD_DIRS`].
///
/// # Arguments
/// * `save` - `true` for save mode (`--save` / `--getsavefilename`); `false` for open mode.
/// * `default_name` - Optional suggested filename validated via [`validate_default_save_filename`].
/// * `prompt` - Sanitized dialog window title.
///
/// # Returns
/// * `Ok(Some(PathBuf))` on selection, `Ok(None)` on cancellation, or `Err(String)` if neither
///   trusted `zenity` nor `kdialog` is installed.
#[cfg(target_os = "linux")]
pub(super) fn native_dialog_for_platform(
    save: bool,
    default_name: Option<String>,
    prompt: String,
) -> Result<Option<PathBuf>, String> {
    let default_name = default_name.unwrap_or_else(|| "coyote-output".into());
    validate_default_save_filename(&default_name)?;
    if let Some(zenity_bin) = resolve_trusted_linux_system_binary("zenity") {
        let mut zenity = Command::new(zenity_bin);
        zenity
            .arg("--file-selection")
            .arg(format!("--title={prompt}"));
        if save {
            zenity
                .arg("--save")
                .arg(format!("--filename={default_name}"));
        }
        return run_dialog_command(zenity);
    }
    if let Some(kdialog_bin) = resolve_trusted_linux_system_binary("kdialog") {
        let base_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .or_else(|| std::env::current_dir().ok().filter(|dir| dir.is_absolute()))
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        let mut kdialog = Command::new(kdialog_bin);
        kdialog.arg(format!("--title={prompt}"));
        if save {
            kdialog
                .arg("--getsavefilename")
                .arg(base_dir.join(&default_name));
        } else {
            kdialog.arg("--getopenfilename").arg(base_dir);
        }
        return run_dialog_command(kdialog);
    }
    Err("no trusted native file dialog helper (zenity or kdialog) is available".into())
}

/// Fallback file-dialog stub returning an error on unsupported target operating systems.
///
/// # Arguments
/// * `_save` - Ignored save-mode flag.
/// * `_default_name` - Ignored default filename.
/// * `_prompt` - Ignored prompt string.
///
/// # Returns
/// * Always returns `Err(String)` stating native file dialogs are unsupported.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub(super) fn native_dialog_for_platform(
    _save: bool,
    _default_name: Option<String>,
    _prompt: String,
) -> Result<Option<PathBuf>, String> {
    Err("native file dialogs are unsupported on this platform".into())
}

/// Presents a macOS AppKit folder-selection panel via JXA (`app.chooseFolder`), translating user
/// cancellation (`errorNumber === -128`) into `Ok(None)`.
///
/// # Arguments
/// * `prompt` - Sanitized prompt string passed via `COYOTE_DIALOG_PROMPT`.
///
/// # Returns
/// * `Ok(Some(PathBuf))` with the selected folder path, `Ok(None)` if cancelled, or `Err(String)`
///   on JXA failure.
#[cfg(target_os = "macos")]
pub(super) fn native_directory_dialog(prompt: String) -> Result<Option<PathBuf>, String> {
    let script = r#"
ObjC.import('Foundation');
const app = Application.currentApplication();
app.includeStandardAdditions = true;
const rawPrompt = $.NSProcessInfo.processInfo.environment.objectForKey('COYOTE_DIALOG_PROMPT');
const prompt = rawPrompt.isNil() ? 'Select folder' : ObjC.unwrap(rawPrompt);
try {
    const selected = app.chooseFolder({ withPrompt: prompt });
    selected.toString();
} catch (error) {
    if (error.errorNumber === -128) { ''; } else { throw error; }
}
"#;
    let mut command = Command::new("/usr/bin/osascript");
    command
        .args(["-l", "JavaScript", "-e", script])
        .env("COYOTE_DIALOG_PROMPT", prompt);
    run_dialog_command(command)
}

/// Presents a Windows WinForms `FolderBrowserDialog` via STA PowerShell.
///
/// # Arguments
/// * `prompt` - Sanitized folder description passed via `COYOTE_DIALOG_PROMPT`.
///
/// # Returns
/// * `Ok(Some(PathBuf))` when the user confirms a directory, `Ok(None)` when cancelled, or
///   `Err(String)` if PowerShell fails.
#[cfg(target_os = "windows")]
pub(super) fn native_directory_dialog(prompt: String) -> Result<Option<PathBuf>, String> {
    let script = r#"
Add-Type -AssemblyName System.Windows.Forms;
[Console]::OutputEncoding = [Text.UTF8Encoding]::new();
$dialog = New-Object System.Windows.Forms.FolderBrowserDialog;
$dialog.Description = $env:COYOTE_DIALOG_PROMPT;
if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.SelectedPath);
};
$dialog.Dispose();
"#;
    let mut command = Command::new(windows_powershell_path()?);
    command
        .args(["-NoProfile", "-STA", "-Command", script])
        .env("COYOTE_DIALOG_PROMPT", prompt);
    run_dialog_command(command)
}

/// Presents a Linux native directory picker using a verified `zenity` or `kdialog` executable from
/// [`TRUSTED_LINUX_CLIPBOARD_DIRS`].
///
/// # Arguments
/// * `prompt` - Sanitized dialog window title.
///
/// # Returns
/// * `Ok(Some(PathBuf))` on selection, `Ok(None)` on cancellation, or `Err(String)` if neither
///   trusted `zenity` nor `kdialog` is installed.
#[cfg(target_os = "linux")]
pub(super) fn native_directory_dialog(prompt: String) -> Result<Option<PathBuf>, String> {
    if let Some(zenity_bin) = resolve_trusted_linux_system_binary("zenity") {
        let mut zenity = Command::new(zenity_bin);
        zenity
            .args(["--file-selection", "--directory"])
            .arg(format!("--title={prompt}"));
        return run_dialog_command(zenity);
    }
    if let Some(kdialog_bin) = resolve_trusted_linux_system_binary("kdialog") {
        let start_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .or_else(|| std::env::current_dir().ok().filter(|dir| dir.is_absolute()))
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        let mut kdialog = Command::new(kdialog_bin);
        kdialog
            .arg(format!("--title={prompt}"))
            .arg("--getexistingdirectory")
            .arg(start_dir);
        return run_dialog_command(kdialog);
    }
    Err("no trusted native directory dialog helper (zenity or kdialog) is available".into())
}

/// Fallback directory-dialog stub returning an error on unsupported target operating systems.
///
/// # Arguments
/// * `_prompt` - Ignored prompt string.
///
/// # Returns
/// * Always returns `Err(String)` stating native directory dialogs are unsupported.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub(super) fn native_directory_dialog(_prompt: String) -> Result<Option<PathBuf>, String> {
    Err("native directory dialogs are unsupported on this platform".into())
}

/// Opens a native OS directory picker on a blocking worker thread for selecting a Vault Data
/// Folder or shared-folder sync directory.
///
/// # Arguments
/// * `prompt` - Optional dialog prompt sanitized via [`dialog_prompt`].
///
/// # Returns
/// * `Ok(Some(PathBuf))` when the user picks a directory, `Ok(None)` when cancelled, or
///   `Err(String)` if the native helper fails.
#[tauri::command]
pub(super) async fn choose_folder(prompt: Option<String>) -> Result<Option<PathBuf>, String> {
    run_blocking(move || native_directory_dialog(dialog_prompt(prompt, "Select folder"))).await
}

/// Triggers an immediate blind-pool sync pass against the active Vault Data Folder (or a specific
/// shared folder directory).
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `folder_id` - Optional shared folder [`Uuid`]; `None` syncs the personal Vault Data Folder.
/// * `shared_dir` - Optional filesystem path to the shared folder sync directory.
///
/// # Returns
/// * `Ok(DaemonResponse)` reporting the sync outcome, or `Err(String)` on path validation,
///   forward-compatibility (`UpdateRequired`), or sync failure.
#[tauri::command]
pub(super) async fn sync_data_directory(
    state: State<'_, DesktopState>,
    folder_id: Option<Uuid>,
    shared_dir: Option<PathBuf>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::SyncDataDirectory {
                folder_id,
                shared_dir: shared_dir.map(path).transpose()?,
            },
        )
    })
}

/// Parses the exit status and UTF-8 `stdout` of a native file/directory dialog helper into an
/// optional normalized absolute [`PathBuf`].
///
/// Treats exit code `1` (used by `zenity`/`kdialog` on user cancel) or empty trimmed `stdout` as
/// `Ok(None)`.
///
/// # Arguments
/// * `output` - Completed [`std::process::Output`] captured from the dialog helper.
///
/// # Returns
/// * `Ok(Some(PathBuf))` validated via [`path`], `Ok(None)` if cancelled, or `Err(String)` on
///   non-cancel exit status, invalid UTF-8, or control characters in the selected path.
pub(super) fn dialog_output(output: std::process::Output) -> Result<Option<PathBuf>, String> {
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

/// Loads and cryptographically validates a recipient's hybrid X25519 + ML-KEM-1024 public-key JSON
/// bundle (`<= 4 MiB`) from an external non-symlink file for shared-folder invitation.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing external read-path isolation.
/// * `path` - Filesystem path to the recipient's exported public-key JSON file.
///
/// # Returns
/// * `Ok(RecipientKeyBundle)` containing verified hybrid public-key material, or `Err(String)` if
///   the path overlaps protected state/`data_dir` or fails JSON/key parsing.
#[tauri::command]
pub(super) async fn load_public_key(
    state: State<'_, DesktopState>,
    path: PathBuf,
) -> Result<RecipientKeyBundle, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        require_unlocked_session(&state)?;
        let path = validate_external_read_path(&state, path, "public-key input")?;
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
    })
    .await
}

/// Exports the active vault's hybrid X25519 + ML-KEM-1024 public-key bundle from `coyoted` to a
/// brand-new `0600` JSON file outside `data_dir` and `state_dir`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing path isolation and daemon IPC.
/// * `out_path` - Requested destination path (must not already exist or overlap protected roots).
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized destination path after `sync_all`, or `Err(String)` on path
///   collision, protected-directory overlap, or locked vault.
#[tauri::command]
pub(super) async fn save_public_key(
    state: State<'_, DesktopState>,
    out_path: PathBuf,
) -> Result<PathBuf, String> {
    desktop_command!(state, {
        let out_path = validate_external_write_path(&state, out_path, false)?;
        let response = send(&state, DaemonRequest::ExportPubkey)?;
        let public_key = match &response {
            DaemonResponse::PublicKey { public_key } => public_key,
            _ => return Err("unexpected daemon response to public-key export".into()),
        };
        let mut json = serde_json::to_string_pretty(public_key).map_err(command_error)?;
        json.push('\n');
        coyote_vault_daemon::biometrics::create_new_external_user_file_sync(
            &out_path,
            json.as_bytes(),
        )
        .map_err(command_error)?;
        state.approve_reveal_path(&out_path);
        Ok(out_path)
    })
}

/// Exports an `SshKey` vault item's OpenSSH `.pub` line to a new `0600` file outside `data_dir`
/// and `state_dir` without revealing the item's private key.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing write-path isolation and daemon IPC.
/// * `id` - [`Uuid`] of the `SshKey` vault item.
/// * `out_path` - Destination `.pub` path (must not exist or overlap protected roots).
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized `.pub` output path after `sync_all`, or `Err(String)` if the
///   extension is not `.pub`, the item is not an SSH key, or the path is rejected.
#[tauri::command]
pub(super) async fn export_ssh_public_key(
    state: State<'_, DesktopState>,
    id: Uuid,
    out_path: PathBuf,
) -> Result<PathBuf, String> {
    desktop_command!(state, {
        let out_path = validate_external_write_path(&state, out_path, false)?;
        if out_path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_none_or(|extension| !extension.eq_ignore_ascii_case("pub"))
        {
            return Err("SSH public-key exports must use the .pub extension".into());
        }
        let response = send(
            &state,
            DaemonRequest::GetItem {
                id,
                reveal: false,
                step_up_auth: None,
            },
        )?;
        let public_key = match &response {
            DaemonResponse::Item { item } => match &item.details {
                Some(ItemDetailsView::SshKey(ssh)) => ssh.public_key.as_str(),
                _ => return Err("selected item is not an SSH key".into()),
            },
            _ => return Err("unexpected daemon response to SSH public-key export".into()),
        };
        let mut line = String::with_capacity(public_key.len().saturating_add(1));
        line.push_str(public_key);
        line.push('\n');
        coyote_vault_daemon::biometrics::create_new_external_user_file_sync(
            &out_path,
            line.as_bytes(),
        )
        .map_err(command_error)?;
        state.approve_reveal_path(&out_path);
        Ok(out_path)
    })
}

/// Copies an external `.key` file generated during `--no-keychain` vault creation to a separate
/// `0600` backup location while enforcing strict `data_dir` and daemon-state path isolation.
///
/// Rejects symbolic links, non-`.key` extensions, existing destination files, and any source or
/// destination overlapping `runtime_dir`, protected `state_dir` subdirectories, or any known
/// `data_dir`, reading key bytes through a [`Zeroizing`] buffer.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] providing protected state and `data_dir` registries.
/// * `source_path` - Existing regular `.key` file path to back up.
/// * `dest_path` - New external `.key` destination path.
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized backup `.key` path after `sync_all`, or `Err(String)` on any
///   symlink, overlap, collision, or I/O failure.
pub(super) fn backup_keyfile_impl(
    state: &DesktopState,
    source_path: PathBuf,
    dest_path: PathBuf,
) -> Result<PathBuf, String> {
    let source_path = path(source_path)?;
    let raw_meta = std::fs::symlink_metadata(&source_path).map_err(command_error)?;
    if raw_meta.file_type().is_symlink() {
        return Err("the emergency source cannot be a symbolic link".into());
    }
    let resolved_source = std::fs::canonicalize(&source_path).map_err(command_error)?;
    let approved_onboarding_source = state
        .onboarding_backup_keyfile
        .lock()
        .map_err(|_| "onboarding backup keyfile state is unavailable".to_owned())?
        .clone();
    if !approved_onboarding_source
        .as_deref()
        .is_some_and(|approved| paths_equal(&resolved_source, approved))
    {
        return Err(
            "the emergency keyfile backup capability is only active for the newly created Device Key during onboarding"
                .into(),
        );
    }
    if resolved_source
        .extension()
        .and_then(|extension| extension.to_str())
        .is_none_or(|extension| !extension.eq_ignore_ascii_case("key"))
    {
        return Err("the emergency source must be a .key file".into());
    }
    for root in [
        state.runtime_dir.clone(),
        state.state_dir.join("biometrics"),
        state.state_dir.join("keychain"),
        state.state_dir.join("distress"),
        state.state_dir.join("emergency-recovery"),
        state.state_dir.join("vaults"),
    ] {
        if path_overlaps_root(&resolved_source, &root) {
            return Err("the emergency source overlaps protected daemon state".into());
        }
    }
    reject_path_inside_data_dirs(state, &resolved_source, None, "Emergency Keyfile")?;
    let metadata = std::fs::metadata(&resolved_source).map_err(command_error)?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 64 * 1024 * 1024 {
        return Err("the emergency keyfile is empty, too large, or not a file".into());
    }
    let resolved_dest = validate_external_write_path(
        state,
        ensure_expected_extension(path(dest_path)?, Some("coyote-backup.key")),
        true,
    )?;
    if paths_equal(&resolved_dest, &resolved_source) {
        return Err("the backup destination already exists or matches the source".into());
    }
    let bytes = coyote_vault_daemon::Zeroizing::new(
        std::fs::read(&resolved_source).map_err(command_error)?,
    );
    coyote_vault_daemon::biometrics::create_new_external_user_file_sync(
        &resolved_dest,
        bytes.as_slice(),
    )
    .map_err(command_error)?;
    state.approve_reveal_path(&resolved_dest);
    Ok(resolved_dest)
}

/// Verifies with `coyoted` that the active daemon session is currently `SessionState::Unlocked`,
/// clearing any session-scoped onboarding `.key` backup or folder-reveal capabilities when locked.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] providing authenticated `coyoted` IPC.
///
/// # Returns
/// * `Ok(())` when `coyoted` reports `SessionState::Unlocked`, or `Err(String)` when locked or
///   unreachable.
pub(super) fn require_unlocked_session(state: &DesktopState) -> Result<(), String> {
    match send(state, DaemonRequest::Status)? {
        DaemonResponse::Status { ref status }
            if status.state == coyote_vault_daemon::protocol::SessionState::Unlocked =>
        {
            Ok(())
        }
        _ => {
            set_onboarding_backup_keyfile(state, None);
            state.clear_approved_reveal_paths();
            Err("Unlock your vault before performing this action.".into())
        }
    }
}

/// Requires an active unlocked `coyoted` session before delegating onboarding `.key` backup to
/// [`backup_keyfile_impl`].
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] enforcing session and path isolation.
/// * `source_path` - Newly generated onboarding `.key` file path.
/// * `dest_path` - External `.key` backup destination path.
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized destination `.key` path, or `Err(String)` if locked, unapproved,
///   or failing path isolation.
pub(super) fn backup_keyfile_authorized(
    state: &DesktopState,
    source_path: PathBuf,
    dest_path: PathBuf,
) -> Result<PathBuf, String> {
    require_unlocked_session(state)?;
    backup_keyfile_impl(state, source_path, dest_path)
}

/// Tauri command wrapper copying a newly generated `.key` Device Key file to an external backup
/// location on a blocking worker thread while the onboarding session is unlocked.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] enforcing session state and path isolation.
/// * `source_path` - Path to the source `.key` file.
/// * `dest_path` - Target path for the new `.key` backup copy.
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized destination `.key` path, or `Err(String)` if locked, unapproved,
///   or I/O fails.
#[tauri::command]
pub(super) async fn backup_keyfile(
    state: State<'_, DesktopState>,
    source_path: PathBuf,
    dest_path: PathBuf,
) -> Result<PathBuf, String> {
    desktop_command!(state, {
        backup_keyfile_authorized(&state, source_path, dest_path)
    })
}

/// Maximum number of user-approved artifact paths retained in memory for [`reveal_in_folder`].
pub(super) const MAX_APPROVED_REVEAL_PATHS: usize = 256;

/// Checks whether `text` contains any ASCII/Unicode control character or BiDi formatting override.
///
/// # Arguments
/// * `text` - UTF-8 path representation to inspect.
///
/// # Returns
/// * `true` if any control or BiDi character is present; `false` otherwise.
pub(super) fn contains_control_or_bidi(text: &str) -> bool {
    text.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{061C}'
            )
    })
}

/// Highlights or reveals an approved existing non-symlink file or Vault Data Folder in Finder
/// (`open -R`), Windows Explorer (`explorer.exe /select,<path>`), or the Linux desktop file manager
/// (`xdg-open` parent dir).
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] authorizing registered `data_dir`s and user-saved artifacts.
/// * `target_path` - Existing filesystem path to reveal (must be authorized and not a symbolic link).
///
/// # Returns
/// * `Ok(())` once the OS file manager is launched, or `Err(String)` if `target_path` is unapproved,
///   missing, a symlink, contains control/BiDi characters, or cannot be revealed.
#[tauri::command]
pub(super) async fn reveal_in_folder(
    state: State<'_, DesktopState>,
    target_path: PathBuf,
) -> Result<(), String> {
    let state = (*state).clone();
    run_blocking(move || {
        let resolved = state.authorize_reveal_target_path(target_path)?;
        let mut command;
        #[cfg(target_os = "macos")]
        {
            command = Command::new("/usr/bin/open");
            command.args(["-R", "--"]).arg(&resolved);
        }
        #[cfg(target_os = "windows")]
        {
            let explorer = windows_system_binary("explorer.exe")?;
            command = Command::new(explorer);
            command.arg(format!("/select,{}", resolved.display()));
        }
        #[cfg(target_os = "linux")]
        {
            let xdg_open = resolve_trusted_linux_system_binary("xdg-open")
                .ok_or_else(|| "trusted xdg-open binary is unavailable".to_owned())?;
            command = Command::new(xdg_open);
            command
                .arg("--")
                .arg(resolved.parent().unwrap_or_else(|| Path::new(".")));
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = resolved;
            return Err("revealing files is unsupported on this platform".into());
        }
        let (status, _) =
            run_desktop_command_bounded(command, None, false, CLIPBOARD_HELPER_TIMEOUT)?;
        if status.success() || (cfg!(windows) && status.code() == Some(1)) {
            Ok(())
        } else {
            Err("the operating system could not reveal the file".into())
        }
    })
    .await
}

/// Converts any displayable error value into a `String` suitable for Tauri command `Err` returns.
///
/// # Arguments
/// * `error` - Value implementing [`std::fmt::Display`].
///
/// # Returns
/// * Formatted error `String`.
pub(super) fn command_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// Executes a synchronous closure on Tauri's blocking thread pool and flattens join errors into
/// `Result<T, String>`.
///
/// # Arguments
/// * `task` - `'static + Send` closure performing blocking IPC, filesystem, or subprocess work.
///
/// # Returns
/// * `Ok(T)` produced by `task`, or `Err(String)` if `task` returns an error or panics/cancels.
pub(super) async fn run_blocking<T, F>(task: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(command_error)?
}

/// Convenience wrapper forwarding `request` to [`DesktopState::send`].
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] holding the verified `coyoted` client cache.
/// * `request` - Authenticated [`DaemonRequest`] to send over AEAD IPC.
///
/// # Returns
/// * `Ok(DaemonResponse)` from `coyoted`, or `Err(String)` on IPC or remote vault error.
pub(super) fn send(state: &DesktopState, request: DaemonRequest) -> Result<DaemonResponse, String> {
    state.send(request)
}

/// Enforces character-count bounds, control-character prohibition (allowing `\n` only when
/// `multiline` is `true`), and bidirectional override exclusion on untrusted WebView text inputs.
///
/// # Arguments
/// * `value` - Borrowed UTF-8 string slice to validate.
/// * `field` - Human-readable field label included in rejection diagnostics.
/// * `maximum` - Maximum permitted Unicode scalar (`char`) count.
/// * `allow_empty` - Whether `""` is accepted.
/// * `multiline` - When `true`, permits `\n` line feeds while still rejecting `\r` and other
///   control characters.
///
/// # Returns
/// * `Ok(())` when `value` satisfies all length and character invariants, or `Err(String)` if
///   empty, oversized, or containing forbidden control/bidi characters.
pub(super) fn text_boundary(
    value: &str,
    field: &str,
    maximum: usize,
    allow_empty: bool,
    multiline: bool,
) -> Result<(), String> {
    if (!allow_empty && value.is_empty()) || value.chars().count() > maximum {
        return Err(format!("{field} is empty or too large"));
    }
    if value.chars().any(|character| {
        (character.is_control() && !(multiline && character == '\n')) || is_bidi_control(character)
    }) {
        return Err(format!("{field} contains control characters"));
    }
    Ok(())
}

/// Validates an owned single-line UTF-8 string against [`text_boundary`] and returns it unchanged.
///
/// # Arguments
/// * `value` - Owned `String` to check for single-line bounds and control/bidi safety.
/// * `field` - Human-readable field name for error messages.
/// * `maximum` - Maximum allowed character count.
/// * `allow_empty` - Whether an empty string is allowed.
///
/// # Returns
/// * `Ok(String)` containing `value`, or `Err(String)` on boundary violation.
pub(super) fn single_line_text(
    value: String,
    field: &str,
    maximum: usize,
    allow_empty: bool,
) -> Result<String, String> {
    text_boundary(&value, field, maximum, allow_empty, false)?;
    Ok(value)
}

/// Validates an optional single-line string (such as an item URL or alias note) against `maximum`
/// length and control/bidirectional character prohibitions.
///
/// # Arguments
/// * `value` - Optional `String` supplied by the WebView.
/// * `maximum` - Maximum permitted Unicode character count when `Some`.
///
/// # Returns
/// * `Ok(Option<String>)` when absent or valid, or `Err(String)` if oversized or containing
///   control/bidi characters.
pub(super) fn optional_single_line_text(
    value: Option<String>,
    maximum: usize,
) -> Result<Option<String>, String> {
    value
        .map(|value| {
            if value.chars().count() > maximum
                || value
                    .chars()
                    .any(|character| character.is_control() || is_bidi_control(character))
            {
                Err("URL is too large or contains control characters".to_owned())
            } else {
                Ok(value)
            }
        })
        .transpose()
}

/// Validates a mandatory non-empty single-line string field up to `maximum` characters.
///
/// # Arguments
/// * `value` - Owned `String` required to be non-empty and single-line.
/// * `field` - Human-readable field name for rejection messages.
/// * `maximum` - Maximum allowed Unicode character count.
///
/// # Returns
/// * `Ok(String)` when non-empty and free of control/bidi characters, or `Err(String)` otherwise.
pub(super) fn required_text(value: String, field: &str, maximum: usize) -> Result<String, String> {
    single_line_text(value, field, maximum, false)
}

/// Validates an optional multiline notes field up to `maximum` characters, permitting `\n` and
/// `\t` while rejecting all other control characters and bidirectional overrides.
///
/// # Arguments
/// * `value` - Optional multiline notes `String`.
/// * `maximum` - Maximum allowed Unicode character count.
///
/// # Returns
/// * `Ok(Option<String>)` when absent or valid, or `Err(String)` on length or control-character
///   violation.
pub(super) fn optional_text(
    value: Option<String>,
    maximum: usize,
) -> Result<Option<String>, String> {
    value
        .map(|value| {
            if value.chars().count() > maximum
                || value.chars().any(|character| {
                    (character.is_control() && character != '\n' && character != '\t')
                        || is_bidi_control(character)
                })
            {
                Err("text field is too large or contains invalid controls".to_owned())
            } else {
                Ok(value)
            }
        })
        .transpose()
}

/// Enforces non-emptiness (unless `allow_empty` is `true`) and [`MAX_SECRET_BYTES`] (`1 MiB`) byte
/// ceiling on a [`SensitiveString`] crossing into `coyoted`.
///
/// # Arguments
/// * `value` - Zeroizing [`SensitiveString`] secret input.
/// * `allow_empty` - Whether an empty secret string is accepted for optional fields.
///
/// # Returns
/// * `Ok(SensitiveString)` within bounds, or `Err(String)` if empty (when disallowed) or oversized.
pub(super) fn secret(value: SensitiveString, allow_empty: bool) -> Result<SensitiveString, String> {
    if value.as_str().len() > MAX_SECRET_BYTES || (!allow_empty && value.as_str().is_empty()) {
        return Err("secret is empty or exceeds the size boundary".into());
    }
    Ok(value)
}

/// Validates an optional structured-item secret field (card number, CVV, PIN, ID number, SSH
/// private key, TOTP URI, or custom-field value) against [`text_boundary`].
///
/// # Arguments
/// * `value` - Optional borrowed [`SensitiveString`] to validate.
/// * `maximum` - Maximum permitted character count.
/// * `multiline` - Whether `\n` newlines are allowed (e.g., PEM/OpenSSH private keys).
///
/// # Returns
/// * `Ok(())` when `None` or valid, or `Err(String)` on size or control/bidi violation.
pub(super) fn rich_secret(
    value: Option<&SensitiveString>,
    maximum: usize,
    multiline: bool,
) -> Result<(), String> {
    if let Some(value) = value {
        text_boundary(value.as_str(), "secret field", maximum, true, multiline)?;
    }
    Ok(())
}

/// Validates an optional single-line structured-item metadata attribute against [`text_boundary`].
///
/// # Arguments
/// * `value` - Optional borrowed `String` metadata field.
/// * `field` - Human-readable attribute label for error reporting.
/// * `maximum` - Maximum permitted character count.
///
/// # Returns
/// * `Ok(())` when `None` or valid, or `Err(String)` on size or control/bidi violation.
pub(super) fn rich_text(value: Option<&String>, field: &str, maximum: usize) -> Result<(), String> {
    if let Some(value) = value {
        text_boundary(value, field, maximum, true, false)?;
    }
    Ok(())
}

/// Validates category-specific structured fields on `PaymentCard`, `Identity`, `SshKey`, and
/// `ApiCredential` items prior to IPC serialization.
///
/// Enforces per-field length caps, single/multiline control rules, and payment-card expiry ranges
/// (`1..=12` month, `2000..=2200` year).
///
/// # Arguments
/// * `details` - Optional [`ItemDetailsInput`] payload attached to an item creation or update.
///
/// # Returns
/// * `Ok(())` when all category fields pass boundary validation, or `Err(String)` on invalid input.
pub(super) fn validate_rich_details(details: Option<&ItemDetailsInput>) -> Result<(), String> {
    match details {
        Some(ItemDetailsInput::PaymentCard(card)) => {
            text_boundary(&card.cardholder_name, "cardholder", 256, true, false)?;
            rich_text(card.brand.as_ref(), "brand", 64)?;
            rich_secret(card.card_number.as_ref(), 64, false)?;
            rich_secret(card.cvv.as_ref(), 16, false)?;
            rich_secret(card.pin.as_ref(), 32, false)?;
            rich_text(card.billing_zip.as_ref(), "billing ZIP", 32)?;
            if card
                .expiry_month
                .is_some_and(|month| !(1..=12).contains(&month))
                || card
                    .expiry_year
                    .is_some_and(|year| !(2000..=2200).contains(&year))
            {
                return Err("card expiry is outside the supported range".into());
            }
        }
        Some(ItemDetailsInput::Identity(identity)) => {
            text_boundary(&identity.full_name, "full name", 256, true, false)?;
            for (value, field, maximum) in [
                (identity.email.as_ref(), "email", 320),
                (identity.phone.as_ref(), "phone", 64),
                (identity.company.as_ref(), "company", 256),
                (identity.address_line1.as_ref(), "address", 512),
                (identity.address_line2.as_ref(), "address", 512),
                (identity.city.as_ref(), "city", 128),
                (identity.state_or_region.as_ref(), "region", 128),
                (identity.postal_code.as_ref(), "postal code", 32),
                (identity.country.as_ref(), "country", 128),
            ] {
                rich_text(value, field, maximum)?;
            }
            rich_secret(identity.id_number.as_ref(), 128, false)?;
        }
        Some(ItemDetailsInput::SshKey(ssh)) => {
            text_boundary(&ssh.public_key, "public key", 32_768, true, true)?;
            rich_secret(ssh.private_key.as_ref(), 131_072, true)?;
            rich_text(ssh.fingerprint.as_ref(), "fingerprint", 256)?;
            rich_text(ssh.key_type.as_ref(), "key type", 64)?;
        }
        Some(ItemDetailsInput::ApiCredential(api)) => {
            text_boundary(&api.access_key_id, "access key ID", 512, true, false)?;
            if let Some(scope) = &api.scope {
                text_boundary(scope, "scope", 1024, true, true)?;
            }
        }
        None => {}
    }
    Ok(())
}

/// Validates an item's tag list (`<= 16` tags, each `1..=64` non-whitespace characters free of
/// control and bidirectional override characters).
///
/// # Arguments
/// * `tags` - Slice of user-supplied tag strings.
///
/// # Returns
/// * `Ok(())` when every tag satisfies cardinality and character bounds, or `Err(String)` otherwise.
pub(super) fn validate_tags(tags: &[String]) -> Result<(), String> {
    if tags.len() > 16 {
        return Err("Use at most 16 tags per item.".into());
    }
    for tag in tags {
        if tag.trim().is_empty()
            || tag.chars().count() > 64
            || tag
                .chars()
                .any(|character| character.is_control() || is_bidi_control(character))
        {
            return Err(
                "Each tag must contain 1–64 characters without control or directional formatting."
                    .into(),
            );
        }
    }
    Ok(())
}

/// Validates custom fields (`<= 32` entries, non-empty `<= 128`-char labels, `<= 16,384`-char
/// values, and canonical lowercase hyphenated UUID targets for `CustomFieldKind::ItemLink`).
///
/// # Arguments
/// * `fields` - Slice of [`CustomFieldInput`] definitions submitted by the item editor.
///
/// # Returns
/// * `Ok(())` when all custom fields and `ItemLink` UUIDs are well-formed, or `Err(String)` on
///   invalid cardinality, text bounds, or non-canonical link targets.
pub(super) fn validate_custom_fields(fields: &[CustomFieldInput]) -> Result<(), String> {
    if fields.len() > 32 {
        return Err("too many custom fields".into());
    }
    for field in fields {
        text_boundary(&field.label, "custom field label", 128, false, false)?;
        rich_secret(field.value.as_ref(), 16_384, false)?;
        if field.kind == coyote_vault_daemon::protocol::CustomFieldKind::ItemLink
            && !field.value.as_ref().is_some_and(|value| {
                Uuid::parse_str(value.as_str())
                    .is_ok_and(|target| target.to_string() == value.as_str())
            })
        {
            return Err("Linked Item fields require a canonical target UUID.".into());
        }
    }
    Ok(())
}

/// Verifies that `details` matches the expected variant for `item_type` (`None` for `Login` and
/// `SecureNote`; matching structured payload for `PaymentCard`, `Identity`, `SshKey`, and
/// `ApiCredential`) and validates inner field bounds.
///
/// # Arguments
/// * `item_type` - Declared [`ItemType`] category of the vault item.
/// * `details` - Optional [`ItemDetailsInput`] variant to cross-check and validate.
///
/// # Returns
/// * `Ok(())` when variant shape and field limits match, or `Err(String)` on mismatch or invalid
///   attribute values.
pub(super) fn validate_item_shape(
    item_type: ItemType,
    details: Option<&ItemDetailsInput>,
) -> Result<(), String> {
    let matching = match item_type {
        ItemType::Login | ItemType::SecureNote => details.is_none(),
        ItemType::PaymentCard => matches!(details, Some(ItemDetailsInput::PaymentCard(_))),
        ItemType::Identity => matches!(details, Some(ItemDetailsInput::Identity(_))),
        ItemType::SshKey => matches!(details, Some(ItemDetailsInput::SshKey(_))),
        ItemType::ApiCredential => matches!(details, Some(ItemDetailsInput::ApiCredential(_))),
    };
    if !matching {
        return Err("item type and details do not match".into());
    }
    validate_rich_details(details)
}

/// Normalizes a non-empty filesystem [`PathBuf`] free of control and bidirectional override
/// characters into an absolute path relative to `std::env::current_dir()`.
///
/// # Arguments
/// * `value` - Raw [`PathBuf`] received from a WebView command or native dialog helper.
///
/// # Returns
/// * `Ok(PathBuf)` absolute path free of control/bidi characters, or `Err(String)` if empty,
///   containing control characters, or if `current_dir()` cannot be read.
pub(super) fn path(value: PathBuf) -> Result<PathBuf, String> {
    if value.as_os_str().is_empty()
        || value
            .as_os_str()
            .to_string_lossy()
            .chars()
            .any(|character| character.is_control() || is_bidi_control(character))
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

/// Rejects any `.key`, Recovery QR, or external file path that overlaps any registered or
/// requested Vault Data Folder (`data_dir`), preventing accidental secret or key leakage into
/// cloud-synced `512 KiB` blind-pool directories.
///
/// Fails closed if `profiles.json` cannot be read via [`DesktopInner::known_data_dirs`].
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] providing known Vault Data Folders.
/// * `candidate` - Candidate input or output [`Path`] checked for ancestor/descendant overlap.
/// * `extra_data_dir` - Optional not-yet-registered `data_dir` (e.g., during `create_vault` or
///   `connect_vault_data_folder`).
/// * `label` - User-facing artifact name included in the rejection message.
///
/// # Returns
/// * `Ok(())` when `candidate` is disjoint from every Vault Data Folder, or `Err(String)` if it
///   overlaps or if `profiles.json` is unreadable.
pub(super) fn reject_path_inside_data_dirs(
    state: &DesktopState,
    candidate: &Path,
    extra_data_dir: Option<&Path>,
    label: &str,
) -> Result<(), String> {
    for data_dir in state.known_data_dirs()? {
        if path_overlaps_root(candidate, &data_dir) {
            return Err(format!(
                "{label} cannot be stored inside a Vault Data Folder; choose a separate local folder or USB drive"
            ));
        }
    }
    if let Some(extra) = extra_data_dir
        && path_overlaps_root(candidate, extra)
    {
        return Err(format!(
            "{label} cannot be stored inside your Vault Data Folder; choose a separate local folder or USB drive"
        ));
    }
    Ok(())
}

/// Validates and canonicalizes an external user-selected file for reading (such as a recipient
/// public key, `CYQ1` text file, QR image, or SSH private key) so WebView inputs can never read
/// symlinks, `.vault`/`.key`/`.bio`/`.auth` artifacts, `state_dir`, `runtime_dir`, or `data_dir`.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] holding protected directories and active vault/keyfile paths.
/// * `value` - Candidate file [`PathBuf`] to read.
/// * `label` - Human-readable input description for error messages.
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized regular file path outside all protected boundaries, or
///   `Err(String)` on symlink, protected extension, or protected directory overlap.
pub(super) fn validate_external_read_path(
    state: &DesktopState,
    value: PathBuf,
    label: &str,
) -> Result<PathBuf, String> {
    let candidate = path(value)?;
    let raw_metadata = std::fs::symlink_metadata(&candidate).map_err(command_error)?;
    if raw_metadata.file_type().is_symlink() {
        return Err(format!("{label} cannot be a symbolic link"));
    }
    let resolved = std::fs::canonicalize(&candidate).map_err(command_error)?;
    for path in [&candidate, &resolved] {
        let extension = path
            .extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or_default();
        if [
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
        {
            return Err(format!("{label} uses a protected extension"));
        }
    }
    for root in [&state.runtime_dir, &state.state_dir] {
        if path_overlaps_root(&candidate, root) || path_overlaps_root(&resolved, root) {
            return Err(format!("{label} overlaps protected daemon state"));
        }
    }
    reject_path_inside_data_dirs(state, &candidate, None, label)?;
    reject_path_inside_data_dirs(state, &resolved, None, label)?;
    if let Some(active_vault) = state.active_vault_path()?
        && paths_equal(&resolved, &active_vault)
    {
        return Err(format!("{label} cannot be the active vault"));
    }
    if let Some(active_keyfile) = state
        .active_keyfile_path
        .lock()
        .map_err(|_| "active keyfile path is unavailable")?
        .clone()
        && paths_equal(&resolved, &active_keyfile)
    {
        return Err(format!("{label} cannot be the active keyfile"));
    }
    Ok(resolved)
}

/// Validates an imported PEM/OpenSSH private-key file path against [`validate_external_read_path`].
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] enforcing external read-path isolation.
/// * `value` - Candidate private-key file [`PathBuf`].
///
/// # Returns
/// * `Ok(PathBuf)` canonicalized non-symlink path outside protected state and `data_dir`, or
///   `Err(String)` if rejected.
pub(super) fn validate_private_key_path(
    state: &DesktopState,
    value: PathBuf,
) -> Result<PathBuf, String> {
    validate_external_read_path(state, value, "private key input")
}

/// Validates and canonicalizes the parent directory of a new external output file, enforcing
/// create-new non-overwrite semantics, extension policy, and strict disjointness from `data_dir`,
/// `state_dir`, `runtime_dir`, and active `.vault` SQLite files.
///
/// Checks both raw `candidate` and canonical-parent `resolved` paths so symlinked directories can
/// never escape into protected state or cloud-synced Vault Data Folders.
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] providing protected roots and known `data_dir` paths.
/// * `value` - Requested destination [`PathBuf`].
/// * `allow_key_extension` - When `true`, requires a `.key` extension (for Device Key backups);
///   when `false`, forbids `.key`, `.vault`, `.bio`, `.dpapi`, `.kdbx`, `.auth`, and `.sock`.
///
/// # Returns
/// * `Ok(PathBuf)` resolved target path ready for `OpenOptions::create_new(true)`, or `Err(String)`
///   if the file already exists, uses a forbidden extension, or overlaps protected directories.
pub(super) fn validate_external_write_path(
    state: &DesktopState,
    value: PathBuf,
    allow_key_extension: bool,
) -> Result<PathBuf, String> {
    let candidate = path(value)?;
    if candidate.symlink_metadata().is_ok() {
        return Err("refusing to overwrite an existing file".into());
    }
    let file_name = candidate
        .file_name()
        .ok_or_else(|| "output path must include a file name".to_owned())?;
    let parent = candidate
        .parent()
        .ok_or_else(|| "output path must include a parent directory".to_owned())?;
    let canonical_parent = std::fs::canonicalize(parent).map_err(command_error)?;
    if !canonical_parent.is_dir() {
        return Err("output parent must be a directory".into());
    }
    let resolved = canonical_parent.join(file_name);
    if resolved.symlink_metadata().is_ok() {
        return Err("refusing to overwrite an existing file".into());
    }
    if allow_key_extension {
        if resolved
            .extension()
            .and_then(|extension| extension.to_str())
            .is_none_or(|extension| !extension.eq_ignore_ascii_case("key"))
        {
            return Err("the backup destination must use the .key extension".into());
        }
    } else {
        for output in [&candidate, &resolved] {
            let extension = output
                .extension()
                .and_then(|extension| extension.to_str())
                .unwrap_or_default();
            if [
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
            {
                return Err("output uses a protected file extension".into());
            }
        }
    }
    let output_label = if allow_key_extension {
        "Device Key (.key) backup"
    } else {
        "Output file"
    };
    reject_path_inside_data_dirs(state, &candidate, None, output_label)?;
    reject_path_inside_data_dirs(state, &resolved, None, output_label)?;
    for root in [&state.runtime_dir, &state.state_dir] {
        if path_overlaps_root(&resolved, root) || path_overlaps_root(&candidate, root) {
            return Err(format!(
                "output overlaps protected daemon state at {}",
                root.display()
            ));
        }
    }
    if let Some(active_vault) = state.active_vault_path()? {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut name = active_vault.as_os_str().to_os_string();
            name.push(suffix);
            let protected = PathBuf::from(name);
            if paths_equal(&resolved, &protected) || paths_equal(&candidate, &protected) {
                return Err("output overlaps protected daemon state".into());
            }
        }
    }
    Ok(resolved)
}

/// Assembles validated [`FactorCredentials`] for human unlock or step-up re-authentication,
/// rejecting any `.key` path that overlaps a Vault Data Folder (`data_dir`).
///
/// # Arguments
/// * `state` - Shared [`DesktopState`] enforcing `data_dir` path isolation on `.key` files.
/// * `password` - Required non-empty Master Password (or Distress PIN candidate).
/// * `keyfile_paths` - Explicit `.key` Device Key paths supplied by the user.
/// * `default_keyfile_path` - Optional fallback disk `.key` path for `--no-keychain` profiles.
/// * `use_yubikey` - Whether additive YubiKey challenge-response / FIDO2 hardware auth is enabled.
/// * `yubikey_serial` - Optional target YubiKey USB serial number.
/// * `fido2_pin` - Optional FIDO2 PIN for `hmac-secret` hardware-key operations.
///
/// # Returns
/// * `Ok(FactorCredentials)` ready for `coyoted` IPC, or `Err(String)` if the password is empty,
///   exceeds byte bounds, or a `.key` path sits inside `data_dir`.
pub(super) fn credentials(
    state: &DesktopState,
    password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    default_keyfile_path: Option<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<FactorCredentials, String> {
    let keyfile_paths = keyfile_paths
        .into_iter()
        .map(|candidate| {
            let resolved = path(candidate)?;
            reject_path_inside_data_dirs(state, &resolved, None, "Device Key (.key)")?;
            Ok(resolved)
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(FactorCredentials {
        master_password: secret(password, false)?,
        keyfile_paths,
        default_keyfile_path,
        use_yubikey,
        yubikey_serial,
        fido2_pin: fido2_pin.map(|pin| secret(pin, true)).transpose()?,
    })
}
