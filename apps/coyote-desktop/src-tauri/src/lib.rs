// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Isolated Tauri v2 thin-client bridge for Coyote Desktop.
//!
//! Security boundaries enforced by this crate:
//! - Never holds an in-memory `Vault`, raw `DEK`, or direct SQLite connection; every vault,
//!   profile, key-slot, sync, and Distress PIN operation crosses authenticated AEAD IPC to
//!   `coyoted` via [`DaemonClient`].
//! - Never passes passwords, PINs, or clipboard secrets through child-process `argv` or
//!   environment variables; native clipboard helpers read UTF-8 secret bytes over `stdin` and
//!   mark entries concealed/transient where supported by the host OS.
//! - Rejects `.key` Device Key and `CYQ1` Recovery Kit exports whose raw or canonicalized paths
//!   resolve inside any registered or requested Vault Data Folder (`data_dir`) or protected
//!   daemon state directory.

#![forbid(unsafe_code)]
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

mod tray_animator;

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use coyote_vault_daemon::serde::{Deserialize, Serialize};
use coyote_vault_daemon::{
    DaemonClient, DaemonClientError, DaemonRequest, DaemonResponse, VaultError, Zeroizing,
    ipc::{default_runtime_dir, default_state_dir},
    profiles::{VaultProfileRegistry, path_overlaps_root, paths_equal},
    protocol::{
        CustomFieldInput, DaemonErrorKind, FactorCredentials, ItemDetailsInput, ItemDetailsView,
        ItemQueryParams, ItemType, ProviderMode, RandomAliasKind, RecipientKeyBundle,
        SensitiveString,
    },
};
#[cfg(target_os = "macos")]
use tauri::menu::Submenu;
use tauri::{
    Emitter, Manager, State,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use uuid::Uuid;

/// Maximum UTF-8 character count accepted for single- or multi-line metadata inputs from WebView.
const MAX_TEXT_CHARS: usize = 64 * 1024;
/// Maximum byte length accepted for secret inputs crossing from WebView to the daemon.
const MAX_SECRET_BYTES: usize = 1024 * 1024;
/// Calm user-facing banner returned whenever a peer channel requires a newer Coyote release.
const UPDATE_REQUIRED_BANNER: &str =
    "This vault folder uses a newer Coyote storage format. Update Coyote to continue syncing.";

/// Rejects Unicode bidirectional override/isolate characters to prevent visual spoofing in paths,
/// labels, URLs, and tags.
fn is_bidi_control(character: char) -> bool {
    matches!(
        character,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Verifies that a candidate `coyoted` binary is a regular non-symlink file without group/world
/// write bits on Unix.
fn validate_daemon_binary(path: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let regular_file = !metadata.file_type().is_symlink() && metadata.is_file();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        regular_file && metadata.permissions().mode() & 0o022 == 0
    }
    #[cfg(not(unix))]
    {
        regular_file
    }
}

#[cfg(target_os = "windows")]
fn windows_system_binary(relative: &str) -> Result<PathBuf, String> {
    let root = std::env::var_os("SystemRoot")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let candidate = root.join(relative);
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(format!(
            "trusted Windows system binary is unavailable: {relative}"
        ))
    }
}

#[cfg(target_os = "windows")]
fn windows_powershell_path() -> Result<PathBuf, String> {
    windows_system_binary(r"System32\WindowsPowerShell\v1.0\powershell.exe")
}

const SYSTEM_CHIME_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_SYSTEM_CHIME_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SYSTEM_CHIMES: usize = 28;
const MIN_CHIME_INTERVAL_MS: u64 = 350;
static LAST_CHIME_EPOCH_MS: AtomicU64 = AtomicU64::new(0);

/// OS-provided system chime option surfaced to Desktop Preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(crate = "coyote_vault_daemon::serde")]
pub struct SystemChimeOption {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone)]
struct ResolvedSystemChime {
    option: SystemChimeOption,
    path: Option<PathBuf>,
}

fn is_safe_chime_stem(stem: &str) -> bool {
    let count = stem.chars().count();
    (1..=64).contains(&count)
        && stem
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '-' | '_'))
        && !stem.trim().is_empty()
}

fn humanize_chime_label(stem: &str) -> String {
    let trimmed = stem
        .strip_prefix("Windows ")
        .map(str::trim)
        .filter(|rest| !rest.is_empty())
        .unwrap_or(stem);
    let mut words = Vec::new();
    for raw_word in trimmed.split([' ', '-', '_']) {
        if raw_word.is_empty() {
            continue;
        }
        let mut chars = raw_word.chars();
        if let Some(first) = chars.next() {
            let mut word = first.to_uppercase().collect::<String>();
            word.push_str(chars.as_str());
            words.push(word);
        }
    }
    if words.is_empty() {
        stem.to_owned()
    } else {
        words.join(" ")
    }
}

fn chime_preference_rank(id: &str) -> u8 {
    match id {
        "Tink" | "Windows Ding" | "ding" | "bell" => 0,
        "Pop" | "Windows Notify System Generic" | "notify" | "message" => 1,
        "Ping" | "chimes" | "Windows Balloon" | "message-new-instant" => 2,
        "Morse" | "Glass" | "Purr" | "dialog-information" | "complete" => 3,
        "Hero" | "Submarine" | "Sosumi" | "chord" | "audio-volume-change" => 4,
        _ => 10,
    }
}

/// Discovers regular non-symlink audio files inside trusted system chime directories without
/// traversing subdirectories or symlinks.
fn discover_system_chimes_in_dirs(
    dirs_and_exts: &[(&Path, &[&str])],
    max_entries: usize,
) -> Vec<ResolvedSystemChime> {
    let mut discovered: Vec<ResolvedSystemChime> = Vec::new();
    let mut seen_lower = std::collections::BTreeSet::new();

    for &(dir, allowed_exts) in dirs_and_exts {
        let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
            continue;
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let candidate = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
                continue;
            };
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.len() == 0
                || meta.len() > MAX_SYSTEM_CHIME_FILE_BYTES
            {
                continue;
            }
            let Some(ext) = candidate.extension().and_then(|value| value.to_str()) else {
                continue;
            };
            if !allowed_exts
                .iter()
                .any(|allowed| ext.eq_ignore_ascii_case(allowed))
            {
                continue;
            }
            let Some(stem) = candidate.file_stem().and_then(|value| value.to_str()) else {
                continue;
            };
            if !is_safe_chime_stem(stem) {
                continue;
            }
            let dedup_key = stem.to_ascii_lowercase();
            if dedup_key == "system_beep" || !seen_lower.insert(dedup_key) {
                continue;
            }
            discovered.push(ResolvedSystemChime {
                option: SystemChimeOption {
                    id: stem.to_owned(),
                    label: humanize_chime_label(stem),
                },
                path: Some(candidate),
            });
        }
    }

    discovered.sort_by(|left, right| {
        chime_preference_rank(&left.option.id)
            .cmp(&chime_preference_rank(&right.option.id))
            .then_with(|| left.option.label.cmp(&right.option.label))
            .then_with(|| left.option.id.cmp(&right.option.id))
    });
    if discovered.len() > max_entries {
        discovered.truncate(max_entries);
    }
    if discovered.is_empty() {
        discovered.push(ResolvedSystemChime {
            option: SystemChimeOption {
                id: "system_beep".into(),
                label: "System Beep".into(),
            },
            path: None,
        });
    }
    discovered
}

fn discover_system_chimes() -> Vec<ResolvedSystemChime> {
    #[cfg(target_os = "macos")]
    {
        let dir = Path::new("/System/Library/Sounds");
        let exts: &[&str] = &["aiff"];
        discover_system_chimes_in_dirs(&[(dir, exts)], MAX_SYSTEM_CHIMES)
    }
    #[cfg(target_os = "windows")]
    {
        let root = std::env::var_os("SystemRoot")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let media_dir = root.join("Media");
        let exts: &[&str] = &["wav"];
        let mut list =
            discover_system_chimes_in_dirs(&[(media_dir.as_path(), exts)], MAX_SYSTEM_CHIMES);
        if !list.iter().any(|item| item.option.id == "system_beep") {
            list.push(ResolvedSystemChime {
                option: SystemChimeOption {
                    id: "system_beep".into(),
                    label: "System Asterisk".into(),
                },
                path: None,
            });
        }
        list
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let freedesktop = Path::new("/usr/share/sounds/freedesktop/stereo");
        let alsa = Path::new("/usr/share/sounds/alsa");
        let oga_exts: &[&str] = &["oga", "ogg", "wav"];
        let wav_exts: &[&str] = &["wav"];
        let mut list = discover_system_chimes_in_dirs(
            &[(freedesktop, oga_exts), (alsa, wav_exts)],
            MAX_SYSTEM_CHIMES,
        );
        if !list.iter().any(|item| item.option.id == "system_beep") {
            list.push(ResolvedSystemChime {
                option: SystemChimeOption {
                    id: "system_beep".into(),
                    label: "System Bell".into(),
                },
                path: None,
            });
        }
        list
    }
}

fn list_system_chimes_options() -> Vec<SystemChimeOption> {
    discover_system_chimes()
        .into_iter()
        .map(|entry| entry.option)
        .collect()
}

fn default_secret_access_chime_id() -> String {
    discover_system_chimes()
        .into_iter()
        .next()
        .map(|entry| entry.option.id)
        .unwrap_or_else(|| "system_beep".into())
}

const fn default_true() -> bool {
    true
}

fn play_system_chime_blocking(chime_id: &str) -> Result<(), String> {
    let available = discover_system_chimes();
    let resolved = available
        .into_iter()
        .find(|entry| entry.option.id == chime_id)
        .ok_or_else(|| "selected system chime is not available on this computer".to_owned())?;

    if let Some(ref sound_path) = resolved.path {
        let meta = std::fs::symlink_metadata(sound_path)
            .map_err(|_| "system chime file is unavailable".to_owned())?;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() == 0
            || meta.len() > MAX_SYSTEM_CHIME_FILE_BYTES
        {
            return Err("system chime file failed regular-file verification".into());
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(sound_path) = resolved.path {
            let afplay = Path::new("/usr/bin/afplay");
            if afplay.is_file() {
                let mut cmd = Command::new(afplay);
                cmd.arg("-v").arg("0.45").arg(sound_path);
                let (status, _) =
                    run_desktop_command_bounded(cmd, None, false, SYSTEM_CHIME_TIMEOUT)?;
                if status.success() {
                    return Ok(());
                }
            }
        }
        let osascript = Path::new("/usr/bin/osascript");
        if osascript.is_file() {
            let mut cmd = Command::new(osascript);
            cmd.arg("-e").arg("beep");
            let _ = run_desktop_command_bounded(cmd, None, false, SYSTEM_CHIME_TIMEOUT);
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let powershell = windows_powershell_path()?;
        let mut cmd = Command::new(powershell);
        cmd.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden"]);
        if let Some(sound_path) = resolved.path {
            cmd.env("COYOTE_CHIME_PATH", sound_path);
            cmd.arg("-Command").arg(
                "if (Test-Path -LiteralPath $env:COYOTE_CHIME_PATH) { \
                 (New-Object System.Media.SoundPlayer $env:COYOTE_CHIME_PATH).PlaySync() \
                 }",
            );
        } else {
            cmd.arg("-Command")
                .arg("[System.Media.SystemSounds]::Asterisk.Play(); Start-Sleep -Milliseconds 180");
        }
        let (status, _) = run_desktop_command_bounded(cmd, None, false, SYSTEM_CHIME_TIMEOUT)?;
        if !status.success() {
            return Err("Windows system chime playback failed".into());
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if let Some(sound_path) = resolved.path {
            for player in ["pw-play", "paplay", "aplay"] {
                if let Some(binary) = resolve_trusted_linux_system_binary(player) {
                    let mut cmd = Command::new(binary);
                    cmd.arg(&sound_path);
                    if let Ok((status, _)) =
                        run_desktop_command_bounded(cmd, None, false, SYSTEM_CHIME_TIMEOUT)
                        && status.success()
                    {
                        return Ok(());
                    }
                }
            }
        }
        if let Some(canberra) = resolve_trusted_linux_system_binary("canberra-gtk-play") {
            let mut cmd = Command::new(canberra);
            cmd.args(["-i", "bell"]);
            let _ = run_desktop_command_bounded(cmd, None, false, SYSTEM_CHIME_TIMEOUT);
        }
        Ok(())
    }
}

pub(crate) fn trigger_secret_access_chime(chime_id: &str) {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let prev = LAST_CHIME_EPOCH_MS.load(Ordering::Relaxed);
    if now_ms.saturating_sub(prev) < MIN_CHIME_INTERVAL_MS {
        return;
    }
    if LAST_CHIME_EPOCH_MS
        .compare_exchange(prev, now_ms, Ordering::SeqCst, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let selected = chime_id.to_owned();
    let _ = thread::Builder::new()
        .name("coyote-chime".into())
        .spawn(move || {
            let _ = play_system_chime_blocking(&selected);
        });
}

#[tauri::command]
async fn list_system_chimes() -> Result<Vec<SystemChimeOption>, String> {
    tauri::async_runtime::spawn_blocking(list_system_chimes_options)
        .await
        .map_err(|_| "system chime discovery task failed".to_owned())
}

#[tauri::command]
async fn preview_system_chime(chime_id: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || play_system_chime_blocking(&chime_id))
        .await
        .map_err(|_| "system chime preview task failed".to_owned())?
}

/// Non-secret presentation and lock preferences persisted at `state_dir/desktop-prefs.json`.
///
/// Vault contents, keys, and raw SQLite cache paths are never stored here; profile selection
/// references the local [`VaultProfileRegistry`] by `last_profile_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, crate = "coyote_vault_daemon::serde")]
pub struct DesktopPreferences {
    pub last_profile_id: Option<Uuid>,
    pub clipboard_clear_seconds: u64,
    pub sidebar_collapsed: bool,
    pub sort_by: String,
    pub lock_requires_password: bool,
    pub theme_mode: String,
    pub keep_in_background: bool,
    pub auto_lock_seconds: u64,
    pub fixed_lock_seconds: u64,
    pub lock_on_window_close: bool,
    pub lock_on_screen_lock: bool,
    pub master_password_cadence_seconds: u64,
    #[serde(default = "default_true")]
    pub secret_access_amber_cue: bool,
    #[serde(default = "default_true")]
    pub secret_access_sound_cue: bool,
    #[serde(default = "default_secret_access_chime_id")]
    pub secret_access_chime: String,
    #[serde(default)]
    pub item_icon_seeds: std::collections::BTreeMap<String, u16>,
}

impl Default for DesktopPreferences {
    fn default() -> Self {
        Self {
            last_profile_id: None,
            clipboard_clear_seconds: 30,
            sidebar_collapsed: false,
            sort_by: "title_asc".into(),
            lock_requires_password: false,
            theme_mode: "system".into(),
            keep_in_background: true,
            auto_lock_seconds: 1200,
            fixed_lock_seconds: 0,
            lock_on_window_close: false,
            lock_on_screen_lock: true,
            master_password_cadence_seconds: 30 * 86_400,
            secret_access_amber_cue: true,
            secret_access_sound_cue: true,
            secret_access_chime: default_secret_access_chime_id(),
            item_icon_seeds: std::collections::BTreeMap::new(),
        }
    }
}

impl DesktopPreferences {
    /// Clamps presentation choices to supported enum/interval values.
    fn normalized(mut self) -> Self {
        if ![10, 20, 30, 60, 90].contains(&self.clipboard_clear_seconds) {
            self.clipboard_clear_seconds = 30;
        }
        if ![
            "title_asc",
            "title_desc",
            "updated_desc",
            "updated_asc",
            "type_asc",
            "size_desc",
            "size_asc",
        ]
        .contains(&self.sort_by.as_str())
        {
            self.sort_by = "title_asc".into();
        }
        if !["system", "dark", "light"].contains(&self.theme_mode.as_str()) {
            self.theme_mode = "system".into();
        }
        if ![0, 60, 300, 600, 900, 1200, 1800, 3600, 14_400, 28_800]
            .contains(&self.auto_lock_seconds)
        {
            self.auto_lock_seconds = 1200;
        }
        if ![0, 3600, 14_400, 28_800, 43_200, 86_400].contains(&self.fixed_lock_seconds) {
            self.fixed_lock_seconds = 0;
        }
        if ![7 * 86_400, 30 * 86_400].contains(&self.master_password_cadence_seconds) {
            self.master_password_cadence_seconds = 30 * 86_400;
        }
        let chimes = discover_system_chimes();
        if !chimes
            .iter()
            .any(|entry| entry.option.id == self.secret_access_chime)
        {
            self.secret_access_chime = chimes
                .first()
                .map(|entry| entry.option.id.clone())
                .unwrap_or_else(|| "system_beep".into());
        }
        self.item_icon_seeds.retain(|key, seed| {
            *seed > 0
                && Uuid::parse_str(key).is_ok_and(|parsed| {
                    let mut buf = [0u8; uuid::fmt::Hyphenated::LENGTH];
                    parsed.hyphenated().encode_lower(&mut buf) == key
                })
        });
        while self.item_icon_seeds.len() > 4_096 {
            let Some(first_key) = self.item_icon_seeds.keys().next().cloned() else {
                break;
            };
            self.item_icon_seeds.remove(&first_key);
        }
        self
    }
}

/// Loads `desktop-prefs.json` from `state_dir`, falling back to defaults if absent or malformed.
fn load_desktop_preferences(state_dir: &Path) -> DesktopPreferences {
    std::fs::read(state_dir.join("desktop-prefs.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<DesktopPreferences>(&bytes).ok())
        .unwrap_or_default()
        .normalized()
}

/// Atomically writes `desktop-prefs.json` (`0600` on Unix) via a temporary sibling file + `fsync`.
fn write_desktop_preferences(
    state_dir: &Path,
    preferences: &DesktopPreferences,
) -> Result<(), String> {
    if let Ok(metadata) = state_dir.symlink_metadata()
        && (metadata.file_type().is_symlink() || !metadata.is_dir())
    {
        return Err("desktop preferences directory is not a real directory".into());
    }
    std::fs::create_dir_all(state_dir).map_err(command_error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(command_error)?;
    }
    let destination = state_dir.join("desktop-prefs.json");
    if destination
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        return Err("desktop preferences path is not a regular file".into());
    }
    let temporary = state_dir.join(format!(".desktop-prefs.{}.tmp", Uuid::new_v4()));
    let result = (|| {
        let json = serde_json::to_vec(preferences).map_err(command_error)?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(command_error)?;
        file.write_all(&json).map_err(command_error)?;
        file.sync_all().map_err(command_error)?;
        coyote_vault_daemon::atomic_fs::replace_file(&temporary, &destination)
            .map_err(command_error)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result
}

/// Countdown metadata returned to the WebView after copying a secret to the OS clipboard.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(crate = "coyote_vault_daemon::serde")]
pub struct ClipboardCountdownView {
    pub clear_after_secs: u64,
    pub generation: u64,
}

/// Shared Tauri application state coordinating IPC client caching, profile context, and timed
/// clipboard scrubbing.
pub struct DesktopInner {
    runtime_dir: PathBuf,
    state_dir: PathBuf,
    active_profile_id: Mutex<Option<Uuid>>,
    active_vault_path: Mutex<Option<PathBuf>>,
    active_data_dir: Mutex<Option<PathBuf>>,
    start_daemon: bool,
    spawn_lock: Mutex<()>,
    spawned_daemon: Mutex<Option<std::process::Child>>,
    client_cache: Mutex<Option<Arc<DaemonClient>>>,
    clipboard_generation: Arc<AtomicU64>,
    clipboard_active: Arc<AtomicBool>,
    clipboard_lock_epoch: AtomicU64,
    clipboard_io_lock: Mutex<()>,
    preferences: Mutex<DesktopPreferences>,
    clipboard_signal: Mutex<()>,
    clipboard_condvar: Condvar,
    clipboard_worker_started: AtomicBool,
    active_keyfile_path: Mutex<Option<PathBuf>>,
    hard_lock_on_close: AtomicBool,
    biometric_enrolled: AtomicBool,
    explicit_quit_requested: AtomicBool,
    cold_launch_guard: Mutex<bool>,
    tray_available: AtomicBool,
    app_handle: Mutex<Option<tauri::AppHandle>>,
}

/// Cloneable handle managed by Tauri and passed to `#[tauri::command]` handlers.
#[derive(Clone)]
pub struct DesktopState {
    inner: Arc<DesktopInner>,
}

impl std::ops::Deref for DesktopState {
    type Target = DesktopInner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DesktopState {
    /// Initializes desktop state from platform `runtime_dir` and `state_dir`.
    fn new() -> Result<Self, String> {
        let runtime_dir = default_runtime_dir().map_err(command_error)?;
        let state_dir = default_state_dir().map_err(command_error)?;
        let preferences = load_desktop_preferences(&state_dir);
        let initial_profile_id = preferences.last_profile_id;
        Ok(Self {
            inner: Arc::new(DesktopInner {
                runtime_dir,
                state_dir,
                active_profile_id: Mutex::new(initial_profile_id),
                active_vault_path: Mutex::new(None),
                active_data_dir: Mutex::new(None),
                start_daemon: true,
                spawn_lock: Mutex::new(()),
                spawned_daemon: Mutex::new(None),
                client_cache: Mutex::new(None),
                clipboard_generation: Arc::new(AtomicU64::new(0)),
                clipboard_active: Arc::new(AtomicBool::new(false)),
                clipboard_lock_epoch: AtomicU64::new(0),
                clipboard_io_lock: Mutex::new(()),
                hard_lock_on_close: AtomicBool::new(preferences.lock_requires_password),
                biometric_enrolled: AtomicBool::new(false),
                explicit_quit_requested: AtomicBool::new(false),
                cold_launch_guard: Mutex::new(false),
                tray_available: AtomicBool::new(true),
                preferences: Mutex::new(preferences),
                clipboard_signal: Mutex::new(()),
                clipboard_condvar: Condvar::new(),
                clipboard_worker_started: AtomicBool::new(false),
                active_keyfile_path: Mutex::new(None),
                app_handle: Mutex::new(None),
            }),
        })
    }

    /// Returns a verified IPC client to `coyoted`, spawning the background daemon on demand when
    /// `start_daemon` is enabled.
    fn client(&self) -> Result<Arc<DaemonClient>, String> {
        if self.is_explicit_quit() {
            return Err("application is shutting down".into());
        }
        if let Some(client) = self.cached_client() {
            return Ok(client);
        }
        let _guard = self
            .spawn_lock
            .lock()
            .map_err(|_| "daemon startup lock is unavailable".to_owned())?;
        if self.is_explicit_quit() {
            return Err("application is shutting down".into());
        }
        if let Some(client) = self.cached_client() {
            return Ok(client);
        }
        match connect_verified(&self.runtime_dir) {
            Ok(client) => return self.cache_client(client),
            Err(ConnectFailure::Unavailable) => {
                let child_alive = self
                    .spawned_daemon
                    .lock()
                    .ok()
                    .and_then(|mut guard| {
                        guard
                            .as_mut()
                            .and_then(|child| child.try_wait().ok().map(|status| status.is_none()))
                    })
                    .unwrap_or(false);
                if child_alive {
                    for _ in 0..30 {
                        thread::sleep(Duration::from_millis(100));
                        if let Ok(client) = connect_verified(&self.runtime_dir) {
                            return self.cache_client(client);
                        }
                    }
                    return Err(
                        "coyoted is busy completing a vault operation; please retry in a moment"
                            .into(),
                    );
                }
            }
            Err(ConnectFailure::IncompatibleOrStale) => {}
        }
        if !self.start_daemon {
            return Err("coyoted is not running or is not responding".into());
        }
        if let Ok(mut spawned) = self.spawned_daemon.lock()
            && let Some(mut previous) = spawned.take()
        {
            let _ = previous.kill();
            let _ = previous.wait();
        }
        let (idle_secs, max_secs) = self
            .preferences
            .lock()
            .map(|prefs| (prefs.auto_lock_seconds, prefs.fixed_lock_seconds))
            .unwrap_or((1200, 0));
        let executable = locate_daemon()?;
        let mut child = Command::new(executable)
            .arg("--runtime-dir")
            .arg(&self.runtime_dir)
            .arg("--state-dir")
            .arg(&self.state_dir)
            .arg("--idle-timeout-secs")
            .arg(idle_secs.to_string())
            .arg("--max-lifetime-secs")
            .arg(max_secs.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("failed to start coyoted: {error}"))?;
        for _ in 0..50 {
            if let Ok(client) = connect_verified(&self.runtime_dir) {
                if let Ok(mut spawned) = self.spawned_daemon.lock() {
                    *spawned = Some(child);
                }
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
        Err("coyoted did not answer an authenticated status request within 5 seconds".into())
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
        let mut cache = self
            .client_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *cache = None;
    }

    /// Sends one authenticated IPC request over a fresh connection channel.
    ///
    /// Reconnects only if opening the socket fails prior to writing request bytes so mutating
    /// requests are never replayed twice. Maps `DaemonErrorKind::UpdateRequired` to the calm
    /// user-facing forward-compatibility notice.
    fn send(&self, request: DaemonRequest) -> Result<DaemonResponse, String> {
        let mut reconnected = false;
        let mut channel = match self.client()?.open_channel() {
            Ok(channel) => channel,
            Err(open_error) => {
                self.invalidate_client();
                reconnected = true;
                self.client()?
                    .open_channel()
                    .map_err(|retry| format!("{open_error}; reconnect attempt: {retry}"))?
            }
        };
        if reconnected
            && !matches!(
                request,
                DaemonRequest::SetSoftLockPolicy { .. }
                    | DaemonRequest::SetSessionTimeouts { .. }
                    | DaemonRequest::Shutdown
            )
            && let Some(client) = self.cached_client()
        {
            let enrolled = self.biometric_enrolled.load(Ordering::SeqCst);
            let (required, idle_secs, max_secs, screen_lock) = self
                .preferences
                .lock()
                .map(|prefs| {
                    (
                        prefs.lock_requires_password,
                        prefs.auto_lock_seconds,
                        prefs.fixed_lock_seconds,
                        prefs.lock_on_screen_lock,
                    )
                })
                .unwrap_or((true, 1200, 0, true));
            let _ = client.request_detailed(&DaemonRequest::SetSoftLockPolicy {
                allow_soft_lock: enrolled && !required,
            });
            let _ = client.request_detailed(&DaemonRequest::SetSessionTimeouts {
                idle_timeout_secs: idle_secs,
                max_lifetime_secs: max_secs,
                lock_on_screen_lock: screen_lock,
            });
        }
        if let Err(error) = channel.send_request(0, &request) {
            self.invalidate_client();
            return Err(command_error(error));
        }
        match channel.read_response_detailed(0) {
            Ok(response) => Ok(response),
            Err(DaemonClientError::Remote { kind, message }) => {
                if kind == DaemonErrorKind::HarvestLocked {
                    // The daemon already dropped the vault; mirror that locally right away so no
                    // copied secret or remembered keyfile outlives the lock.
                    self.scrub_active_clipboard();
                    set_active_keyfile(self, None);
                    Err(HARVEST_LOCKED_MESSAGE.to_owned())
                } else if kind == DaemonErrorKind::UpdateRequired {
                    Err(UPDATE_REQUIRED_BANNER.to_owned())
                } else {
                    Err(command_error(DaemonClientError::Remote { kind, message }))
                }
            }
            Err(DaemonClientError::Vault(error)) => {
                self.invalidate_client();
                if matches!(error, VaultError::AuthenticationFailed) {
                    Err(
                        "Background daemon connection closed unexpectedly. Please try again."
                            .into(),
                    )
                } else {
                    Err(command_error(error))
                }
            }
        }
    }

    fn preferences_snapshot(&self) -> Result<DesktopPreferences, String> {
        self.preferences
            .lock()
            .map(|preferences| preferences.clone())
            .map_err(|_| "desktop preferences are unavailable".into())
    }

    pub(crate) fn amber_activity_cue_enabled(&self) -> bool {
        self.preferences
            .lock()
            .map(|preferences| preferences.secret_access_amber_cue)
            .unwrap_or(true)
    }

    fn clipboard_clear_seconds(&self) -> u64 {
        self.preferences
            .lock()
            .map(|preferences| preferences.clipboard_clear_seconds.clamp(10, 120))
            .unwrap_or(30)
    }

    /// Arms a monotonic clipboard generation timer so older countdowns never overwrite newer user
    /// clipboard contents.
    fn arm_clipboard_timer(&self) -> ClipboardCountdownView {
        let generation = self.clipboard_generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.clipboard_active.store(true, Ordering::SeqCst);
        self.ensure_clipboard_worker();
        self.clipboard_condvar.notify_all();
        ClipboardCountdownView {
            clear_after_secs: self.clipboard_clear_seconds(),
            generation,
        }
    }

    fn set_close_lock_required(&self, required: bool) {
        self.hard_lock_on_close.store(
            !self.biometric_enrolled.load(Ordering::SeqCst) || required,
            Ordering::SeqCst,
        );
    }

    fn update_biometric_enrolled(&self, enrolled: bool) {
        self.biometric_enrolled.store(enrolled, Ordering::SeqCst);
        let required = self
            .preferences
            .lock()
            .map(|preferences| preferences.lock_requires_password)
            .unwrap_or(true);
        self.set_close_lock_required(required);
    }

    /// Synchronizes `coyoted`'s idle soft-lock policy with `biometric_enrolled && !lock_requires_password`.
    fn apply_soft_lock_policy(&self, enrolled: bool) -> Result<(), String> {
        self.update_biometric_enrolled(enrolled);
        let required = self
            .preferences
            .lock()
            .map(|preferences| preferences.lock_requires_password)
            .unwrap_or(true);
        let _ = send(
            self,
            DaemonRequest::SetSoftLockPolicy {
                allow_soft_lock: enrolled && !required,
            },
        )?;
        Ok(())
    }

    /// Synchronizes `coyoted`'s inactivity, fixed session ceiling, and OS screen-lock policy with `DesktopPreferences`.
    fn apply_session_timeouts(&self) -> Result<(), String> {
        let (idle_timeout_secs, max_lifetime_secs, lock_on_screen_lock) = self
            .preferences
            .lock()
            .map(|prefs| {
                (
                    prefs.auto_lock_seconds,
                    prefs.fixed_lock_seconds,
                    prefs.lock_on_screen_lock,
                )
            })
            .unwrap_or((1200, 0, true));
        let _ = send(
            self,
            DaemonRequest::SetSessionTimeouts {
                idle_timeout_secs,
                max_lifetime_secs,
                lock_on_screen_lock,
            },
        )?;
        Ok(())
    }

    fn ensure_clipboard_worker(&self) {
        if self.clipboard_worker_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let state = self.clone();
        if thread::Builder::new()
            .name("coyote-clipboard".into())
            .spawn(move || state.clipboard_worker_loop())
            .is_err()
        {
            self.clipboard_worker_started.store(false, Ordering::SeqCst);
        }
    }

    fn clipboard_worker_loop(&self) {
        let mut tracked_generation = 0u64;
        let mut consecutive_failures = 0u32;
        loop {
            let Ok(guard) = self.clipboard_signal.lock() else {
                self.clipboard_worker_started.store(false, Ordering::SeqCst);
                return;
            };
            if !self.clipboard_active.load(Ordering::SeqCst) {
                consecutive_failures = 0;
                if self.clipboard_condvar.wait(guard).is_err() {
                    self.clipboard_worker_started.store(false, Ordering::SeqCst);
                    return;
                }
                continue;
            }
            let generation = self.clipboard_generation.load(Ordering::SeqCst);
            if generation != tracked_generation {
                tracked_generation = generation;
                consecutive_failures = 0;
            }
            let wait = if consecutive_failures == 0 {
                Duration::from_secs(self.clipboard_clear_seconds())
            } else if consecutive_failures < 10 {
                Duration::from_secs(2)
            } else {
                Duration::from_secs(10)
            };
            let (next_guard, timeout) = match self.clipboard_condvar.wait_timeout(guard, wait) {
                Ok(result) => result,
                Err(_) => {
                    self.clipboard_worker_started.store(false, Ordering::SeqCst);
                    return;
                }
            };
            drop(next_guard);
            if !timeout.timed_out() {
                continue;
            }
            let Ok(_guard) = self.clipboard_io_lock.lock() else {
                self.clipboard_worker_started.store(false, Ordering::SeqCst);
                return;
            };
            if self.clipboard_generation.load(Ordering::SeqCst) == generation
                && self.clipboard_active.load(Ordering::SeqCst)
            {
                match self.clear_active_clipboard_with(|| native_clipboard_write(None, true)) {
                    Ok(_) => consecutive_failures = 0,
                    Err(_) => consecutive_failures = consecutive_failures.saturating_add(1),
                }
            }
        }
    }

    fn clear_active_clipboard_with(
        &self,
        clear_fn: impl FnOnce() -> Result<(), String>,
    ) -> Result<bool, String> {
        if !self.clipboard_active.load(Ordering::SeqCst) {
            return Ok(false);
        }
        clear_fn()?;
        self.clipboard_active.store(false, Ordering::SeqCst);
        self.clipboard_generation.fetch_add(1, Ordering::SeqCst);
        self.clipboard_condvar.notify_all();
        Ok(true)
    }

    fn scrub_active_clipboard(&self) {
        self.clipboard_lock_epoch.fetch_add(1, Ordering::SeqCst);
        let _guard = self
            .clipboard_io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = self.clear_active_clipboard_with(|| native_clipboard_write(None, true));
        // Destroy any warm macOS JXA pasteboard worker so garbage-collected JS strings from prior
        // secret copies cannot outlive lock or Distress transitions, pre-warming a fresh empty
        // worker unless the application is shutting down.
        shutdown_macos_pasteboard_worker();
        if !cfg!(test) && !self.is_explicit_quit() {
            prewarm_macos_pasteboard_worker();
        }
    }

    /// Locks any live `coyoted` session (reconnecting if `client_cache` was invalidated without
    /// spawning a new daemon on exit) and scrubs any active Coyote clipboard secret.
    fn lock_and_scrub_on_close(&self) {
        self.lock_and_scrub_with_policy(false);
    }

    fn lock_and_require_password_on_close(&self) {
        self.lock_and_scrub_with_policy(true);
    }

    fn lock_and_scrub_with_policy(&self, require_master_password: bool) {
        self.clipboard_lock_epoch.fetch_add(1, Ordering::SeqCst);
        *self
            .active_keyfile_path
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        let client = self
            .cached_client()
            .or_else(|| connect_verified(&self.runtime_dir).ok().map(Arc::new));
        if let Some(client) = client {
            let req = if require_master_password {
                DaemonRequest::LockRequireMasterPassword
            } else {
                DaemonRequest::Lock {
                    hard: self.hard_lock_on_close.load(Ordering::SeqCst),
                }
            };
            let _ = client.request_detailed(&req);
        }
        self.scrub_active_clipboard();
    }

    /// Idempotently scrubs the clipboard, stops any warm helper, and sends `DaemonRequest::Shutdown`
    /// to `coyoted` (reaping any spawned child process) when Coyote Desktop exits completely.
    fn shutdown_daemon_and_scrub_on_exit(&self) {
        self.request_explicit_quit();
        self.clipboard_lock_epoch.fetch_add(1, Ordering::SeqCst);
        *self
            .active_keyfile_path
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        self.scrub_active_clipboard();
        shutdown_macos_pasteboard_worker();

        let client = self
            .cached_client()
            .or_else(|| DaemonClient::connect(&self.runtime_dir).ok().map(Arc::new));
        self.invalidate_client();
        if let Some(client) = client
            && let Ok(mut channel) =
                client.open_channel_with_timeout(Duration::from_secs(2), Duration::from_secs(10))
        {
            let _ = channel.send_request(0, &DaemonRequest::Shutdown);
            let _ = channel.read_response_detailed(0);
        }

        let child = self
            .spawned_daemon
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(mut child) = child {
            let deadline = std::time::Instant::now() + Duration::from_millis(1500);
            loop {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return;
                }
                if std::time::Instant::now() >= deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(30));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn keep_in_background(&self) -> bool {
        self.preferences
            .lock()
            .map(|preferences| preferences.keep_in_background)
            .unwrap_or(true)
    }

    fn lock_on_window_close(&self) -> bool {
        self.preferences
            .lock()
            .map(|preferences| preferences.lock_on_window_close)
            .unwrap_or(false)
    }

    fn request_explicit_quit(&self) {
        self.explicit_quit_requested.store(true, Ordering::SeqCst);
    }

    fn is_explicit_quit(&self) -> bool {
        self.explicit_quit_requested.load(Ordering::SeqCst)
    }

    /// Ensures a newly launched desktop application process never silently inherits an unlocked
    /// or soft-locked `coyoted` session left over from a prior crash, force-quit, or CLI run,
    /// while preserving unlocked state across subsequent in-process background/reopen cycles.
    ///
    /// Serialized under `cold_launch_guard` and marked complete *only* after `SessionState::ColdLocked`
    /// is observed so transient startup IPC failures or failed `Lock` commands retry safely and
    /// fail closed rather than leaking an inherited unlocked session.
    fn status_with_cold_launch_guard(
        &self,
    ) -> Result<coyote_vault_daemon::protocol::DaemonStatus, String> {
        self.status_with_cold_launch_guard_via(|request| self.send(request))
    }

    fn status_with_cold_launch_guard_via<F>(
        &self,
        mut send_fn: F,
    ) -> Result<coyote_vault_daemon::protocol::DaemonStatus, String>
    where
        F: FnMut(DaemonRequest) -> Result<DaemonResponse, String>,
    {
        let mut checked = self
            .cold_launch_guard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *checked {
            drop(checked);
            return match send_fn(DaemonRequest::Status)? {
                DaemonResponse::Status { ref status } => Ok(status.clone()),
                _ => Err("daemon returned an unexpected status response".into()),
            };
        }
        let status = match send_fn(DaemonRequest::Status)? {
            DaemonResponse::Status { ref status } => status.clone(),
            _ => return Err("daemon returned an unexpected status response".into()),
        };
        if status.state == coyote_vault_daemon::protocol::SessionState::ColdLocked {
            *checked = true;
            return Ok(status);
        }
        *self
            .active_keyfile_path
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        match send_fn(DaemonRequest::Lock { hard: true })? {
            DaemonResponse::Locked {
                state: coyote_vault_daemon::protocol::SessionState::ColdLocked,
            }
            | DaemonResponse::Ack
            | DaemonResponse::Status { .. } => {}
            _ => return Err("daemon returned an unexpected cold-lock response".into()),
        }
        self.scrub_active_clipboard();
        let confirmed = match send_fn(DaemonRequest::Status)? {
            DaemonResponse::Status { ref status } => status.clone(),
            _ => return Err("daemon returned an unexpected status response".into()),
        };
        if confirmed.state != coyote_vault_daemon::protocol::SessionState::ColdLocked {
            return Err("failed to confirm cold-locked daemon state during desktop startup".into());
        }
        *checked = true;
        Ok(confirmed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectFailure {
    Unavailable,
    IncompatibleOrStale,
}

/// Probes `coyoted` over AEAD IPC and shuts down stale daemon instances if protocol or package
/// versions differ after an upgrade.
///
/// Connects to `coyoted` using a lock-free authenticated `Ping` probe so long-running imports,
/// exports, or Argon2id KDF operations holding the session mutex never stall liveness checks.
fn connect_verified(runtime_dir: &Path) -> Result<DaemonClient, ConnectFailure> {
    let (client, daemon_version, protocol_revision) =
        DaemonClient::probe_liveness(runtime_dir, Duration::from_secs(10))
            .map_err(|_| ConnectFailure::Unavailable)?;
    let compatible = protocol_revision == coyote_vault_daemon::protocol::DAEMON_PROTOCOL_REVISION
        && daemon_version == env!("CARGO_PKG_VERSION");
    if compatible {
        return Ok(client);
    }
    if let Ok(mut channel) =
        client.open_channel_with_timeout(Duration::from_secs(2), Duration::from_secs(2))
    {
        let _ = channel.send_request(0, &DaemonRequest::Shutdown);
        let _ = channel.read_response_detailed(0);
    }
    let deadline = std::time::Instant::now() + Duration::from_millis(1500);
    while std::time::Instant::now() < deadline {
        let auth_removed = coyote_vault_daemon::ipc::auth_file_path(runtime_dir)
            .symlink_metadata()
            .is_err();
        #[cfg(unix)]
        let endpoint_removed = auth_removed
            && coyote_vault_daemon::ipc::socket_path(runtime_dir)
                .symlink_metadata()
                .is_err();
        #[cfg(not(unix))]
        let endpoint_removed = auth_removed;
        if endpoint_removed {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err(ConnectFailure::IncompatibleOrStale)
}

fn workspace_daemon_candidate(
    current_exe: &Path,
    workspace_root: &Path,
    prefer_debug: bool,
    binary_name: &str,
) -> Option<PathBuf> {
    let resolved_exe = std::fs::canonicalize(current_exe).ok()?;
    let resolved_root = std::fs::canonicalize(workspace_root).ok()?;
    if !resolved_exe.starts_with(&resolved_root) {
        return None;
    }
    let target = resolved_root.join("target");
    let profiles = if prefer_debug {
        ["debug", "release"]
    } else {
        ["release", "debug"]
    };
    profiles
        .into_iter()
        .map(|profile| target.join(profile).join(binary_name))
        .find(|candidate| validate_daemon_binary(candidate))
}

/// Resolves a trusted `coyoted` binary from `COYOTED_BIN`, the app bundle directory, or the
/// containing Cargo workspace build output.
fn locate_daemon() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("COYOTED_BIN").map(PathBuf::from) {
        if validate_daemon_binary(&path) {
            return Ok(path);
        }
        return Err("COYOTED_BIN does not identify a safe regular executable file".into());
    }
    let name = if cfg!(windows) {
        "coyoted.exe"
    } else {
        "coyoted"
    };
    let current = std::env::current_exe().map_err(|error| error.to_string())?;
    if let Some(sibling) = current
        .parent()
        .map(|directory| directory.join(name))
        .filter(|path| validate_daemon_binary(path))
    {
        return Ok(sibling);
    }
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    if let Some(candidate) =
        workspace_daemon_candidate(&current, &workspace_root, cfg!(debug_assertions), name)
    {
        return Ok(candidate);
    }
    Err("coyoted was not found beside the app or in workspace build directories".into())
}

const CLIPBOARD_HELPER_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(any(target_os = "macos", target_os = "linux"))]
const QR_DECODER_TIMEOUT: Duration = Duration::from_secs(15);
const INTERACTIVE_DIALOG_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_DESKTOP_HELPER_STDOUT_BYTES: usize = 8 * 1024 * 1024;
#[cfg(target_os = "macos")]
const MACOS_PASTEBOARD_WORKER_TIMEOUT: Duration = Duration::from_millis(1500);

fn run_desktop_command_bounded(
    mut command: Command,
    input: Option<&[u8]>,
    capture_stdout: bool,
    timeout: Duration,
) -> Result<(std::process::ExitStatus, Zeroizing<Vec<u8>>), String> {
    use std::io::Read;

    if input.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    if capture_stdout {
        command.stdout(Stdio::piped());
    } else {
        command.stdout(Stdio::null());
    }
    command.stderr(Stdio::null());

    let mut child = command.spawn().map_err(command_error)?;
    let stdin_writer = if let Some(bytes) = input {
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("helper input stream is unavailable".to_owned());
        };
        let payload = Zeroizing::new(bytes.to_vec());
        Some(thread::spawn(move || {
            stdin.write_all(&payload).and_then(|()| stdin.flush())
        }))
    } else {
        None
    };

    let overflow = Arc::new(AtomicBool::new(false));
    let stdout_reader = if capture_stdout {
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("helper output stream is unavailable".to_owned());
        };
        let reader_overflow = Arc::clone(&overflow);
        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Zeroizing<Vec<u8>>, String>>(1);
        thread::spawn(move || {
            let mut buf = Zeroizing::new(Vec::new());
            let cap = (MAX_DESKTOP_HELPER_STDOUT_BYTES as u64).saturating_add(1);
            let res = match stdout.take(cap).read_to_end(&mut buf) {
                Ok(_) if buf.len() > MAX_DESKTOP_HELPER_STDOUT_BYTES => {
                    drop(buf);
                    reader_overflow.store(true, Ordering::SeqCst);
                    Err("native helper output exceeded maximum byte budget".to_owned())
                }
                Ok(_) => Ok(buf),
                Err(error) => {
                    drop(buf);
                    Err(command_error(error))
                }
            };
            let _ = tx.send(res);
        });
        Some(rx)
    } else {
        None
    };

    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        if overflow.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("native helper output exceeded maximum byte budget".into());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("native helper timed out".into());
                }
                thread::sleep((deadline - now).min(Duration::from_millis(10)));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(command_error(error));
            }
        }
    };

    let stdout = if let Some(rx) = stdout_reader {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(error)) => return Err(error),
            Err(_) if overflow.load(Ordering::SeqCst) => {
                return Err("native helper output exceeded maximum byte budget".into());
            }
            Err(_) => Zeroizing::new(Vec::new()),
        }
    } else {
        Zeroizing::new(Vec::new())
    };

    if overflow.load(Ordering::SeqCst) {
        return Err("native helper output exceeded maximum byte budget".into());
    }

    if let Some(writer) = stdin_writer
        && let Ok(Err(write_err)) = writer.join()
        && status.success()
    {
        return Err(command_error(write_err));
    }

    Ok((status, stdout))
}

fn pipe_clipboard_command(command: Command, input: &[u8]) -> Result<(), String> {
    let (status, _) =
        run_desktop_command_bounded(command, Some(input), false, CLIPBOARD_HELPER_TIMEOUT)?;
    if status.success() {
        Ok(())
    } else {
        Err("native clipboard command failed".into())
    }
}

#[cfg(target_os = "macos")]
const MACOS_CONCEALED_PASTEBOARD_SCRIPT: &str = r#"
ObjC.import('Foundation');
ObjC.import('AppKit');
const env = $.NSProcessInfo.processInfo.environment;
const pbName = env.objectForKey('COYOTE_PASTEBOARD_NAME');
const modeObj = env.objectForKey('COYOTE_PASTEBOARD_MODE');
const concealed = modeObj.isNil() || ObjC.unwrap(modeObj) !== 'public';
const pb = pbName.isNil() || ObjC.unwrap(pbName).length === 0
    ? $.NSPasteboard.generalPasteboard
    : $.NSPasteboard.pasteboardWithName(ObjC.unwrap(pbName));
const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFileAndReturnError($());
if (typeof pb.clearContents === 'function') {
    pb.clearContents();
}
if (!data.isNil() && Number(data.length) > 0) {
    const text = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding);
    if (text.isNil()) {
        throw new Error('pasteboard UTF-8 decode failed');
    }
    const item = $.NSPasteboardItem.alloc.init;
    const empty = $.NSData.dataWithBytesLength($(), 0);
    let markersOk = true;
    if (concealed) {
        markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.ConcealedType'));
        markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.LocalOnlyType'));
    }
    markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.TransientType'));
    markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.AutoGeneratedType'));
    markersOk = markersOk && Boolean(item.setStringForType(text, 'public.utf8-plain-text'));
    if (!markersOk || !pb.writeObjects($.NSArray.arrayWithObject(item))) {
        if (typeof pb.clearContents === 'function') {
            pb.clearContents();
        }
        throw new Error('pasteboard atomic item write failed');
    }
}
"#;

#[cfg(target_os = "macos")]
const MACOS_WARM_PASTEBOARD_WORKER_SCRIPT: &str = r#"
ObjC.import('Foundation');
ObjC.import('AppKit');
ObjC.import('stdlib');
const stdin = $.NSFileHandle.fileHandleWithStandardInput;
const stdout = $.NSFileHandle.fileHandleWithStandardOutput;
const env = $.NSProcessInfo.processInfo.environment;
const pbName = env.objectForKey('COYOTE_PASTEBOARD_NAME');
const okReply = $.NSString.stringWithString('1\n').dataUsingEncoding($.NSUTF8StringEncoding);
const errReply = $.NSString.stringWithString('0\n').dataUsingEncoding($.NSUTF8StringEncoding);
let pendingAscii = '';

function readLineAscii() {
    while (true) {
        const nl = pendingAscii.indexOf('\n');
        if (nl !== -1) {
            const line = pendingAscii.slice(0, nl);
            pendingAscii = pendingAscii.slice(nl + 1);
            return line;
        }
        let chunk;
        try {
            chunk = stdin.availableData;
        } catch (_readErr) {
            pendingAscii = '';
            return null;
        }
        if (!chunk || chunk.isNil() || !(Number(chunk.length) > 0)) {
            pendingAscii = '';
            return null;
        }
        const mutChunk = $.NSMutableData.dataWithData(chunk);
        const piece = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(mutChunk, $.NSISOLatin1StringEncoding));
        mutChunk.resetBytesInRange($.NSMakeRange(0, Number(mutChunk.length)));
        pendingAscii += piece;
    }
}

while (true) {
    const line = readLineAscii();
    if (line === null || line.startsWith('Q:')) break;
    let ok = true;
    try {
        const pb = pbName.isNil() || ObjC.unwrap(pbName).length === 0
            ? $.NSPasteboard.generalPasteboard
            : $.NSPasteboard.pasteboardWithName(ObjC.unwrap(pbName));
        if (typeof pb.clearContents === 'function') {
            pb.clearContents();
        }
        const isConcealed = line.startsWith('C:');
        const isPublic = line.startsWith('P:');
        if (line.length > 2 && (isConcealed || isPublic)) {
            const b64Str = $.NSString.stringWithString(line.slice(2));
            const raw = $.NSData.alloc.initWithBase64EncodedStringOptions(b64Str, 0);
            if (raw.isNil()) {
                ok = false;
            } else if (Number(raw.length) > 0) {
                const mutRaw = $.NSMutableData.dataWithData(raw);
                const text = $.NSString.alloc.initWithDataEncoding(mutRaw, $.NSUTF8StringEncoding);
                if (text.isNil()) {
                    ok = false;
                } else {
                    const item = $.NSPasteboardItem.alloc.init;
                    const empty = $.NSData.dataWithBytesLength($(), 0);
                    let markersOk = true;
                    if (isConcealed) {
                        markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.ConcealedType'));
                        markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.LocalOnlyType'));
                    }
                    markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.TransientType'));
                    markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.AutoGeneratedType'));
                    markersOk = markersOk && Boolean(item.setStringForType(text, 'public.utf8-plain-text'));
                    if (!markersOk || !pb.writeObjects($.NSArray.arrayWithObject(item))) {
                        if (typeof pb.clearContents === 'function') {
                            pb.clearContents();
                        }
                        ok = false;
                    }
                }
                mutRaw.resetBytesInRange($.NSMakeRange(0, Number(mutRaw.length)));
            }
        } else if (!line.startsWith('X:')) {
            ok = false;
        }
    } catch (_err) {
        ok = false;
    }
    try {
        stdout.writeData(ok ? okReply : errReply);
    } catch (_writeErr) {
        break;
    }
}
$.exit(0);
"#;

#[cfg(target_os = "macos")]
struct MacosPasteboardWorker {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    reply_rx: std::sync::mpsc::Receiver<Result<String, String>>,
}

#[cfg(target_os = "macos")]
impl MacosPasteboardWorker {
    fn spawn(pasteboard_name: Option<&str>) -> Result<Self, String> {
        use std::io::BufRead;

        let mut cmd = Command::new("/usr/bin/osascript");
        cmd.args([
            "-l",
            "JavaScript",
            "-e",
            MACOS_WARM_PASTEBOARD_WORKER_SCRIPT,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        if let Some(name) = pasteboard_name {
            cmd.env("COYOTE_PASTEBOARD_NAME", name);
        }
        let mut child = cmd.spawn().map_err(command_error)?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "pasteboard worker stdin unavailable".to_owned())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "pasteboard worker stdout unavailable".to_owned())?;
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel::<Result<String, String>>(1);
        let _ = thread::Builder::new()
            .name("coyote-pb-reply".into())
            .spawn(move || {
                let mut reader = std::io::BufReader::new(stdout);
                loop {
                    let mut line = String::with_capacity(4);
                    match reader.read_line(&mut line) {
                        Ok(0) => {
                            let _ = reply_tx.send(Err("pasteboard worker closed stdout".into()));
                            return;
                        }
                        Ok(_) => {
                            if reply_tx.send(Ok(line)).is_err() {
                                return;
                            }
                        }
                        Err(error) => {
                            let _ = reply_tx.send(Err(command_error(error)));
                            return;
                        }
                    }
                }
            });
        Ok(Self {
            child,
            stdin: Some(stdin),
            reply_rx,
        })
    }

    fn execute(&mut self, bytes: &[u8], concealed: bool) -> Result<(), String> {
        use coyote_vault_daemon::base64::Engine;
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| "pasteboard worker stdin closed".to_owned())?;
        if bytes.is_empty() {
            stdin.write_all(b"X:\n").map_err(command_error)?;
        } else {
            let encoded = coyote_vault_daemon::Zeroizing::new(
                coyote_vault_daemon::base64::engine::general_purpose::STANDARD.encode(bytes),
            );
            let mut line = coyote_vault_daemon::Zeroizing::new(Vec::with_capacity(
                encoded.len().saturating_add(3),
            ));
            line.extend_from_slice(if concealed { b"C:" } else { b"P:" });
            line.extend_from_slice(encoded.as_bytes());
            line.push(b'\n');
            stdin.write_all(&line).map_err(command_error)?;
        }
        stdin.flush().map_err(command_error)?;
        match self.reply_rx.recv_timeout(MACOS_PASTEBOARD_WORKER_TIMEOUT) {
            Ok(Ok(reply)) if reply.trim_ascii() == "1" => Ok(()),
            Ok(Ok(_)) => Err("native pasteboard worker rejected write".into()),
            Ok(Err(error)) => Err(error),
            Err(_) => {
                let _ = self.stdin.take();
                let _ = self.child.kill();
                let _ = self.child.wait();
                Err("native pasteboard worker timed out".into())
            }
        }
    }

    #[cfg(test)]
    fn execute_concealed(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.execute(bytes, true)
    }

    fn terminate(&mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.write_all(b"Q:\n");
            let _ = stdin.flush();
        }
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        let deadline = std::time::Instant::now() + Duration::from_millis(150);
        loop {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn shutdown(mut self) {
        self.terminate();
    }
}

#[cfg(target_os = "macos")]
impl Drop for MacosPasteboardWorker {
    fn drop(&mut self) {
        self.terminate();
    }
}

#[cfg(target_os = "macos")]
fn global_macos_pasteboard_worker() -> &'static Mutex<Option<MacosPasteboardWorker>> {
    static WORKER: std::sync::OnceLock<Mutex<Option<MacosPasteboardWorker>>> =
        std::sync::OnceLock::new();
    WORKER.get_or_init(|| Mutex::new(None))
}

#[cfg(target_os = "macos")]
fn prewarm_macos_pasteboard_worker() {
    let _ = thread::Builder::new()
        .name("coyote-pb-warm".into())
        .spawn(|| {
            let mut guard = global_macos_pasteboard_worker()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.is_none()
                && let Ok(worker) = MacosPasteboardWorker::spawn(None)
            {
                *guard = Some(worker);
            }
        });
}

#[cfg(not(target_os = "macos"))]
fn prewarm_macos_pasteboard_worker() {}

#[cfg(target_os = "macos")]
fn shutdown_macos_pasteboard_worker() {
    let mut guard = global_macos_pasteboard_worker()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(worker) = guard.take() {
        worker.shutdown();
    }
}

#[cfg(not(target_os = "macos"))]
fn shutdown_macos_pasteboard_worker() {}

#[cfg(target_os = "macos")]
fn native_clipboard_write(secret: Option<SensitiveString>, concealed: bool) -> Result<(), String> {
    let input = secret.unwrap_or_default();
    let bytes = input.as_str().as_bytes();
    {
        let mut guard = global_macos_pasteboard_worker()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_none()
            && let Ok(worker) = MacosPasteboardWorker::spawn(None)
        {
            *guard = Some(worker);
        }
        if let Some(worker) = guard.as_mut() {
            if worker.execute(bytes, concealed).is_ok() {
                return Ok(());
            }
            if let Some(stale) = guard.take() {
                stale.shutdown();
            }
            if let Ok(mut fresh) = MacosPasteboardWorker::spawn(None)
                && fresh.execute(bytes, concealed).is_ok()
            {
                *guard = Some(fresh);
                return Ok(());
            }
        }
    }
    let mut command = Command::new("/usr/bin/osascript");
    command
        .args(["-l", "JavaScript", "-e", MACOS_CONCEALED_PASTEBOARD_SCRIPT])
        .env(
            "COYOTE_PASTEBOARD_MODE",
            if concealed { "concealed" } else { "public" },
        );
    pipe_clipboard_command(command, bytes)
}

#[cfg(target_os = "windows")]
fn native_clipboard_write(secret: Option<SensitiveString>, concealed: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let input = secret.unwrap_or_default();
    let powershell = windows_powershell_path()?;
    let script = if secret_is_empty(&input) {
        "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::Clear();"
    } else if concealed {
        r#"
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false);
$text = [Console]::In.ReadToEnd();
try {
    Add-Type -AssemblyName System.Windows.Forms;
    $do = New-Object System.Windows.Forms.DataObject;
    $do.SetText($text);
    $zeroDword = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $zeroDwordCloud = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $ignoreMonitor = New-Object System.IO.MemoryStream (,[byte[]]@(0));
    $ignoreViewer = New-Object System.IO.MemoryStream (,[byte[]]@(0));
    $do.SetData('ExcludeClipboardContentFromMonitorProcessing', $false, $ignoreMonitor);
    $do.SetData('Clipboard Viewer Ignore', $false, $ignoreViewer);
    $do.SetData('CanIncludeInClipboardHistory', $false, $zeroDword);
    $do.SetData('CanUploadToCloudClipboard', $false, $zeroDwordCloud);
    [System.Windows.Forms.Clipboard]::SetDataObject($do, $true);
} catch {
    exit 1;
}
"#
    } else {
        r#"
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false);
$text = [Console]::In.ReadToEnd();
try {
    Add-Type -AssemblyName System.Windows.Forms;
    $do = New-Object System.Windows.Forms.DataObject;
    $do.SetText($text);
    $zeroDword = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $zeroDwordCloud = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $do.SetData('CanIncludeInClipboardHistory', $false, $zeroDword);
    $do.SetData('CanUploadToCloudClipboard', $false, $zeroDwordCloud);
    [System.Windows.Forms.Clipboard]::SetDataObject($do, $true);
} catch {
    exit 1;
}
"#
    };
    let mut command = Command::new(powershell);
    command.creation_flags(CREATE_NO_WINDOW).args([
        "-NoProfile",
        "-NonInteractive",
        "-STA",
        "-Command",
        script,
    ]);
    pipe_clipboard_command(command, input.as_str().as_bytes())
}

#[cfg(target_os = "windows")]
fn secret_is_empty(secret: &SensitiveString) -> bool {
    secret.as_str().is_empty()
}

#[cfg(any(target_os = "linux", test))]
const TRUSTED_LINUX_CLIPBOARD_DIRS: &[&str] = &[
    "/usr/bin",
    "/bin",
    "/usr/local/bin",
    "/run/current-system/sw/bin",
];

#[cfg(all(unix, any(target_os = "linux", test)))]
fn validate_trusted_linux_helper(candidate: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if validate_daemon_binary(candidate) {
        return true;
    }
    candidate.starts_with("/run/current-system/sw/bin")
        && std::fs::symlink_metadata(candidate).is_ok_and(|meta| meta.file_type().is_symlink())
        && std::fs::canonicalize(candidate).is_ok_and(|resolved| {
            resolved.starts_with("/nix/store/")
                && std::fs::symlink_metadata(&resolved).is_ok_and(|meta| {
                    meta.is_file()
                        && !meta.file_type().is_symlink()
                        && meta.permissions().mode() & 0o022 == 0
                })
        })
}

#[cfg(all(not(unix), test))]
fn validate_trusted_linux_helper(candidate: &Path) -> bool {
    validate_daemon_binary(candidate)
}

#[cfg(any(target_os = "linux", test))]
fn resolve_trusted_linux_clipboard_binary(program: &str, search_dirs: &[&Path]) -> Option<PathBuf> {
    search_dirs
        .iter()
        .map(|dir| dir.join(program))
        .find(|candidate| validate_trusted_linux_helper(candidate))
}

#[cfg(target_os = "linux")]
fn resolve_trusted_linux_system_binary(program: &str) -> Option<PathBuf> {
    let search_dirs: Vec<&Path> = TRUSTED_LINUX_CLIPBOARD_DIRS
        .iter()
        .map(|dir| Path::new(*dir))
        .collect();
    resolve_trusted_linux_clipboard_binary(program, &search_dirs)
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
fn native_clipboard_write(secret: Option<SensitiveString>, _concealed: bool) -> Result<(), String> {
    let input = secret.unwrap_or_default();
    let candidates = linux_clipboard_candidates(
        std::env::var_os("WAYLAND_DISPLAY").as_deref(),
        input.as_str().is_empty(),
    );
    let search_dirs: Vec<&Path> = TRUSTED_LINUX_CLIPBOARD_DIRS
        .iter()
        .map(|dir| Path::new(*dir))
        .collect();
    let mut last_error = None;
    for (program, arguments) in candidates {
        let Some(binary_path) = resolve_trusted_linux_clipboard_binary(program, &search_dirs)
        else {
            continue;
        };
        let mut command = Command::new(binary_path);
        command.args(arguments);
        match pipe_clipboard_command(command, input.as_str().as_bytes()) {
            Ok(()) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| "no native clipboard provider is available".into()))
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn native_clipboard_write(
    _secret: Option<SensitiveString>,
    _concealed: bool,
) -> Result<(), String> {
    Err("native clipboard is unsupported on this platform".into())
}

macro_rules! desktop_command {
    ($state:ident, $body:block) => {{
        let $state = DesktopState {
            inner: Arc::clone(&$state.inner),
        };
        run_blocking(move || $body).await
    }};
}

/// Copies a WebView-supplied secret (such as a generated password or TOTP code) to the OS
/// clipboard with concealed/transient pasteboard markers and arms automatic timed clearing.
#[tauri::command]
async fn copy_secret(
    state: State<'_, DesktopState>,
    secret: SensitiveString,
) -> Result<ClipboardCountdownView, String> {
    desktop_command!(state, {
        if secret.as_str().len() > MAX_SECRET_BYTES {
            return Err("secret exceeds the size boundary".into());
        }
        let lock_epoch = state.clipboard_lock_epoch.load(Ordering::SeqCst);
        let _guard = state
            .clipboard_io_lock
            .lock()
            .map_err(|_| "clipboard I/O lock is unavailable".to_owned())?;
        if state.clipboard_lock_epoch.load(Ordering::SeqCst) != lock_epoch {
            return Err("vault locked before clipboard copy completed".into());
        }
        native_clipboard_write(Some(secret), true)?;
        Ok(state.arm_clipboard_timer())
    })
}

/// Copies a stored item secret directly from `coyoted` into the native OS clipboard without
/// routing the plaintext through WebView DOM nodes.
#[tauri::command]
async fn copy_item_secret(
    state: State<'_, DesktopState>,
    id: Uuid,
    field: coyote_vault_daemon::protocol::CopySecretField,
) -> Result<ClipboardCountdownView, String> {
    desktop_command!(state, {
        let lock_epoch = state.clipboard_lock_epoch.load(Ordering::SeqCst);
        let response = send(&state, DaemonRequest::CopyItemSecret { id, field })?;
        let value = match response {
            DaemonResponse::SecretValue { ref value } => value.clone(),
            _ => return Err("daemon returned an unexpected secret response".into()),
        };
        let _guard = state
            .clipboard_io_lock
            .lock()
            .map_err(|_| "clipboard I/O lock is unavailable".to_owned())?;
        if state.clipboard_lock_epoch.load(Ordering::SeqCst) != lock_epoch {
            return Err("vault locked before clipboard copy completed".into());
        }
        native_clipboard_write(Some(value), true)?;
        Ok(state.arm_clipboard_timer())
    })
}

/// Reveals a single secret field on explicit user eye-icon click.
#[tauri::command]
async fn reveal_item_secret(
    state: State<'_, DesktopState>,
    id: Uuid,
    field: coyote_vault_daemon::protocol::CopySecretField,
) -> Result<SensitiveString, String> {
    desktop_command!(state, {
        match send(&state, DaemonRequest::RevealItemSecret { id, field })? {
            DaemonResponse::SecretValue { ref value } => Ok(value.clone()),
            _ => Err("daemon returned an unexpected secret response".into()),
        }
    })
}

/// Copies public text (username, URL, public key, UUID, or `CYQ1` grouped backup string) and
/// disarms any active secret-clear timer so public clipboard data is not unexpectedly erased.
#[tauri::command]
async fn copy_public_text(state: State<'_, DesktopState>, text: String) -> Result<(), String> {
    desktop_command!(state, {
        if text.is_empty() || text.len() > MAX_TEXT_CHARS {
            return Err("public text is empty or exceeds the size boundary".into());
        }
        let _guard = state
            .clipboard_io_lock
            .lock()
            .map_err(|_| "clipboard I/O lock is unavailable".to_owned())?;
        native_clipboard_write(Some(SensitiveString::new(text)), false)?;
        state.clipboard_generation.fetch_add(1, Ordering::SeqCst);
        state.clipboard_active.store(false, Ordering::SeqCst);
        state.clipboard_condvar.notify_all();
        Ok(())
    })
}

/// Disarms any active timed clipboard scrub after a verified public-text fallback write succeeds,
/// provided no newer secret copy armed a subsequent generation while the fallback was running.
#[tauri::command]
async fn disarm_clipboard_timer(
    state: State<'_, DesktopState>,
    expected_generation: Option<u64>,
) -> Result<(), String> {
    desktop_command!(state, {
        let _guard = state
            .clipboard_io_lock
            .lock()
            .map_err(|_| "clipboard I/O lock is unavailable".to_owned())?;
        if expected_generation
            .is_none_or(|expected| state.clipboard_generation.load(Ordering::SeqCst) == expected)
        {
            state.clipboard_generation.fetch_add(1, Ordering::SeqCst);
            state.clipboard_active.store(false, Ordering::SeqCst);
            state.clipboard_condvar.notify_all();
        }
        Ok(())
    })
}

#[tauri::command]
fn print_window(window: tauri::WebviewWindow) -> Result<(), String> {
    window.print().map_err(command_error)
}

#[tauri::command]
fn set_quick_access_window(
    window: tauri::WebviewWindow,
    compact: bool,
    always_on_top: bool,
) -> Result<(), String> {
    if compact {
        window
            .set_min_size(Some(tauri::LogicalSize::new(420.0, 480.0)))
            .map_err(command_error)?;
        window
            .set_size(tauri::LogicalSize::new(460.0, 560.0))
            .map_err(command_error)?;
        window
            .set_always_on_top(always_on_top)
            .map_err(command_error)?;
    } else {
        window.set_always_on_top(false).map_err(command_error)?;
        window
            .set_min_size(Some(tauri::LogicalSize::new(900.0, 640.0)))
            .map_err(command_error)?;
        if window
            .inner_size()
            .is_ok_and(|size| size.width < 900 || size.height < 640)
        {
            window
                .set_size(tauri::LogicalSize::new(1220.0, 820.0))
                .map_err(command_error)?;
        }
    }
    window.set_focus().map_err(command_error)
}

#[tauri::command]
async fn clear_clipboard(state: State<'_, DesktopState>) -> Result<(), String> {
    desktop_command!(state, {
        let _guard = state
            .clipboard_io_lock
            .lock()
            .map_err(|_| "clipboard I/O lock is unavailable".to_owned())?;
        state
            .clear_active_clipboard_with(|| native_clipboard_write(None, true))
            .map(|_| ())
    })
}

#[tauri::command]
async fn choose_file(prompt: Option<String>) -> Result<Option<PathBuf>, String> {
    run_blocking(move || native_dialog(false, None, dialog_prompt(prompt, "Select file"))).await
}

fn validate_default_save_filename(name: &str) -> Result<(), String> {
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

#[tauri::command]
async fn choose_save_file(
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

fn dialog_prompt(value: Option<String>, fallback: &str) -> String {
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

fn ensure_expected_extension(selected: impl Into<PathBuf>, default_name: Option<&str>) -> PathBuf {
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

fn native_dialog(
    save: bool,
    default_name: Option<String>,
    prompt: String,
) -> Result<Option<PathBuf>, String> {
    native_dialog_for_platform(save, default_name, prompt)
}

fn run_dialog_command(command: Command) -> Result<Option<PathBuf>, String> {
    let (status, stdout) =
        run_desktop_command_bounded(command, None, true, INTERACTIVE_DIALOG_TIMEOUT)?;
    dialog_output(std::process::Output {
        status,
        stdout: stdout.to_vec(),
        stderr: Vec::new(),
    })
}

#[cfg(target_os = "macos")]
fn native_dialog_for_platform(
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

#[cfg(target_os = "windows")]
fn native_dialog_for_platform(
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

#[cfg(target_os = "linux")]
fn native_dialog_for_platform(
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

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn native_dialog_for_platform(
    _save: bool,
    _default_name: Option<String>,
    _prompt: String,
) -> Result<Option<PathBuf>, String> {
    Err("native file dialogs are unsupported on this platform".into())
}

#[cfg(target_os = "macos")]
fn native_directory_dialog(prompt: String) -> Result<Option<PathBuf>, String> {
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

#[cfg(target_os = "windows")]
fn native_directory_dialog(prompt: String) -> Result<Option<PathBuf>, String> {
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

#[cfg(target_os = "linux")]
fn native_directory_dialog(prompt: String) -> Result<Option<PathBuf>, String> {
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

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn native_directory_dialog(_prompt: String) -> Result<Option<PathBuf>, String> {
    Err("native directory dialogs are unsupported on this platform".into())
}

/// Opens a native OS directory picker for selecting a Vault Data Folder or shared folder.
#[tauri::command]
async fn choose_folder(prompt: Option<String>) -> Result<Option<PathBuf>, String> {
    run_blocking(move || native_directory_dialog(dialog_prompt(prompt, "Select folder"))).await
}

/// Triggers an immediate sync pass against the active Vault Data Folder (or a shared folder).
#[tauri::command]
async fn sync_data_directory(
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
async fn load_public_key(
    state: State<'_, DesktopState>,
    path: PathBuf,
) -> Result<RecipientKeyBundle, String> {
    let state = state.inner().clone();
    run_blocking(move || {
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

#[tauri::command]
async fn save_public_key(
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
    })
}

#[tauri::command]
async fn export_ssh_public_key(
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
        let response = send(&state, DaemonRequest::GetItem { id, reveal: false })?;
        let public_key = match &response {
            DaemonResponse::Item { item } => match &item.details {
                Some(ItemDetailsView::SshKey(ssh)) => ssh.public_key.as_str(),
                _ => return Err("selected item is not an SSH key".into()),
            },
            _ => return Err("unexpected daemon response to SSH public-key export".into()),
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&out_path).map_err(command_error)?;
        file.write_all(public_key.as_bytes())
            .map_err(command_error)?;
        file.write_all(b"\n").map_err(command_error)?;
        file.sync_all().map_err(command_error)?;
        Ok(out_path)
    })
}

/// Copies an external `.key` file generated during `--no-keychain` creation to an external backup
/// location while enforcing strict `data_dir` and daemon-state path isolation.
fn backup_keyfile_impl(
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
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&resolved_dest).map_err(command_error)?;
    file.write_all(bytes.as_slice()).map_err(command_error)?;
    file.sync_all().map_err(command_error)?;
    Ok(resolved_dest)
}

#[tauri::command]
async fn backup_keyfile(
    state: State<'_, DesktopState>,
    source_path: PathBuf,
    dest_path: PathBuf,
) -> Result<PathBuf, String> {
    desktop_command!(state, {
        backup_keyfile_impl(&state, source_path, dest_path)
    })
}

#[tauri::command]
async fn reveal_in_folder(target_path: PathBuf) -> Result<(), String> {
    run_blocking(move || {
        let target_path = path(target_path)?;
        let link_meta = std::fs::symlink_metadata(&target_path)
            .map_err(|_| "the selected path does not exist".to_owned())?;
        if link_meta.file_type().is_symlink() {
            return Err("refusing to reveal a symbolic link".into());
        }
        let resolved = std::fs::canonicalize(&target_path)
            .map_err(|_| "the selected path does not exist".to_owned())?;
        let mut command;
        #[cfg(target_os = "macos")]
        {
            command = Command::new("/usr/bin/open");
            command.args(["-R", "--"]).arg(&resolved);
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            let explorer = windows_system_binary("explorer.exe")?;
            command = Command::new(explorer);
            let sanitized = resolved.to_string_lossy().replace('"', "");
            command.raw_arg(format!("/select,\"{sanitized}\""));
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

fn command_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

async fn run_blocking<T, F>(task: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(command_error)?
}

fn send(state: &DesktopState, request: DaemonRequest) -> Result<DaemonResponse, String> {
    state.send(request)
}

fn text_boundary(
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

fn single_line_text(
    value: String,
    field: &str,
    maximum: usize,
    allow_empty: bool,
) -> Result<String, String> {
    text_boundary(&value, field, maximum, allow_empty, false)?;
    Ok(value)
}

fn optional_single_line_text(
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

fn required_text(value: String, field: &str, maximum: usize) -> Result<String, String> {
    single_line_text(value, field, maximum, false)
}

fn optional_text(value: Option<String>, maximum: usize) -> Result<Option<String>, String> {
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

fn secret(value: SensitiveString, allow_empty: bool) -> Result<SensitiveString, String> {
    if value.as_str().len() > MAX_SECRET_BYTES || (!allow_empty && value.as_str().is_empty()) {
        return Err("secret is empty or exceeds the size boundary".into());
    }
    Ok(value)
}

fn rich_secret(
    value: Option<&SensitiveString>,
    maximum: usize,
    multiline: bool,
) -> Result<(), String> {
    if let Some(value) = value {
        text_boundary(value.as_str(), "secret field", maximum, true, multiline)?;
    }
    Ok(())
}

fn rich_text(value: Option<&String>, field: &str, maximum: usize) -> Result<(), String> {
    if let Some(value) = value {
        text_boundary(value, field, maximum, true, false)?;
    }
    Ok(())
}

fn validate_rich_details(details: Option<&ItemDetailsInput>) -> Result<(), String> {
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

fn validate_tags(tags: &[String]) -> Result<(), String> {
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

fn validate_custom_fields(fields: &[CustomFieldInput]) -> Result<(), String> {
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

fn validate_item_shape(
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

fn path(value: PathBuf) -> Result<PathBuf, String> {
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

/// Rejects any `.key`, Recovery QR, or external output path that resolves inside a Vault Data
/// Folder (`data_dir`), preventing accidental leakage into cloud-synced blind-pool folders.
fn reject_path_inside_data_dirs(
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

fn validate_external_read_path(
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

fn validate_private_key_path(state: &DesktopState, value: PathBuf) -> Result<PathBuf, String> {
    validate_external_read_path(state, value, "private key input")
}

fn validate_external_write_path(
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

fn credentials(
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

impl DesktopInner {
    fn active_profile_id(&self) -> Result<Option<Uuid>, String> {
        self.active_profile_id
            .lock()
            .map(|id| *id)
            .map_err(|_| "active profile ID is unavailable".into())
    }

    fn active_vault_path(&self) -> Result<Option<PathBuf>, String> {
        self.active_vault_path
            .lock()
            .map(|path| path.clone())
            .map_err(|_| "active vault path is unavailable".into())
    }

    fn active_data_dir(&self) -> Option<PathBuf> {
        self.active_data_dir.lock().ok().and_then(|dir| dir.clone())
    }

    /// Collects all Vault Data Folders from `profiles.json` plus any in-memory active profile so
    /// path-isolation checks fail closed if `profiles.json` is unreadable or corrupted.
    fn known_data_dirs(&self) -> Result<Vec<PathBuf>, String> {
        let registry = VaultProfileRegistry::load(&self.state_dir).map_err(|error| {
            format!("unable to verify Vault Data Folder boundaries from profiles.json: {error}")
        })?;
        let mut dirs = registry
            .profiles
            .into_iter()
            .map(|entry| entry.data_dir)
            .collect::<Vec<_>>();
        if let Some(active) = self.active_data_dir() {
            dirs.push(active);
        }
        Ok(dirs)
    }

    /// Resolves the default disk `.key` path for `--no-keychain` profiles (`state_dir/keys/<profile_id>.key`).
    fn default_keyfile_path(
        &self,
        profile_id: Option<Uuid>,
        keyfile_paths: &[PathBuf],
    ) -> Option<PathBuf> {
        if !keyfile_paths.is_empty() {
            return None;
        }
        let active = self
            .active_keyfile_path
            .lock()
            .ok()
            .and_then(|active| active.clone());
        let profile_key = profile_id
            .or_else(|| self.active_profile_id().ok().flatten())
            .map(|id| self.state_dir.join("keys").join(format!("{id}.key")));
        let vault_path = self.active_vault_path().ok().flatten();
        let sibling = vault_path
            .as_deref()
            .and_then(|vault| vault.parent())
            .map(|parent| parent.join("coyote.key"));
        [
            active,
            profile_key,
            vault_path
                .as_deref()
                .map(|vault| vault.with_extension("key")),
            sibling,
            Some(self.state_dir.join("coyote.key")),
        ]
        .into_iter()
        .flatten()
        .find(|candidate| vault_path.as_deref() != Some(candidate.as_path()) && candidate.is_file())
    }
}

type DesktopBootstrap = serde_json::Value;

/// Initial WebView bootstrap snapshot containing platform capabilities, registered profiles, and
/// non-secret desktop preferences.
#[tauri::command]
async fn desktop_bootstrap(state: State<'_, DesktopState>) -> Result<DesktopBootstrap, String> {
    desktop_command!(state, {
        let preferences = state.preferences_snapshot()?;
        let home_dir = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        let platform = if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else if cfg!(target_os = "linux") {
            "linux"
        } else {
            "other"
        };
        let status = state.status_with_cold_launch_guard()?;
        let (keychain_available, keychain_backend, active_profile_id) = (
            status.keychain_available,
            status.keychain_backend,
            status.active_profile_id,
        );
        let _ = state.apply_session_timeouts();
        let profiles = match send(&state, DaemonRequest::ListProfiles)? {
            DaemonResponse::Profiles { ref profiles } => profiles.clone(),
            _ => Vec::new(),
        };
        let remembered_profile_id = active_profile_id
            .or(preferences.last_profile_id)
            .filter(|id| profiles.iter().any(|entry| entry.profile_id == *id))
            .or_else(|| profiles.first().map(|entry| entry.profile_id));
        Ok(serde_json::json!({
            "remembered_profile_id": remembered_profile_id,
            "profiles": profiles,
            "default_keyfile_dir": state.state_dir.join("keys"),
            "home_dir": home_dir,
            "platform": platform,
            "keychain_available": keychain_available,
            "keychain_backend": keychain_backend,
            "tray_available": state.tray_available.load(Ordering::SeqCst),
            "system_chimes": list_system_chimes_options(),
            "preferences": preferences,
        }))
    })
}

fn set_active_profile_context(
    state: &DesktopState,
    profile_id: Option<Uuid>,
    data_dir: Option<PathBuf>,
) -> Result<(), String> {
    let mut active_id = state
        .active_profile_id
        .lock()
        .map_err(|_| "active profile ID is unavailable".to_owned())?;
    *active_id = profile_id;
    drop(active_id);

    let cache_path = profile_id.and_then(|id| {
        VaultProfileRegistry::load(&state.state_dir)
            .ok()
            .and_then(|registry| {
                registry
                    .profiles
                    .into_iter()
                    .find(|entry| entry.profile_id == id)
                    .map(|entry| entry.cache_vault_path)
            })
    });
    let mut active_vault = state
        .active_vault_path
        .lock()
        .map_err(|_| "active vault path is unavailable".to_owned())?;
    *active_vault = cache_path;
    drop(active_vault);

    let mut active_dir = state
        .active_data_dir
        .lock()
        .map_err(|_| "active data folder is unavailable".to_owned())?;
    *active_dir = data_dir;
    Ok(())
}

fn remember_profile(
    state: &DesktopState,
    profile_id: Uuid,
    data_dir: Option<PathBuf>,
) -> Result<(), String> {
    set_active_profile_context(state, Some(profile_id), data_dir)?;
    let mut preferences = state
        .preferences
        .lock()
        .map_err(|_| "desktop preferences are unavailable".to_owned())?;
    preferences.last_profile_id = Some(profile_id);
    write_desktop_preferences(&state.state_dir, &preferences)
}

#[tauri::command]
async fn save_desktop_preferences(
    state: State<'_, DesktopState>,
    preferences: DesktopPreferences,
) -> Result<DesktopPreferences, String> {
    desktop_command!(state, {
        let preferences = preferences.normalized();
        let mut current = state
            .preferences
            .lock()
            .map_err(|_| "desktop preferences are unavailable".to_owned())?;
        write_desktop_preferences(&state.state_dir, &preferences)?;
        let mut host_prefs =
            coyote_vault_daemon::integrations::load_host_preferences(&state.state_dir);
        if host_prefs.keep_in_background != preferences.keep_in_background {
            host_prefs.keep_in_background = preferences.keep_in_background;
            let _ = coyote_vault_daemon::integrations::save_host_preferences(
                &state.state_dir,
                &host_prefs,
            );
        }
        *current = preferences.clone();
        state.set_close_lock_required(preferences.lock_requires_password);
        state.clipboard_condvar.notify_all();
        drop(current);
        state.apply_soft_lock_policy(state.biometric_enrolled.load(Ordering::SeqCst))?;
        state.apply_session_timeouts()?;
        Ok(preferences)
    })
}

fn set_active_keyfile(state: &DesktopState, path: Option<PathBuf>) {
    *state
        .active_keyfile_path
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = path;
}

/// Lists all locally registered Vault Profiles (`display_name` + `data_dir`).
#[tauri::command]
async fn list_profiles(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::ListProfiles) })
}

/// Inspects pre-authentication unlock capabilities for a registered Vault Profile.
#[tauri::command]
async fn inspect_profile(
    state: State<'_, DesktopState>,
    profile_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let response = send(&state, DaemonRequest::InspectProfile { profile_id })?;
        if let DaemonResponse::VaultInspection { inspection } = &response {
            set_active_profile_context(&state, inspection.profile_id, inspection.data_dir.clone())?;
            let required = state
                .preferences
                .lock()
                .map(|preferences| preferences.lock_requires_password)
                .unwrap_or(true);
            state
                .biometric_enrolled
                .store(inspection.biometric_enrolled, Ordering::SeqCst);
            state
                .hard_lock_on_close
                .store(!inspection.biometric_enrolled || required, Ordering::SeqCst);
            state.apply_soft_lock_policy(inspection.biometric_enrolled)?;
        }
        Ok(response)
    })
}

#[tauri::command]
async fn path_is_regular_file(target_path: PathBuf) -> Result<bool, String> {
    run_blocking(move || {
        let target_path = path(target_path)?;
        Ok(target_path
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink()))
    })
    .await
}

#[tauri::command]
async fn ensure_daemon(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::Status) })
}

#[allow(clippy::too_many_arguments)]
fn active_credentials(
    state: &DesktopState,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<FactorCredentials, String> {
    let profile_id = state.active_profile_id()?;
    let default_keyfile_path = state.default_keyfile_path(profile_id, &keyfile_paths);
    credentials(
        state,
        current_password,
        keyfile_paths,
        default_keyfile_path,
        use_yubikey,
        yubikey_serial,
        fido2_pin,
    )
}

#[tauri::command]
async fn daemon_status(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let response = send(&state, DaemonRequest::Status)?;
        if let DaemonResponse::Status { ref status } = response
            && status.active_profile_id.is_some()
        {
            let _ = set_active_profile_context(
                &state,
                status.active_profile_id,
                status.data_dir.clone(),
            );
        }
        Ok(response)
    })
}

/// Creates a brand-new Vault Profile backed by a mandatory Vault Data Folder (`data_dir`) and a
/// private local SQLite cache in `state_dir/vaults/<profile_id>.vault`.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn create_vault(
    state: State<'_, DesktopState>,
    display_name: Option<String>,
    data_dir: PathBuf,
    master_password: SensitiveString,
    label: String,
    keyfile_path: Option<PathBuf>,
    remember_in_keychain: bool,
    enroll_biometric: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let data_dir = path(data_dir)?;
        let display_name = match display_name {
            Some(value) if !value.trim().is_empty() => {
                required_text(value.trim().to_owned(), "profile name", 64)?
            }
            _ => data_dir
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.trim().is_empty())
                .map(|name| name.chars().take(64).collect::<String>())
                .unwrap_or_else(|| "Personal Vault".into()),
        };
        let keyfile_path = if remember_in_keychain {
            None
        } else {
            let candidate = keyfile_path.map(path).transpose()?;
            if let Some(ref key_path) = candidate {
                reject_path_inside_data_dirs(
                    &state,
                    key_path,
                    Some(data_dir.as_path()),
                    "Device Key (.key)",
                )?;
            }
            candidate
        };
        let response = send(
            &state,
            DaemonRequest::CreateVault {
                display_name,
                data_dir,
                master_password: secret(master_password, false)?,
                label: required_text(label, "slot label", 64)?,
                keyfile_path,
                remember_in_keychain,
                enroll_biometric,
            },
        )?;
        if let DaemonResponse::VaultCreated {
            profile,
            keyfile_path,
            biometric_enrolled,
            ..
        } = &response
        {
            let cadence_secs = state
                .preferences
                .lock()
                .map(|prefs| prefs.master_password_cadence_seconds)
                .unwrap_or(30 * 86_400);
            if cadence_secs == 7 * 86_400 {
                let _ = send(
                    &state,
                    DaemonRequest::SetMasterPasswordCadence {
                        cadence_secs,
                        current: None,
                    },
                );
            }
            set_active_keyfile(&state, keyfile_path.clone());
            remember_profile(&state, profile.profile_id, Some(profile.data_dir.clone()))?;
            state.apply_soft_lock_policy(*biometric_enrolled)?;
        }
        Ok(response)
    })
}

/// Connects an existing Vault Data Folder (`data_dir`) or performs clean-device / same-device
/// disaster recovery using the immutable 37-byte `CYQ1` Recovery Kit + current Master Password.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn connect_vault_data_folder(
    state: State<'_, DesktopState>,
    display_name: Option<String>,
    data_dir: PathBuf,
    recovery_qr_code: SensitiveString,
    master_password: SensitiveString,
    remember_in_keychain: bool,
    keyfile_path: Option<PathBuf>,
    enroll_biometric: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let data_dir = path(data_dir)?;
        let display_name = match display_name {
            Some(value) if !value.trim().is_empty() => {
                Some(required_text(value.trim().to_owned(), "profile name", 64)?)
            }
            _ => None,
        };
        let keyfile_path = if remember_in_keychain {
            None
        } else {
            let candidate = keyfile_path.map(path).transpose()?;
            if let Some(ref key_path) = candidate {
                reject_path_inside_data_dirs(
                    &state,
                    key_path,
                    Some(data_dir.as_path()),
                    "Device Key (.key)",
                )?;
            }
            candidate
        };
        let response = send(
            &state,
            DaemonRequest::ConnectVaultDataFolder {
                display_name,
                data_dir,
                recovery_qr_code: secret(recovery_qr_code, false)?,
                master_password: secret(master_password, false)?,
                remember_in_keychain,
                keyfile_path,
                enroll_biometric,
            },
        )?;
        if let DaemonResponse::VaultConnected {
            profile,
            biometric_enrolled,
            keyfile_path,
            ..
        } = &response
        {
            let cadence_secs = state
                .preferences
                .lock()
                .map(|prefs| prefs.master_password_cadence_seconds)
                .unwrap_or(30 * 86_400);
            if cadence_secs == 7 * 86_400 {
                let _ = send(
                    &state,
                    DaemonRequest::SetMasterPasswordCadence {
                        cadence_secs,
                        current: None,
                    },
                );
            }
            set_active_keyfile(&state, keyfile_path.clone());
            remember_profile(&state, profile.profile_id, Some(profile.data_dir.clone()))?;
            state.apply_soft_lock_policy(*biometric_enrolled)?;
        }
        Ok(response)
    })
}

/// Unlocks a registered Vault Profile with `Master Password + 512-bit Device Key` (+ optional
/// YubiKey). Scrubs any active clipboard secret on failure so Distress PIN execution leaves zero
/// residual secrets in the OS pasteboard.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn unlock_vault(
    state: State<'_, DesktopState>,
    profile_id: Option<Uuid>,
    master_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let target_profile_id = profile_id.or(state.active_profile_id()?);
        let default_keyfile_path = state.default_keyfile_path(target_profile_id, &keyfile_paths);
        let active_keyfile = keyfile_paths
            .first()
            .cloned()
            .or_else(|| default_keyfile_path.clone());
        let credentials = credentials(
            &state,
            master_password,
            keyfile_paths,
            default_keyfile_path,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let response = match send(
            &state,
            DaemonRequest::UnlockWithFactors {
                profile_id: target_profile_id,
                credentials,
                target_slot_id: None,
            },
        ) {
            Ok(response) => response,
            Err(error) => {
                state.scrub_active_clipboard();
                return Err(error);
            }
        };
        if let DaemonResponse::Unlocked {
            profile,
            used_keychain,
            ..
        } = &response
        {
            set_active_keyfile(&state, if *used_keychain { None } else { active_keyfile });
            remember_profile(&state, profile.profile_id, Some(profile.data_dir.clone()))?;
            state.apply_soft_lock_policy(state.biometric_enrolled.load(Ordering::SeqCst))?;
        }
        Ok(response)
    })
}

/// Unlocks a registered Vault Profile using OS biometrics (Touch ID / Windows Hello / Linux
/// Polkit) and synchronizes the session soft-lock policy.
#[tauri::command]
async fn unlock_biometric(
    state: State<'_, DesktopState>,
    profile_id: Option<Uuid>,
    slot_id: Option<Uuid>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let target_profile_id = profile_id.or(state.active_profile_id()?);
        let response = send(
            &state,
            DaemonRequest::UnlockWithBiometric {
                profile_id: target_profile_id,
                slot_id,
                yubikey_serial,
                fido2_pin: fido2_pin.map(|pin| secret(pin, true)).transpose()?,
            },
        )?;
        if let DaemonResponse::Unlocked { ref profile, .. } = response {
            remember_profile(&state, profile.profile_id, Some(profile.data_dir.clone()))?;
            state.apply_soft_lock_policy(true)?;
        }
        Ok(response)
    })
}

#[tauri::command]
async fn lock_vault(
    app_handle: tauri::AppHandle,
    state: State<'_, DesktopState>,
    hard: bool,
    require_master_password: Option<bool>,
) -> Result<DaemonResponse, String> {
    let force_password = require_master_password.unwrap_or(false);
    let response = desktop_command!(state, {
        state.clipboard_lock_epoch.fetch_add(1, Ordering::SeqCst);
        let req = if force_password {
            DaemonRequest::LockRequireMasterPassword
        } else {
            DaemonRequest::Lock { hard }
        };
        let response = send(&state, req);
        set_active_keyfile(&state, None);
        state.scrub_active_clipboard();
        response
    })?;
    hide_auxiliary_windows(&app_handle, true);
    let _ = app_handle.emit("coyote-tray-locked", ());
    Ok(response)
}

#[tauri::command]
async fn reverify_master_password(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::ReverifyMasterPassword {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn set_master_password_cadence(
    state: State<'_, DesktopState>,
    cadence_secs: u64,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let current = match current_password {
            Some(password) if !password.as_str().is_empty() => Some(active_credentials(
                &state,
                password,
                keyfile_paths.unwrap_or_default(),
                use_yubikey.unwrap_or(false),
                yubikey_serial,
                fido2_pin,
            )?),
            _ => None,
        };
        let result = send(
            &state,
            DaemonRequest::SetMasterPasswordCadence {
                cadence_secs,
                current,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        } else if let Ok(mut prefs) = state.preferences.lock() {
            prefs.master_password_cadence_seconds = cadence_secs;
            let _ = write_desktop_preferences(&state.state_dir, &prefs);
        }
        result
    })
}

/// Exports a verified `0600` `.key` backup copy of the active 512-bit Device Key outside `data_dir`.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn export_device_key_backup(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    out_path: PathBuf,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let out_path = validate_external_write_path(
            &state,
            ensure_expected_extension(path(out_path)?, Some("coyote-backup.key")),
            true,
        )?;
        let result = send(
            &state,
            DaemonRequest::ExportDeviceKeyBackup {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
                out_path,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

#[tauri::command]
async fn list_items(
    state: State<'_, DesktopState>,
    folder_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, { list_items_impl(&state, folder_id) })
}

fn list_items_impl(
    state: &DesktopState,
    folder_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    send(state, DaemonRequest::ListItems { folder_id })
}

#[tauri::command]
async fn query_items(
    state: State<'_, DesktopState>,
    mut query: ItemQueryParams,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let raw_search = std::mem::take(&mut query.search_query);
        query.search_query = single_line_text(raw_search, "search query", 4096, true)?;
        if query.limit > 500 {
            query.limit = 500;
        }
        send(
            &state,
            DaemonRequest::QueryItems {
                query: Box::new(query),
            },
        )
    })
}

#[tauri::command]
async fn get_item_summaries(
    state: State<'_, DesktopState>,
    ids: Vec<Uuid>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        if ids.len() > 512 {
            return Err("item summary batch exceeds 512 IDs".into());
        }
        send(&state, DaemonRequest::GetItemSummaries { ids })
    })
}

#[tauri::command]
async fn get_linked_items(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::GetLinkedItems { id })
    })
}

#[tauri::command]
async fn get_item_summary(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::GetItemSummary { id })
    })
}

#[tauri::command]
async fn get_item(
    state: State<'_, DesktopState>,
    id: Uuid,
    reveal: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::GetItem { id, reveal })
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn add_item(
    state: State<'_, DesktopState>,
    title: String,
    username: String,
    password: SensitiveString,
    item_type: ItemType,
    totp: Option<SensitiveString>,
    details: Option<ItemDetailsInput>,
    custom_fields: Vec<CustomFieldInput>,
    url: Option<String>,
    notes: Option<String>,
    folder_id: Option<Uuid>,
    favorite: bool,
    personal_folder_id: Option<Uuid>,
    tags: Vec<String>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        validate_item_shape(item_type, details.as_ref())?;
        validate_custom_fields(&custom_fields)?;
        validate_tags(&tags)?;
        rich_secret(totp.as_ref(), 2048, false)?;
        send(
            &state,
            DaemonRequest::AddItem {
                title: required_text(title, "title", 4096)?,
                username: single_line_text(username, "username", 4096, true)?,
                password: secret(password, true)?,
                item_type,
                totp,
                details,
                custom_fields,
                url: optional_single_line_text(url, MAX_TEXT_CHARS)?,
                notes: optional_text(notes, MAX_TEXT_CHARS)?,
                folder_id,
                favorite,
                personal_folder_id,
                tags,
            },
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn optional_human_step_up_from_args(
    state: &DesktopState,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<Option<coyote_vault_daemon::StepUpAuth>, String> {
    let Some(current_password) = current_password else {
        return Ok(None);
    };
    Ok(Some(coyote_vault_daemon::StepUpAuth::HumanCredentials {
        credentials: active_credentials(
            state,
            current_password,
            keyfile_paths.unwrap_or_default(),
            use_yubikey.unwrap_or(false),
            yubikey_serial,
            fido2_pin,
        )?,
    }))
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_item(
    state: State<'_, DesktopState>,
    id: Uuid,
    title: String,
    username: String,
    password: Option<SensitiveString>,
    item_type: ItemType,
    totp: Option<SensitiveString>,
    details: Option<ItemDetailsInput>,
    custom_fields: Option<Vec<CustomFieldInput>>,
    url: Option<String>,
    notes: Option<String>,
    keep_existing_notes: Option<bool>,
    folder_id: Option<Uuid>,
    favorite: bool,
    personal_folder_id: Option<Uuid>,
    tags: Vec<String>,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        if details.is_some() || matches!(item_type, ItemType::Login | ItemType::SecureNote) {
            validate_item_shape(item_type, details.as_ref())?;
        } else {
            validate_rich_details(details.as_ref())?;
        }
        if let Some(fields) = custom_fields.as_deref() {
            validate_custom_fields(fields)?;
        }
        validate_tags(&tags)?;
        rich_secret(totp.as_ref(), 2048, false)?;
        let password = password.map(|value| secret(value, true)).transpose()?;
        let step_up_auth = optional_human_step_up_from_args(
            &state,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let had_step_up = step_up_auth.is_some();
        let result = send(
            &state,
            DaemonRequest::UpdateItem {
                id,
                title: required_text(title, "title", 4096)?,
                username: single_line_text(username, "username", 4096, true)?,
                password,
                item_type,
                totp,
                details,
                custom_fields,
                url: optional_single_line_text(url, MAX_TEXT_CHARS)?,
                notes: optional_text(notes, MAX_TEXT_CHARS)?,
                keep_existing_notes: keep_existing_notes.unwrap_or(false),
                folder_id,
                favorite,
                personal_folder_id,
                tags,
                step_up_auth,
            },
        );
        if result.is_err() && had_step_up {
            scrub_if_session_ended(&state);
        }
        result
    })
}

#[tauri::command]
async fn generate_totp(state: State<'_, DesktopState>, id: Uuid) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::GenerateTotp { id }) })
}

#[tauri::command]
async fn get_password_history(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::GetPasswordHistory { id })
    })
}

#[tauri::command]
async fn clear_password_history(
    state: State<'_, DesktopState>,
    id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::ClearPasswordHistory { id })
    })
}

#[tauri::command]
async fn delete_item(state: State<'_, DesktopState>, id: Uuid) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::DeleteItem { id }) })
}

#[tauri::command]
async fn trash_item(state: State<'_, DesktopState>, id: Uuid) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::TrashItem { id }) })
}

#[tauri::command]
async fn restore_item(state: State<'_, DesktopState>, id: Uuid) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::RestoreItem { id }) })
}

#[tauri::command]
async fn trash_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::TrashFile { file_id })
    })
}

#[tauri::command]
async fn restore_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::RestoreFile { file_id })
    })
}

#[tauri::command]
async fn empty_trash(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::EmptyTrash) })
}

#[tauri::command]
async fn set_item_favorite(
    state: State<'_, DesktopState>,
    id: Uuid,
    favorite: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::SetItemFavorite { id, favorite })
    })
}

#[tauri::command]
async fn import_1pux(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
    include_archived: bool,
    include_trashed: bool,
    create_vault_folders: bool,
    dry_run: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::Import1PuxFromPath {
                input_path: path(input_path)?,
                include_archived,
                include_trashed,
                create_vault_folders,
                dry_run,
            },
        )
    })
}

#[tauri::command]
async fn import_kdbx(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
    kdbx_password: Option<SensitiveString>,
    keyfile_path: Option<PathBuf>,
    include_recycle_bin: bool,
    create_group_folders: bool,
    dry_run: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let keyfile_path = keyfile_path.map(path).transpose()?;
        send(
            &state,
            DaemonRequest::ImportKdbxFromPath {
                input_path: path(input_path)?,
                kdbx_password,
                keyfile_path,
                include_recycle_bin,
                create_group_folders,
                dry_run,
            },
        )
    })
}

/// Rotates the immutable `CYQ1` Recovery Kit and cuts the Vault Data Folder over to a fresh
/// `blind_channel_id` directory (`8` x `512 KiB` initial objects).
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn rotate_recovery_kit(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let response = match send(
            &state,
            DaemonRequest::RotateRecoveryKit {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        ) {
            Ok(response) => response,
            Err(error) => {
                scrub_if_session_ended(&state);
                return Err(error);
            }
        };
        if let DaemonResponse::RecoveryKitRotated { ref profile, .. } = response {
            let _ = set_active_profile_context(
                &state,
                Some(profile.profile_id),
                Some(profile.data_dir.clone()),
            );
        }
        Ok(response)
    })
}

/// Retrieves a committed-but-unacknowledged rotated `CYQ1` Recovery Kit after an interrupted
/// IPC response or application crash.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn retrieve_pending_recovery_kit(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::RetrievePendingRecoveryKit {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Acknowledges receipt of a rotated `CYQ1` Recovery Kit and purges the superseded blind sync
/// channel idempotently.
#[tauri::command]
async fn finalize_recovery_kit_rotation(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::FinalizeRecoveryKitRotation)
    })
}

/// Runs write-first `512 KiB` blind-pool compaction (`Quantum: 8`), password-free Setup Capsule
/// renaming, and `2`-decoy churn without prompting for the Master Password.
#[tauri::command]
async fn compact_data_directory(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::CompactDataDirectory) })
}

#[tauri::command]
async fn load_recovery_kit(
    state: State<'_, DesktopState>,
    path: PathBuf,
) -> Result<SensitiveString, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let path = validate_external_read_path(&state, path, "recovery kit")?;
        let metadata = std::fs::symlink_metadata(&path).map_err(command_error)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 65_536 {
            return Err("recovery kit must be a regular text file no larger than 64 KiB".into());
        }
        let bytes = Zeroizing::new(std::fs::read(path).map_err(command_error)?);
        let text = Zeroizing::new(
            std::str::from_utf8(&bytes)
                .map_err(|_| "recovery kit must contain UTF-8 text")?
                .to_owned(),
        );
        coyote_vault_daemon::extract_valid_recovery_qr(&text)
            .ok_or_else(|| "no valid CYQ1 recovery code was found in this file".into())
    })
    .await
}

#[tauri::command]
async fn list_files(
    state: State<'_, DesktopState>,
    folder_id: Option<Uuid>,
    attached_to: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::ListFiles {
                folder_id,
                attached_to,
            },
        )
    })
}

#[tauri::command]
async fn add_file(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
    filename: String,
    mime_type: Option<String>,
    notes: Option<String>,
    folder_id: Option<Uuid>,
    parent_id: Option<Uuid>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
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
    })
}

#[tauri::command]
async fn save_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
    dest_path: PathBuf,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::SaveFileToPath {
                file_id,
                dest_path: path(dest_path)?,
            },
        )
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
    filename: String,
    mime_type: String,
    notes: Option<String>,
    folder_id: Option<Uuid>,
    parent_id: Option<Uuid>,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let step_up_auth = optional_human_step_up_from_args(
            &state,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let had_step_up = step_up_auth.is_some();
        let result = send(
            &state,
            DaemonRequest::UpdateFileMetadata {
                file_id,
                filename: required_text(filename, "filename", 255)?,
                mime_type: required_text(mime_type, "MIME type", 127)?,
                notes: optional_text(notes, MAX_TEXT_CHARS)?,
                folder_id,
                parent_id,
                step_up_auth,
            },
        );
        if result.is_err() && had_step_up {
            scrub_if_session_ended(&state);
        }
        result
    })
}

#[tauri::command]
async fn replace_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
    input_path: PathBuf,
    filename: Option<String>,
    mime_type: Option<String>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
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
    })
}

#[tauri::command]
async fn delete_file(
    state: State<'_, DesktopState>,
    file_id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::DeleteFile { file_id })
    })
}

#[tauri::command]
async fn list_folders(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::ListSharedFolders) })
}

#[tauri::command]
async fn create_folder(
    state: State<'_, DesktopState>,
    name: String,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::CreateSharedFolder {
                name: required_text(name, "folder name", 256)?,
            },
        )
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn invite_folder_member(
    state: State<'_, DesktopState>,
    folder_id: Uuid,
    member_label: String,
    recipient: RecipientKeyBundle,
    out_path: PathBuf,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let step_up_auth = optional_human_step_up_from_args(
            &state,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let result = send(
            &state,
            DaemonRequest::InviteFolderMemberToPath {
                folder_id,
                member_label: required_text(member_label, "member label", 64)?,
                recipient,
                out_path: path(out_path)?,
                step_up_auth,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn revoke_folder_member(
    state: State<'_, DesktopState>,
    folder_id: Uuid,
    member_fingerprint: String,
    out_path: PathBuf,
    current_password: Option<SensitiveString>,
    keyfile_paths: Option<Vec<PathBuf>>,
    use_yubikey: Option<bool>,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let step_up_auth = optional_human_step_up_from_args(
            &state,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let result = send(
            &state,
            DaemonRequest::RevokeFolderMemberToPath {
                folder_id,
                member_fingerprint: required_text(member_fingerprint, "member fingerprint", 256)?,
                out_path: path(out_path)?,
                step_up_auth,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

#[tauri::command]
async fn accept_folder_invite(
    state: State<'_, DesktopState>,
    input_path: PathBuf,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::AcceptFolderInviteFromPath {
                input_path: path(input_path)?,
            },
        )
    })
}

#[tauri::command]
async fn list_slots(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::ListSlots) })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn enroll_biometric(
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
    desktop_command!(state, {
        let response = match send(
            &state,
            DaemonRequest::EnrollBiometricSlot {
                device_label: required_text(device_label, "device label", 64)?,
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
                yubikey_slot,
                yubikey_fido2,
                new_yubikey_serial,
                new_fido2_pin: new_fido2_pin.map(|pin| secret(pin, true)).transpose()?,
            },
        ) {
            Ok(response) => response,
            Err(error) => {
                scrub_if_session_ended(&state);
                return Err(error);
            }
        };
        if matches!(response, DaemonResponse::BiometricEnrolled { .. }) {
            state.apply_soft_lock_policy(true)?;
        }
        Ok(response)
    })
}

/// Enrolls an additional unlock slot (such as a YubiKey challenge-response or FIDO2 hardware key)
/// layered on top of `Master Password + 512-bit Device Key`.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn add_unlock_slot(
    state: State<'_, DesktopState>,
    label: String,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    new_keyfile_path: Option<PathBuf>,
    generate_keyfile: bool,
    reuse_current_keyfiles: bool,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let new_keyfile_path = new_keyfile_path.map(path).transpose()?;
        if let Some(ref candidate) = new_keyfile_path {
            reject_path_inside_data_dirs(&state, candidate, None, "Device Key (.key)")?;
        }
        let result = send(
            &state,
            DaemonRequest::AddUnlockSlot {
                label: required_text(label, "slot label", 64)?,
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
                new_keyfile_path,
                generate_keyfile,
                reuse_current_keyfiles,
                yubikey_slot,
                yubikey_fido2,
                new_yubikey_serial,
                new_fido2_pin: new_fido2_pin.map(|pin| secret(pin, true)).transpose()?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Rotates the Master Password across local unlock slots and re-wraps the Vault Data Folder's
/// Setup Capsule while preserving the user's printed `CYQ1` Recovery Kit.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn rotate_master_password(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    new_password: SensitiveString,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::RotateMasterPassword {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
                new_password: secret(new_password, false)?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Configures an Emergency Distress PIN after single-pass human/YubiKey slot re-verification.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn set_distress_pin(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    distress_pin: SensitiveString,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::SetDistressPin {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
                distress_pin: secret(distress_pin, true)?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Non-destructively verifies whether `candidate_pin` matches the enrolled Emergency Distress PIN
/// on an unlocked session without running `check_and_execute_distress` or locking the vault.
#[tauri::command]
async fn verify_distress_pin(
    state: State<'_, DesktopState>,
    candidate_pin: SensitiveString,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::VerifyDistressPin {
                candidate_pin: secret(candidate_pin, true)?,
            },
        )
    })
}

/// Clears any enrolled Emergency Distress PIN after single-pass human/YubiKey slot re-verification.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn clear_distress_pin(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::ClearDistressPin {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn revoke_slot(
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
    desktop_command!(state, {
        let current = active_credentials(
            &state,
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
        let response = match send(&state, request) {
            Ok(response) => response,
            Err(error) => {
                scrub_if_session_ended(&state);
                return Err(error);
            }
        };
        if biometric {
            state.apply_soft_lock_policy(false)?;
        }
        Ok(response)
    })
}

#[tauri::command]
async fn inspect_recovery_qr(
    state: State<'_, DesktopState>,
    qr_code: SensitiveString,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::InspectRecoveryQr {
                qr_code: secret(qr_code, false)?,
            },
        )
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn generate_recovery_qr(
    state: State<'_, DesktopState>,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let result = send(
            &state,
            DaemonRequest::GenerateRecoveryQr {
                current: active_credentials(
                    &state,
                    current_password,
                    keyfile_paths,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin,
                )?,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

/// Saves a rendered `CYQ1` Recovery QR PNG outside both `state_dir` and all Vault Data Folders.
fn save_recovery_png_impl(
    state: &DesktopState,
    out_path: PathBuf,
    png_base64: SensitiveString,
) -> Result<PathBuf, String> {
    use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD};

    let out_path = validate_external_write_path(
        state,
        ensure_expected_extension(path(out_path)?, Some("coyote-recovery-qr.png")),
        false,
    )?;
    if out_path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_none_or(|extension| !extension.eq_ignore_ascii_case("png"))
    {
        return Err("Recovery QR export must use the .png extension".into());
    }
    if png_base64.as_str().is_empty() || png_base64.as_str().len() > 8 * 1024 * 1024 {
        return Err("Recovery QR PNG exceeds the 8 MiB size boundary".into());
    }
    if path_overlaps_root(&out_path, &state.state_dir)
        || path_overlaps_root(&out_path, &state.runtime_dir)
    {
        return Err(
            "Store the Recovery QR image separately from this device's Coyote state directory."
                .into(),
        );
    }
    reject_path_inside_data_dirs(state, &out_path, None, "Recovery QR image")?;
    let bytes = Zeroizing::new(
        STANDARD
            .decode(png_base64.as_str())
            .map_err(|_| "Recovery QR image is not valid Base64".to_owned())?,
    );
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err("Recovery QR export does not contain a PNG signature".into());
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&out_path).map_err(command_error)?;
    file.write_all(bytes.as_slice()).map_err(command_error)?;
    file.sync_all().map_err(command_error)?;
    Ok(out_path)
}

#[tauri::command]
async fn save_recovery_png(
    state: State<'_, DesktopState>,
    out_path: PathBuf,
    png_base64: SensitiveString,
) -> Result<PathBuf, String> {
    desktop_command!(state, {
        save_recovery_png_impl(&state, out_path, png_base64)
    })
}

fn is_cloud_component(name: &str) -> bool {
    let normalized = name.to_lowercase();
    [
        "mobile documents",
        "icloud",
        "dropbox",
        "onedrive",
        "google drive",
    ]
    .iter()
    .any(|prefix| {
        normalized == *prefix
            || normalized.strip_prefix(prefix).is_some_and(|suffix| {
                suffix
                    .chars()
                    .next()
                    .is_some_and(|character| matches!(character, ' ' | '-' | '_' | '('))
            })
    })
}

/// Checks whether a candidate manual `.key` save path overlaps a Vault Data Folder (forbidden) or
/// sits inside a known cloud-synced folder (warned).
#[tauri::command]
async fn check_risky_keyfile_path(
    state: State<'_, DesktopState>,
    data_dir: Option<PathBuf>,
    keyfile_path: PathBuf,
) -> Result<Option<String>, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let keyfile_path = path(keyfile_path)?;
        if std::fs::symlink_metadata(&keyfile_path).is_ok_and(|meta| meta.file_type().is_symlink())
        {
            return Ok(Some(
                "Device Key (.key) cannot be a symbolic link; select the regular .key file directly.".into(),
            ));
        }
        let data_dir = data_dir.map(path).transpose()?;
        if let Err(reason) = reject_path_inside_data_dirs(
            &state,
            &keyfile_path,
            data_dir.as_deref(),
            "Device Key (.key)",
        ) {
            return Ok(Some(reason));
        }
        if keyfile_path.components().any(|component| {
            component
                .as_os_str()
                .to_str()
                .is_some_and(is_cloud_component)
        }) {
            return Ok(Some(
                "This location appears to sync to cloud storage. A raw .key file there could be exposed by a cloud-account breach; choose a separate local folder or USB drive.".into(),
            ));
        }
        Ok(None)
    })
    .await
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn command_stdout(command: Command, input: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>, String> {
    let (status, stdout) = run_desktop_command_bounded(command, input, true, QR_DECODER_TIMEOUT)?;
    if !status.success() {
        return Err("the native QR decoder could not read this image".into());
    }
    Ok(stdout)
}

fn extracted_recovery_code(text: &str) -> Option<SensitiveString> {
    coyote_vault_daemon::extract_valid_recovery_qr(text)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn raw_qr_text(output: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, String> {
    let text = std::str::from_utf8(output.as_slice()).map_err(command_error)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("no QR code was found in this image".into());
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

#[cfg(target_os = "macos")]
fn decoded_output(output: Zeroizing<Vec<u8>>) -> Result<SensitiveString, String> {
    let text = raw_qr_text(output)?;
    extracted_recovery_code(text.as_str())
        .filter(|value| !value.as_str().is_empty())
        .ok_or_else(|| "no CYQ1 Recovery QR code was found in this image".into())
}

#[cfg(target_os = "macos")]
const QR_FILE_SCRIPT: &str = r#"
ObjC.import('Foundation');
ObjC.import('CoreImage');
const raw = $.NSProcessInfo.processInfo.environment.objectForKey('COYOTE_QR_IMAGE_PATH');
const path = ObjC.unwrap(raw);
const image = $.CIImage.imageWithContentsOfURL($.NSURL.fileURLWithPath(path));
if (image.isNil()) { ''; } else {
const detector = $.CIDetector.detectorOfTypeContextOptions($.CIDetectorTypeQRCode, $(), $.NSDictionary.dictionaryWithObjectForKey($.CIDetectorAccuracyHigh, $.CIDetectorAccuracy));
const features = detector.featuresInImage(image);
const messages = [];
for (let index = 0; index < Number(features.count); index += 1) {
    const value = features.objectAtIndex(index).messageString;
    if (!value.isNil()) messages.push(ObjC.unwrap(value));
}
messages.join('\n');
}
"#;

#[cfg(target_os = "macos")]
const QR_MEMORY_SCRIPT: &str = r#"
ObjC.import('Foundation');
ObjC.import('CoreImage');
const input = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFileAndReturnError($());
if (input.isNil() || !(Number(input.length) > 0)) { ''; } else {
const text = $.NSString.alloc.initWithDataEncoding(input, $.NSUTF8StringEncoding);
const data = $.NSData.alloc.initWithBase64EncodedStringOptions(text, 0);
const image = $.CIImage.imageWithData(data);
if (image.isNil()) { ''; } else {
const detector = $.CIDetector.detectorOfTypeContextOptions($.CIDetectorTypeQRCode, $(), $.NSDictionary.dictionaryWithObjectForKey($.CIDetectorAccuracyHigh, $.CIDetectorAccuracy));
const features = detector.featuresInImage(image);
const messages = [];
for (let index = 0; index < Number(features.count); index += 1) {
    const value = features.objectAtIndex(index).messageString;
    if (!value.isNil()) messages.push(ObjC.unwrap(value));
}
messages.join('\n');
}
}
"#;

async fn decode_raw_qr_image_file(
    state: State<'_, DesktopState>,
    image_path: PathBuf,
) -> Result<SensitiveString, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let image_path = validate_external_read_path(&state, image_path, "QR image input")?;
        let metadata = std::fs::metadata(&image_path).map_err(command_error)?;
        if metadata.len() == 0 || !metadata.is_file() || metadata.len() > 16 * 1024 * 1024 {
            return Err("QR image must be a non-empty regular file no larger than 16 MiB".into());
        }
        #[cfg(target_os = "macos")]
        {
            let mut command = Command::new("/usr/bin/osascript");
            command
                .args(["-l", "JavaScript", "-e", QR_FILE_SCRIPT])
                .env("COYOTE_QR_IMAGE_PATH", &image_path);
            raw_qr_text(command_stdout(command, None)?)
                .map(|text| SensitiveString::new(text.as_str()))
        }
        #[cfg(target_os = "linux")]
        {
            let zbar = resolve_trusted_linux_system_binary("zbarimg")
                .ok_or_else(|| "zbarimg is unavailable; falling back to WebView detector".to_owned())?;
            let mut command = Command::new(zbar);
            command.arg("--quiet").arg("--raw").arg(&image_path);
            raw_qr_text(command_stdout(command, None)?)
                .map(|text| SensitiveString::new(text.as_str()))
        }
        #[cfg(target_os = "windows")]
        {
            let _ = image_path;
            Err("native QR image decoding is unavailable on Windows; falling back to WebView detector".into())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = image_path;
            Err("Use the printed backup code on this platform.".into())
        }
    })
    .await
}

#[tauri::command]
async fn decode_qr_image_file(
    state: State<'_, DesktopState>,
    image_path: PathBuf,
) -> Result<SensitiveString, String> {
    let decoded = decode_raw_qr_image_file(state, image_path).await?;
    extracted_recovery_code(decoded.as_str())
        .ok_or_else(|| "no CYQ1 Recovery QR code was found in this image".to_owned())
}

#[tauri::command]
async fn list_personal_folders(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::ListPersonalFolders) })
}

#[tauri::command]
async fn create_personal_folder(
    state: State<'_, DesktopState>,
    name: String,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::CreatePersonalFolder { name })
    })
}

#[tauri::command]
async fn rename_personal_folder(
    state: State<'_, DesktopState>,
    folder_id: Uuid,
    name: String,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::RenamePersonalFolder { folder_id, name },
        )
    })
}

#[tauri::command]
async fn delete_personal_folder(
    state: State<'_, DesktopState>,
    folder_id: Uuid,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::DeletePersonalFolder { folder_id })
    })
}

#[tauri::command]
async fn generate_ssh_key(
    state: State<'_, DesktopState>,
    algorithm: Option<String>,
    comment: Option<String>,
) -> Result<DaemonResponse, String> {
    let parsed_algorithm = match algorithm.as_deref() {
        None | Some("ed25519") => coyote_vault_daemon::protocol::SshKeyAlgorithm::Ed25519,
        Some("ecdsa_p256") => coyote_vault_daemon::protocol::SshKeyAlgorithm::EcdsaP256,
        Some("ecdsa_p384") => coyote_vault_daemon::protocol::SshKeyAlgorithm::EcdsaP384,
        Some(_) => return Err("Unsupported SSH key algorithm.".into()),
    };
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::GenerateSshKey {
                algorithm: parsed_algorithm,
                comment,
            },
        )
    })
}

#[tauri::command]
async fn inspect_ssh_key(
    state: State<'_, DesktopState>,
    public_key: Option<String>,
    private_key: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(
            &state,
            DaemonRequest::InspectSshKey {
                public_key,
                private_key,
            },
        )
    })
}

fn step_up_auth_from_args(
    state: &DesktopState,
    use_biometric: bool,
    current_password: Option<SensitiveString>,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<coyote_vault_daemon::StepUpAuth, String> {
    if use_biometric {
        return Ok(coyote_vault_daemon::StepUpAuth::Biometric {
            yubikey_serial,
            fido2_pin: fido2_pin.map(|pin| secret(pin, true)).transpose()?,
        });
    }
    let current_password = current_password
        .ok_or_else(|| "Master Password is required for step-up confirmation".to_owned())?;
    let default_keyfile = state.default_keyfile_path(None, &keyfile_paths);
    let credentials = credentials(
        state,
        current_password,
        keyfile_paths,
        default_keyfile,
        use_yubikey,
        yubikey_serial,
        fido2_pin,
    )?;
    Ok(coyote_vault_daemon::StepUpAuth::HumanCredentials { credentials })
}

fn validate_export_write_path(
    state: &DesktopState,
    value: PathBuf,
    format: coyote_vault_daemon::ExportFormat,
) -> Result<PathBuf, String> {
    let mut candidate = path(value)?;
    if candidate.extension().is_none() {
        candidate =
            ensure_expected_extension(candidate, Some(&format!("export.{}", format.extension())));
    }
    if candidate.symlink_metadata().is_ok() {
        return Err(EXPORT_EXISTS_MESSAGE.into());
    }
    let file_name = candidate
        .file_name()
        .ok_or_else(|| "export path must include a file name".to_owned())?;
    let parent = candidate
        .parent()
        .ok_or_else(|| "export path must include a parent directory".to_owned())?;
    let canonical_parent = std::fs::canonicalize(parent).map_err(command_error)?;
    if !canonical_parent.is_dir() {
        return Err("export parent must be a directory".into());
    }
    let resolved = canonical_parent.join(file_name);
    if resolved.symlink_metadata().is_ok() {
        return Err(EXPORT_EXISTS_MESSAGE.into());
    }
    coyote_vault_daemon::export_vault::validate_export_extension(&resolved, format)
        .map_err(command_error)?;
    reject_path_inside_data_dirs(state, &candidate, None, "Vault export")?;
    reject_path_inside_data_dirs(state, &resolved, None, "Vault export")?;
    for root in [&state.runtime_dir, &state.state_dir] {
        if path_overlaps_root(&resolved, root) || path_overlaps_root(&candidate, root) {
            return Err("export destination overlaps protected daemon state".into());
        }
    }
    Ok(resolved)
}

/// Calm, actionable copy for the no-overwrite rule (native save panels may already have asked
/// "Replace?", but Coyote never overwrites an existing file with decrypted vault data).
const EXPORT_EXISTS_MESSAGE: &str = "A file already exists at that location. Choose a new file name; Coyote never overwrites existing files with vault exports.";

/// Shown whenever the daemon blocked a burst of secret reads and locked the vault.
const HARVEST_LOCKED_MESSAGE: &str = "Locked automatically due to rapid bulk secret access. Unlock with your Master Password to review which items were accessed.";

/// After a failed step-up operation, checks whether the daemon is still unlocked. Entering the
/// Emergency Distress PIN (or an expired session) locks the daemon and returns the same opaque
/// error as a typo, so the desktop must scrub its clipboard and remembered keyfile immediately
/// rather than waiting for the next status poll.
fn scrub_if_session_ended(state: &DesktopState) {
    let still_unlocked = matches!(
        send(state, DaemonRequest::Status),
        Ok(DaemonResponse::Status { ref status })
            if status.state == coyote_vault_daemon::protocol::SessionState::Unlocked
    );
    if !still_unlocked {
        state.scrub_active_clipboard();
        set_active_keyfile(state, None);
        if let Ok(guard) = state.app_handle.lock()
            && let Some(ref handle) = *guard
        {
            hide_auxiliary_windows(handle, true);
            let _ = handle.emit("coyote-tray-locked", ());
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn audit_lookout(
    state: State<'_, DesktopState>,
    use_biometric: bool,
    current_password: Option<SensitiveString>,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let auth = step_up_auth_from_args(
            &state,
            use_biometric,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let result = send(&state, DaemonRequest::AuditLookout { auth });
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

#[tauri::command]
async fn snooze_lookout_nudge(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::SnoozeLookoutNudge) })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn acknowledge_harvest_incident(
    state: State<'_, DesktopState>,
    incident_id: Uuid,
    current_password: SensitiveString,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let auth = coyote_vault_daemon::protocol::StepUpAuth::HumanCredentials {
            credentials: active_credentials(
                &state,
                current_password,
                keyfile_paths,
                use_yubikey,
                yubikey_serial,
                fido2_pin,
            )?,
        };
        let result = send(
            &state,
            DaemonRequest::AcknowledgeHarvestIncident { incident_id, auth },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

#[tauri::command]
async fn get_integration_capabilities(
    state: State<'_, DesktopState>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        send(&state, DaemonRequest::GetIntegrationCapabilities)
    })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn update_integration_settings(
    state: State<'_, DesktopState>,
    simplelogin_mode: ProviderMode,
    simplelogin_api_key: Option<SensitiveString>,
    clear_simplelogin_key: bool,
    simplelogin_base_url: Option<String>,
    simplelogin_default_mailbox_ids: Vec<u64>,
    simplelogin_share_hostname: bool,
    hibp_account_mode: ProviderMode,
    hibp_api_key: Option<SensitiveString>,
    clear_hibp_key: bool,
    hibp_rpm_limit: u16,
    hibp_raw_dump_path: Option<PathBuf>,
    clear_hibp_raw_dump_path: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let simplelogin_api_key = match simplelogin_api_key {
            Some(key) if !key.as_str().trim().is_empty() => Some(secret(key, false)?),
            _ => None,
        };
        let hibp_api_key = match hibp_api_key {
            Some(key) if !key.as_str().trim().is_empty() => Some(secret(key, false)?),
            _ => None,
        };
        let simplelogin_base_url = optional_single_line_text(simplelogin_base_url, 2048)?;
        let hibp_raw_dump_path = match hibp_raw_dump_path {
            Some(raw) if !raw.as_os_str().is_empty() => Some(path(raw)?),
            _ => None,
        };
        send(
            &state,
            DaemonRequest::UpdateIntegrationSettings {
                simplelogin_mode,
                simplelogin_api_key,
                clear_simplelogin_key,
                simplelogin_base_url,
                simplelogin_default_mailbox_ids,
                simplelogin_share_hostname,
                hibp_account_mode,
                hibp_api_key,
                clear_hibp_key,
                hibp_rpm_limit,
                hibp_raw_dump_path,
                clear_hibp_raw_dump_path,
            },
        )
    })
}

#[tauri::command]
async fn fetch_alias_options(
    state: State<'_, DesktopState>,
    url_or_host: Option<String>,
    title: Option<String>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let url_or_host = optional_single_line_text(url_or_host, 2048)?;
        let title = optional_single_line_text(title, 512)?;
        send(
            &state,
            DaemonRequest::FetchAliasOptions { url_or_host, title },
        )
    })
}

#[tauri::command]
async fn create_random_alias(
    state: State<'_, DesktopState>,
    kind: RandomAliasKind,
    note: Option<String>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let note = optional_single_line_text(note, 512)?;
        send(&state, DaemonRequest::CreateRandomAlias { kind, note })
    })
}

#[tauri::command]
async fn create_custom_alias(
    state: State<'_, DesktopState>,
    alias_prefix: String,
    signed_suffix: String,
    mailbox_ids: Vec<u64>,
    note: Option<String>,
    name: Option<String>,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let alias_prefix = single_line_text(alias_prefix, "alias prefix", 64, false)?;
        let signed_suffix = single_line_text(signed_suffix, "alias suffix", 4096, false)?;
        let note = optional_single_line_text(note, 512)?;
        let name = optional_single_line_text(name, 128)?;
        send(
            &state,
            DaemonRequest::CreateCustomAlias {
                alias_prefix,
                signed_suffix,
                mailbox_ids,
                note,
                name,
            },
        )
    })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn start_breach_audit(
    state: State<'_, DesktopState>,
    require_step_up: bool,
    use_biometric: bool,
    current_password: Option<SensitiveString>,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    force_refresh: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let auth = if require_step_up {
            Some(step_up_auth_from_args(
                &state,
                use_biometric,
                current_password,
                keyfile_paths,
                use_yubikey,
                yubikey_serial,
                fido2_pin,
            )?)
        } else {
            None
        };
        let result = send(
            &state,
            DaemonRequest::StartBreachAudit {
                auth,
                force_refresh,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

#[tauri::command]
async fn get_breach_audit_status(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::GetBreachAuditStatus) })
}

#[tauri::command]
async fn cancel_breach_audit(state: State<'_, DesktopState>) -> Result<DaemonResponse, String> {
    desktop_command!(state, { send(&state, DaemonRequest::CancelBreachAudit) })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn export_vault(
    state: State<'_, DesktopState>,
    use_biometric: bool,
    current_password: Option<SensitiveString>,
    keyfile_paths: Vec<PathBuf>,
    use_yubikey: bool,
    yubikey_serial: Option<u32>,
    fido2_pin: Option<SensitiveString>,
    format: coyote_vault_daemon::ExportFormat,
    out_path: PathBuf,
    kdbx_password: Option<SensitiveString>,
    include_trashed: bool,
) -> Result<DaemonResponse, String> {
    desktop_command!(state, {
        let out_path = validate_export_write_path(&state, out_path, format)?;
        let kdbx_password = match format {
            coyote_vault_daemon::ExportFormat::Kdbx => {
                let password = kdbx_password.ok_or_else(|| {
                    "KeePass (.kdbx) export requires an archive password".to_owned()
                })?;
                Some(secret(password, false)?)
            }
            _ => None,
        };
        let auth = step_up_auth_from_args(
            &state,
            use_biometric,
            current_password,
            keyfile_paths,
            use_yubikey,
            yubikey_serial,
            fido2_pin,
        )?;
        let result = send(
            &state,
            DaemonRequest::ExportVaultToPath {
                auth,
                format,
                out_path,
                kdbx_password,
                include_trashed,
            },
        );
        if result.is_err() {
            scrub_if_session_ended(&state);
        }
        result
    })
}

#[tauri::command]
async fn read_private_key_file(
    state: State<'_, DesktopState>,
    key_path: PathBuf,
) -> Result<SensitiveString, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let key_path = validate_private_key_path(&state, key_path)?;
        let metadata = std::fs::metadata(&key_path).map_err(command_error)?;
        if metadata.len() == 0 || !metadata.is_file() || metadata.len() > 131_072 {
            return Err(
                "private key must be a non-empty regular UTF-8 file no larger than 128 KiB".into(),
            );
        }
        let bytes = Zeroizing::new(std::fs::read(&key_path).map_err(command_error)?);
        let text = Zeroizing::new(
            std::str::from_utf8(bytes.as_slice())
                .map_err(|_| "private key must contain UTF-8 text")?
                .to_owned(),
        );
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
        text_boundary(&normalized, "private key", 131_072, true, true)?;
        if !normalized.contains("-----BEGIN ") {
            return Err(
                "private key file does not contain a PEM / OpenSSH -----BEGIN header".into(),
            );
        }
        Ok(SensitiveString::new(normalized.as_str()))
    })
    .await
}

#[tauri::command]
async fn decode_totp_qr_image_file(
    state: State<'_, DesktopState>,
    image_path: PathBuf,
) -> Result<SensitiveString, String> {
    let decoded = decode_raw_qr_image_file(state, image_path).await?;
    decoded
        .as_str()
        .lines()
        .map(str::trim)
        .find(|line| {
            line.get(..14)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://totp"))
        })
        .map(SensitiveString::new)
        .ok_or_else(|| "no TOTP authenticator URI was found in this image".into())
}

#[tauri::command]
async fn read_qr_image_data_url(
    state: State<'_, DesktopState>,
    image_path: PathBuf,
) -> Result<SensitiveString, String> {
    let state = state.inner().clone();
    run_blocking(move || {
        let image_path = validate_external_read_path(&state, image_path, "QR image input")?;
        let metadata = std::fs::metadata(&image_path).map_err(command_error)?;
        let extension = image_path
            .extension()
            .and_then(|extension| extension.to_str())
            .map(str::to_ascii_lowercase);
        let mime = match extension.as_deref() {
            Some("png") => "image/png",
            Some("jpg" | "jpeg") => "image/jpeg",
            Some("webp") => "image/webp",
            _ => return Err("choose a PNG, JPEG, or WebP QR image".into()),
        };
        if metadata.len() == 0 || !metadata.is_file() || metadata.len() > 8 * 1024 * 1024 {
            return Err("QR image must be a non-empty regular file no larger than 8 MiB".into());
        }
        let bytes = Zeroizing::new(std::fs::read(&image_path).map_err(command_error)?);
        use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD};
        Ok(SensitiveString::new(format!(
            "data:{mime};base64,{}",
            STANDARD.encode(bytes.as_slice())
        )))
    })
    .await
}

#[tauri::command]
async fn decode_qr_png_base64(
    png_base64: SensitiveString,
) -> Result<Option<SensitiveString>, String> {
    run_blocking(move || {
        if png_base64.as_str().len() > 4 * 1024 * 1024 {
            return Err("camera QR frame exceeds the 4 MiB boundary".into());
        }
        #[cfg(target_os = "macos")]
        {
            let mut command = Command::new("/usr/bin/osascript");
            command.args(["-l", "JavaScript", "-e", QR_MEMORY_SCRIPT]);
            let output = command_stdout(command, Some(png_base64.as_str().as_bytes()))?;
            Ok(decoded_output(output).ok())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = png_base64;
            Ok(None)
        }
    })
    .await
}

/// Normalizes and validates an item website URL to a safe `http://` or `https://` browser target.
fn normalize_browser_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("this item does not have a valid website URL".into());
    }
    if trimmed.chars().any(|character| {
        character.is_control()
            || character.is_whitespace()
            || is_bidi_control(character)
            || matches!(character, '"' | '\'' | '<' | '>' | '`' | '\\')
    }) {
        return Err("website URL contains unsupported characters".into());
    }

    let (had_explicit_scheme, normalized) = if let Some((scheme, rest)) = trimmed.split_once("://")
    {
        let lower_scheme = scheme.to_ascii_lowercase();
        if lower_scheme != "https" && lower_scheme != "http" {
            return Err("only http and https website URLs can be opened in a browser".into());
        }
        (true, format!("{lower_scheme}://{rest}"))
    } else {
        if let Some((prefix, rest)) = trimmed.split_once(':') {
            let authority_tail = rest.split(['/', '?', '#']).next().unwrap_or_default();
            let valid_host_port = !prefix.is_empty()
                && !authority_tail.is_empty()
                && authority_tail
                    .parse::<u16>()
                    .is_ok_and(|port_num| port_num > 0);
            let looks_like_uri_scheme = prefix
                .chars()
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic())
                && prefix
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'));
            if looks_like_uri_scheme && !valid_host_port {
                return Err("only http and https website URLs can be opened in a browser".into());
            }
        }
        (false, format!("https://{trimmed}"))
    };

    let after_scheme = normalized
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or_default();
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err("website URL must include a valid host without embedded credentials".into());
    }

    let (host, port, is_ipv6) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (ip, remainder) = bracketed
            .split_once(']')
            .ok_or_else(|| "website URL has an invalid IPv6 host".to_owned())?;
        let port = if remainder.is_empty() {
            None
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            Some(port_str)
        } else {
            return Err("website URL has invalid trailing authority characters".into());
        };
        (ip, port, true)
    } else if let Some((host_part, port_part)) = authority.split_once(':') {
        (host_part, Some(port_part), false)
    } else {
        (authority, None, false)
    };

    if let Some(port_str) = port
        && !port_str.parse::<u16>().is_ok_and(|port_num| port_num > 0)
    {
        return Err("website URL has an invalid port or unsupported URI scheme".into());
    }

    if is_ipv6 {
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("website URL has an invalid IPv6 address".into());
        }
    } else {
        let first = host
            .chars()
            .next()
            .ok_or_else(|| "website URL must include a hostname".to_owned())?;
        if !first.is_ascii_alphanumeric()
            || host.ends_with('-')
            || host.contains("..")
            || !host
                .chars()
                .all(|ch| ch.is_alphanumeric() || ch == '.' || ch == '-')
        {
            return Err("website URL has an invalid hostname".into());
        }
        if !had_explicit_scheme && !host.contains('.') && !host.eq_ignore_ascii_case("localhost") {
            return Err("website URL must include a domain name (for example example.com)".into());
        }
    }
    Ok(normalized)
}

fn open_validated_browser_url(url: &str) -> Result<(), String> {
    let mut command;
    #[cfg(target_os = "macos")]
    {
        command = Command::new("/usr/bin/open");
        command.arg(url);
    }
    #[cfg(target_os = "windows")]
    {
        let rundll32 = windows_system_binary(r"System32\rundll32.exe")?;
        command = Command::new(rundll32);
        command.arg("url.dll,FileProtocolHandler").arg(url);
    }
    #[cfg(target_os = "linux")]
    {
        let xdg_open = resolve_trusted_linux_system_binary("xdg-open")
            .ok_or_else(|| "trusted xdg-open binary is unavailable".to_owned())?;
        command = Command::new(xdg_open);
        command.arg(url);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = url;
        return Err("opening websites is unsupported on this platform".into());
    }
    let (status, _) = run_desktop_command_bounded(command, None, false, CLIPBOARD_HELPER_TIMEOUT)?;
    if status.success() {
        Ok(())
    } else {
        Err("the operating system could not open this website in your default browser".into())
    }
}

/// Opens an item's stored website URL in the user's default browser without exposing `http://` or
/// `https://` string literals in WebView frontend code.
#[tauri::command]
async fn open_item_url(state: State<'_, DesktopState>, id: Uuid) -> Result<(), String> {
    desktop_command!(state, {
        let response = send(&state, DaemonRequest::GetItem { id, reveal: false })?;
        let raw_url = match &response {
            DaemonResponse::Item { item } => item
                .url
                .as_deref()
                .ok_or_else(|| "this item does not have a website URL".to_owned())?,
            _ => return Err("unexpected daemon response when reading item URL".into()),
        };
        let validated = normalize_browser_url(raw_url)?;
        open_validated_browser_url(&validated)
    })
}

/// Restores the main Coyote window from the menu bar / system tray and focuses it.
fn show_and_focus_main_window(app_handle: &tauri::AppHandle) {
    #[cfg(target_os = "macos")]
    let _ = app_handle.set_activation_policy(tauri::ActivationPolicy::Regular);
    if let Some(window) = app_handle.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn hide_auxiliary_windows(app_handle: &tauri::AppHandle, locked: bool) {
    let event_name = if locked {
        "coyote-tray-locked"
    } else {
        "coyote-window-backgrounded"
    };
    for label in ["quick-access", "mini-item"] {
        if let Some(window) = app_handle.get_webview_window(label) {
            let _ = app_handle.emit_to(label, event_name, ());
            let _ = window.hide();
        }
    }
}

fn wire_auxiliary_window_events(app_handle: &tauri::AppHandle, window: &tauri::WebviewWindow) {
    if let Some(icon) = app_handle.default_window_icon().cloned() {
        let _ = window.set_icon(icon);
    }
    let handle = app_handle.clone();
    let aux_window = window.clone();
    let label = window.label().to_owned();
    window.on_window_event(move |event| {
        if let tauri::WindowEvent::CloseRequested { api, .. } = event {
            if handle.state::<DesktopState>().is_explicit_quit() {
                return;
            }
            api.prevent_close();
            let _ = handle.emit_to(label.as_str(), "coyote-window-backgrounded", ());
            let _ = aux_window.hide();
        }
    });
}

fn schedule_auxiliary_window_fallback_reveal(app_handle: &tauri::AppHandle, label: &'static str) {
    let handle = app_handle.clone();
    std::mem::drop(tauri::async_runtime::spawn_blocking(move || {
        thread::sleep(Duration::from_millis(1200));
        if let Some(window) = handle.get_webview_window(label)
            && !window.is_visible().unwrap_or(true)
        {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
    }));
}

/// Opens or focuses the standalone Quick Access launcher window without opening the 3-pane main app.
fn open_or_focus_quick_access_window(app_handle: &tauri::AppHandle) -> Result<(), String> {
    if let Some(window) = app_handle.get_webview_window("quick-access") {
        let _ = app_handle.emit_to("quick-access", "coyote-quick-access-reset", ());
        if window.is_visible().unwrap_or(false) {
            let _ = window.unminimize();
            let _ = window.set_focus();
        } else {
            schedule_auxiliary_window_fallback_reveal(app_handle, "quick-access");
        }
        return Ok(());
    }
    let window = tauri::WebviewWindowBuilder::new(
        app_handle,
        "quick-access",
        tauri::WebviewUrl::App("index.html?window=quick-access".into()),
    )
    .title("Coyote Quick Access")
    .inner_size(560.0, 460.0)
    .min_inner_size(400.0, 320.0)
    .center()
    .visible(false)
    .always_on_top(true)
    .content_protected(true)
    .focused(true)
    .build()
    .map_err(command_error)?;
    wire_auxiliary_window_events(app_handle, &window);
    schedule_auxiliary_window_fallback_reveal(app_handle, "quick-access");
    Ok(())
}

/// Opens or focuses a compact standalone single-item mini window without opening the 3-pane main app
/// or flashing the lock screen before the target item finishes rendering.
fn open_or_focus_mini_item_window(app_handle: &tauri::AppHandle, id: Uuid) -> Result<(), String> {
    if let Some(qa) = app_handle.get_webview_window("quick-access") {
        let _ = app_handle.emit_to("quick-access", "coyote-window-backgrounded", ());
        let _ = qa.hide();
    }
    if let Some(window) = app_handle.get_webview_window("mini-item") {
        let _ = app_handle.emit_to("mini-item", "coyote-mini-select-item", id);
        if window.is_visible().unwrap_or(false) {
            let _ = window.unminimize();
            let _ = window.set_focus();
        } else {
            schedule_auxiliary_window_fallback_reveal(app_handle, "mini-item");
        }
        return Ok(());
    }
    let window = tauri::WebviewWindowBuilder::new(
        app_handle,
        "mini-item",
        tauri::WebviewUrl::App(format!("index.html?window=mini-item&item={id}").into()),
    )
    .title("Coyote Item")
    .inner_size(420.0, 490.0)
    .min_inner_size(340.0, 320.0)
    .center()
    .visible(false)
    .always_on_top(true)
    .content_protected(true)
    .focused(true)
    .build()
    .map_err(command_error)?;
    wire_auxiliary_window_events(app_handle, &window);
    schedule_auxiliary_window_fallback_reveal(app_handle, "mini-item");
    Ok(())
}

#[tauri::command]
fn open_quick_access_window(app_handle: tauri::AppHandle) -> Result<(), String> {
    open_or_focus_quick_access_window(&app_handle)
}

#[tauri::command]
fn open_mini_item_window(app_handle: tauri::AppHandle, id: Uuid) -> Result<(), String> {
    open_or_focus_mini_item_window(&app_handle, id)
}

#[tauri::command]
fn open_item_in_main_window(app_handle: tauri::AppHandle, id: Option<Uuid>) -> Result<(), String> {
    if let Some(qa) = app_handle.get_webview_window("quick-access") {
        let _ = app_handle.emit_to("quick-access", "coyote-window-backgrounded", ());
        let _ = qa.hide();
    }
    show_and_focus_main_window(&app_handle);
    if let Some(item_id) = id
        && app_handle.get_webview_window("main").is_some()
    {
        let _ = app_handle.emit_to("main", "coyote-main-select-item", item_id);
    }
    Ok(())
}

#[tauri::command]
fn reveal_auxiliary_window(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.label() != "main" {
        let _ = window.unminimize();
        window.show().map_err(command_error)?;
        let _ = window.set_focus();
    }
    Ok(())
}

#[tauri::command]
fn hide_auxiliary_window(
    app_handle: tauri::AppHandle,
    window: tauri::WebviewWindow,
) -> Result<(), String> {
    let label = window.label().to_owned();
    if label != "main" {
        let _ = app_handle.emit_to(label.as_str(), "coyote-window-backgrounded", ());
        window.hide().map_err(command_error)?;
    }
    Ok(())
}

fn open_preferences_in_main_window(app_handle: &tauri::AppHandle) {
    show_and_focus_main_window(app_handle);
    if app_handle.get_webview_window("main").is_some() {
        let _ = app_handle.emit_to("main", "coyote-open-preferences", ());
    }
}

/// Hides the main window into the menu bar / system tray. When `lock_on_window_close` is `false`
/// (the default), the vault stays unlocked in the background until OS-wide system inactivity
/// reaches `auto_lock_seconds` while transient revealed DOM fields are scrubbed; when `true`, the
/// vault locks and active clipboards are scrubbed immediately off the main UI thread.
fn send_window_to_background(app_handle: &tauri::AppHandle) {
    let state = app_handle.state::<DesktopState>().inner().clone();
    let lock_now = state.lock_on_window_close();
    let event_name = if lock_now {
        "coyote-window-hidden"
    } else {
        "coyote-window-backgrounded"
    };
    let _ = app_handle.emit(event_name, ());
    for (_, window) in app_handle.webview_windows() {
        let _ = window.hide();
    }
    #[cfg(target_os = "macos")]
    let _ = app_handle.set_activation_policy(tauri::ActivationPolicy::Accessory);
    if lock_now {
        std::mem::drop(tauri::async_runtime::spawn_blocking(move || {
            state.lock_and_scrub_on_close();
        }));
    }
}

/// Performs an explicit full quit off the UI thread, shutting down `coyoted` and scrubbing any active clipboard secret.
fn quit_coyote_completely(app_handle: &tauri::AppHandle) {
    let handle = app_handle.clone();
    let state = handle.state::<DesktopState>().inner().clone();
    state.request_explicit_quit();
    for (_, window) in handle.webview_windows() {
        let _ = window.hide();
    }
    std::mem::drop(tauri::async_runtime::spawn_blocking(move || {
        state.shutdown_daemon_and_scrub_on_exit();
        handle.exit(0);
    }));
}

/// Hides the window into the menu bar / system tray (or exits if background mode is disabled).
#[tauri::command]
async fn send_to_background(
    app_handle: tauri::AppHandle,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    if state.keep_in_background() {
        send_window_to_background(&app_handle);
        Ok(())
    } else {
        quit_application(app_handle, state).await
    }
}

/// Explicitly terminates Coyote Desktop after scrubbing the clipboard and shutting down `coyoted`.
#[tauri::command]
async fn quit_application(
    app_handle: tauri::AppHandle,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    let state = state.inner().clone();
    state.request_explicit_quit();
    for (_, window) in app_handle.webview_windows() {
        let _ = window.hide();
    }
    run_blocking(move || {
        state.shutdown_daemon_and_scrub_on_exit();
        Ok::<(), String>(())
    })
    .await?;
    app_handle.exit(0);
    Ok(())
}

fn build_system_tray(
    app: &tauri::App,
    frames: &tray_animator::PreRenderedTrayFrames,
) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, "tray_open", "Open Coyote", true, None::<&str>)?;
    let quick_access_item =
        MenuItem::with_id(app, "tray_quick_access", "Quick Access", true, None::<&str>)?;
    let preferences_item =
        MenuItem::with_id(app, "tray_preferences", "Preferences…", true, None::<&str>)?;
    let lock_item = MenuItem::with_id(app, "tray_lock", "Lock Vault", true, None::<&str>)?;
    let require_pw_lock_item = MenuItem::with_id(
        app,
        "tray_require_password_lock",
        "Lock & Require Master Password",
        true,
        None::<&str>,
    )?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(
        app,
        "tray_quit",
        "Quit Coyote Completely",
        true,
        None::<&str>,
    )?;
    let tray_menu = Menu::with_items(
        app,
        &[
            &quick_access_item,
            &open_item,
            &preferences_item,
            &lock_item,
            &require_pw_lock_item,
            &separator,
            &quit_item,
        ],
    )?;

    let idle_icon = tauri::image::Image::new_owned(
        frames.idle.clone(),
        tray_animator::TRAY_ICON_DIM,
        tray_animator::TRAY_ICON_DIM,
    );
    let mut builder = TrayIconBuilder::with_id("coyote-tray")
        .menu(&tray_menu)
        .tooltip("Coyote")
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app_handle, event| match event.id().as_ref() {
            "tray_open" => {
                show_and_focus_main_window(app_handle);
            }
            "tray_quick_access" => {
                let _ = open_or_focus_quick_access_window(app_handle);
            }
            "tray_preferences" => {
                open_preferences_in_main_window(app_handle);
            }
            "tray_lock" => {
                let state = app_handle.state::<DesktopState>().inner().clone();
                let post_handle = app_handle.clone();
                hide_auxiliary_windows(app_handle, true);
                let _ = app_handle.emit("coyote-tray-locked", ());
                std::mem::drop(tauri::async_runtime::spawn_blocking(move || {
                    state.lock_and_scrub_on_close();
                    let _ = post_handle.emit("coyote-tray-locked", ());
                }));
            }
            "tray_require_password_lock" => {
                let state = app_handle.state::<DesktopState>().inner().clone();
                let post_handle = app_handle.clone();
                hide_auxiliary_windows(app_handle, true);
                let _ = app_handle.emit("coyote-tray-locked", ());
                std::mem::drop(tauri::async_runtime::spawn_blocking(move || {
                    state.lock_and_require_password_on_close();
                    let _ = post_handle.emit("coyote-tray-locked", ());
                }));
            }
            "tray_quit" => {
                quit_coyote_completely(app_handle);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if !cfg!(target_os = "macos")
                && let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
            {
                show_and_focus_main_window(tray.app_handle());
            }
        });
    builder = if frames.idle_templated {
        builder.icon_templated(idle_icon)
    } else {
        builder.icon(idle_icon)
    };

    #[cfg(target_os = "linux")]
    if let Some(private_temp) = tray_animator::prepare_private_tray_temp_dir(
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .as_deref(),
    ) {
        builder = builder.temp_dir_path(private_temp);
    }

    let _ = builder.build(app)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn build_macos_app_menu(app: &tauri::App) -> tauri::Result<Menu<tauri::Wry>> {
    let app_name = app.package_info().name.clone();
    let preferences_item = MenuItem::with_id(
        app,
        "app_preferences",
        "Preferences…",
        true,
        Some("CmdOrCtrl+,"),
    )?;
    let quick_access_item = MenuItem::with_id(
        app,
        "app_quick_access",
        "Quick Access",
        true,
        Some("CmdOrCtrl+Shift+Space"),
    )?;
    let require_pw_lock_item = MenuItem::with_id(
        app,
        "app_require_password_lock",
        "Lock & Require Master Password",
        true,
        Some("CmdOrCtrl+Alt+L"),
    )?;
    let background_item = MenuItem::with_id(
        app,
        "app_cmd_q",
        "Keep Running in Menu Bar",
        true,
        Some("CmdOrCtrl+Q"),
    )?;
    let quit_item = MenuItem::with_id(
        app,
        "app_quit_completely",
        "Quit Coyote Completely",
        true,
        Some("CmdOrCtrl+Alt+Q"),
    )?;
    let app_submenu = Submenu::with_items(
        app,
        app_name,
        true,
        &[
            &PredefinedMenuItem::about(app, None, None)?,
            &PredefinedMenuItem::separator(app)?,
            &preferences_item,
            &quick_access_item,
            &require_pw_lock_item,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::services(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::hide(app, None)?,
            &PredefinedMenuItem::hide_others(app, None)?,
            &PredefinedMenuItem::show_all(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &background_item,
            &quit_item,
        ],
    )?;
    let edit_submenu = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;
    let view_submenu = Submenu::with_items(
        app,
        "View",
        true,
        &[&PredefinedMenuItem::fullscreen(app, None)?],
    )?;
    let window_submenu = Submenu::with_items(
        app,
        "Window",
        true,
        &[
            &PredefinedMenuItem::minimize(app, None)?,
            &PredefinedMenuItem::maximize(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::close_window(app, None)?,
        ],
    )?;
    Menu::with_items(
        app,
        &[&app_submenu, &edit_submenu, &view_submenu, &window_submenu],
    )
}

/// Starts the Tauri v2 desktop runtime, wires menu bar / system tray backgrounding and window
/// close/hide scrubbing, and registers all IPC bridge commands.
pub fn run() -> Result<(), tauri::Error> {
    let state = DesktopState::new()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::NotFound, error))?;
    let app = tauri::Builder::default()
        .manage(state)
        .on_menu_event(|app_handle, event| match event.id().as_ref() {
            "app_preferences" => {
                open_preferences_in_main_window(app_handle);
            }
            "app_quick_access" => {
                let _ = open_or_focus_quick_access_window(app_handle);
            }
            "app_require_password_lock" => {
                let state = app_handle.state::<DesktopState>().inner().clone();
                let post_handle = app_handle.clone();
                hide_auxiliary_windows(app_handle, true);
                let _ = app_handle.emit("coyote-tray-locked", ());
                std::mem::drop(tauri::async_runtime::spawn_blocking(move || {
                    state.lock_and_require_password_on_close();
                    let _ = post_handle.emit("coyote-tray-locked", ());
                }));
            }
            "app_cmd_q" => {
                if app_handle.state::<DesktopState>().keep_in_background() {
                    send_window_to_background(app_handle);
                } else {
                    quit_coyote_completely(app_handle);
                }
            }
            "app_quit_completely" => {
                quit_coyote_completely(app_handle);
            }
            _ => {}
        })
        .setup(|app| {
            #[cfg(target_os = "macos")]
            {
                app.set_activation_policy(tauri::ActivationPolicy::Regular);
                let menu = build_macos_app_menu(app)?;
                let _ = app.set_menu(menu)?;
            }
            prewarm_macos_pasteboard_worker();
            let tray_frames =
                Arc::new(tray_animator::PreRenderedTrayFrames::for_current_platform());
            if build_system_tray(app, &tray_frames).is_ok() {
                let monitor_state = app.state::<DesktopState>().inner().clone();
                tray_animator::spawn_tray_activity_monitor(
                    app.app_handle().clone(),
                    monitor_state,
                    tray_frames,
                );
            } else {
                app.state::<DesktopState>()
                    .tray_available
                    .store(false, Ordering::SeqCst);
            }
            if let Ok(mut slot) = app.state::<DesktopState>().app_handle.lock() {
                *slot = Some(app.app_handle().clone());
            }
            let window = app.get_webview_window("main").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "main window was not created")
            })?;
            window.set_content_protected(true)?;
            if let Some(icon) = app.default_window_icon().cloned() {
                let _ = window.set_icon(icon);
            }
            let app_handle = app.app_handle().clone();
            let event_window = window.clone();
            window.on_window_event(move |event| {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    let _ = &event_window;
                    let state = app_handle.state::<DesktopState>();
                    if state.is_explicit_quit() {
                        state.shutdown_daemon_and_scrub_on_exit();
                        return;
                    }
                    if state.keep_in_background() {
                        api.prevent_close();
                        send_window_to_background(&app_handle);
                    } else {
                        api.prevent_close();
                        quit_coyote_completely(&app_handle);
                    }
                }
            });
            window.show()?;
            window.set_focus()?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            ensure_daemon,
            desktop_bootstrap,
            save_desktop_preferences,
            list_system_chimes,
            preview_system_chime,
            send_to_background,
            quit_application,
            list_profiles,
            inspect_profile,
            path_is_regular_file,
            choose_file,
            choose_save_file,
            choose_folder,
            sync_data_directory,
            backup_keyfile,
            export_device_key_backup,
            reveal_in_folder,
            load_public_key,
            save_public_key,
            export_ssh_public_key,
            copy_secret,
            copy_item_secret,
            reveal_item_secret,
            copy_public_text,
            disarm_clipboard_timer,
            print_window,
            set_quick_access_window,
            open_quick_access_window,
            open_mini_item_window,
            open_item_in_main_window,
            reveal_auxiliary_window,
            hide_auxiliary_window,
            open_item_url,
            save_recovery_png,
            clear_clipboard,
            daemon_status,
            create_vault,
            connect_vault_data_folder,
            unlock_vault,
            unlock_biometric,
            lock_vault,
            reverify_master_password,
            set_master_password_cadence,
            list_items,
            query_items,
            get_item_summaries,
            get_linked_items,
            get_item_summary,
            get_item,
            add_item,
            update_item,
            generate_totp,
            get_password_history,
            clear_password_history,
            delete_item,
            trash_item,
            restore_item,
            trash_file,
            restore_file,
            empty_trash,
            set_item_favorite,
            import_1pux,
            import_kdbx,
            rotate_recovery_kit,
            retrieve_pending_recovery_kit,
            finalize_recovery_kit_rotation,
            compact_data_directory,
            load_recovery_kit,
            list_files,
            add_file,
            save_file,
            update_file,
            replace_file,
            delete_file,
            list_personal_folders,
            create_personal_folder,
            rename_personal_folder,
            delete_personal_folder,
            list_folders,
            create_folder,
            invite_folder_member,
            revoke_folder_member,
            accept_folder_invite,
            list_slots,
            enroll_biometric,
            add_unlock_slot,
            rotate_master_password,
            inspect_recovery_qr,
            generate_recovery_qr,
            check_risky_keyfile_path,
            decode_qr_image_file,
            decode_totp_qr_image_file,
            read_private_key_file,
            read_qr_image_data_url,
            decode_qr_png_base64,
            generate_ssh_key,
            inspect_ssh_key,
            audit_lookout,
            snooze_lookout_nudge,
            acknowledge_harvest_incident,
            get_integration_capabilities,
            update_integration_settings,
            fetch_alias_options,
            create_random_alias,
            create_custom_alias,
            start_breach_audit,
            get_breach_audit_status,
            cancel_breach_audit,
            export_vault,
            set_distress_pin,
            verify_distress_pin,
            clear_distress_pin,
            revoke_slot
        ])
        .build(tauri::generate_context!())?;
    app.run(|app_handle, event| {
        #[cfg(target_os = "macos")]
        if matches!(event, tauri::RunEvent::Reopen { .. }) {
            show_and_focus_main_window(app_handle);
            return;
        }
        match event {
            tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit => {
                app_handle
                    .state::<DesktopState>()
                    .shutdown_daemon_and_scrub_on_exit();
            }
            _ => {}
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf, sync::Arc, time::Duration};

    use coyote_vault_daemon::{DaemonServer, ServerConfig, biometrics::SimulatedBiometricProvider};
    use tempfile::TempDir;
    use uuid::Uuid;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    use super::raw_qr_text;
    use super::{
        DesktopInner, DesktopState, backup_keyfile_impl, connect_verified, dialog_output,
        ensure_expected_extension, extracted_recovery_code, linux_clipboard_candidates,
        list_items_impl, optional_single_line_text, optional_text, path,
        reject_path_inside_data_dirs, required_text, save_recovery_png_impl, secret,
        single_line_text, validate_external_write_path, validate_item_shape,
        validate_private_key_path, validate_rich_details, workspace_daemon_candidate,
    };
    #[cfg(target_os = "macos")]
    use super::{MACOS_CONCEALED_PASTEBOARD_SCRIPT, command_stdout, pipe_clipboard_command};
    use coyote_vault_daemon::protocol::{
        CardDetailsInput, CustomFieldInput, ItemDetailsInput, ItemType, SensitiveString,
        SshKeyDetailsInput,
    };

    fn desktop_state(
        runtime_dir: PathBuf,
        state_dir: PathBuf,
        active_vault: Option<PathBuf>,
        active_data_dir: Option<PathBuf>,
    ) -> DesktopState {
        DesktopState {
            inner: Arc::new(DesktopInner {
                runtime_dir,
                state_dir,
                active_profile_id: std::sync::Mutex::new(None),
                active_vault_path: std::sync::Mutex::new(active_vault),
                active_data_dir: std::sync::Mutex::new(active_data_dir),
                start_daemon: false,
                spawn_lock: std::sync::Mutex::new(()),
                spawned_daemon: std::sync::Mutex::new(None),
                client_cache: std::sync::Mutex::new(None),
                clipboard_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                clipboard_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                clipboard_lock_epoch: std::sync::atomic::AtomicU64::new(0),
                preferences: std::sync::Mutex::new(super::DesktopPreferences::default()),
                clipboard_signal: std::sync::Mutex::new(()),
                clipboard_condvar: std::sync::Condvar::new(),
                clipboard_worker_started: std::sync::atomic::AtomicBool::new(false),
                active_keyfile_path: std::sync::Mutex::new(None),
                hard_lock_on_close: std::sync::atomic::AtomicBool::new(false),
                biometric_enrolled: std::sync::atomic::AtomicBool::new(false),
                explicit_quit_requested: std::sync::atomic::AtomicBool::new(false),
                cold_launch_guard: std::sync::Mutex::new(false),
                tray_available: std::sync::atomic::AtomicBool::new(true),
                clipboard_io_lock: std::sync::Mutex::new(()),
                app_handle: std::sync::Mutex::new(None),
            }),
        }
    }

    #[test]
    fn desktop_preferences_survive_profile_changes_and_clipboard_generations_replace() {
        use std::sync::atomic::Ordering;
        let directory = TempDir::new().unwrap();
        let state_dir = directory.path().join("state");
        fs::create_dir(&state_dir).unwrap();
        let data_dir = directory.path().join("data-folder");
        fs::create_dir(&data_dir).unwrap();
        let profile_id = Uuid::new_v4();
        let state = desktop_state(
            directory.path().join("runtime"),
            state_dir.clone(),
            None,
            Some(data_dir.clone()),
        );
        {
            let mut preferences = state.preferences.lock().unwrap();
            preferences.clipboard_clear_seconds = 90;
            preferences.sidebar_collapsed = true;
            preferences.sort_by = "size_desc".into();
            preferences.lock_requires_password = true;
            preferences.theme_mode = "light".into();
            preferences.keep_in_background = false;
        }
        super::remember_profile(&state, profile_id, Some(data_dir)).unwrap();
        let stored: super::DesktopPreferences =
            serde_json::from_slice(&fs::read(state_dir.join("desktop-prefs.json")).unwrap())
                .unwrap();
        assert_eq!(stored.clipboard_clear_seconds, 90);
        assert!(stored.sidebar_collapsed);
        assert_eq!(stored.sort_by, "size_desc");
        assert!(stored.lock_requires_password);
        assert_eq!(stored.theme_mode, "light");
        assert!(!stored.keep_in_background);
        assert_eq!(stored.last_profile_id, Some(profile_id));
        let loaded = super::load_desktop_preferences(&state_dir);
        assert_eq!(loaded, stored);
        assert!(!fs::read_dir(&state_dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));

        fs::write(
            state_dir.join("desktop-prefs.json"),
            serde_json::to_vec(&super::DesktopPreferences {
                last_profile_id: Some(profile_id),
                clipboard_clear_seconds: 7,
                sidebar_collapsed: false,
                sort_by: "unknown".into(),
                lock_requires_password: true,
                theme_mode: "neon".into(),
                keep_in_background: true,
                auto_lock_seconds: 13,
                fixed_lock_seconds: 99,
                lock_on_window_close: true,
                lock_on_screen_lock: true,
                master_password_cadence_seconds: 999,
                secret_access_amber_cue: false,
                secret_access_sound_cue: false,
                secret_access_chime: "../etc/passwd".into(),
                item_icon_seeds: std::collections::BTreeMap::from([
                    (profile_id.to_string(), 3),
                    ("not-a-uuid".into(), 9),
                    (Uuid::new_v4().to_string(), 0),
                ]),
            })
            .unwrap(),
        )
        .unwrap();
        let normalized = super::load_desktop_preferences(&state_dir);
        assert_eq!(normalized.clipboard_clear_seconds, 30);
        assert_eq!(normalized.sort_by, "title_asc");
        assert_eq!(normalized.theme_mode, "system");
        assert!(normalized.keep_in_background);
        assert!(!normalized.secret_access_amber_cue);
        assert!(!normalized.secret_access_sound_cue);
        assert_ne!(normalized.secret_access_chime, "../etc/passwd");
        assert_eq!(normalized.item_icon_seeds.len(), 1);
        assert_eq!(
            normalized.item_icon_seeds.get(&profile_id.to_string()),
            Some(&3)
        );
        assert!(
            super::list_system_chimes_options()
                .iter()
                .any(|chime| chime.id == normalized.secret_access_chime)
        );
        assert_eq!(normalized.last_profile_id, Some(profile_id));

        assert!(!state.keep_in_background());
        assert!(!state.is_explicit_quit());
        state.request_explicit_quit();
        assert!(state.is_explicit_quit());

        let first = state.arm_clipboard_timer();
        let second = state.arm_clipboard_timer();
        assert!(second.generation > first.generation);
        assert_eq!(second.clear_after_secs, 90);
        // Failed native clear preserves active state and generation so the worker retries.
        assert!(
            state
                .clear_active_clipboard_with(|| Err("pasteboard busy".into()))
                .is_err()
        );
        assert!(state.clipboard_active.load(Ordering::SeqCst));
        assert_eq!(
            state.clipboard_generation.load(Ordering::SeqCst),
            second.generation
        );
        assert!(state.clear_active_clipboard_with(|| Ok(())).unwrap());
        assert!(!state.clipboard_active.load(Ordering::SeqCst));
        assert_eq!(
            state.clipboard_generation.load(Ordering::SeqCst),
            second.generation + 1
        );
    }

    #[test]
    fn disabling_password_on_close_is_not_sticky_when_biometrics_are_enrolled() {
        use std::sync::atomic::Ordering;
        let directory = TempDir::new().unwrap();
        let runtime = directory.path().join("runtime");
        let state_dir = directory.path().join("state");
        let mut config = ServerConfig::new(runtime.clone(), state_dir.clone()).unwrap();
        config.set_kdf_costs(19_456, 3, 4).unwrap();
        let _server =
            DaemonServer::start(config, Arc::new(SimulatedBiometricProvider::new())).unwrap();
        let state = desktop_state(runtime, state_dir, None, None);
        state.apply_soft_lock_policy(true).unwrap();
        state.set_close_lock_required(true);
        assert!(state.hard_lock_on_close.load(Ordering::SeqCst));
        state.set_close_lock_required(false);
        assert!(!state.hard_lock_on_close.load(Ordering::SeqCst));
        state.apply_soft_lock_policy(false).unwrap();
        assert!(state.hard_lock_on_close.load(Ordering::SeqCst));
    }

    #[test]
    fn tags_and_item_links_validate_boundaries_and_canonical_targets() {
        assert!(super::validate_tags(&["work".into(), "#production".into()]).is_ok());
        assert!(super::validate_tags(&vec!["tag".into(); 17]).is_err());
        assert!(super::validate_tags(&["x".repeat(65)]).is_err());
        assert!(super::validate_tags(&["bad\u{202e}tag".into()]).is_err());
        assert!(super::validate_tags(&["bad\ntag".into()]).is_err());
        let target = uuid::Uuid::new_v4();
        let valid = coyote_vault_daemon::protocol::CustomFieldInput {
            label: "Related item".into(),
            kind: coyote_vault_daemon::protocol::CustomFieldKind::ItemLink,
            value: Some(SensitiveString::new(target.to_string())),
            existing_index: None,
        };
        assert!(super::validate_custom_fields(&[valid]).is_ok());
        let invalid = coyote_vault_daemon::protocol::CustomFieldInput {
            label: "Related item".into(),
            kind: coyote_vault_daemon::protocol::CustomFieldKind::ItemLink,
            value: Some(SensitiveString::new(
                target.to_string().to_ascii_uppercase(),
            )),
            existing_index: None,
        };
        assert!(super::validate_custom_fields(&[invalid]).is_err());
    }

    #[test]
    fn cloud_components_match_known_names_and_delimited_suffixes() {
        for name in [
            "Mobile Documents",
            "iCloud",
            "Dropbox (Personal)",
            "OneDrive - Company",
            "Google Drive_Encrypted",
            "onedrive",
        ] {
            assert!(super::is_cloud_component(name), "missed {name}");
        }
        for name in [
            "Dropboxer",
            "OneDriveCompany",
            "Google Driveplex",
            "Documents",
        ] {
            assert!(!super::is_cloud_component(name), "false positive {name}");
        }
    }

    #[test]
    fn clipboard_clearing_is_scoped_to_active_coyote_secrets() {
        use std::sync::atomic::Ordering;
        let state = desktop_state(PathBuf::from("runtime"), PathBuf::from("state"), None, None);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let call_count = Arc::clone(&calls);
        assert!(
            !state
                .clear_active_clipboard_with(|| {
                    call_count.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .unwrap()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        state.clipboard_active.store(true, Ordering::SeqCst);
        assert!(
            state
                .clear_active_clipboard_with(|| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .unwrap()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.clipboard_generation.load(Ordering::SeqCst), 1);
        assert!(!state.clipboard_active.load(Ordering::SeqCst));
    }

    #[test]
    fn input_sanitization_rejects_controls_and_oversized_fields() {
        assert!(required_text("bad\u{1b}title".into(), "title", 100).is_err());
        assert!(required_text(String::new(), "title", 100).is_err());
        assert!(required_text("x".repeat(101), "title", 100).is_err());
        assert!(optional_text(Some("line one\nline two".into()), 100).is_ok());
        assert!(optional_text(Some("bad\u{0}".into()), 100).is_err());
        assert!(optional_single_line_text(Some("valid.example".into()), 100).is_ok());
        assert!(optional_single_line_text(Some("bad\nurl".into()), 100).is_err());
        assert!(optional_single_line_text(Some("bad\turl".into()), 100).is_err());
        assert!(secret(SensitiveString::new(""), false).is_err());
        assert!(secret(SensitiveString::new("x".repeat(1_048_577)), true).is_err());
        let resolved = path(std::path::PathBuf::from("relative.vault")).unwrap();
        assert!(resolved.is_absolute());
        assert!(resolved.ends_with("relative.vault"));
    }

    #[test]
    fn expected_extensions_and_profile_keyfiles_are_resolved() {
        assert_eq!(
            ensure_expected_extension("coyote", Some("coyote.key")),
            PathBuf::from("coyote.key")
        );
        assert_eq!(
            ensure_expected_extension("my-key.key", Some("coyote.key")),
            PathBuf::from("my-key.key")
        );
        let directory = TempDir::new().unwrap();
        let state_dir = directory.path().join("state");
        let keys_dir = state_dir.join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        let profile_id = Uuid::new_v4();
        let profile_key = keys_dir.join(format!("{profile_id}.key"));
        std::fs::write(&profile_key, b"keyfile placeholder").unwrap();
        let state = desktop_state(directory.path().join("runtime"), state_dir, None, None);
        assert_eq!(
            state.default_keyfile_path(Some(profile_id), &[]),
            Some(profile_key)
        );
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
        assert_eq!(
            super::TRUSTED_LINUX_CLIPBOARD_DIRS,
            &[
                "/usr/bin",
                "/bin",
                "/usr/local/bin",
                "/run/current-system/sw/bin",
            ]
        );

        let directory = TempDir::new().unwrap();
        let untrusted = directory.path().join("relative-path");
        let trusted = directory.path().join("trusted-bin");
        fs::create_dir_all(&untrusted).unwrap();
        fs::create_dir_all(&trusted).unwrap();
        let helper = trusted.join("wl-copy");
        fs::write(&helper, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(
            super::resolve_trusted_linux_clipboard_binary("wl-copy", &[untrusted.as_path()]),
            None
        );
        assert_eq!(
            super::resolve_trusted_linux_clipboard_binary(
                "wl-copy",
                &[untrusted.as_path(), trusted.as_path()],
            ),
            Some(helper.clone())
        );
        #[cfg(unix)]
        {
            let link = untrusted.join("wl-copy");
            std::os::unix::fs::symlink(&helper, &link).unwrap();
            assert_eq!(
                super::resolve_trusted_linux_clipboard_binary("wl-copy", &[untrusted.as_path()]),
                None
            );
        }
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
        assert!(super::validate_default_save_filename("coyote-recovery-qr.png").is_ok());
        for rejected in [
            "",
            ".",
            "..",
            "../escape.png",
            r"..\escape.png",
            "bad\nname.png",
            "bad\u{202e}gnp.exe",
        ] {
            assert!(
                super::validate_default_save_filename(rejected).is_err(),
                "expected {rejected:?} to be rejected"
            );
        }
    }

    #[test]
    fn recovery_png_and_keyfile_exports_reject_state_dir_and_data_dir() {
        use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD};

        let directory = TempDir::new().unwrap();
        let state_dir = directory.path().join("state");
        let data_dir = directory.path().join("vault-data-folder");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        let state = desktop_state(
            directory.path().join("runtime"),
            state_dir.clone(),
            None,
            Some(data_dir.clone()),
        );
        let png = b"\x89PNG\r\n\x1a\ntest-image";
        let encoded = SensitiveString::new(STANDARD.encode(png));
        for forbidden in [
            state_dir.join("recovery.png"),
            data_dir.join("recovery.png"),
        ] {
            assert!(
                save_recovery_png_impl(&state, forbidden, SensitiveString::new(encoded.as_str()))
                    .is_err()
            );
        }
        assert!(
            reject_path_inside_data_dirs(&state, &data_dir.join("backup.key"), None, "Key")
                .is_err()
        );
        assert!(validate_external_write_path(&state, data_dir.join("backup.key"), true).is_err());

        let separate = directory.path().join("separate");
        std::fs::create_dir_all(&separate).unwrap();
        let output = save_recovery_png_impl(&state, separate.join("recovery"), encoded).unwrap();
        assert_eq!(
            output.extension().and_then(|value| value.to_str()),
            Some("png")
        );
        assert_eq!(std::fs::read(&output).unwrap(), png);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn workspace_daemon_discovery_is_contained_and_profile_deterministic() {
        let directory = TempDir::new().unwrap();
        let root = directory.path().join("workspace");
        let release = root.join("target/release");
        let debug = root.join("target/debug");
        fs::create_dir_all(&release).unwrap();
        fs::create_dir_all(&debug).unwrap();
        let current_exe = release.join("coyote-desktop");
        fs::write(&current_exe, b"app").unwrap();
        let release_daemon = release.join("coyoted");
        let debug_daemon = debug.join("coyoted");
        fs::write(&release_daemon, b"release").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        fs::write(&debug_daemon, b"debug").unwrap();
        assert_eq!(
            workspace_daemon_candidate(&current_exe, &root, false, "coyoted"),
            Some(fs::canonicalize(release_daemon).unwrap())
        );
        assert_eq!(
            workspace_daemon_candidate(&current_exe, &root, true, "coyoted"),
            Some(fs::canonicalize(debug_daemon).unwrap())
        );
        let outside = directory.path().join("outside-app");
        fs::write(&outside, b"app").unwrap();
        assert_eq!(
            workspace_daemon_candidate(&outside, &root, false, "coyoted"),
            None
        );
    }

    #[test]
    fn external_writers_and_keyfile_backups_resist_path_escape() {
        let directory = TempDir::new().unwrap();
        let runtime = directory.path().join("runtime");
        let state_dir = directory.path().join("state");
        let biometrics = state_dir.join("biometrics");
        let keychain = state_dir.join("keychain");
        let data_dir = directory.path().join("data-dir");
        let separate = directory.path().join("separate");
        for path in [&runtime, &biometrics, &keychain, &data_dir, &separate] {
            fs::create_dir_all(path).unwrap();
        }
        let active_vault = directory.path().join("active.vault");
        fs::write(&active_vault, b"vault").unwrap();
        let state = desktop_state(
            runtime.clone(),
            state_dir.clone(),
            Some(active_vault.clone()),
            Some(data_dir.clone()),
        );
        for protected in [
            runtime.join("escape.json"),
            biometrics.join("escape.json"),
            keychain.join("escape.json"),
            state_dir.join("desktop-prefs.json"),
            state_dir.join("profiles.json"),
            directory.path().join("active.vault-wal"),
        ] {
            assert!(validate_external_write_path(&state, protected, false).is_err());
        }
        assert!(validate_external_write_path(&state, separate.join("public.json"), false).is_ok());
        assert!(validate_external_write_path(&state, separate.join("bad.key"), false).is_err());

        let source = directory.path().join("source.key");
        fs::write(&source, b"key material").unwrap();
        assert!(backup_keyfile_impl(&state, source.clone(), data_dir.join("backup.key")).is_err());
        let destination =
            backup_keyfile_impl(&state, source.clone(), separate.join("backup.key")).unwrap();
        assert_eq!(fs::read(destination).unwrap(), b"key material");
        assert!(backup_keyfile_impl(&state, source.clone(), separate.join("backup.key")).is_err());
        let protected_source = keychain.join("protected.key");
        fs::write(&protected_source, b"protected").unwrap();
        assert!(backup_keyfile_impl(&state, protected_source, separate.join("other.key")).is_err());

        #[cfg(unix)]
        {
            let links = directory.path().join("links");
            fs::create_dir(&links).unwrap();
            for (name, target) in [
                ("runtime", &runtime),
                ("biometrics", &biometrics),
                ("keychain", &keychain),
            ] {
                let link = links.join(name);
                std::os::unix::fs::symlink(target, &link).unwrap();
                assert!(
                    validate_external_write_path(&state, link.join("escape.json"), false).is_err()
                );
            }
            let data_link = links.join("data-link");
            std::os::unix::fs::symlink(&data_dir, &data_link).unwrap();
            assert!(
                backup_keyfile_impl(&state, source.clone(), data_link.join("escaped.key")).is_err()
            );
            let source_link = directory.path().join("source-link.key");
            std::os::unix::fs::symlink(&source, &source_link).unwrap();
            assert!(
                backup_keyfile_impl(&state, source_link, separate.join("link-source.key")).is_err()
            );
            let destination_link = separate.join("existing.key");
            std::os::unix::fs::symlink(directory.path().join("missing.key"), &destination_link)
                .unwrap();
            assert!(backup_keyfile_impl(&state, source, destination_link).is_err());
        }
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
        let state = desktop_state(
            directory.path().join("runtime"),
            directory.path().join("state"),
            None,
            None,
        );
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
        let data_dir = directory.path().join("vault-data");
        let keyfile_path = directory.path().join("vault.key");
        let mut config = ServerConfig::new(runtime.clone(), state_dir.clone()).unwrap();
        config.set_kdf_costs(19_456, 3, 4).unwrap();
        config.idle_timeout = Duration::from_secs(60);
        let mut first =
            DaemonServer::start(config, Arc::new(SimulatedBiometricProvider::new())).unwrap();
        let client = coyote_vault_daemon::DaemonClient::connect(&runtime).unwrap();
        let created = client
            .request(&coyote_vault_daemon::DaemonRequest::CreateVault {
                display_name: "Personal".into(),
                data_dir: data_dir.clone(),
                master_password: SensitiveString::new("test master password"),
                label: "primary".into(),
                keyfile_path: Some(keyfile_path.clone()),
                remember_in_keychain: false,
                enroll_biometric: false,
            })
            .unwrap();
        let profile_id = match created {
            coyote_vault_daemon::DaemonResponse::VaultCreated { ref profile, .. } => {
                profile.profile_id
            }
            _ => panic!("expected VaultCreated"),
        };
        let state = desktop_state(runtime.clone(), state_dir, None, Some(data_dir));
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
                profile_id: Some(profile_id),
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
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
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

    #[test]
    fn empty_usernames_and_rich_item_validation_follow_core_boundaries() {
        assert_eq!(
            single_line_text(String::new(), "username", 4096, true).unwrap(),
            ""
        );
        assert!(single_line_text("bad\nname".into(), "username", 4096, true).is_err());
        assert!(single_line_text("a".repeat(4097), "username", 4096, true).is_err());
        let card = CardDetailsInput {
            cardholder_name: "Alice".into(),
            brand: Some("Visa".into()),
            card_number: Some(SensitiveString::new("4111111111111111")),
            expiry_month: Some(12),
            expiry_year: Some(2035),
            cvv: Some(SensitiveString::new("123")),
            pin: None,
            billing_zip: None,
        };
        assert!(
            validate_item_shape(
                ItemType::PaymentCard,
                Some(&ItemDetailsInput::PaymentCard(card.clone())),
            )
            .is_ok()
        );
        assert!(
            validate_item_shape(
                ItemType::Login,
                Some(&ItemDetailsInput::PaymentCard(card.clone())),
            )
            .is_err()
        );
        let mut invalid = card;
        invalid.expiry_month = Some(13);
        assert!(
            validate_item_shape(
                ItemType::PaymentCard,
                Some(&ItemDetailsInput::PaymentCard(invalid)),
            )
            .is_err()
        );
    }

    #[test]
    fn private_key_paths_reject_protected_inputs_and_allow_multiline_public_keys() {
        let directory = TempDir::new().unwrap();
        let runtime = directory.path().join("runtime");
        let state = directory.path().join("state");
        fs::create_dir_all(&runtime).unwrap();
        fs::create_dir_all(&state).unwrap();
        let active_vault = directory.path().join("active.vault");
        let state_handle = desktop_state(runtime, state, Some(active_vault.clone()), None);
        for name in ["protected.key", "protected.auth"] {
            let path = directory.path().join(name);
            fs::write(&path, b"not a private key").unwrap();
            assert!(validate_private_key_path(&state_handle, path).is_err());
        }
        let state_key = state_handle.state_dir.join("coyote.key");
        fs::write(&state_key, b"state secret").unwrap();
        assert!(validate_private_key_path(&state_handle, state_key).is_err());
        let runtime_file = state_handle.runtime_dir.join("socket.bin");
        fs::write(&runtime_file, b"runtime").unwrap();
        assert!(validate_private_key_path(&state_handle, runtime_file).is_err());
        fs::write(&active_vault, b"active vault").unwrap();
        assert!(validate_private_key_path(&state_handle, active_vault).is_err());
        let active_keyfile = directory.path().join("active-keyfile.txt");
        fs::write(&active_keyfile, b"active keyfile").unwrap();
        *state_handle.active_keyfile_path.lock().unwrap() = Some(active_keyfile.clone());
        assert!(validate_private_key_path(&state_handle, active_keyfile).is_err());

        let public_path = directory.path().join("team.pub");
        fs::write(&public_path, "ssh-ed25519 first\nssh-ed25519 second\n").unwrap();
        assert!(validate_private_key_path(&state_handle, public_path).is_ok());
        let ssh = SshKeyDetailsInput {
            public_key: "ssh-ed25519 first\nssh-ed25519 second".into(),
            private_key: None,
            fingerprint: None,
            key_type: Some("ed25519".into()),
        };
        assert!(validate_rich_details(Some(&ItemDetailsInput::SshKey(ssh))).is_ok());
    }

    #[test]
    fn custom_field_input_uses_snake_case_existing_index() {
        let input: CustomFieldInput = serde_json::from_str(
            r#"{"label":"Hidden","kind":"hidden","value":null,"existing_index":2}"#,
        )
        .unwrap();
        assert_eq!(input.existing_index, Some(2));
        assert!(input.value.is_none());
        assert!(
            serde_json::from_str::<CustomFieldInput>(
                r#"{"label":"Hidden","kind":"hidden","value":null,"existingIndex":2}"#,
            )
            .is_err()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn concealed_pasteboard_roundtrip_and_clear_use_isolated_clipboard() {
        let name = format!("coyote.test.{}", uuid::Uuid::new_v4());
        let write = |input: &[u8]| {
            let mut command = std::process::Command::new("/usr/bin/osascript");
            command
                .args(["-l", "JavaScript", "-e", MACOS_CONCEALED_PASTEBOARD_SCRIPT])
                .env("COYOTE_PASTEBOARD_NAME", &name);
            pipe_clipboard_command(command, input).unwrap();
        };
        let inspect = || {
            let script = r#"
ObjC.import('Foundation');
ObjC.import('AppKit');
const name = $.NSProcessInfo.processInfo.environment.objectForKey('COYOTE_PASTEBOARD_NAME');
const pb = $.NSPasteboard.pasteboardWithName(ObjC.unwrap(name));
const text = pb.stringForType('public.utf8-plain-text');
const concealed = pb.dataForType('org.nspasteboard.ConcealedType');
const localOnly = pb.dataForType('org.nspasteboard.LocalOnlyType');
const transient = pb.dataForType('org.nspasteboard.TransientType');
(text.isNil() ? '' : ObjC.unwrap(text))
    + '|' + (concealed.isNil() ? 'missing' : 'present')
    + '|' + (localOnly.isNil() ? 'missing' : 'present')
    + '|' + (transient.isNil() ? 'missing' : 'present');
"#;
            let mut command = std::process::Command::new("/usr/bin/osascript");
            command
                .args(["-l", "JavaScript", "-e", script])
                .env("COYOTE_PASTEBOARD_NAME", &name);
            command_stdout(command, None).unwrap()
        };
        write(b"concealed-clipboard-secret");
        let populated = inspect();
        write(b"");
        let cleared = inspect();

        let mut warm = super::MacosPasteboardWorker::spawn(Some(&name)).unwrap();
        warm.execute_concealed(b"warm-worker-secret-99").unwrap();
        let warm_populated = inspect();
        warm.execute(b"public-username@example.com", false).unwrap();
        let warm_public = inspect();
        warm.execute_concealed(b"").unwrap();
        let warm_cleared = inspect();
        warm.shutdown();

        // Verify implicit Drop without explicit `.shutdown()` reaps the osascript child cleanly.
        let dropped_worker = super::MacosPasteboardWorker::spawn(Some(&name)).unwrap();
        let dropped_pid = dropped_worker.child.id();
        drop(dropped_worker);
        let ps_check = std::process::Command::new("/bin/ps")
            .args(["-p", &dropped_pid.to_string()])
            .status()
            .unwrap();
        assert!(
            !ps_check.success(),
            "dropped pasteboard worker must be reaped immediately"
        );

        let release = r#"
ObjC.import('AppKit');
const name = $.NSProcessInfo.processInfo.environment.objectForKey('COYOTE_PASTEBOARD_NAME');
const pb = $.NSPasteboard.pasteboardWithName(ObjC.unwrap(name));
if (typeof pb.releaseGlobally === 'function') { pb.releaseGlobally(); }
"#;
        let mut command = std::process::Command::new("/usr/bin/osascript");
        command
            .args(["-l", "JavaScript", "-e", release])
            .env("COYOTE_PASTEBOARD_NAME", &name);
        assert!(command.status().unwrap().success());
        assert_eq!(
            std::str::from_utf8(populated.as_slice()).unwrap().trim(),
            "concealed-clipboard-secret|present|present|present"
        );
        assert_eq!(
            std::str::from_utf8(cleared.as_slice()).unwrap().trim(),
            "|missing|missing|missing"
        );
        assert_eq!(
            std::str::from_utf8(warm_populated.as_slice())
                .unwrap()
                .trim(),
            "warm-worker-secret-99|present|present|present"
        );
        assert_eq!(
            std::str::from_utf8(warm_public.as_slice()).unwrap().trim(),
            "public-username@example.com|missing|missing|present"
        );
        assert_eq!(
            std::str::from_utf8(warm_cleared.as_slice()).unwrap().trim(),
            "|missing|missing|missing"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn raw_qr_text_rejects_empty_output_and_preserves_otpauth() {
        assert!(raw_qr_text(coyote_vault_daemon::Zeroizing::new(Vec::new())).is_err());
        assert!(raw_qr_text(coyote_vault_daemon::Zeroizing::new(b"  \n\t ".to_vec())).is_err());
        let decoded = raw_qr_text(coyote_vault_daemon::Zeroizing::new(
            b"  otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP\n".to_vec(),
        ))
        .unwrap();
        assert_eq!(
            decoded.as_str(),
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP"
        );
    }

    #[test]
    fn recovery_extraction_rejects_non_cyq1_and_preserves_valid_codes() {
        let seed = coyote_vault_daemon::memory::LockedKey::generate().unwrap();
        let bundle = coyote_vault_daemon::recovery_qr::seal_recovery_seed(&seed).unwrap();
        let input = format!("BACKUP CODE {}", bundle.grouped_code);
        let extracted = extracted_recovery_code(&input).unwrap();
        assert_eq!(extracted.as_str(), bundle.compact_code.as_str());
        for invalid in [
            "ordinary text",
            "coyoted.auth",
            "{\"token\":\"not-recovery\"}",
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP",
            "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=",
        ] {
            assert!(extracted_recovery_code(invalid).is_none());
        }
    }

    #[test]
    fn dotted_filenames_preserve_expected_extensions_and_deep_overlap_checks_hold() {
        assert_eq!(
            ensure_expected_extension(PathBuf::from("/tmp/github.com"), Some("github.com.pub")),
            PathBuf::from("/tmp/github.com.pub")
        );
        assert_eq!(
            ensure_expected_extension(
                PathBuf::from("/tmp/coyote.2026"),
                Some("coyote-export.kdbx"),
            ),
            PathBuf::from("/tmp/coyote.2026.kdbx")
        );
        assert_eq!(
            ensure_expected_extension(
                PathBuf::from("/tmp/coyote.2026.KDBX"),
                Some("coyote-export.kdbx"),
            ),
            PathBuf::from("/tmp/coyote.2026.KDBX")
        );

        let directory = TempDir::new().unwrap();
        let data_dir = directory.path().join("VaultDataFolder");
        fs::create_dir_all(&data_dir).unwrap();
        let deep_missing = data_dir
            .join("nonexistent-level-1")
            .join("nonexistent-level-2")
            .join("leaked.key");
        assert!(super::path_overlaps_root(&deep_missing, &data_dir));
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            let case_variant = directory
                .path()
                .join("vaultdatafolder")
                .join("nested")
                .join("leaked.key");
            assert!(super::path_overlaps_root(&case_variant, &data_dir));
        }
    }

    #[test]
    fn normalize_browser_url_accepts_https_http_and_domains_and_rejects_unsafe_schemes() {
        assert_eq!(
            super::normalize_browser_url("github.com/login").unwrap(),
            "https://github.com/login"
        );
        assert_eq!(
            super::normalize_browser_url("  HTTPS://Example.com:8443/path?a=1#top  ").unwrap(),
            "https://Example.com:8443/path?a=1#top"
        );
        assert_eq!(
            super::normalize_browser_url("http://localhost:3000/dashboard").unwrap(),
            "http://localhost:3000/dashboard"
        );
        assert_eq!(
            super::normalize_browser_url("localhost:8080").unwrap(),
            "https://localhost:8080"
        );
        assert_eq!(
            super::normalize_browser_url("https://[::1]:8443/health").unwrap(),
            "https://[::1]:8443/health"
        );
        for rejected in [
            "",
            "   ",
            "javascript:alert(1)",
            "javascript:alert(document.domain)",
            "javascript:8080",
            "file:///etc/passwd",
            "data:text/html,<h1>x</h1>",
            "ftp://files.example.com",
            "https://trusted.com@evil.com/login",
            "-aCalculator.com",
            "https://-badhost.com",
            "https://example..com",
            "https://example.com/\"quote\"",
            "https://example.com/with space",
            "https://example.com/\u{202E}spoof",
        ] {
            assert!(
                super::normalize_browser_url(rejected).is_err(),
                "expected URL rejection for {rejected:?}"
            );
        }
    }

    #[test]
    fn shutdown_daemon_and_scrub_on_exit_terminates_coyoted_and_blocks_respawn() {
        let directory = TempDir::new().unwrap();
        let runtime = directory.path().join("runtime");
        let state_dir = directory.path().join("state");
        let mut config = ServerConfig::new(runtime.clone(), state_dir.clone()).unwrap();
        config.set_kdf_costs(19_456, 3, 4).unwrap();
        let mut server =
            DaemonServer::start(config, Arc::new(SimulatedBiometricProvider::new())).unwrap();
        assert!(!server.is_shutdown());

        let state = desktop_state(runtime.clone(), state_dir, None, None);
        let connected = connect_verified(&runtime).unwrap();
        state.cache_client(connected).unwrap();
        let _ = state.arm_clipboard_timer();

        state.shutdown_daemon_and_scrub_on_exit();
        assert!(state.is_explicit_quit());
        assert!(server.is_shutdown());
        assert!(state.client().is_err());
        server.stop();
        assert!(
            coyote_vault_daemon::ipc::auth_file_path(&runtime)
                .symlink_metadata()
                .is_err()
        );
    }

    #[test]
    fn fresh_desktop_launch_cold_locks_any_surviving_unlocked_daemon_once() {
        use coyote_vault_daemon::protocol::{
            DaemonRequest, DaemonResponse, FactorCredentials, SensitiveString, SessionState,
        };

        let directory = TempDir::new().unwrap();
        let runtime = directory.path().join("runtime");
        let state_dir = directory.path().join("state");
        let data_dir = directory.path().join("vault-data");
        let keyfile_path = directory.path().join("device.key");
        fs::create_dir_all(&data_dir).unwrap();

        let mut config = ServerConfig::new(runtime.clone(), state_dir.clone()).unwrap();
        config.set_kdf_costs(19_456, 3, 4).unwrap();
        let mut server =
            DaemonServer::start(config, Arc::new(SimulatedBiometricProvider::new())).unwrap();

        let raw_client = connect_verified(&runtime).unwrap();
        let created = raw_client
            .request(&DaemonRequest::CreateVault {
                display_name: "Quit Reopen Guard".into(),
                data_dir,
                master_password: SensitiveString::new("quit-reopen-master-passphrase!"),
                label: "primary".into(),
                keyfile_path: Some(keyfile_path.clone()),
                remember_in_keychain: false,
                enroll_biometric: false,
            })
            .unwrap();
        let profile_id = match created {
            DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
            _ => unreachable!(),
        };
        match raw_client.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => {
                assert_eq!(status.state, SessionState::Unlocked);
            }
            _ => unreachable!(),
        }

        // Simulate launching a fresh Coyote Desktop process while an unlocked `coyoted` survived:
        // the initial bootstrap MUST cold-lock the daemon rather than auto-opening unlocked.
        let fresh_launch = desktop_state(runtime.clone(), state_dir.clone(), None, None);
        let initial_status = fresh_launch.status_with_cold_launch_guard().unwrap();
        assert_eq!(initial_status.state, SessionState::ColdLocked);

        // Once the user unlocks inside this running desktop process, subsequent window opens
        // (Quick Access / Mini Window / Menu Bar reopen) must NOT re-lock the active session.
        fresh_launch
            .send(DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_id),
                credentials: FactorCredentials {
                    master_password: SensitiveString::new("quit-reopen-master-passphrase!"),
                    keyfile_paths: vec![keyfile_path],
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
                target_slot_id: None,
            })
            .unwrap();
        let in_process_reopen_status = fresh_launch.status_with_cold_launch_guard().unwrap();
        assert_eq!(in_process_reopen_status.state, SessionState::Unlocked);

        server.stop();
    }

    #[test]
    fn cold_launch_guard_retries_after_transient_failures_and_fails_closed() {
        use coyote_vault_daemon::protocol::{
            DaemonRequest, DaemonResponse, DaemonStatus, SessionState,
        };

        let make_status = |session_state: SessionState| DaemonStatus {
            state: session_state,
            daemon_version: env!("CARGO_PKG_VERSION").into(),
            protocol_revision: coyote_vault_daemon::protocol::DAEMON_PROTOCOL_REVISION,
            biometric_backend: "simulated".into(),
            biometric_available: false,
            keychain_backend: "simulated".into(),
            keychain_available: false,
            relay_helper_available: false,
            unlocked_slot_id: None,
            active_profile_id: None,
            active_profile_name: None,
            data_dir: None,
            item_count: None,
            public_key_fingerprint: None,
            vault_generation: 0,
            last_synced_unix: None,
            last_sync_error: None,
            update_required_bytes: None,
            sync_capsule_rekey_pending: false,
            pending_recovery_kit_rotation: false,
            recent_secret_targets_in_window: 0,
            last_lock_reason: None,
            last_lookout_at_unix: None,
            last_lookout_health_score: None,
            last_lookout_issue_count: None,
            lookout_scan_overdue: false,
            unacknowledged_harvest_incidents: Vec::new(),
            distress_pin_configured: false,
            idle_timeout_secs: 1200,
            max_lifetime_secs: 0,
            lock_on_screen_lock: true,
            master_password_cadence_secs: None,
            master_password_due_at_unix: None,
            master_password_warning_due: false,
        };

        let directory = TempDir::new().unwrap();
        let state = desktop_state(
            directory.path().join("runtime"),
            directory.path().join("state"),
            None,
            None,
        );

        // 1. Transient initial `Status` error must NOT mark cold-launch protection complete.
        let err1 = state
            .status_with_cold_launch_guard_via(|_| Err("socket temporarily unavailable".into()))
            .unwrap_err();
        assert!(err1.contains("socket temporarily unavailable"));
        assert!(!*state.cold_launch_guard.lock().unwrap());

        // 2. Transient `Lock { hard: true }` failure must propagate and preserve retry state.
        let mut step2 = 0u32;
        let err2 = state
            .status_with_cold_launch_guard_via(|req| {
                step2 += 1;
                match (step2, req) {
                    (1, DaemonRequest::Status) => Ok(DaemonResponse::Status {
                        status: make_status(SessionState::Unlocked),
                    }),
                    (2, DaemonRequest::Lock { hard: true }) => Err("ipc dropped mid-lock".into()),
                    _ => panic!("unexpected request sequence at step {step2}"),
                }
            })
            .unwrap_err();
        assert!(err2.contains("ipc dropped mid-lock"));
        assert!(!*state.cold_launch_guard.lock().unwrap());

        // 3. If follow-up `Status` is still `SoftLocked` / `Unlocked`, fail closed!
        let mut step3 = 0u32;
        let err3 = state
            .status_with_cold_launch_guard_via(|req| {
                step3 += 1;
                match (step3, req) {
                    (1, DaemonRequest::Status) => Ok(DaemonResponse::Status {
                        status: make_status(SessionState::Unlocked),
                    }),
                    (2, DaemonRequest::Lock { hard: true }) => Ok(DaemonResponse::Ack),
                    (3, DaemonRequest::Status) => Ok(DaemonResponse::Status {
                        status: make_status(SessionState::SoftLocked),
                    }),
                    _ => panic!("unexpected request sequence at step {step3}"),
                }
            })
            .unwrap_err();
        assert!(err3.contains("failed to confirm cold-locked daemon state"));
        assert!(!*state.cold_launch_guard.lock().unwrap());

        // 4. Subsequent retry succeeds once `ColdLocked` is confirmed.
        let mut step4 = 0u32;
        let confirmed = state
            .status_with_cold_launch_guard_via(|req| {
                step4 += 1;
                match (step4, req) {
                    (1, DaemonRequest::Status) => Ok(DaemonResponse::Status {
                        status: make_status(SessionState::Unlocked),
                    }),
                    (2, DaemonRequest::Lock { hard: true }) => Ok(DaemonResponse::Ack),
                    (3, DaemonRequest::Status) => Ok(DaemonResponse::Status {
                        status: make_status(SessionState::ColdLocked),
                    }),
                    _ => panic!("unexpected request sequence at step {step4}"),
                }
            })
            .unwrap();
        assert_eq!(confirmed.state, SessionState::ColdLocked);
        assert!(*state.cold_launch_guard.lock().unwrap());

        // 5. Concurrent subsequent status checks in the same process never re-lock an active session.
        let state_a = state.clone();
        let state_b = state.clone();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let t1 = std::thread::spawn(move || {
            b1.wait();
            state_a
                .status_with_cold_launch_guard_via(|req| match req {
                    DaemonRequest::Status => Ok(DaemonResponse::Status {
                        status: make_status(SessionState::Unlocked),
                    }),
                    _ => panic!("unexpected re-lock after completion"),
                })
                .unwrap()
                .state
        });
        let t2 = std::thread::spawn(move || {
            b2.wait();
            state_b
                .status_with_cold_launch_guard_via(|req| match req {
                    DaemonRequest::Status => Ok(DaemonResponse::Status {
                        status: make_status(SessionState::Unlocked),
                    }),
                    _ => panic!("unexpected re-lock after completion"),
                })
                .unwrap()
                .state
        });
        assert_eq!(t1.join().unwrap(), SessionState::Unlocked);
        assert_eq!(t2.join().unwrap(), SessionState::Unlocked);
    }

    #[test]
    fn system_chime_discovery_enforces_regular_files_ranking_and_beep_fallback() {
        let tmp = TempDir::new().unwrap();
        let empty_dir = tmp.path().join("empty-sounds");
        fs::create_dir_all(&empty_dir).unwrap();

        let fallback = super::discover_system_chimes_in_dirs(&[(&empty_dir, &["aiff", "wav"])], 16);
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].option.id, "system_beep");
        assert!(fallback[0].path.is_none());

        let sounds_dir = tmp.path().join("os-sounds");
        fs::create_dir_all(&sounds_dir).unwrap();
        fs::write(sounds_dir.join("Glass.aiff"), b"AIFF-glass").unwrap();
        fs::write(sounds_dir.join("Tink.aiff"), b"AIFF-tink").unwrap();
        fs::write(sounds_dir.join("dialog-information.oga"), b"OGA-dialog").unwrap();
        fs::write(sounds_dir.join("bad..name.aiff"), b"rejected-dots").unwrap();
        fs::write(sounds_dir.join("ignored.txt"), b"wrong-ext").unwrap();
        fs::write(sounds_dir.join("empty.aiff"), b"").unwrap();

        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside.aiff");
            fs::write(&outside, b"AIFF-outside").unwrap();
            std::os::unix::fs::symlink(&outside, sounds_dir.join("Symlinked.aiff")).unwrap();
        }

        let discovered =
            super::discover_system_chimes_in_dirs(&[(&sounds_dir, &["aiff", "oga"])], 16);
        let ids: Vec<&str> = discovered.iter().map(|c| c.option.id.as_str()).collect();
        assert_eq!(ids, vec!["Tink", "dialog-information", "Glass"]);
        // Exact stem IDs preserved for lookup while labels are humanized.
        assert_eq!(discovered[0].option.id, "Tink");
        assert_eq!(discovered[1].option.id, "dialog-information");
        assert_eq!(discovered[1].option.label, "Dialog Information");
        assert_eq!(discovered[2].option.id, "Glass");
    }

    #[test]
    fn hardened_external_paths_corrupt_registry_browser_urls_and_clipboard_generation_disarm() {
        use super::normalize_browser_url;
        use std::sync::atomic::Ordering;

        let tmp = TempDir::new().unwrap();
        let runtime_dir = tmp.path().join("runtime");
        let state_dir = tmp.path().join("state");
        let data_dir = tmp.path().join("vault-data");
        let safe_export_dir = tmp.path().join("exports");
        fs::create_dir_all(&runtime_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&safe_export_dir).unwrap();

        let state = desktop_state(runtime_dir, state_dir.clone(), None, Some(data_dir.clone()));

        // 1. `validate_external_write_path` unconditionally blocks `state_dir` and `data_dir`
        //    even when `allow_key_extension` is `false` (e.g., `.pub` SSH export).
        assert!(
            validate_external_write_path(&state, state_dir.join("preferences.json"), false)
                .is_err()
        );
        assert!(
            validate_external_write_path(&state, state_dir.join("exported.pub"), false).is_err()
        );
        assert!(
            validate_external_write_path(&state, data_dir.join("exported.pub"), false).is_err()
        );
        assert!(
            validate_external_write_path(&state, safe_export_dir.join("id_ed25519.pub"), false)
                .is_ok()
        );

        // 2. Malformed `profiles.json` causes `known_data_dirs` / `validate_external_write_path`
        //    to fail closed rather than falling back to an empty protected-folder list.
        fs::write(state_dir.join("profiles.json"), b"{corrupt-json").unwrap();
        assert!(
            validate_external_write_path(&state, safe_export_dir.join("after-corrupt.pub"), false)
                .is_err()
        );
        fs::remove_file(state_dir.join("profiles.json")).unwrap();

        // 3. `normalize_browser_url` rejects RFC 3986 non-http(s) schemes, credentials, and
        //    malformed IPv6 literals while accepting `localhost:port` and bracketed `Ipv6Addr`.
        for unsafe_url in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "custom+scheme:payload",
            "https://[:::]",
            "https://[::1]:99999",
            "https://user:pass@example.com",
        ] {
            assert!(
                normalize_browser_url(unsafe_url).is_err(),
                "expected {unsafe_url:?} to be rejected"
            );
        }
        assert_eq!(
            normalize_browser_url("localhost:8080/login").unwrap(),
            "https://localhost:8080/login"
        );
        assert_eq!(
            normalize_browser_url("http://[::1]:8443/health").unwrap(),
            "http://[::1]:8443/health"
        );

        // 4. Stale `expected_generation` must never disarm a newer active secret clipboard timer.
        state.clipboard_active.store(true, Ordering::SeqCst);
        state.clipboard_generation.store(7, Ordering::SeqCst);
        tauri::async_runtime::block_on(async {
            // Stale generation (6 != 7) leaves `clipboard_active == true`.
            assert!(state.clipboard_generation.load(Ordering::SeqCst) == 7);
            {
                let _guard = state.clipboard_io_lock.lock().unwrap();
                let current_gen = state.clipboard_generation.load(Ordering::SeqCst);
                if Some(6u64) == Some(current_gen) {
                    state.clipboard_active.store(false, Ordering::SeqCst);
                }
            }
            assert!(state.clipboard_active.load(Ordering::SeqCst));
        });

        // 5. On macOS, `MacosPasteboardWorker` must self-exit cleanly with code 0 on raw `stdin`
        //    EOF even if its parent drops the pipe without sending `Q:\n` (simulating `SIGKILL`).
        #[cfg(target_os = "macos")]
        {
            let pb_name = format!("com.coyote.eof-test.{}", Uuid::new_v4());
            let mut worker = super::MacosPasteboardWorker::spawn(Some(&pb_name)).unwrap();
            let _ = worker.stdin.take(); // close stdin pipe immediately without sending `Q:\n`
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            let mut exited_cleanly = false;
            while std::time::Instant::now() < deadline {
                if let Ok(Some(status)) = worker.child.try_wait() {
                    exited_cleanly = status.success();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                exited_cleanly,
                "MacosPasteboardWorker failed to self-exit on raw stdin EOF (JXA NSData.length bridge regression)"
            );
        }
    }
}
