// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! OS system chime discovery, `DesktopPreferences`, `DesktopState` daemon IPC client,
//! cold-launch lock guard, and `coyoted` binary resolution.
//!
//! Enforces canonical system chime stem allowlists and `0600` private preference writes.

use super::*;

/// Rejects Unicode bidirectional override and isolate code points to prevent visual spoofing in
/// paths, filenames, labels, URLs, and tags.
///
/// Matches Arabic Letter Mark (`U+061C`), LRM/RLM (`U+200E`..=`U+200F`), directional embeddings
/// and overrides (`U+202A`..=`U+202E`), and directional isolates (`U+2066`..=`U+2069`).
///
/// # Arguments
/// * `character` - Unicode scalar value inspected during boundary validation.
///
/// # Returns
/// * `true` if `character` is a bidirectional directional-control character; `false` otherwise.
pub(super) fn is_bidi_control(character: char) -> bool {
    matches!(
        character,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Verifies that a candidate `coyoted` or native helper path is a regular non-symlink file owned
/// by root or the current `euid` without group or world write bits on both the file and its
/// parent directory (`0o022 == 0` on Unix).
///
/// # Arguments
/// * `path` - Filesystem path to the candidate executable binary.
///
/// # Returns
/// * `true` when `path` passes [`coyote_vault_daemon::archive_worker::is_trusted_worker_binary`];
///   `false` otherwise.
pub(super) fn validate_daemon_binary(path: &Path) -> bool {
    coyote_vault_daemon::archive_worker::is_trusted_worker_binary(path)
}

/// Resolves a trusted Windows system executable relative to `%SystemRoot%` (defaulting to
/// `C:\Windows`), preventing current-working-directory or `PATH` binary hijacking.
///
/// # Arguments
/// * `relative` - Relative path under the Windows system root (for example `explorer.exe` or
///   `System32\rundll32.exe`).
///
/// # Returns
/// * `Ok(PathBuf)` pointing to the verified system executable, or `Err(String)` if the file does
///   not exist.
#[cfg(target_os = "windows")]
pub(super) fn windows_system_binary(relative: &str) -> Result<PathBuf, String> {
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

/// Resolves the canonical `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` binary on
/// Windows for concealed STA clipboard, dialog, and chime operations.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `Ok(PathBuf)` to the trusted Windows PowerShell executable, or `Err(String)` if unavailable.
#[cfg(target_os = "windows")]
pub(super) fn windows_powershell_path() -> Result<PathBuf, String> {
    windows_system_binary(r"System32\WindowsPowerShell\v1.0\powershell.exe")
}

/// Maximum wall-clock execution time (`3s`) permitted for a native OS system chime player.
pub(super) const SYSTEM_CHIME_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum file size (`4 MiB`) accepted when scanning or playing an OS system chime asset.
pub(super) const MAX_SYSTEM_CHIME_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum number of discovered OS system chimes surfaced to the Desktop Preferences selector.
pub(super) const MAX_SYSTEM_CHIMES: usize = 28;
/// Minimum cooldown (`350 ms`) enforced between consecutive secret-access audio chimes.
pub(super) const MIN_CHIME_INTERVAL_MS: u64 = 350;
/// Monotonic Unix epoch timestamp in milliseconds of the most recently triggered secret chime.
pub(super) static LAST_CHIME_EPOCH_MS: AtomicU64 = AtomicU64::new(0);

/// OS-provided system chime option surfaced to Desktop Preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(crate = "coyote_vault_daemon::serde")]
pub struct SystemChimeOption {
    /// Stable file-stem identifier (or `"system_beep"` fallback) stored in `DesktopPreferences`.
    pub id: String,
    /// Human-readable display label rendered in the Desktop Preferences chime selector.
    pub label: String,
}

/// Discovered system chime pairing its WebView-facing [`SystemChimeOption`] with an optional
/// verified local audio file path (`None` for the built-in OS beep fallback).
#[derive(Debug, Clone)]
pub(super) struct ResolvedSystemChime {
    pub(super) option: SystemChimeOption,
    pub(super) path: Option<PathBuf>,
}

/// Checks whether a candidate audio filename stem contains only safe ASCII letters, digits,
/// spaces, hyphens, or underscores within `1..=64` characters.
///
/// # Arguments
/// * `stem` - Candidate filename stem stripped of its audio file extension.
///
/// # Returns
/// * `true` if `stem` is non-blank and safe to expose as a chime identifier; `false` otherwise.
pub(super) fn is_safe_chime_stem(stem: &str) -> bool {
    let count = stem.chars().count();
    (1..=64).contains(&count)
        && stem
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '-' | '_'))
        && !stem.trim().is_empty()
}

/// Formats a raw OS sound filename stem into a clean title-cased UI label.
///
/// Strips redundant leading `"Windows "` prefixes on Windows media assets and capitalizes words
/// separated by spaces, hyphens, or underscores.
///
/// # Arguments
/// * `stem` - Validated audio file stem (for example `"dialog-information"` or `"Windows Ding"`).
///
/// # Returns
/// * Human-readable title-cased label string for the preferences dropdown.
pub(super) fn humanize_chime_label(stem: &str) -> String {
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

/// Assigns a deterministic sort priority so subtle, short OS notification chimes appear first in
/// Desktop Preferences across macOS, Windows, and Linux.
///
/// # Arguments
/// * `id` - Canonical chime stem identifier (such as `"Tink"`, `"Windows Ding"`, or `"bell"`).
///
/// # Returns
/// * Small integer rank (`0..=4` for curated subtle chimes, `10` for all others) where lower
///   values sort earlier.
pub(super) fn chime_preference_rank(id: &str) -> u8 {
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
/// traversing subdirectories or symbolic links.
///
/// Filters entries by `symlink_metadata`, non-zero byte size up to [`MAX_SYSTEM_CHIME_FILE_BYTES`],
/// case-insensitive extension whitelist, and [`is_safe_chime_stem`], deduplicating case-insensitively
/// and synthesizing a `"system_beep"` fallback when no regular sound files exist.
///
/// # Arguments
/// * `dirs_and_exts` - Slice of `(directory_path, allowed_extensions)` pairs to scan shallowly.
/// * `max_entries` - Maximum number of ranked chimes to retain before returning.
///
/// # Returns
/// * Non-empty `Vec<ResolvedSystemChime>` sorted by [`chime_preference_rank`] and humanized label.
pub(super) fn discover_system_chimes_in_dirs(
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

/// Discovers canonical OS system chime assets for the current platform (`/System/Library/Sounds`
/// on macOS, `%SystemRoot%\Media` on Windows, and `/usr/share/sounds/{freedesktop/stereo,alsa}`
/// on Linux/Unix).
///
/// # Arguments
/// * None.
///
/// # Returns
/// * Ranked `Vec<ResolvedSystemChime>` containing verified system sound files and any platform
///   `"system_beep"` fallback.
pub(super) fn discover_system_chimes() -> Vec<ResolvedSystemChime> {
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

/// Returns the WebView-serializable list of discovered [`SystemChimeOption`] entries without
/// exposing internal filesystem paths.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `Vec<SystemChimeOption>` suitable for Desktop Preferences and bootstrap payloads.
pub(super) fn list_system_chimes_options() -> Vec<SystemChimeOption> {
    discover_system_chimes()
        .into_iter()
        .map(|entry| entry.option)
        .collect()
}

/// Resolves the highest-ranked available OS system chime ID (falling back to `"system_beep"`).
///
/// # Arguments
/// * None.
///
/// # Returns
/// * Default chime identifier `String` used when initializing or normalizing `DesktopPreferences`.
pub(super) fn default_secret_access_chime_id() -> String {
    discover_system_chimes()
        .into_iter()
        .next()
        .map(|entry| entry.option.id)
        .unwrap_or_else(|| "system_beep".into())
}

/// Serde default helper returning `true` for opt-out boolean desktop preferences.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * Always returns `true`.
pub(super) const fn default_true() -> bool {
    true
}

/// Resolves `chime_id` against trusted OS sound directories, re-verifies regular non-symlink file
/// metadata at playback time, and plays the chime synchronously using a trusted OS audio binary.
///
/// Invokes `/usr/bin/afplay` (or `osascript -e beep`) on macOS, hidden PowerShell `SoundPlayer` /
/// `SystemSounds::Asterisk` on Windows, and trusted-directory `pw-play` / `paplay` / `aplay` /
/// `canberra-gtk-play` on Linux under [`SYSTEM_CHIME_TIMEOUT`].
///
/// # Arguments
/// * `chime_id` - Chime identifier previously discovered via [`discover_system_chimes`].
///
/// # Returns
/// * `Ok(())` when playback succeeds or falls back cleanly, or `Err(String)` if `chime_id` is
///   unknown, fails regular-file verification, or times out.
pub(super) fn play_system_chime_blocking(chime_id: &str) -> Result<(), String> {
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

/// Fires a non-blocking, rate-limited OS system chime thread in response to a daemon secret read.
///
/// Enforces [`MIN_CHIME_INTERVAL_MS`] (`350 ms`) via atomic compare-exchange on
/// [`LAST_CHIME_EPOCH_MS`] so rapid consecutive field accesses never stack overlapping audio
/// processes.
///
/// # Arguments
/// * `chime_id` - Selected chime identifier from `DesktopPreferences::secret_access_chime`.
///
/// # Returns
/// * `()` immediately after either coalescing within the cooldown window or spawning the
///   `coyote-chime` playback thread.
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

/// Lists all verified OS system chimes available for secret-access audio cues.
///
/// Runs filesystem discovery on Tauri's blocking thread pool so the WebView thread never performs
/// synchronous directory I/O.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `Ok(Vec<SystemChimeOption>)` with ranked OS chimes, or `Err(String)` if the blocking task
///   fails to join.
#[tauri::command]
pub(super) async fn list_system_chimes() -> Result<Vec<SystemChimeOption>, String> {
    tauri::async_runtime::spawn_blocking(list_system_chimes_options)
        .await
        .map_err(|_| "system chime discovery task failed".to_owned())
}

/// Minimum cooldown (`250 ms`) enforced between manual system-chime preview clicks in Preferences.
pub(super) const MIN_CHIME_PREVIEW_INTERVAL_MS: u64 = 250;
/// Tracks whether a system-chime preview subprocess is currently active so overlapping clicks coalesce.
pub(super) static CHIME_PREVIEW_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Epoch millisecond timestamp of the most recent system-chime preview invocation.
pub(super) static LAST_CHIME_PREVIEW_EPOCH_MS: AtomicU64 = AtomicU64::new(0);

/// RAII guard clearing [`CHIME_PREVIEW_ACTIVE`] and updating [`LAST_CHIME_PREVIEW_EPOCH_MS`] when
/// a preview task exits.
pub(super) struct ChimePreviewGuard;

impl Drop for ChimePreviewGuard {
    /// Releases the single-flight [`CHIME_PREVIEW_ACTIVE`] flag and stamps the completion cooldown.
    ///
    /// # Arguments
    /// * `self` - Guard leaving scope when chime playback finishes or aborts.
    ///
    /// # Returns
    /// * `()` after updating [`LAST_CHIME_PREVIEW_EPOCH_MS`] and clearing [`CHIME_PREVIEW_ACTIVE`].
    fn drop(&mut self) {
        let done_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        LAST_CHIME_PREVIEW_EPOCH_MS.store(done_ms, Ordering::SeqCst);
        CHIME_PREVIEW_ACTIVE.store(false, Ordering::SeqCst);
    }
}

/// Plays a single coalesced preview of `chime_id` when the user tests a sound in Desktop Preferences.
///
/// Enforces single-flight execution via [`CHIME_PREVIEW_ACTIVE`] plus a `250 ms` cooldown so rapid
/// repeated clicks never stack concurrent audio subprocesses.
///
/// # Arguments
/// * `chime_id` - Identifier of the [`SystemChimeOption`] selected by the user.
///
/// # Returns
/// * `Ok(())` on successful or coalesced playback, or `Err(String)` if `chime_id` is unavailable or
///   playback fails.
#[tauri::command]
pub(super) async fn preview_system_chime(chime_id: String) -> Result<(), String> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    if now_ms.saturating_sub(LAST_CHIME_PREVIEW_EPOCH_MS.load(Ordering::Relaxed))
        < MIN_CHIME_PREVIEW_INTERVAL_MS
    {
        return Ok(());
    }
    if CHIME_PREVIEW_ACTIVE
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::Relaxed)
        .is_err()
    {
        return Ok(());
    }
    LAST_CHIME_PREVIEW_EPOCH_MS.store(now_ms, Ordering::SeqCst);
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = ChimePreviewGuard;
        play_system_chime_blocking(&chime_id)
    })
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
    /// Returns safe consumer defaults (`30s` clipboard clear, `20m` inactivity auto-lock, OS
    /// screen-lock auto-lock enabled, `30`-day Master Password cadence, Menu Bar / System Tray
    /// backgrounding enabled, and both amber + sound secret-access cues enabled).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Default [`DesktopPreferences`] instance prior to disk customization.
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
    /// Clamps all presentation, timeout, cadence, chime, and icon-seed choices to supported enum
    /// variants and bounded cardinalities.
    ///
    /// Replaces unknown chime IDs with the top discovered OS chime, strips non-canonical UUID keys
    /// or zero seeds from `item_icon_seeds`, and caps `item_icon_seeds` at `4,096` entries.
    ///
    /// # Arguments
    /// * `self` - Raw deserialized or WebView-submitted [`DesktopPreferences`] value.
    ///
    /// # Returns
    /// * Sanitized [`DesktopPreferences`] guaranteed to satisfy every desktop UI and daemon policy
    ///   invariant.
    pub(super) fn normalized(mut self) -> Self {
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

/// Loads `desktop-prefs.json` from `state_dir`, falling back to normalized defaults when absent or
/// malformed.
///
/// # Arguments
/// * `state_dir` - Private Coyote daemon/desktop state directory containing `desktop-prefs.json`.
///
/// # Returns
/// * Normalized [`DesktopPreferences`] read from disk or synthesized via [`DesktopPreferences::default`].
pub(super) fn load_desktop_preferences(state_dir: &Path) -> DesktopPreferences {
    std::fs::read(state_dir.join("desktop-prefs.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<DesktopPreferences>(&bytes).ok())
        .unwrap_or_default()
        .normalized()
}

/// Atomically writes `desktop-prefs.json` (`0600` inside a `0700` `state_dir` on Unix) via a
/// unique temporary sibling file, `sync_all`, and atomic rename.
///
/// Rejects symlinked `state_dir` or `desktop-prefs.json` targets and cleans up the temporary file
/// if serialization, `fsync`, or replacement fails.
///
/// # Arguments
/// * `state_dir` - Private Coyote state directory where `desktop-prefs.json` resides.
/// * `preferences` - Validated [`DesktopPreferences`] snapshot to persist.
///
/// # Returns
/// * `Ok(())` once `desktop-prefs.json` is durably replaced, or `Err(String)` on symlink or I/O
///   errors.
pub(super) fn write_desktop_preferences(
    state_dir: &Path,
    preferences: &DesktopPreferences,
) -> Result<(), String> {
    coyote_vault_daemon::biometrics::create_private_directory(state_dir).map_err(command_error)?;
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
        coyote_vault_daemon::biometrics::create_new_private_file_sync(&temporary, &json)
            .map_err(command_error)?;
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
    pub(super) runtime_dir: PathBuf,
    pub(super) state_dir: PathBuf,
    pub(super) active_profile_id: Mutex<Option<Uuid>>,
    pub(super) active_vault_path: Mutex<Option<PathBuf>>,
    pub(super) active_data_dir: Mutex<Option<PathBuf>>,
    pub(super) start_daemon: bool,
    pub(super) spawn_lock: Mutex<()>,
    pub(super) spawned_daemon: Mutex<Option<std::process::Child>>,
    pub(super) client_cache: Mutex<Option<Arc<DaemonClient>>>,
    pub(super) clipboard_generation: Arc<AtomicU64>,
    pub(super) clipboard_active: Arc<AtomicBool>,
    pub(super) clipboard_lock_epoch: AtomicU64,
    pub(super) clipboard_io_lock: Mutex<()>,
    pub(super) preferences: Mutex<DesktopPreferences>,
    pub(super) clipboard_signal: Mutex<()>,
    pub(super) clipboard_condvar: Condvar,
    pub(super) clipboard_worker_started: AtomicBool,
    pub(super) active_keyfile_path: Mutex<Option<PathBuf>>,
    pub(super) onboarding_backup_keyfile: Mutex<Option<PathBuf>>,
    pub(super) approved_reveal_paths: Mutex<std::collections::VecDeque<PathBuf>>,
    pub(super) locked_drop_secrets: Mutex<Vec<SensitiveString>>,
    pub(super) locked_drop_epoch: AtomicU64,
    pub(super) last_known_unlocked: AtomicBool,
    pub(super) hard_lock_on_close: AtomicBool,
    pub(super) biometric_enrolled: AtomicBool,
    pub(super) explicit_quit_requested: AtomicBool,
    pub(super) cold_launch_guard: Mutex<bool>,
    pub(super) tray_available: AtomicBool,
    pub(super) app_handle: Mutex<Option<tauri::AppHandle>>,
}

/// Cloneable handle managed by Tauri and passed to `#[tauri::command]` handlers.
#[derive(Clone)]
pub struct DesktopState {
    pub(super) inner: Arc<DesktopInner>,
}

impl std::ops::Deref for DesktopState {
    type Target = DesktopInner;

    /// Dereferences [`DesktopState`] to the shared [`DesktopInner`] coordination state.
    ///
    /// # Arguments
    /// * `self` - Borrowed [`DesktopState`] handle.
    ///
    /// # Returns
    /// * Shared reference to the underlying [`DesktopInner`].
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DesktopState {
    /// Initializes [`DesktopState`] from the platform's default `runtime_dir`, `state_dir`, and
    /// persisted `desktop-prefs.json`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Ok(DesktopState)` ready for Tauri state management, or `Err(String)` if the platform
    ///   runtime or state directory cannot be resolved.
    pub(super) fn new() -> Result<Self, String> {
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
                onboarding_backup_keyfile: Mutex::new(None),
                approved_reveal_paths: Mutex::new(std::collections::VecDeque::new()),
                locked_drop_secrets: Mutex::new(Vec::new()),
                locked_drop_epoch: AtomicU64::new(0),
                last_known_unlocked: AtomicBool::new(false),
                app_handle: Mutex::new(None),
            }),
        })
    }

    /// Returns a verified AEAD IPC client to `coyoted`, spawning the background daemon on demand
    /// when `start_daemon` is enabled and no compatible instance is reachable.
    ///
    /// Serializes startup probes under `spawn_lock`, waits for an already-spawned child if `coyoted`
    /// is mid-operation, terminates stale version-mismatched daemons, and refuses to spawn new
    /// processes once `explicit_quit_requested` is set.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `runtime_dir`, `state_dir`, and client cache.
    ///
    /// # Returns
    /// * `Ok(Arc<DaemonClient>)` authenticated against a live, protocol-compatible `coyoted`, or
    ///   `Err(String)` if the app is quitting or `coyoted` cannot be located, started, or verified.
    pub(super) fn client(&self) -> Result<Arc<DaemonClient>, String> {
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

    /// Returns the cached [`DaemonClient`] if its on-disk AEAD capability file (`coyoted.auth`)
    /// is still current, invalidating stale clients automatically.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `client_cache`.
    ///
    /// # Returns
    /// * `Some(Arc<DaemonClient>)` when a live capability-matched client is cached, or `None` when
    ///   uncached or invalidated.
    pub(super) fn cached_client(&self) -> Option<Arc<DaemonClient>> {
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

    /// Stores a newly verified [`DaemonClient`] inside `client_cache` and returns a shared `Arc`.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] whose client cache is updated.
    /// * `client` - Verified [`DaemonClient`] connected to the current `runtime_dir`.
    ///
    /// # Returns
    /// * `Ok(Arc<DaemonClient>)` wrapping `client`, or `Err(String)` if `client_cache` is poisoned.
    pub(super) fn cache_client(&self, client: DaemonClient) -> Result<Arc<DaemonClient>, String> {
        let client = Arc::new(client);
        let mut cache = self
            .client_cache
            .lock()
            .map_err(|_| "daemon client cache is unavailable".to_owned())?;
        *cache = Some(Arc::clone(&client));
        Ok(client)
    }

    /// Clears any cached [`DaemonClient`] so subsequent IPC calls re-verify `coyoted.auth`.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] whose `client_cache` is cleared.
    ///
    /// # Returns
    /// * `()` after dropping any cached client handle.
    pub(super) fn invalidate_client(&self) {
        let mut cache = self
            .client_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *cache = None;
    }

    /// Sends one authenticated AEAD IPC request to `coyoted` over a dedicated connection channel.
    ///
    /// Reconnects and reapplies soft-lock and session-timeout policies only if opening the socket
    /// fails *before* request bytes are written, ensuring mutating operations are never replayed
    /// twice. Immediately scrubs the local clipboard and remembered `.key` path on
    /// `DaemonErrorKind::HarvestLocked` and maps `DaemonErrorKind::UpdateRequired` to
    /// [`UPDATE_REQUIRED_BANNER`].
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] managing the `coyoted` connection and clipboard state.
    /// * `request` - Typed [`DaemonRequest`] payload to execute on `coyoted`.
    ///
    /// # Returns
    /// * `Ok(DaemonResponse)` returned by `coyoted`, or `Err(String)` with a sanitized user-facing
    ///   error message on transport, authentication, velocity-guard, or vault failures.
    pub(super) fn send(&self, request: DaemonRequest) -> Result<DaemonResponse, String> {
        let mut channel = match self.client()?.open_channel() {
            Ok(channel) => channel,
            Err(open_error) => {
                self.invalidate_client();
                let client = self
                    .client()
                    .map_err(|retry| format!("{open_error}; reconnect attempt: {retry}"))?;
                if !matches!(
                    request,
                    DaemonRequest::SetSoftLockPolicy { .. }
                        | DaemonRequest::SetSessionTimeouts { .. }
                        | DaemonRequest::Shutdown
                ) {
                    let _ = self.biometric_enrolled.load(Ordering::SeqCst);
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
                        allow_soft_lock: !required,
                    });
                    let _ = client.request_detailed(&DaemonRequest::SetSessionTimeouts {
                        idle_timeout_secs: idle_secs,
                        max_lifetime_secs: max_secs,
                        lock_on_screen_lock: screen_lock,
                    });
                }
                client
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
                if kind == DaemonErrorKind::HarvestLocked {
                    // The daemon already dropped the vault; mirror that locally right away so no
                    // copied secret, remembered keyfile, or reveal capability outlives the lock.
                    self.scrub_active_clipboard();
                    set_active_keyfile(self, None);
                    set_onboarding_backup_keyfile(self, None);
                    self.clear_approved_reveal_paths();
                    Err(HARVEST_LOCKED_MESSAGE.to_owned())
                } else if kind == DaemonErrorKind::UpdateRequired {
                    Err(UPDATE_REQUIRED_BANNER.to_owned())
                } else if kind == DaemonErrorKind::StepUpRequired {
                    Err(format!("STEP_UP_REQUIRED: {message}"))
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

    /// Clones the current in-memory [`DesktopPreferences`] snapshot under mutex protection.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `preferences`.
    ///
    /// # Returns
    /// * `Ok(DesktopPreferences)` clone, or `Err(String)` if the preferences mutex is poisoned.
    pub(super) fn preferences_snapshot(&self) -> Result<DesktopPreferences, String> {
        self.preferences
            .lock()
            .map(|preferences| preferences.clone())
            .map_err(|_| "desktop preferences are unavailable".into())
    }

    /// Reports whether the user has enabled the `#F59E0B` Menu Bar / System Tray amber activity cue.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `preferences`.
    ///
    /// # Returns
    /// * `true` when `secret_access_amber_cue` is enabled (or by default if poisoned); `false`
    ///   when disabled.
    pub(crate) fn amber_activity_cue_enabled(&self) -> bool {
        self.preferences
            .lock()
            .map(|preferences| preferences.secret_access_amber_cue)
            .unwrap_or(true)
    }

    /// Returns the configured clipboard auto-clear delay in seconds, clamped to `10..=120`.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `preferences`.
    ///
    /// # Returns
    /// * Clipboard auto-clear duration in seconds (`30` by default).
    pub(super) fn clipboard_clear_seconds(&self) -> u64 {
        self.preferences
            .lock()
            .map(|preferences| preferences.clipboard_clear_seconds.clamp(10, 120))
            .unwrap_or(30)
    }

    /// Arms a monotonic clipboard generation timer so older countdowns never overwrite newer user
    /// clipboard contents.
    ///
    /// Increments `clipboard_generation`, marks `clipboard_active = true`, ensures the background
    /// `coyote-clipboard` worker thread is running, and wakes its `Condvar`.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] tracking clipboard generation and worker state.
    ///
    /// # Returns
    /// * [`ClipboardCountdownView`] containing the clear delay in seconds and new generation token.
    pub(super) fn arm_clipboard_timer(&self) -> ClipboardCountdownView {
        let generation = self.clipboard_generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.clipboard_active.store(true, Ordering::SeqCst);
        self.ensure_clipboard_worker();
        self.clipboard_condvar.notify_all();
        ClipboardCountdownView {
            clear_after_secs: self.clipboard_clear_seconds(),
            generation,
        }
    }

    /// Updates `hard_lock_on_close` based on whether biometrics are enrolled and whether the user
    /// requires a full Master Password unlock after locking.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `biometric_enrolled` and `hard_lock_on_close`.
    /// * `required` - Value of `DesktopPreferences::lock_requires_password`.
    ///
    /// # Returns
    /// * `()` after storing the updated boolean into `hard_lock_on_close`.
    pub(super) fn set_close_lock_required(&self, required: bool) {
        self.hard_lock_on_close.store(
            !self.biometric_enrolled.load(Ordering::SeqCst) || required,
            Ordering::SeqCst,
        );
    }

    /// Records whether the active profile has an enrolled biometric slot and recalculates
    /// `hard_lock_on_close`.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `biometric_enrolled`.
    /// * `enrolled` - `true` when the active profile has an enrolled biometric split-secret slot.
    ///
    /// # Returns
    /// * `()` after updating `biometric_enrolled` and `hard_lock_on_close`.
    pub(super) fn update_biometric_enrolled(&self, enrolled: bool) {
        self.biometric_enrolled.store(enrolled, Ordering::SeqCst);
        let required = self
            .preferences
            .lock()
            .map(|preferences| preferences.lock_requires_password)
            .unwrap_or(true);
        self.set_close_lock_required(required);
    }

    /// Synchronizes `coyoted`'s app-level soft-lock preference (`!lock_requires_password`) while
    /// updating local `biometric_enrolled` / `hard_lock_on_close` window-close behavior (`coyoted`
    /// independently verifies per-vault biometric slot enrollment when sealing `SoftCapsule`s).
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `preferences` and daemon IPC access.
    /// * `enrolled` - Whether biometric unlock is currently enrolled for the active profile.
    ///
    /// # Returns
    /// * `Ok(())` once `DaemonRequest::SetSoftLockPolicy` succeeds, or `Err(String)` on IPC failure.
    pub(super) fn apply_soft_lock_policy(&self, enrolled: bool) -> Result<(), String> {
        self.update_biometric_enrolled(enrolled);
        let required = self
            .preferences
            .lock()
            .map(|preferences| preferences.lock_requires_password)
            .unwrap_or(true);
        let _ = send(
            self,
            DaemonRequest::SetSoftLockPolicy {
                allow_soft_lock: !required,
            },
        )?;
        Ok(())
    }

    /// Synchronizes `coyoted`'s inactivity timeout, fixed session lifetime ceiling, and OS
    /// screen-lock auto-lock policy with [`DesktopPreferences`].
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `preferences` and daemon IPC access.
    ///
    /// # Returns
    /// * `Ok(())` once `DaemonRequest::SetSessionTimeouts` succeeds, or `Err(String)` on IPC failure.
    pub(super) fn apply_session_timeouts(&self) -> Result<(), String> {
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

    /// Lazily spawns the single background `coyote-clipboard` timed-clear worker thread on first
    /// secret copy.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] owning `clipboard_worker_started`.
    ///
    /// # Returns
    /// * `()` after starting the worker thread (or immediately if already running).
    pub(super) fn ensure_clipboard_worker(&self) {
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

    /// Runs the `0%`-idle-CPU condition-variable loop that clears Coyote-owned clipboard secrets
    /// when their configured countdown expires, retrying with bounded backoff if the OS pasteboard
    /// is temporarily busy.
    ///
    /// # Arguments
    /// * `self` - Cloned [`DesktopState`] shared with the `coyote-clipboard` thread.
    ///
    /// # Returns
    /// * `()` only if a synchronization primitive is poisoned and the worker terminates.
    pub(super) fn clipboard_worker_loop(&self) {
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

    /// Invokes `clear_fn` only when Coyote currently owns an active secret on the OS clipboard,
    /// advancing `clipboard_generation` and clearing `clipboard_active` on success.
    ///
    /// Preserves `clipboard_active == true` and the current generation if `clear_fn` fails so the
    /// background worker retries rather than abandoning secret bytes on a busy pasteboard.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] tracking `clipboard_active` and `clipboard_generation`.
    /// * `clear_fn` - Closure performing the platform pasteboard clear operation.
    ///
    /// # Returns
    /// * `Ok(true)` if an active Coyote secret was cleared, `Ok(false)` if no Coyote secret was
    ///   active (leaving unrelated user clipboard data untouched), or `Err(String)` if `clear_fn`
    ///   failed.
    pub(super) fn clear_active_clipboard_with(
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

    /// Advances `clipboard_lock_epoch` to abort in-flight copies, clears any active Coyote secret
    /// from the OS clipboard, and recycles any warm macOS JXA pasteboard worker process so JS heap
    /// strings from prior copies cannot survive lock or Distress transitions.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] managing clipboard epochs and I/O locks.
    ///
    /// # Returns
    /// * `()` after scrubbing the pasteboard and recycling the warm pasteboard worker.
    pub(super) fn scrub_active_clipboard(&self) {
        self.clipboard_lock_epoch.fetch_add(1, Ordering::SeqCst);
        self.clear_locked_drop_secrets();
        self.last_known_unlocked.store(false, Ordering::SeqCst);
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

    /// Locks any live `coyoted` session according to `hard_lock_on_close` (without spawning a new
    /// daemon) and scrubs any active Coyote clipboard secret.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] coordinating daemon lock and clipboard scrub.
    ///
    /// # Returns
    /// * `()` after locking `coyoted` and scrubbing local secret state.
    pub(super) fn lock_and_scrub_on_close(&self) {
        self.lock_and_scrub_with_policy(false);
    }

    /// Cold-locks `coyoted` with `LockRequireMasterPassword` so biometric quick-unlock is disabled
    /// until the next full Master Password + Device Key authentication, then scrubs the clipboard.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] coordinating deep lock and clipboard scrub.
    ///
    /// # Returns
    /// * `()` after issuing `LockRequireMasterPassword` and scrubbing local secret state.
    pub(super) fn lock_and_require_password_on_close(&self) {
        self.lock_and_scrub_with_policy(true);
    }

    /// Clears remembered `.key` state, sends either `Lock` or `LockRequireMasterPassword` to any
    /// currently running `coyoted` instance without spawning a new daemon, and scrubs the clipboard.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding the cached client and `runtime_dir`.
    /// * `require_master_password` - When `true`, sends `DaemonRequest::LockRequireMasterPassword`;
    ///   when `false`, sends `DaemonRequest::Lock { hard: self.hard_lock_on_close }`.
    ///
    /// # Returns
    /// * `()` after completing the daemon lock request and pasteboard scrub.
    pub(super) fn lock_and_scrub_with_policy(&self, require_master_password: bool) {
        self.clipboard_lock_epoch.fetch_add(1, Ordering::SeqCst);
        *self
            .active_keyfile_path
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        set_onboarding_backup_keyfile_inner(self, None);
        self.clear_approved_reveal_paths();
        self.clear_locked_drop_secrets();
        self.last_known_unlocked.store(false, Ordering::SeqCst);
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

    /// Idempotently marks explicit quit, scrubs the OS clipboard, terminates any warm pasteboard
    /// helper, sends `DaemonRequest::Shutdown` to `coyoted`, and reaps any spawned child process.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] managing daemon lifecycle and clipboard state.
    ///
    /// # Returns
    /// * `()` once `coyoted` has exited (or been forcibly reaped after `1.5s`) and local secrets
    ///   are scrubbed.
    pub(super) fn shutdown_daemon_and_scrub_on_exit(&self) {
        self.request_explicit_quit();
        self.clipboard_lock_epoch.fetch_add(1, Ordering::SeqCst);
        *self
            .active_keyfile_path
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        set_onboarding_backup_keyfile_inner(self, None);
        self.clear_approved_reveal_paths();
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

    /// Reports whether closing the main window or pressing `Cmd+Q` should hide Coyote into the
    /// Menu Bar / System Tray rather than terminating the process.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `preferences`.
    ///
    /// # Returns
    /// * `true` when `keep_in_background` is enabled (`true` by default); `false` otherwise.
    pub(super) fn keep_in_background(&self) -> bool {
        self.preferences
            .lock()
            .map(|preferences| preferences.keep_in_background)
            .unwrap_or(true)
    }

    /// Reports whether hiding the main window into the Menu Bar / System Tray should immediately
    /// lock the vault instead of waiting for `auto_lock_seconds` inactivity.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `preferences`.
    ///
    /// # Returns
    /// * `true` when `lock_on_window_close` is enabled; `false` by default.
    pub(super) fn lock_on_window_close(&self) -> bool {
        self.preferences
            .lock()
            .map(|preferences| preferences.lock_on_window_close)
            .unwrap_or(false)
    }

    /// Latches `explicit_quit_requested = true` so window-close interceptors, background tray
    /// watchers, and IPC reconnectors stop immediately during full application shutdown.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `explicit_quit_requested`.
    ///
    /// # Returns
    /// * `()` after setting the atomic quit flag.
    pub(super) fn request_explicit_quit(&self) {
        self.explicit_quit_requested.store(true, Ordering::SeqCst);
    }

    /// Checks whether a full application termination (`Quit Coyote Completely`) is in progress.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] holding `explicit_quit_requested`.
    ///
    /// # Returns
    /// * `true` once [`Self::request_explicit_quit`] has been called; `false` otherwise.
    pub(super) fn is_explicit_quit(&self) -> bool {
        self.explicit_quit_requested.load(Ordering::SeqCst)
    }

    /// Ensures a newly launched desktop application process never silently inherits an unlocked
    /// or soft-locked `coyoted` session left over from a prior crash, force-quit, or CLI run,
    /// while preserving unlocked state across subsequent in-process background/reopen cycles.
    ///
    /// Serialized under `cold_launch_guard` and marked complete *only* after
    /// `SessionState::ColdLocked` is observed so transient startup IPC failures or failed `Lock`
    /// commands retry safely and fail closed rather than leaking an inherited unlocked session.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] owning `cold_launch_guard` and daemon IPC access.
    ///
    /// # Returns
    /// * `Ok(DaemonStatus)` reflecting a verified `ColdLocked` state on initial process bootstrap
    ///   (or the live session status on subsequent in-process calls), or `Err(String)` if startup
    ///   cold-lock cannot be confirmed.
    pub(super) fn status_with_cold_launch_guard(
        &self,
    ) -> Result<coyote_vault_daemon::protocol::DaemonStatus, String> {
        self.status_with_cold_launch_guard_via(|request| self.send(request))
    }

    /// Executes the one-time process cold-launch state machine over an injectable IPC transport
    /// closure for deterministic fault-injection testing.
    ///
    /// # Arguments
    /// * `self` - Shared [`DesktopState`] owning `cold_launch_guard` and clipboard state.
    /// * `send_fn` - Closure used to dispatch `Status` and `Lock { hard: true }` requests.
    ///
    /// # Returns
    /// * `Ok(DaemonStatus)` once initial `ColdLocked` posture has been verified (or on subsequent
    ///   in-process status queries), or `Err(String)` if any transport or confirmation check fails.
    pub(super) fn status_with_cold_launch_guard_via<F>(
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
            let status = match send_fn(DaemonRequest::Status)? {
                DaemonResponse::Status { ref status } => status.clone(),
                _ => return Err("daemon returned an unexpected status response".into()),
            };
            let is_unlocked = status.state == coyote_vault_daemon::protocol::SessionState::Unlocked;
            if !is_unlocked {
                set_onboarding_backup_keyfile_inner(self, None);
                self.clear_approved_reveal_paths();
            }
            self.note_daemon_unlocked_state(is_unlocked);
            return Ok(status);
        }
        let status = match send_fn(DaemonRequest::Status)? {
            DaemonResponse::Status { ref status } => status.clone(),
            _ => return Err("daemon returned an unexpected status response".into()),
        };
        if status.state == coyote_vault_daemon::protocol::SessionState::ColdLocked {
            set_onboarding_backup_keyfile_inner(self, None);
            self.clear_approved_reveal_paths();
            self.note_daemon_unlocked_state(false);
            *checked = true;
            return Ok(status);
        }
        *self
            .active_keyfile_path
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        set_onboarding_backup_keyfile_inner(self, None);
        self.clear_approved_reveal_paths();
        self.clear_locked_drop_secrets();
        self.last_known_unlocked.store(false, Ordering::SeqCst);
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

/// Classification of why an initial AEAD liveness probe to `coyoted` did not yield a usable client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConnectFailure {
    /// No responsive `coyoted` socket or valid `coyoted.auth` capability was reachable.
    Unavailable,
    /// A stale `coyoted` with a mismatched package version or protocol revision was shut down.
    IncompatibleOrStale,
}

/// Probes `coyoted` over AEAD IPC and shuts down stale daemon instances if protocol or package
/// versions differ after an upgrade.
///
/// Connects using a lock-free authenticated `Ping` probe (`DaemonClient::probe_liveness`) so
/// long-running imports, exports, or Argon2id KDF operations holding the session mutex never stall
/// liveness verification.
///
/// # Arguments
/// * `runtime_dir` - Private runtime directory containing `coyoted.auth` and the IPC socket.
///
/// # Returns
/// * `Ok(DaemonClient)` when a live, version-matched `coyoted` answers the AEAD probe, or
///   `Err(ConnectFailure)` when unreachable or after shutting down an incompatible daemon.
pub(super) fn connect_verified(runtime_dir: &Path) -> Result<DaemonClient, ConnectFailure> {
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

/// Searches `<workspace_root>/target/{debug,release}` for a `coyoted` binary only when
/// `current_exe` itself resides inside `workspace_root` during local Cargo development.
///
/// Canonicalizes both `current_exe` and `workspace_root` so packaged binaries outside the
/// repository never fall back to arbitrary workspace directories, and validates permissions via
/// [`validate_daemon_binary`].
///
/// # Arguments
/// * `current_exe` - Path to the currently running `coyote-desktop` executable.
/// * `workspace_root` - Root directory of the Coyote Cargo monorepo.
/// * `prefer_debug` - When `true`, checks `target/debug` before `target/release`.
/// * `binary_name` - Platform-specific daemon executable name (`"coyoted"` or `"coyoted.exe"`).
///
/// # Returns
/// * `Some(PathBuf)` to the verified workspace `coyoted` binary, or `None` if outside the
///   workspace or not built.
pub(super) fn workspace_daemon_candidate(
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

/// Resolves a trusted `coyoted` executable from `COYOTED_BIN`, the application bundle sibling
/// directory, or the containing Cargo workspace build output.
///
/// Every candidate must pass [`validate_daemon_binary`] (regular non-symlink file without
/// group/world write bits on Unix) before execution.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `Ok(PathBuf)` pointing to a verified `coyoted` binary, or `Err(String)` if `COYOTED_BIN` is
///   unsafe or no trusted daemon binary is found.
pub(super) fn locate_daemon() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("COYOTED_BIN").map(PathBuf::from) {
        if path.is_absolute() && validate_daemon_binary(&path) {
            return Ok(path);
        }
        return Err(
            "COYOTED_BIN must be an absolute path identifying a safe regular executable file"
                .into(),
        );
    }
    let name = if cfg!(windows) {
        "coyoted.exe"
    } else {
        "coyoted"
    };
    let current = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut exe_candidates = vec![current.clone()];
    if let Ok(canonical) = std::fs::canonicalize(&current)
        && canonical != current
    {
        exe_candidates.push(canonical);
    }
    for exe in &exe_candidates {
        if let Some(sibling) = exe
            .parent()
            .map(|directory| directory.join(name))
            .filter(|path| validate_daemon_binary(path))
        {
            return Ok(sibling);
        }
    }
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    for exe in &exe_candidates {
        if let Some(candidate) =
            workspace_daemon_candidate(exe, &workspace_root, cfg!(debug_assertions), name)
        {
            return Ok(candidate);
        }
    }
    Err("coyoted was not found beside the app or in workspace build directories".into())
}

/// Maximum execution window (`5s`) allowed for one-shot clipboard, browser-open, and folder-reveal helpers.
pub(super) const CLIPBOARD_HELPER_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum execution window (`15s`) allowed for native macOS CoreImage or Linux `zbarimg` QR decoders.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) const QR_DECODER_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum execution window (`120s`) allowed while waiting for an interactive native OS file/folder dialog.
pub(super) const INTERACTIVE_DIALOG_TIMEOUT: Duration = Duration::from_secs(120);
/// Hard byte cap (`8 MiB`) enforced on captured `stdout` from any native desktop helper subprocess.
pub(super) const MAX_DESKTOP_HELPER_STDOUT_BYTES: usize = 8 * 1024 * 1024;
/// Maximum round-trip deadline (`1500 ms`) for a single write/clear command on the warm macOS JXA pasteboard worker.
#[cfg(target_os = "macos")]
pub(super) const MACOS_PASTEBOARD_WORKER_TIMEOUT: Duration = Duration::from_millis(1500);
