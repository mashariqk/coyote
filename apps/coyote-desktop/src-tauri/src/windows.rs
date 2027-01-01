// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Auxiliary `quick-access` / `mini-item` Tauri window lifecycle, Menu Bar / System Tray
//! construction, macOS application menu, and background/quit orchestration.
//!
//! Spawns auxiliary windows hidden (`.visible(false)`) to prevent lock-screen flashes.

use super::*;

/// Restores the 3-pane `"main"` Coyote window from the Menu Bar / System Tray (switching macOS
/// activation policy back to `Regular`), unminimizes it, shows it, and brings it into keyboard
/// focus.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] owning the `"main"` WebView window.
///
/// # Returns
/// * `()` after restoring and focusing the main window if present.
pub(super) fn show_and_focus_main_window(app_handle: &tauri::AppHandle) {
    #[cfg(target_os = "macos")]
    let _ = app_handle.set_activation_policy(tauri::ActivationPolicy::Regular);
    if let Some(window) = app_handle.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Emits targeted scrub events (`coyote-tray-locked` or `coyote-window-backgrounded`) via
/// `emit_to` and hides both `"quick-access"` and `"mini-item"` auxiliary floating windows.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] managing auxiliary WebView windows.
/// * `locked` - `true` when hiding due to a vault lock transition; `false` when backgrounding.
///
/// # Returns
/// * `()` after notifying and hiding any existing auxiliary windows.
pub(super) fn hide_auxiliary_windows(app_handle: &tauri::AppHandle, locked: bool) {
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

/// Applies the application window icon and intercepts `WindowEvent::CloseRequested` on an
/// auxiliary window (`"quick-access"` or `"mini-item"`) so closing it scrubs revealed secrets and
/// hides the window for instant reuse unless an explicit quit is in progress.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] used to check quit state and emit targeted events.
/// * `window` - Newly constructed auxiliary [`tauri::WebviewWindow`].
///
/// # Returns
/// * `()` after attaching the icon and close-event interceptor.
pub(super) fn wire_auxiliary_window_events(
    app_handle: &tauri::AppHandle,
    window: &tauri::WebviewWindow,
) {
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

/// Schedules a `1200 ms` safety-net reveal for hidden auxiliary window `label` so it never remains
/// invisible if WebView hydration fails before calling [`reveal_auxiliary_window`].
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] used to look up `label` after the grace delay.
/// * `label` - Static window label (`"quick-access"` or `"mini-item"`).
///
/// # Returns
/// * `()` immediately after detaching the fallback timer task.
pub(super) fn schedule_auxiliary_window_fallback_reveal(
    app_handle: &tauri::AppHandle,
    label: &'static str,
) {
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

/// Spawns (initially `.visible(false)` and `content_protected(true)`) or re-focuses the standalone
/// floating `"quick-access"` launcher window without opening the 3-pane `"main"` window behind it.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] managing WebView windows.
///
/// # Returns
/// * `Ok(())` once `"quick-access"` is focused or spawned awaiting hydration reveal, or
///   `Err(String)` if window creation fails.
pub(super) fn open_or_focus_quick_access_window(
    app_handle: &tauri::AppHandle,
) -> Result<(), String> {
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

/// Hides `"quick-access"` and spawns (initially `.visible(false)` and `content_protected(true)`)
/// or updates the compact standalone `"mini-item"` inspector window for item `id` so it never
/// opens the 3-pane `"main"` window or flashes `#auth-view` prior to item hydration.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] managing WebView windows.
/// * `id` - Target vault item [`Uuid`] to display in the mini window.
///
/// # Returns
/// * `Ok(())` once `"mini-item"` is updated or spawned awaiting [`reveal_auxiliary_window`], or
///   `Err(String)` if window construction fails.
pub(super) fn open_or_focus_mini_item_window(
    app_handle: &tauri::AppHandle,
    id: Uuid,
) -> Result<(), String> {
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

/// Tauri command opening or focusing the standalone floating `"quick-access"` window.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] passed automatically by Tauri.
///
/// # Returns
/// * `Ok(())` on success, or `Err(String)` if window creation fails.
#[tauri::command]
pub(super) fn open_quick_access_window(app_handle: tauri::AppHandle) -> Result<(), String> {
    open_or_focus_quick_access_window(&app_handle)
}

/// Tauri command opening or focusing the standalone floating `"mini-item"` window for item `id`.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] passed automatically by Tauri.
/// * `id` - Target vault item [`Uuid`] to inspect in compact floating mode.
///
/// # Returns
/// * `Ok(())` on success, or `Err(String)` if window creation fails.
#[tauri::command]
pub(super) fn open_mini_item_window(app_handle: tauri::AppHandle, id: Uuid) -> Result<(), String> {
    open_or_focus_mini_item_window(&app_handle, id)
}

/// Dismisses `"quick-access"`, restores and focuses the 3-pane `"main"` window, and optionally
/// instructs `"main"` to select item `id`.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] managing WebView windows.
/// * `id` - Optional vault item [`Uuid`] emitted via `coyote-main-select-item`.
///
/// # Returns
/// * `Ok(())` after focusing `"main"` and emitting any selection event.
#[tauri::command]
pub(super) fn open_item_in_main_window(
    app_handle: tauri::AppHandle,
    id: Option<Uuid>,
) -> Result<(), String> {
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

/// Unminimizes, reveals, and focuses a hidden auxiliary window (`"quick-access"` or `"mini-item"`)
/// once the WebView finishes hydrating its target view so transient `#auth-view` flashes never
/// occur.
///
/// # Arguments
/// * `window` - Calling [`tauri::WebviewWindow`] (ignored if called from `"main"`).
///
/// # Returns
/// * `Ok(())` once shown and focused, or `Err(String)` if the OS window show call fails.
#[tauri::command]
pub(super) fn reveal_auxiliary_window(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.label() != "main" {
        let _ = window.unminimize();
        window.show().map_err(command_error)?;
        let _ = window.set_focus();
    }
    Ok(())
}

/// Emits `coyote-window-backgrounded` to `window` to scrub revealed DOM fields and hides `window`
/// when it is an auxiliary window (`"quick-access"` or `"mini-item"`).
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] used for targeted event emission.
/// * `window` - Calling [`tauri::WebviewWindow`] requesting hide (no-op for `"main"`).
///
/// # Returns
/// * `Ok(())` once hidden, or `Err(String)` if hiding the OS window fails.
#[tauri::command]
pub(super) fn hide_auxiliary_window(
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

/// Restores and focuses the `"main"` 3-pane window and emits `coyote-open-preferences` so the
/// Preferences modal opens immediately (exposing only General settings when locked).
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] managing the `"main"` WebView window.
///
/// # Returns
/// * `()` after focusing `"main"` and emitting `coyote-open-preferences`.
pub(super) fn open_preferences_in_main_window(app_handle: &tauri::AppHandle) {
    show_and_focus_main_window(app_handle);
    if app_handle.get_webview_window("main").is_some() {
        let _ = app_handle.emit_to("main", "coyote-open-preferences", ());
    }
}

/// Hides all Coyote windows into the Menu Bar / System Tray (switching macOS activation policy to
/// `Accessory`).
///
/// When `lock_on_window_close` is `false` (the default), emits `coyote-window-backgrounded` to
/// scrub transient revealed DOM secrets while keeping the daemon unlocked until OS-wide inactivity
/// reaches `auto_lock_seconds`; when `true`, emits `coyote-window-hidden` and locks/scrubs off the
/// main UI thread.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] owning open WebView windows and `DesktopState`.
///
/// # Returns
/// * `()` after hiding windows and scheduling any configured background lock.
pub(super) fn send_window_to_background(app_handle: &tauri::AppHandle) {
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

/// Hides all windows immediately and performs an explicit full application quit off the main UI
/// thread, scrubbing the OS clipboard, shutting down `coyoted`, and exiting with status `0`.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] driving window teardown and `exit(0)`.
///
/// # Returns
/// * `()` after hiding windows and spawning the asynchronous shutdown task.
pub(super) fn quit_coyote_completely(app_handle: &tauri::AppHandle) {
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

/// Hides Coyote into the Menu Bar / System Tray when `keep_in_background` is enabled, or performs
/// a full clean quit via [`quit_application`] when background mode is disabled.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] managing application windows.
/// * `state` - Managed [`DesktopState`] providing `keep_in_background` preference state.
///
/// # Returns
/// * `Ok(())` after backgrounding or initiating clean process exit, or `Err(String)` if shutdown
///   task execution fails.
#[tauri::command]
pub(super) async fn send_to_background(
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

/// Explicitly terminates Coyote Desktop (`Quit Coyote Completely`) after hiding all windows,
/// scrubbing any active clipboard secret, shutting down `coyoted`, and reaping any spawned child.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] used to hide windows and terminate the event loop.
/// * `state` - Managed [`DesktopState`] executing [`DesktopState::shutdown_daemon_and_scrub_on_exit`].
///
/// # Returns
/// * `Ok(())` after invoking `app_handle.exit(0)`, or `Err(String)` if the blocking shutdown task
///   fails to join.
#[tauri::command]
pub(super) async fn quit_application(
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

/// Registers the `"coyote-tray"` Menu Bar / System Tray icon, context menu (`Quick Access`,
/// `Open Coyote`, `Preferences…`, `Lock Vault`, `Lock & Require Master Password`, and `Quit Coyote
/// Completely`), platform click behavior, and private `0700` Linux `$XDG_RUNTIME_DIR/coyote-tray`
/// staging directory.
///
/// # Arguments
/// * `app` - Mutable startup [`tauri::App`] instance registering the tray icon.
/// * `frames` - Startup-cached [`tray_animator::PreRenderedTrayFrames`] providing the initial
///   `64x64` idle RGBA buffer and template flag.
///
/// # Returns
/// * `Ok(())` when the OS menu bar / system tray icon is registered, or `Err(tauri::Error)` on
///   headless environments without a system tray host.
pub(super) fn build_system_tray(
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

/// Builds the native macOS application menu bar (`Preferences…` `Cmd+,`, `Quick Access`
/// `Cmd+Shift+Space`, `Lock & Require Master Password` `Cmd+Opt+L`, `Keep Running in Menu Bar`
/// `Cmd+Q`, `Quit Coyote Completely` `Cmd+Opt+Q`, plus standard `Edit`, `View`, and `Window`
/// menus).
///
/// # Arguments
/// * `app` - Startup [`tauri::App`] handle used to construct AppKit `Menu` items.
///
/// # Returns
/// * `Ok(Menu<tauri::Wry>)` ready to install via `app.set_menu`, or `Err(tauri::Error)` on menu
///   allocation failure.
#[cfg(target_os = "macos")]
pub(super) fn build_macos_app_menu(app: &tauri::App) -> tauri::Result<Menu<tauri::Wry>> {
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
