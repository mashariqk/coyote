// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Procedural `64x64` RGBA Menu Bar / System Tray Coyote emblem renderer and `2s` `#F59E0B` amber
//! activity ring animator driven by `coyoted`'s `WatchVaultActivity` long-poll IPC stream.
//!
//! Architecture and zero-idle-CPU guarantees:
//! - Pre-renders all platform-specific `64x64` RGBA frames once at startup (`MacOs` monochrome
//!   `NSImage` template idle frame + `12`-frame rotating amber sweep, `Windows` `#1E293B` slate
//!   badge + `8`-frame sweep, and `Linux` `3`-frame pulsing amber beacon with private `0700`
//!   `$XDG_RUNTIME_DIR/coyote-tray` staging outside world-readable `/tmp`).
//! - Parks the `coyote-tray-anim` worker on a `Condvar` at `0%` CPU while idle and yields `35 ms`
//!   before the first main-thread `set_icon` update so secret decryption and concealed pasteboard
//!   writes never contend with AppKit, Win32, or StatusNotifierItem tray updates.
//! - Maintains a dedicated `coyote-tray-watch` AEAD IPC channel issuing `WatchVaultActivity`
//!   long-polls to trigger the `2s` amber ring, play rate-limited OS system chimes on secret
//!   access, and scrub active clipboards and auxiliary windows immediately on daemon lock or
//!   Anti-Harvesting Velocity Guard cold-lock transitions.

#[cfg(any(target_os = "linux", test))]
use std::path::{Path, PathBuf};
use std::{
    f32::consts::{PI, TAU},
    sync::{Arc, Condvar, Mutex, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};

use coyote_vault_daemon::{DaemonRequest, DaemonResponse};
use tauri::Emitter;

use crate::{DesktopState, hide_auxiliary_windows, set_active_keyfile};

/// Width and height in pixels of every procedurally rendered square system-tray icon frame.
pub const TRAY_ICON_DIM: u32 = 64;
/// Total RGBA byte length (`16,384` bytes) of a single `64x64` tray icon buffer.
pub const TRAY_RGBA_BYTES: usize = (TRAY_ICON_DIM as usize) * (TRAY_ICON_DIM as usize) * 4;
/// Warm `#F59E0B` amber RGB triplet rendered along the active secret-access ring sweep.
const AMBER_RGB: [u8; 3] = [245, 158, 11]; // #F59E0B
/// Deep `#1E293B` slate RGB triplet filling the circular badge background on non-templated frames.
const SLATE_BADGE_RGB: [u8; 3] = [30, 41, 59]; // #1E293B
/// Muted `#475569` slate RGB triplet drawn along the outer ring track beneath active sweeps.
const SLATE_TRACK_RGB: [u8; 3] = [71, 85, 105]; // #475569
/// High-contrast `#F8FAFC` off-white RGB triplet used for the Coyote emblem on slate badges.
const LIGHT_MARK_RGB: [u8; 3] = [248, 250, 252]; // #F8FAFC

/// Platform-tuned frame cadence, hold duration, and template behavior for the tray activity cue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayPlatformProfile {
    /// macOS menu bar: `12` frames @ `83 ms`, `2000 ms` hold, monochrome `NSImage` template when
    /// idle and `set_icon_as_template(false)` during the `120°` amber sweep + `90°` fade.
    MacOs,
    /// Windows notification area: `8` frames @ `125 ms`, `2000 ms` hold, `#1E293B` slate badge
    /// with `120°` amber sweep + `90°` fade.
    Windows,
    /// Linux / BSD StatusNotifierItem: `3` frames @ `300 ms`, `2100 ms` hold, `#1E293B` slate
    /// badge with pulsing full-ring `#F59E0B` amber beacon (`255 -> 150 -> 75`) minimizing D-Bus
    /// pixmap IPC churn.
    Linux,
}

impl TrayPlatformProfile {
    /// Selects the compile-time `TrayPlatformProfile` matching the host operating system.
    ///
    /// Maps `macos` to [`Self::MacOs`], `windows` to [`Self::Windows`], and all other Unix/Linux
    /// targets to [`Self::Linux`].
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * The [`TrayPlatformProfile`] governing frame count, interval, hold duration, and template
    ///   rendering for the current target OS.
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Linux
        }
    }
}

/// Startup-cached `64x64` RGBA tray icon frames (`16,384` bytes per frame).
pub struct PreRenderedTrayFrames {
    /// RGBA pixel buffer (`16,384` bytes) displayed whenever the tray activity cue is idle.
    pub idle: Vec<u8>,
    /// Ordered sequence of RGBA pixel buffers cycled while the `#F59E0B` amber cue is active.
    pub active: Vec<Vec<u8>>,
    /// Delay between consecutive active animation frames.
    pub frame_interval: Duration,
    /// Total duration the `#F59E0B` amber activity cue stays visible after a secret access event.
    pub hold_duration: Duration,
    /// Whether `idle` should be registered with `set_icon_templated(true)` for macOS menu bar tinting.
    pub idle_templated: bool,
}

impl PreRenderedTrayFrames {
    /// Pre-renders the idle and active `64x64` RGBA tray frames for the current target platform.
    ///
    /// Delegates to [`Self::for_profile`] using [`TrayPlatformProfile::current`] so all pixel
    /// synthesis completes once during application startup.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * A populated [`PreRenderedTrayFrames`] cache tuned for the host OS.
    pub fn for_current_platform() -> Self {
        Self::for_profile(TrayPlatformProfile::current())
    }

    /// Pre-renders the idle frame and all `#F59E0B` amber activity frames for `profile`.
    ///
    /// Synthesizes anti-aliased signed-distance-field buffers for the Coyote geometric head-and-keyhole
    /// emblem, optional `#1E293B` slate badge, and either a rotating `120°` sweep + `90°` fade
    /// (`MacOs`/`Windows`) or a `3`-step pulsing full-ring beacon (`Linux`).
    ///
    /// # Arguments
    /// * `profile` - Target [`TrayPlatformProfile`] specifying frame count, cadence, and badge style.
    ///
    /// # Returns
    /// * A [`PreRenderedTrayFrames`] bundle containing the `16,384`-byte idle buffer, active frame
    ///   ring, frame cadence, hold window, and template flag.
    pub fn for_profile(profile: TrayPlatformProfile) -> Self {
        match profile {
            TrayPlatformProfile::MacOs => {
                let idle = render_tray_rgba(true, false, RingMode::None);
                let mut active = Vec::with_capacity(12);
                for idx in 0..12usize {
                    let head_angle = -PI * 0.5 + (idx as f32 / 12.0) * TAU;
                    active.push(render_tray_rgba(
                        false,
                        true,
                        RingMode::RotatingSweep { head_angle },
                    ));
                }
                Self {
                    idle,
                    active,
                    frame_interval: Duration::from_millis(83),
                    hold_duration: Duration::from_millis(2000),
                    idle_templated: true,
                }
            }
            TrayPlatformProfile::Windows => {
                let idle = render_tray_rgba(false, true, RingMode::IdleTrack);
                let mut active = Vec::with_capacity(8);
                for idx in 0..8usize {
                    let head_angle = -PI * 0.5 + (idx as f32 / 8.0) * TAU;
                    active.push(render_tray_rgba(
                        false,
                        true,
                        RingMode::RotatingSweep { head_angle },
                    ));
                }
                Self {
                    idle,
                    active,
                    frame_interval: Duration::from_millis(125),
                    hold_duration: Duration::from_millis(2000),
                    idle_templated: false,
                }
            }
            TrayPlatformProfile::Linux => {
                let idle = render_tray_rgba(false, true, RingMode::IdleTrack);
                let opacities: [u8; 3] = [255, 150, 75];
                let mut active = Vec::with_capacity(3);
                for alpha in opacities {
                    active.push(render_tray_rgba(
                        false,
                        true,
                        RingMode::PulsingBeacon { alpha },
                    ));
                }
                Self {
                    idle,
                    active,
                    frame_interval: Duration::from_millis(300),
                    hold_duration: Duration::from_millis(2100),
                    idle_templated: false,
                }
            }
        }
    }
}

/// Outer ring rendering style applied around the `64x64` Coyote tray emblem.
#[derive(Clone, Copy)]
enum RingMode {
    /// Omits the outer ring entirely (used for the macOS monochrome `NSImage` template idle icon).
    None,
    /// Draws a subtle `#475569` slate outer ring track while idle on Windows and Linux.
    IdleTrack,
    /// Draws a clockwise `#F59E0B` amber arc with leading edge at `head_angle` radians.
    RotatingSweep { head_angle: f32 },
    /// Draws a uniform full-circle `#F59E0B` amber ring at `alpha` opacity (`0..=255`).
    PulsingBeacon { alpha: u8 },
}

/// Converts a pixel-space signed distance into linear `[0.0, 1.0]` anti-aliased edge coverage.
///
/// Maps negative interior distances (`<= -0.5`) to `1.0`, boundary distances in `(-0.5, 0.5)` to a
/// smooth `1 px` ramp, and exterior distances (`>= 0.5`) to `0.0`.
///
/// # Arguments
/// * `signed_distance` - Signed Euclidean distance in pixels from the shape boundary (negative inside).
///
/// # Returns
/// * Clamped `[0.0, 1.0]` fractional alpha coverage for the sampled pixel center.
fn smooth_coverage(signed_distance: f32) -> f32 {
    (0.5 - signed_distance).clamp(0.0, 1.0)
}

/// Computes the exact 2D signed Euclidean distance from point `p` to triangle `(a, b, c)`.
///
/// Projects `p` onto each of the three triangle edges and applies a winding-independent sign test
/// so interior points yield negative distances and exterior points yield positive distances.
///
/// # Arguments
/// * `p` - Sampled `(x, y)` pixel center coordinate.
/// * `a` - First `(x, y)` vertex of the triangle.
/// * `b` - Second `(x, y)` vertex of the triangle.
/// * `c` - Third `(x, y)` vertex of the triangle.
///
/// # Returns
/// * Negative distance in pixels when `p` lies inside or on the triangle, or positive distance
///   outside.
fn sd_triangle(p: (f32, f32), a: (f32, f32), b: (f32, f32), c: (f32, f32)) -> f32 {
    let e0 = (b.0 - a.0, b.1 - a.1);
    let e1 = (c.0 - b.0, c.1 - b.1);
    let e2 = (a.0 - c.0, a.1 - c.1);
    let v0 = (p.0 - a.0, p.1 - a.1);
    let v1 = (p.0 - b.0, p.1 - b.1);
    let v2 = (p.0 - c.0, p.1 - c.1);

    let pq0 = {
        let t =
            ((v0.0 * e0.0 + v0.1 * e0.1) / (e0.0 * e0.0 + e0.1 * e0.1).max(1e-6)).clamp(0.0, 1.0);
        (v0.0 - e0.0 * t, v0.1 - e0.1 * t)
    };
    let pq1 = {
        let t =
            ((v1.0 * e1.0 + v1.1 * e1.1) / (e1.0 * e1.0 + e1.1 * e1.1).max(1e-6)).clamp(0.0, 1.0);
        (v1.0 - e1.0 * t, v1.1 - e1.1 * t)
    };
    let pq2 = {
        let t =
            ((v2.0 * e2.0 + v2.1 * e2.1) / (e2.0 * e2.0 + e2.1 * e2.1).max(1e-6)).clamp(0.0, 1.0);
        (v2.0 - e2.0 * t, v2.1 - e2.1 * t)
    };

    let s = (e0.0 * e2.1 - e0.1 * e2.0).signum();
    let d0 = pq0.0 * pq0.0 + pq0.1 * pq0.1;
    let d1 = pq1.0 * pq1.0 + pq1.1 * pq1.1;
    let d2 = pq2.0 * pq2.0 + pq2.1 * pq2.1;
    let min_d = d0.min(d1).min(d2).sqrt();

    let c0 = s * (v0.0 * e0.1 - v0.1 * e0.0);
    let c1 = s * (v1.0 * e1.1 - v1.1 * e1.0);
    let c2 = s * (v2.0 * e2.1 - v2.1 * e2.0);
    let min_c = c0.min(c1).min(c2);
    if min_c >= 0.0 { -min_d } else { min_d }
}

/// Evaluates anti-aliased `[0.0, 1.0]` coverage of Coyote's geometric head, pointed ears, and
/// center keyhole cutout on a `64x64` canvas.
///
/// Mirrors the pixel coordinate across `cx = 31.5` to union symmetrical ear, cheek, and tapered
/// muzzle signed-distance triangles, then subtracts a crisp circular-plus-slot keyhole cutout.
///
/// # Arguments
/// * `x` - Horizontal pixel-center coordinate (`0.5..=63.5`).
/// * `y` - Vertical pixel-center coordinate (`0.5..=63.5`).
///
/// # Returns
/// * Fractional `[0.0, 1.0]` foreground opacity of the Coyote mark at `(x, y)`.
fn coyote_emblem_coverage(x: f32, y: f32) -> f32 {
    let cx = 31.5f32;
    let ax = (x - cx).abs();
    // Symmetrical pointed left/right ears + angular head + tapered muzzle.
    let ear_sd = sd_triangle((ax, y), (3.5, 25.0), (14.5, 13.0), (15.5, 29.0));
    let cheek_sd = sd_triangle((ax, y), (0.0, 21.0), (16.5, 27.5), (9.5, 41.0));
    let muzzle_sd = sd_triangle((ax, y), (0.0, 22.0), (10.5, 38.5), (0.0, 49.5));
    let head_sd = ear_sd.min(cheek_sd).min(muzzle_sd);
    let head_cov = smooth_coverage(head_sd);
    if head_cov <= 0.0 {
        return 0.0;
    }

    // Center keyhole cutout (`circle` + downward slot) for crisp brand recognition at 16–22 pt.
    let kh_circle_sd = ((x - cx).hypot(y - 31.5)) - 2.6;
    let kh_slot_sd = (ax - 1.45).max((y - 35.8).abs() - 3.6);
    let cutout_cov = smooth_coverage(kh_circle_sd.min(kh_slot_sd));
    (head_cov * (1.0 - cutout_cov)).clamp(0.0, 1.0)
}

/// Computes the normalized `[0.16, 1.0]` `#F59E0B` amber ring intensity at polar angle `px_angle`.
///
/// Produces full `1.0` brightness across the `120°` (`2π/3`) arc trailing clockwise behind
/// `head_angle`, linearly fades across the next `90°` (`π/2`), and retains a warm `0.16` ambient
/// glow along the remaining arc.
///
/// # Arguments
/// * `px_angle` - Polar angle `atan2(dy, dx)` in radians of the sampled ring pixel.
/// * `head_angle` - Leading clockwise sweep angle in radians for the current animation frame.
///
/// # Returns
/// * Normalized `[0.16, 1.0]` amber alpha multiplier at `px_angle`.
fn ring_sweep_intensity(px_angle: f32, head_angle: f32) -> f32 {
    // Clockwise sweep head at `head_angle`: full opacity across `120°` (`2π/3`) behind head,
    // followed by a smooth `90°` (`π/2`) warm fade tail.
    let mut behind = (head_angle - px_angle).rem_euclid(TAU);
    if behind < 0.0 {
        behind += TAU;
    }
    let sweep_arc = TAU / 3.0; // 120°
    let fade_arc = PI * 0.5; // 90°
    if behind <= sweep_arc {
        1.0
    } else if behind <= sweep_arc + fade_arc {
        1.0 - ((behind - sweep_arc) / fade_arc)
    } else {
        0.16
    }
}

/// Composites a straight-alpha RGB color over an existing `[R, G, B, A]` pixel using Porter-Duff `over`.
///
/// Preserves straight (unpremultiplied) RGB channels in `dst` so `tauri::image::Image` receives
/// standard unpremultiplied `RGBA8` bytes across AppKit, Win32, and StatusNotifierItem backends.
///
/// # Arguments
/// * `dst` - Mutable `[R, G, B, A]` destination pixel updated in place.
/// * `src_rgb` - Straight-alpha `[R, G, B]` source color channels (`0..=255`).
/// * `src_alpha` - Source opacity in `[0.0, 1.0]` (clamped internally).
///
/// # Returns
/// * `()` after updating `dst` in place.
fn blend_over(dst: &mut [u8; 4], src_rgb: [u8; 3], src_alpha: f32) {
    let sa = src_alpha.clamp(0.0, 1.0);
    if sa <= 0.0 {
        return;
    }
    let [dr, dg, db, da_byte] = *dst;
    let [sr, sg, sb] = src_rgb;
    let da = f32::from(da_byte) / 255.0;
    let out_a = sa + da * (1.0 - sa);
    if out_a <= 1e-5 {
        *dst = [0, 0, 0, 0];
        return;
    }
    let blend_channel = |sc_byte: u8, dc_byte: u8| -> u8 {
        let sc = f32::from(sc_byte) / 255.0;
        let dc = f32::from(dc_byte) / 255.0;
        let out_c = (sc * sa + dc * da * (1.0 - sa)) / out_a;
        (out_c * 255.0).round().clamp(0.0, 255.0) as u8
    };
    *dst = [
        blend_channel(sr, dr),
        blend_channel(sg, dg),
        blend_channel(sb, db),
        (out_a * 255.0).round().clamp(0.0, 255.0) as u8,
    ];
}

/// Rasterizes a complete `64x64` (`16,384`-byte) straight-alpha RGBA tray icon frame.
///
/// Layers the optional `#1E293B` circular slate badge, the outer `RingMode` track or `#F59E0B`
/// amber indicator, and the anti-aliased Coyote head-and-keyhole emblem in either monochrome black
/// (for macOS `NSImage` templates) or `#F8FAFC` light slate.
///
/// # Arguments
/// * `monochrome_template` - When `true`, renders the Coyote mark in `#000000` alpha mask form for
///   macOS menu bar template tinting; otherwise renders `#F8FAFC`.
/// * `draw_slate_badge` - When `true`, fills the interior `r = 25.4 px` disc with `#1E293B`.
/// * `ring` - Outer ring rendering mode (`None`, `IdleTrack`, `RotatingSweep`, or `PulsingBeacon`).
///
/// # Returns
/// * A `Vec<u8>` of exact length [`TRAY_RGBA_BYTES`] (`16,384` bytes) containing row-major RGBA8 pixels.
fn render_tray_rgba(monochrome_template: bool, draw_slate_badge: bool, ring: RingMode) -> Vec<u8> {
    let dim = TRAY_ICON_DIM as usize;
    let mut buf = vec![0u8; TRAY_RGBA_BYTES];
    let center = 31.5f32;
    let ring_mid_r = 28.0f32;
    let ring_half_w = 1.65f32; // ~3.3 px anti-aliased outer ring (`26.35..29.65`)
    let badge_r = 25.4f32;

    for py in 0..dim {
        for px in 0..dim {
            let x = px as f32 + 0.5;
            let y = py as f32 + 0.5;
            let dx = x - center;
            let dy = y - center;
            let dist = dx.hypot(dy);
            let mut pixel = [0u8; 4];

            if draw_slate_badge {
                let badge_cov = smooth_coverage(dist - badge_r);
                blend_over(&mut pixel, SLATE_BADGE_RGB, badge_cov);
            }

            let ring_sd = (dist - ring_mid_r).abs() - ring_half_w;
            let ring_cov = smooth_coverage(ring_sd);
            if ring_cov > 0.0 {
                match ring {
                    RingMode::None => {}
                    RingMode::IdleTrack => {
                        blend_over(&mut pixel, SLATE_TRACK_RGB, ring_cov * 0.55);
                    }
                    RingMode::RotatingSweep { head_angle } => {
                        let angle = dy.atan2(dx);
                        let intensity = ring_sweep_intensity(angle, head_angle);
                        blend_over(&mut pixel, SLATE_TRACK_RGB, ring_cov * 0.35);
                        blend_over(&mut pixel, AMBER_RGB, ring_cov * intensity);
                    }
                    RingMode::PulsingBeacon { alpha } => {
                        let pulse = f32::from(alpha) / 255.0;
                        blend_over(&mut pixel, AMBER_RGB, ring_cov * pulse);
                    }
                }
            }

            let mark_cov = coyote_emblem_coverage(x, y);
            if mark_cov > 0.0 {
                let mark_rgb = if monochrome_template {
                    [0, 0, 0]
                } else {
                    LIGHT_MARK_RGB
                };
                blend_over(&mut pixel, mark_rgb, mark_cov);
            }

            let base = (py * dim + px) * 4;
            if let Some(dest) = buf.get_mut(base..base + 4) {
                dest.copy_from_slice(&pixel);
            }
        }
    }
    buf
}

/// Resolves and hardens a private `0700` `$XDG_RUNTIME_DIR/coyote-tray` staging directory for
/// Linux `libappindicator` so temporary tray icon files never land in world-readable `/tmp`.
///
/// Rejects empty, relative, or symlinked runtime roots and verifies via `symlink_metadata` that
/// the resulting `coyote-tray` directory is a real directory with zero group/other permission bits.
///
/// # Arguments
/// * `xdg_runtime_dir` - Optional path from `$XDG_RUNTIME_DIR` to validate and subdivide.
///
/// # Returns
/// * `Some(PathBuf)` pointing to the verified `0700` `coyote-tray` directory, or `None` if
///   `xdg_runtime_dir` is absent, relative, symlinked, or cannot be locked down to `0700`.
#[cfg(any(target_os = "linux", test))]
pub fn prepare_private_tray_temp_dir(xdg_runtime_dir: Option<&Path>) -> Option<PathBuf> {
    let base = xdg_runtime_dir.filter(|p| !p.as_os_str().is_empty() && p.is_absolute())?;
    let base_meta = std::fs::symlink_metadata(base).ok()?;
    if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
        return None;
    }
    let dir = base.join("coyote-tray");
    if let Ok(existing) = std::fs::symlink_metadata(&dir)
        && (existing.file_type().is_symlink() || !existing.is_dir())
    {
        return None;
    }
    std::fs::create_dir_all(&dir).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).ok()?;
        let verified = std::fs::symlink_metadata(&dir).ok()?;
        if verified.file_type().is_symlink()
            || !verified.is_dir()
            || verified.permissions().mode() & 0o077 != 0
        {
            return None;
        }
    }
    Some(dir)
}

/// Shared condition-variable coordinator waking `coyote-tray-anim` only during active `2s` amber cues.
#[derive(Default)]
struct TrayAnimationControl {
    state: Mutex<AnimationState>,
    cv: Condvar,
}

/// Mutable deadline and shutdown state guarded by [`TrayAnimationControl`].
#[derive(Default)]
struct AnimationState {
    active_until: Option<Instant>,
    stop: bool,
}

/// Spawns the `0%`-idle-CPU tray animator thread (`coyote-tray-anim`) and the background
/// `WatchVaultActivity` IPC listener thread (`coyote-tray-watch`).
///
/// Whenever `coyoted` reports a new secret-bearing read on an unlocked session, `coyote-tray-watch`
/// extends the `#F59E0B` amber ring deadline by `frames.hold_duration` (when
/// `secret_access_amber_cue` is enabled) and triggers the configured OS system chime (when
/// `secret_access_sound_cue` is enabled). When `coyoted` transitions to locked—including via the
/// Anti-Harvesting Velocity Guard—it cancels any active animation, scrubs the OS clipboard and
/// remembered `.key` path, hides auxiliary windows, and emits `coyote-harvest-locked` or
/// `coyote-tray-locked` to the WebView.
///
/// # Arguments
/// * `app_handle` - Tauri [`tauri::AppHandle`] used to dispatch main-thread tray icon updates and
///   emit lock events to WebView windows.
/// * `state` - Shared [`DesktopState`] providing authenticated `coyoted` IPC channels, user
///   preferences, and clipboard scrubbing hooks.
/// * `frames` - Startup-cached [`PreRenderedTrayFrames`] shared across animation cycles.
///
/// # Returns
/// * `()` after detaching the background animator and activity-watcher threads.
pub fn spawn_tray_activity_monitor(
    app_handle: tauri::AppHandle,
    state: DesktopState,
    frames: Arc<PreRenderedTrayFrames>,
) {
    let control = Arc::new(TrayAnimationControl::default());

    let anim_control = Arc::clone(&control);
    let anim_frames = Arc::clone(&frames);
    let anim_app = app_handle.clone();
    let anim_state = state.clone();
    let _ = thread::Builder::new()
        .name("coyote-tray-anim".into())
        .spawn(move || {
            let mut showing_active = false;
            let mut frame_idx = 0usize;

            loop {
                if anim_state.is_explicit_quit() {
                    return;
                }
                let should_animate = {
                    let Ok(mut guard) = anim_control.state.lock() else {
                        return;
                    };
                    loop {
                        if guard.stop || anim_state.is_explicit_quit() {
                            return;
                        }
                        if let Some(deadline) = guard.active_until {
                            if !anim_state.amber_activity_cue_enabled() {
                                guard.active_until = None;
                                if showing_active {
                                    break false;
                                }
                            } else if Instant::now() < deadline {
                                break true;
                            } else {
                                guard.active_until = None;
                                if showing_active {
                                    break false;
                                }
                            }
                        } else if showing_active {
                            break false;
                        }
                        let Ok(next_guard) = anim_control.cv.wait(guard) else {
                            return;
                        };
                        guard = next_guard;
                    }
                };

                if !should_animate {
                    showing_active = false;
                    frame_idx = 0;
                    let idle_bytes = anim_frames.idle.clone();
                    let templated = anim_frames.idle_templated;
                    let handle_for_main = anim_app.clone();
                    let _ = anim_app.run_on_main_thread(move || {
                        if let Some(tray) = handle_for_main.tray_by_id("coyote-tray") {
                            let img = tauri::image::Image::new_owned(
                                idle_bytes,
                                TRAY_ICON_DIM,
                                TRAY_ICON_DIM,
                            );
                            if templated {
                                let _ = tray.set_icon_templated(Some(img));
                            } else {
                                let _ = tray.set_icon(Some(img));
                            }
                        }
                    });
                    continue;
                }

                if !showing_active {
                    // Yield briefly (`35 ms`) before the initial main-thread `tray.set_icon`
                    // dispatch so `copy_item_secret` decryption, concealed pasteboard write, and
                    // WebKit IPC completion never contend with AppKit/Win32 tray icon updates.
                    if let Ok(guard) = anim_control.state.lock() {
                        if guard.stop || anim_state.is_explicit_quit() {
                            return;
                        }
                        if guard.active_until.is_some_and(|dl| Instant::now() < dl) {
                            let Ok((after_grace, _)) = anim_control
                                .cv
                                .wait_timeout(guard, Duration::from_millis(35))
                            else {
                                return;
                            };
                            if after_grace.stop || anim_state.is_explicit_quit() {
                                return;
                            }
                            if !after_grace
                                .active_until
                                .is_some_and(|dl| Instant::now() < dl)
                            {
                                continue;
                            }
                        } else {
                            continue;
                        }
                    }
                    showing_active = true;
                }
                let total_frames = anim_frames.active.len().max(1);
                if let Some(rgba) = anim_frames.active.get(frame_idx % total_frames).cloned() {
                    let handle_for_main = anim_app.clone();
                    let _ = anim_app.run_on_main_thread(move || {
                        if let Some(tray) = handle_for_main.tray_by_id("coyote-tray") {
                            let img =
                                tauri::image::Image::new_owned(rgba, TRAY_ICON_DIM, TRAY_ICON_DIM);
                            let _ = tray.set_icon(Some(img));
                        }
                    });
                }
                frame_idx = frame_idx.wrapping_add(1);

                // Sleep one frame interval (`83 ms` / `125 ms` / `300 ms`), waking early if locked.
                if let Ok(guard) = anim_control.state.lock()
                    && !guard.stop
                    && guard.active_until.is_some_and(|dl| Instant::now() < dl)
                {
                    let _ = anim_control
                        .cv
                        .wait_timeout(guard, anim_frames.frame_interval);
                }
            }
        });

    let watch_control = Arc::clone(&control);
    let watch_frames = Arc::clone(&frames);
    let watch_app = app_handle;
    let watch_state = state;
    let _ = thread::Builder::new()
        .name("coyote-tray-watch".into())
        .spawn(move || {
            let mut known_unlocked = false;
            let mut since_seq = 0u64;
            let mut channel_and_seq: Option<(coyote_vault_daemon::ipc::IpcChannel, u64)> = None;

            while !watch_state.is_explicit_quit() {
                if channel_and_seq.is_none() {
                    if watch_state.is_explicit_quit() {
                        break;
                    }
                    match watch_state.client() {
                        Ok(client) => match client.open_channel_with_timeout(
                            Duration::from_secs(5),
                            Duration::from_secs(45),
                        ) {
                            Ok(ch) => {
                                channel_and_seq = Some((ch, 0));
                            }
                            Err(_) => {
                                thread::sleep(Duration::from_millis(750));
                                continue;
                            }
                        },
                        Err(_) => {
                            thread::sleep(Duration::from_millis(1000));
                            continue;
                        }
                    }
                }

                let Some((ref mut ch, ref mut rpc_seq)) = channel_and_seq else {
                    continue;
                };
                let current_rpc_seq = *rpc_seq;
                let req = DaemonRequest::WatchVaultActivity {
                    since_seq,
                    since_vault_generation: None,
                    known_unlocked,
                    timeout_ms: 20_000,
                };
                if ch.send_request(current_rpc_seq, &req).is_err() {
                    channel_and_seq = None;
                    watch_state.invalidate_client();
                    thread::sleep(Duration::from_millis(400));
                    continue;
                }
                let resp = match ch.read_response_detailed(current_rpc_seq) {
                    Ok(r) => {
                        *rpc_seq = current_rpc_seq.saturating_add(1);
                        r
                    }
                    Err(_) => {
                        channel_and_seq = None;
                        watch_state.invalidate_client();
                        thread::sleep(Duration::from_millis(400));
                        continue;
                    }
                };

                if let DaemonResponse::VaultActivity { activity } = resp {
                    watch_state.note_daemon_unlocked_state(activity.unlocked);
                    let secret_accessed = activity.unlocked
                        && ((known_unlocked && activity.seq > since_seq)
                            || (!known_unlocked && activity.seq > 0));

                    if secret_accessed {
                        let prefs = watch_state.preferences_snapshot().unwrap_or_default();
                        if prefs.secret_access_amber_cue
                            && let Ok(mut guard) = watch_control.state.lock()
                        {
                            guard.active_until = Some(Instant::now() + watch_frames.hold_duration);
                            watch_control.cv.notify_all();
                        }
                        if prefs.secret_access_sound_cue {
                            crate::trigger_secret_access_chime(&prefs.secret_access_chime);
                        }
                    } else if !activity.unlocked {
                        if let Ok(mut guard) = watch_control.state.lock()
                            && guard.active_until.is_some()
                        {
                            guard.active_until = None;
                            watch_control.cv.notify_all();
                        }
                        if known_unlocked {
                            watch_state.scrub_active_clipboard();
                            set_active_keyfile(&watch_state, None);
                            crate::set_onboarding_backup_keyfile(&watch_state, None);
                            watch_state.clear_approved_reveal_paths();
                            hide_auxiliary_windows(&watch_app, true);
                            if activity.locked_by_harvest_guard {
                                let _ = watch_app.emit("coyote-harvest-locked", ());
                            } else {
                                let _ = watch_app.emit("coyote-tray-locked", ());
                            }
                        }
                    }

                    known_unlocked = activity.unlocked;
                    since_seq = activity.seq;
                }
            }

            if let Ok(mut guard) = watch_control.state.lock() {
                guard.stop = true;
                watch_control.cv.notify_all();
            }
            let _ = Ordering::SeqCst;
        });
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tempfile::TempDir;

    use super::{
        AMBER_RGB, PreRenderedTrayFrames, TRAY_RGBA_BYTES, TrayPlatformProfile,
        prepare_private_tray_temp_dir,
    };

    #[test]
    fn procedural_64x64_rgba_frames_render_cleanly_across_macos_windows_and_linux_profiles() {
        let mac = PreRenderedTrayFrames::for_profile(TrayPlatformProfile::MacOs);
        assert!(mac.idle_templated);
        assert_eq!(mac.idle.len(), TRAY_RGBA_BYTES);
        assert_eq!(mac.active.len(), 12);
        assert_eq!(mac.frame_interval, Duration::from_millis(83));
        assert_eq!(mac.hold_duration, Duration::from_millis(2000));

        let win = PreRenderedTrayFrames::for_profile(TrayPlatformProfile::Windows);
        assert!(!win.idle_templated);
        assert_eq!(win.idle.len(), TRAY_RGBA_BYTES);
        assert_eq!(win.active.len(), 8);
        assert_eq!(win.frame_interval, Duration::from_millis(125));
        assert_eq!(win.hold_duration, Duration::from_millis(2000));

        let linux = PreRenderedTrayFrames::for_profile(TrayPlatformProfile::Linux);
        assert!(!linux.idle_templated);
        assert_eq!(linux.idle.len(), TRAY_RGBA_BYTES);
        assert_eq!(linux.active.len(), 3);
        assert_eq!(linux.frame_interval, Duration::from_millis(300));
        assert_eq!(linux.hold_duration, Duration::from_millis(2100));

        for profile_set in [&mac, &win, &linux] {
            // Idle frame contains opaque emblem pixels near canvas center.
            let has_center_emblem = (20..44usize).any(|y| {
                (20..44usize).any(|x| {
                    let a = profile_set.idle[(y * 64 + x) * 4 + 3];
                    a > 200
                })
            });
            assert!(has_center_emblem);

            // Every active frame is 64*64*4 bytes and carries `#F59E0B` amber ring pixels.
            for frame in &profile_set.active {
                assert_eq!(frame.len(), TRAY_RGBA_BYTES);
                let has_amber = frame.as_chunks::<4>().0.iter().any(|px| {
                    px[3] > 60
                        && px[0].abs_diff(AMBER_RGB[0]) <= 30
                        && px[1].abs_diff(AMBER_RGB[1]) <= 35
                        && px[2] < 90
                });
                assert!(has_amber, "expected warm #F59E0B amber ring pixels");
            }
        }
    }

    #[test]
    fn private_tray_temp_dir_enforces_0700_and_rejects_symlinks_or_relative_paths() {
        assert!(prepare_private_tray_temp_dir(None).is_none());
        assert!(
            prepare_private_tray_temp_dir(Some(std::path::Path::new("relative/dir"))).is_none()
        );

        let tmp = TempDir::new().unwrap();
        let created = prepare_private_tray_temp_dir(Some(tmp.path())).unwrap();
        assert_eq!(created, tmp.path().join("coyote-tray"));
        assert!(created.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&created)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);

            let link_root = tmp.path().join("symlink-xdg");
            std::os::unix::fs::symlink(tmp.path(), &link_root).unwrap();
            assert!(prepare_private_tray_temp_dir(Some(&link_root)).is_none());
        }
    }
}
