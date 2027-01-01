# Coyote

**Cloud-vault UX with zero vendor cloud. Post-quantum by default. Real-time anti-harvesting protection.**

[![Rust 2024](https://img.shields.io/badge/rust-edition%202024-orange.svg)](https://www.rust-lang.org/)
[![Crates.io](https://img.shields.io/crates/v/coyote-vault-cli.svg)](https://crates.io/crates/coyote-vault-cli)
[![Unsafe Forbidden](https://img.shields.io/badge/vault--core-forbid(unsafe__code)-brightgreen.svg)](#security--cryptographic-foundation)
[![Cipher](https://img.shields.io/badge/AEAD-XChaCha20--Poly1305%20%2B%20BLAKE3-0f766e.svg)](#security--cryptographic-foundation)
[![PQC](https://img.shields.io/badge/PQC-X25519%20%2B%20ML--KEM--1024%20(FIPS%20203)-blue.svg)](#how-coyote-protects-your-vault)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](#license--attribution)

**Website:** [coyotevault.com](https://coyotevault.com) · **Releases:** [GitHub Releases](https://github.com/mashariqk/coyote/releases) · **Security:** `security@coyotevault.com`

Coyote is an open-source, local-first password and secret manager built in memory-safe Rust for **macOS, Windows, Linux, browsers, mobile, and the terminal**. It pairs a fast native desktop app (Tauri v2, zero `npm`/Node.js dependencies) with a process-isolated background daemon (`coyoted`), `XChaCha20-Poly1305` on-demand decryption, blind BYO-cloud sync, `10-in-10s` anti-harvesting circuit breakers, **post-quantum `M-of-N` Trusted Contact Emergency Recovery**, an **Emergency Distress (duress) PIN** that wipes local unlock keys while preserving clean-device recovery, built-in **SimpleLogin email aliasing** and breach checks, and hybrid post-quantum (`X25519` + `ML-KEM-1024`) folder sharing.

---

## Why Coyote?

Most password managers force a trade-off between **hosted SaaS convenience** (trusting a vendor account, cloud server, and always-in-RAM unlocked vault) and **monolithic local files** (sync conflicts, whole-file re-encryption, and no sharing or breach tooling). Coyote eliminates that trade-off:

- **Cloud-Vault UX, Zero Vendor Cloud:** Point Coyote at any folder in iCloud Drive, Dropbox, OneDrive, Syncthing, a NAS, or local disk. Field-level Hybrid Logical Clock (HLC) CRDTs merge concurrent offline edits automatically, while your sync provider sees only uniform, magic-free **`512 KiB` `.bin` objects** quantized with CSPRNG decoy chaff.
- **Built for the Infostealer & Rogue-Agent Era:** No full decrypted vault blob ever sits in RAM. `coyoted` pins keys in `mlock`/`VirtualLock` pages, decrypts a single record on demand, signals secret reads with a configurable `2s` amber menu-bar/tray ring and subtle OS system chime, and **cold-locks before secret #10 in 10 seconds**—saving encrypted forensics so you know which 9 items to rotate.
- **Post-Quantum & Key-Committed Today:** `XChaCha20-Poly1305` per-row and per-chunk encryption with `BLAKE3` key commitments, `256 MiB` `Argon2id` paired with a mandatory 512-bit Device Key (`.key` sealed in macOS Keychain, Windows DPAPI, or Linux Secret Service), additive YubiKey/FIDO2 presence, and hybrid **`X25519` + `ML-KEM-1024` (FIPS 203)** shared folders.
- **Physical Coercion Defense, Reprint-Free Paper Kit & Trusted Contacts:** An optional **Emergency Distress PIN** wipes local keychain secrets, biometric split-keys, and `.key` files and shreds SQLite cache headers—while leaving your synced Vault Data Folder untouched for clean-device recovery. Your printed 37-byte **`CYQ1` Recovery Kit** holds zero password oracle and remains valid across Master Password changes, and optional **`M-of-N` Trusted Contact Emergency Recovery** (`2-of-3` with a `48h` timer or `1-of-1` partner mode) recovers total credential + paper-kit loss without ever trusting contacts with vault data.
- **Built-In Privacy & Developer Stack:** Native **SimpleLogin** email alias creation, **Have I Been Pwned (HIBP)** `k`-anonymity or 100% offline raw-dump breach audits, live RFC 6238 TOTP 2FA, **synced WebAuthn passkeys** (`ES256`/`EdDSA` across Chrome, Firefox, iOS, and Android) with **FIDO Alliance `CXF` v1.0** portability (`.coyote-cxf` / `.cxf`), a built-in **zero-knowledge OpenSSH `ssh-agent`** (`Ed25519`, `P-256`, `P-384`), zero-disk **`coyote run` / `coyote inject`** developer secret injection with streaming stdout/stderr redaction, serverless **`CYDP1-` Coyote Drop** encrypted secret sharing, multi-vault mobile profiles, SSH key generation/inspection, and encrypted attachments up to **12 MB**.
- **`O(1)` at 100,000+ Items & Zero Lock-In:** Primary-key delta sync and `O(1)` single-item mutations scale cleanly past 50k–131k items, with built-in KeePass (`.kdbx` v3/v4) and 1Password (`.1pux`) import and export.

---

## How Coyote Compares

| Capability | Hosted Cloud Vaults | KeePass (`.kdbx` 4.x) | Coyote |
| :--- | :--- | :--- | :--- |
| **Account & Server Trust** | Mandatory vendor account; vendor hosts encrypted vault & access logs | None (local file) | **None:** BYO folder (iCloud, Dropbox, OneDrive, Syncthing, NAS, or offline) |
| **What Sync Providers See** | Account graph, vault activity timestamps, item/attachment sizes | Single `.kdbx` file whose byte length & mtime track vault growth | **Uniform `512 KiB` blind `.bin` pool** (`Quantum: 8` + CSPRNG decoy chaff) |
| **In-Memory & Bulk-Read Defense** | Unlocked state cached in client process; no bulk-read circuit breaker | Full XML tree (titles, URLs, usernames, notes) in single-process RAM | **Process-isolated `coyoted`:** 1-row on-demand decrypt + **`10-in-10s` anti-harvesting cold-lock** & amber tray cue |
| **Key Hierarchy & Rotation** | Master Password + static Secret Key managed via vendor servers | Composite key hashes directly into payload key; password change rewrites whole file | **LUKS-style key wrapping (up to 16 local slots):** rotate passwords or revoke YubiKeys/biometrics without re-encrypting items |
| **Multi-Device Conflict Handling** | Server-arbitrated item revisions | Whole-file or whole-entry wall-clock merge; shared master credentials | **Field-level HLC CRDTs** + independent per-device unlock slots |
| **Post-Quantum Folder Sharing** | Classical RSA/ECDH (or none) | None (symmetric file only) | **Hybrid `X25519` + `ML-KEM-1024` (FIPS 203)** with forward-secure member revocation |
| **Duress / Seizure Protection** | Manual account deletion or none | None native | **Emergency Distress PIN** (bricks local keys & SQLite headers; preserves clean-device `CYQ1` recovery) |
| **Paper Recovery Kit** | Vendor-coupled Secret Key sheet | Raw keyfile copy | **Passwordless 37-byte `CYQ1` QR** (zero offline password oracle; survives password changes) |
| **Social / Emergency Access** | Vendor-brokered account takeover | None | **Post-quantum `M-of-N` Shamir (`0x07` blind capsule + 4-word SAS + causal timer + clean-slate cutover)** |
| **Aliases & Offline Breach Audits** | Cloud-coupled add-ons | Third-party plugins | **Built-in SimpleLogin aliases + HIBP `k`-anonymity & zero-network raw-dump search** |

*(Trade-off: A fresh Coyote cache pre-allocates decoy buckets—~1 MiB locally and `4 MiB` in the blind sync pool—to mask vault size from day one, and browser autofill pairs strictly through a local Native Messaging bridge to `coyoted` rather than syncing decrypted vault databases into a cloud browser session.)*

---

## How Coyote Protects Your Vault

![How Coyote Protects Your Vault & Items](docs/architecture.webp)

---

## How Trusted Contact Emergency Recovery Works

Even if you lose every enrolled device, forget your Master Password, **and** lose your printed `CYQ1` Recovery Kit at the same time, Coyote can recover your vault on a clean device through trusted friends, family, or a partner—**without ever giving your contacts access to your vault or trusting a central server**:

![How Trusted Contact Emergency Recovery Works](docs/trusted-contact-recovery.webp)

1. **One-Time Setup (`2-of-3` Default or `1-of-1` Partner Mode):** Contacts export public-only `.coyote-contact` cards (`X25519 + ML-KEM-1024`). Coyote writes a uniform `512 KiB` `0x07` Emergency Capsule into your Vault Data Folder—wrapping bootstrap keys under a random 256-bit `K_emg` split via `GF(2^8)` Shamir Secret Sharing into per-contact post-quantum grants—and issues `CYGI1` Guardian Invites carrying only the 256-bit `K_loc` capsule locator. Rotating your Master Password or `CYQ1` Recovery Kit automatically keeps enrolled contacts valid with zero re-invitation.
2. **4-Word SAS Verification & Cancelable Waiting Period:** On a clean device, pointing Coyote at your synced Vault Data Folder generates an ephemeral post-quantum recovery keypair, a `CYER1` request token, and a **4-word EFF Short Authentication String (SAS)**. Contacts verify the 4 words out-of-band (by voice or in person) before starting the owner-configured waiting timer (`48h` default; `0h / 24h / 48h / 72h`), which resists backward clock rollback and can be canceled in one click if unauthorized.
3. **Zero-Collusion Threshold Combine & Clean-Slate Cutover:** Once the waiting timer elapses, 1 contact releases `CYEL1` so the clean device locates `0x07` and issues individual `CYEC1` share tickets (omitting the bootstrap ciphertext so even all `N` contacts colluding can never recover your vault without your Vault Data Folder). After `M` contacts return `CYRS1` shares, Coyote reconstructs your personal items, 12 MB attachments, and PQ shared folders, **immediately cuts over** to a brand-new Master Password, 512-bit `.key`, `CYQ1` kit, fresh `<blind_channel_id>`, and refreshed `0x07` (`policy_epoch + 1`), and purges the old channel.

---

## Install Coyote Desktop, Browser Extensions & Mobile Apps

### Single-File Desktop Installers for macOS (`.dmg`), Windows (`-setup.exe`), and Linux (`.deb`)

Download the installer for your platform from [GitHub Releases](https://github.com/mashariqk/coyote/releases). Each single-file package bundles **Coyote Vault**, the background daemon (`coyoted`), the Native Messaging browser bridge (`coyote-nm-host`), and the full-hardware `coyote` CLI together with zero binary juggling:

- **macOS (Apple Silicon M1–M4+):** `coyote-v0.2.10-aarch64-apple-darwin.dmg` (signed & Apple-notarized; drag **Coyote Vault** to `/Applications`)
- **macOS (Intel):** `coyote-v0.2.10-x86_64-apple-darwin.dmg` (signed & Apple-notarized; drag **Coyote Vault** to `/Applications`)
- **Windows (x86_64):** `coyote-v0.2.10-x86_64-pc-windows-msvc-setup.exe` (per-user installer into `%LOCALAPPDATA%\Programs\Coyote Vault` with Start Menu and Desktop shortcuts; no administrator prompt required)
- **Linux (Debian / Ubuntu `.deb`):** `coyote-v0.2.10-x86_64-unknown-linux-gnu.deb` or `coyote-v0.2.10-aarch64-unknown-linux-gnu.deb` (`sudo apt install ./coyote-*.deb`, installing `/usr/bin/coyote-vault`, `/usr/bin/coyote`, `/usr/bin/coyote-nm-host`, bundled `coyoted`, and the desktop launcher)

On macOS, to expose the bundled `coyote` CLI on your terminal `PATH`:

```bash
ln -sf "/Applications/Coyote Vault.app/Contents/MacOS/coyote" /usr/local/bin/coyote
```

<details>
<summary><strong>Build & Package from Source (Zero <code>npm</code> / Node.js)</strong></summary>

The desktop app runs in an isolated Cargo workspace (`apps/coyote-desktop/src-tauri`) with **zero `npm` or Node.js runtime dependencies** and automatically launches `coyoted` in the background.

#### Prerequisites
- **Rust `1.92+`** (Edition 2024). SQLite is bundled statically.
- **Linux only:** install WebKitGTK/Tauri system headers, `zenity` (or `kdialog`) for native file dialogs, and `wl-clipboard` (Wayland) or `xclip` (X11) for clipboard scrubbing:
  ```bash
  sudo apt-get update && sudo apt-get install -y \
    libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf pkg-config libudev-dev zenity wl-clipboard xclip
  ```

#### Build & Launch (`--release`)

Always build in `--release` mode (`Argon2id` at 256 MiB is intentionally slow in unoptimized debug builds):

```bash
# 1. Build the background daemon (`coyoted`), Native Messaging host (`coyote-nm-host`), and CLI (`coyote`)
cargo build --release

# 2. Launch the Coyote Desktop App (auto-discovers ./target/release/coyoted)
cargo run --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --locked --release
```

#### Build Local Single-File Installers & Browser Extensions

```bash
# Standalone binary (apps/coyote-desktop/src-tauri/target/release/coyote-desktop)
cargo build --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --locked --release

# macOS .dmg installer (defaults to host architecture, or pass x86_64-apple-darwin to cross-compile)
bash scripts/package-macos-dmg.sh --build

# Windows single-file NSIS setup.exe (requires NSIS makensis.exe)
pwsh -NoProfile -File scripts/package-windows-installer.ps1 -Build

# Linux single-file .deb package (requires dpkg-deb)
bash scripts/package-linux-deb.sh --build
```

</details>

### Browser Extensions (Chrome / Brave / Edge / Arc / Vivaldi & Firefox / LibreWolf)

Pre-built extension archives (`coyote-v0.2.10-chrome-extension.zip` and `coyote-v0.2.10-firefox-extension.xpi`) are attached to every [GitHub Release](https://github.com/mashariqk/coyote/releases), or you can generate ready-to-load unpacked bundles and archives locally from source:

```bash
rustup target add wasm32-unknown-unknown
bash scripts/package-browser-extensions.sh
# Outputs:
#   target/extensions/coyote-chrome-extension/   (+ coyote-chrome-extension.zip)
#   target/extensions/coyote-firefox-extension/  (+ coyote-firefox-extension.xpi)
```

1. **Load & Register in Chrome / Chromium / Brave / Edge / Arc / Vivaldi:**
   - Open `chrome://extensions` (or `brave://extensions` / `edge://extensions`), enable **Developer mode**, click **Load unpacked**, and select `target/extensions/coyote-chrome-extension` (or an extracted `coyote-v0.2.10-chrome-extension.zip` folder).
   - Copy the 32-character **Extension ID** shown on the extension card (or click **Copy Extension ID** inside the Coyote toolbar popup).
   - Register the Native Messaging host either in **Coyote Desktop** (`⌘,` / `Ctrl+,` -> **Browser Extension** -> paste the Extension ID -> **Install Native Host**) or via CLI:
     ```bash
     coyote browser install-host --chrome-extension-id <YOUR_32_CHAR_EXTENSION_ID>
     # If running from a local source build, also pass: --host-binary "$PWD/target/release/coyote-nm-host"
     ```
2. **Load & Register in Firefox / LibreWolf:**
   - Register the Native Messaging host once (automatically allowing Firefox's fixed add-on ID `security@coyotevault.com`):
     ```bash
     coyote browser install-host
     # If running from a local source build, also pass: --host-binary "$PWD/target/release/coyote-nm-host"
     ```
   - Open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on…**, and select `target/extensions/coyote-firefox-extension/manifest.json` or `coyote-firefox-extension.xpi` *(for permanent unsigned local installs, use Firefox Developer Edition / Nightly / LibreWolf with `xpinstall.signatures.required = false` in `about:config`)*.
3. **Pair with Your Unlocked Vault:**
   - Generate a 120-second 4-word pairing phrase in **Coyote Desktop** (`Preferences -> Browser Extension -> Pair New Browser`) or via `coyote browser pair`, paste the 4 words into the browser extension popup, and click **Pair Extension**.

<details>
<summary><strong>Build &amp; Run Mobile Apps from Source (iOS &amp; Android via Rust <code>UniFFI</code>)</strong></summary>

Both mobile apps keep **100% of vault cryptography, SQLite caching, `512 KiB` blind-pool sync, Velocity Guard, Distress PIN, and Trusted Contact recovery in Rust** (`crates/vault-uniffi`), exposing thin native SwiftUI and Jetpack Compose UIs with identical 4-tab workspaces and OS AutoFill extensions.

#### iOS (`CoyoteVault` + Embedded `CoyoteAutoFill` Extension)

- **Prerequisites:** macOS with **Xcode 16+** (`iphoneos` & `iphonesimulator` SDKs active via `sudo xcode-select -s /Applications/Xcode.app/Contents/Developer`) and `xcodegen` (`brew install xcodegen`).
- **1. Build `CoyoteMobileCore.xcframework` & Refresh Swift `UniFFI` Bindings:**
  ```bash
  bash scripts/build-ios-xcframework.sh
  ```
  Compiles `crates/vault-uniffi` for physical iPhones (`aarch64-apple-ios`) and universal iOS Simulators (`aarch64-apple-ios-sim` + `x86_64-apple-ios`), regenerates `apps/coyote-ios/Generated/coyote_mobile.swift`, and outputs `apps/coyote-ios/Frameworks/CoyoteMobileCore.xcframework`.
- **2. Generate `CoyoteVault.xcodeproj` & Run:**
  ```bash
  cd apps/coyote-ios
  xcodegen generate
  open CoyoteVault.xcodeproj
  ```
  In Xcode's **Signing & Capabilities**, select your Apple **Team** on both the `CoyoteVault` and `CoyoteAutoFill` targets (`CoyoteAutoFill` is an iOS App Extension embedded inside the single **Coyote Vault** app bundle and shares the `group.com.coyotevault.shared` App Group + `com.coyotevault.shared` Keychain group). Select an iOS 17+ Simulator or connected iPhone, press **`⌘R`**, and enable system-wide AutoFill under **Settings -> General -> AutoFill & Passwords -> Coyote AutoFill**.

#### Android (`Coyote Vault` `.apk` + `CoyoteAutofillService`)

- **Prerequisites:** **Android Studio** (Android SDK Platform 35, Android NDK installed under *SDK Manager -> SDK Tools -> NDK (Side by side)*, and JDK 17) plus `cargo-ndk` (`cargo install cargo-ndk`).
- **1. Cross-Compile Rust JNI `.so` Libraries & Refresh Kotlin `UniFFI` Bindings:**
  ```bash
  export ANDROID_NDK_HOME="$HOME/Library/Android/sdk/ndk/$(ls "$HOME/Library/Android/sdk/ndk" | sort -V | tail -n1)"
  bash scripts/build-android-jni.sh
  ```
  Compiles `libcoyote_vault_uniffi.so` for `arm64-v8a` (physical phones) and `x86_64` (Android Emulator) into `apps/coyote-android/app/src/main/jniLibs/` and regenerates `apps/coyote-android/app/src/main/java/uniffi/coyote_mobile/coyote_mobile.kt`.
- **2. Build & Install:**
  - **Android Studio:** Open `apps/coyote-android`, choose an API 28+ (Android 9–15) device or emulator, and click **Run (`▶`)**.
  - **CLI (`gradle` + `adb`):**
    ```bash
    cd apps/coyote-android
    gradle assembleDebug
    adb install -r app/build/outputs/apk/debug/app-debug.apk
    ```
  - Enable system-wide AutoFill under **Settings -> Passwords, passkeys & accounts -> Coyote Vault** (or tap **Enable Coyote System AutoFill** inside the app's **Security & Sync** tab).

</details>

---

## Feature Highlights

### 1. Everyday Desktop Workflow & Menu-Bar Quick Access
- **3-Pane Spatial Workspace & Themes:** Tactile 3-pane layout with single-screen onboarding, constant-DOM virtualized scrolling and `O(1)` point updates for 50k–131k-item vaults, button-free item rows paired with elevated single-click-copy Inspector cards, universal offline site/brand icons with one-click **Regenerate Icon**, unsaved-draft navigation warnings, **Auto / Light / Dark** themes, and lock-gated `⌘,` (`Ctrl+,`) **Preferences**.
- **Standalone Menu-Bar Quick Access & Mini Windows:** Resident macOS Menu Bar / Windows & Linux System Tray icon opens a floating **Quick Access** launcher—keeping the main window hidden—with concealed secret copy, persistent 30-second live 2FA reveal, `Open in Browser`, floating single-item `Mini Window`, or `Open in App`.
- **Rich Item Categories & Instant Structured Search:** Logins (with default `https://` URL normalization), Payment Cards, Secure Notes, Identities, SSH Keys (`Ed25519`, `ECDSA P-256`, `ECDSA P-384`), API Credentials, custom fields, 20-entry CRDT password history, and 12 MB encrypted attachments. Pre-indexed conjunctive search with cached `Intl.Collator` sort indices supports `tag:`, `in:`, `type:`, `has:2fa`, `has:files`, `is:fav`, `is:active`, and `is:expired`, plus sorting by title, modified time, category, or exact byte size.
- **Activity-Aware Backgrounding & Cadence Guards:** Pressing `⌘Q` scrubs revealed DOM fields and keeps Coyote ready in the menu bar—locking automatically on OS screen lock/sleep or after `20` minutes of system-wide input inactivity, while full application quit (`Quit Coyote Completely` / Dock `Quit`) terminates `coyoted` and cold-locks cleanly. Includes a dual-icon header lock capsule—**Quick Lock** (`⌘L`) alongside an icy **Deep Lock** (`⌥⌘L`, requiring Master Password)—and a configurable **7-day or 30-day Master Password cadence** so biometrics stay convenient without letting your password go forgotten.

### 2. Active Threat, Harvesting & Coercion Defense
- **Zero-Knowledge UI & Concealed Native Clipboards:** The WebView enforces `connect-src 'none'` and `contentProtected: true` and never holds the `DEK` or a SQLite handle. Secrets copy directly from `coyoted` into concealed OS pasteboards (excluding clipboard history/cloud sync and auto-clearing on a timer or lock).
- **`10-in-10s` Anti-Harvesting Velocity Guard, Tray Ring & System Chime:** `coyoted` tracks distinct secret-bearing reads in a `10s` monotonic window (excluding normal metadata browsing) and triggers a configurable `0%`-idle-CPU `2s` amber tray ring and OS system chime (both on by default, with native OS chime selection in Preferences) on every secret access. On target #10, Coyote blocks decryption, records `DEK`-encrypted forensics for the 9 accessed items (tracking `Rotated ✓` as you update them), scrubs clipboards, and cold-locks.
- **Permanent Two-Factor Unlock & Step-Up Gates:** Every human/YubiKey slot permanently pairs the Master Password with a 512-bit Device Key (`.key`); YubiKey OTP and FIDO2 `hmac-secret` add third-factor hardware presence. Bulk operations (`Lookout` health scans and vault exports) require explicit cryptographic Step-Up verification.
- **Emergency Distress PIN:** Verifiable non-destructively anytime (`Verify Remembered PIN…` / `coyote distress verify`). Under duress, entering the Distress PIN destroys verified keychain, biometric, and `.key` credentials, unconditionally shreds local SQLite unlock headers (`PRAGMA secure_delete = ON` + `WAL` truncation), self-destructs its verifier, and returns an opaque authentication error without touching your Vault Data Folder.

### 3. Blind BYO-Cloud Sync & Post-Quantum Shared Folders
- **Mandatory Vault Data Folder & Private Cache:** Every vault pairs a user-selected Vault Data Folder with a private local SQLite cache in `0700` `state_dir/vaults/`. Both personal vaults and shared folders sync through flat `<blind_channel_id>/<object_id>.bin` pools of uniform `512 KiB` (`524,288`-byte) AEAD objects quantized to multiples of `8` with at least `3` decoys—hiding operation kinds, attachment boundaries, and item counts from cloud providers.
- **Immutable 37-Byte `CYQ1` Recovery Kit & Post-Quantum Trusted Contacts:** A single 37-byte QR/text code (`version = 1` + 256-bit `recovery_seed` + `CRC-32`) pairs new devices and recovers from lost local device keys via `"Connect Existing Vault Folder"`. Master Password rotation re-wraps only the blind pool's two-layer Setup Capsule under a fresh `.bin` filename without reprinting your paper kit, while optional `M-of-N` Shamir **Trusted Contact Emergency Recovery** (`0x07` blind capsule + 4-word SAS + causal waiting period) protects against total loss of both password and paper kit.
- **Hybrid Post-Quantum Shared Folders:** Share folders using hybrid `X25519` + `ML-KEM-1024` (FIPS 203) key encapsulation with anonymous recipient grants, grantless `0x05` single-item delta updates, and forward-secure epoch key rotation on member revocation.

### 4. Email Aliases, Breach Intelligence & Portable Migration
- **SimpleLogin Email Aliases:** Auto-saves and verifies your BYOK API key on blur (loading destination mailboxes immediately with zero manual refresh/save steps) and generates random (`word`/`uuid`) or custom signed-suffix SimpleLogin aliases directly inside the Login Composer—complete with advanced domain filtering (`Custom` vs `Public`), multi-mailbox forwarding, custom `From:` display names, editable alias notes, and `?hostname=` redaction by default.
- **HIBP Online `k`-Anonymity & Offline Raw-Dump Audits:** Opt-in `Lookout` breach scans check deduplicated password hashes via padded, shuffled HIBP `k`-anonymity range queries or a zero-`mmap` positioned-read local HIBP raw dump, cross-reference domains against the HIBP breach catalog, and support paced BYOK email breach checks.
- **Multi-Format Import & Export (`.kdbx`, `.1pux`, `.csv`, `.coyote-cxf` / `.cxf`):** Preview (`--dry-run`) and atomically import up to `131,072` entries per archive from KeePass (`.kdbx` v3.1/v4.x) and 1Password (`.1pux`), exchange synced passkeys via **FIDO Alliance `CXF` v1.0** (encrypted `.coyote-cxf` or standard `.cxf` JSON across Desktop, CLI, iOS, and Android), or export anytime to encrypted **KeePass KDBX 4.0**, **1Password `.1pux`**, or disclosure-guarded **RFC 4180 `.csv`**.
- **Zero-Disk Developer Secret Injection (`coyote run` / `coyote inject`):** Inject `coyote://<item>/<field>` secrets directly into child processes without `.env` plaintext files on disk—enforcing `HarvestMonitor` + Step-Up checks, blocking `LD_PRELOAD`/loader-hijack variables, scrubbing leaked raw and Base64 secret bytes from streaming stdout/stderr (`[REDACTED BY COYOTE]`), and rendering single-pass non-recursive `0600` config files via `coyote inject`.

### 5. Zero-Knowledge Browser Extensions (Chrome & Firefox) & `UniFFI` Mobile Apps (iOS & Android)
- **Native Messaging Browser Firewall (`coyote-nm-host`) & Pure-Rust WASM Classifier:** Manifest V3 extensions for **Chrome/Brave/Edge** and **Firefox** (`apps/coyote-extension`) hold **zero** vault databases, `DEK`s, `.key` files, or cipher logic. A pure-Rust `wasm32-unknown-unknown` classifier (`crates/vault-browser-wasm`, enforcing `#![forbid(unsafe_code)]` on non-`wasm32` and `classifier`, `#![deny(unsafe_code)]` on `wasm32`, and zero `unsafe {}` blocks outside its 3 `#[unsafe(no_mangle)]` exports) scores login/2FA fields and filters `0x0` / invisible CSS honeypots, while `#![forbid(unsafe_code)]` `coyote-nm-host` (`<= 64 KiB` inbound / `<= 256 KiB` outbound frames) enforces the browser-supplied extension origin (`argv`) and forwards WebCrypto `HMAC-SHA256`-authenticated requests to `coyoted` (paired via a `120s` 4-word EFF pairing ticket in Desktop Preferences or `coyote browser pair`, subject to the `10-in-10s` Velocity Guard, and wiped automatically on Emergency Distress PIN).
- **100%-Rust `UniFFI` iOS & Android Apps (`crates/vault-uniffi`):** Thin **SwiftUI** (`apps/coyote-ios` + `ASCredentialProviderViewController`) and **Jetpack Compose** (`apps/coyote-android` + `CoyoteAutofillService`) UI shells keep 100% of vault cryptography, SQLite storage, `512 KiB` blind-pool sync (over iOS security-scoped iCloud Drive folders and Android Storage Access Framework `DocumentFile` trees), signed Android APK certificate binding (`android://<64-hex-sha256>@<package>`), `< 20 MB` RAM split-secret biometric AutoFill slots, `10-in-10s` Velocity Guard, Distress PIN, and Trusted Contact Emergency Recovery inside memory-safe Rust (`#[forbid(unsafe_code)]` on `keystore`, `mobile_sync`, `controller`, `models`, and `coyote-uniffi-bindgen`, with zero handwritten `unsafe {}` outside `uniffi::setup_scaffolding!` FFI bindings).

---

## Philosophy: Why Build This Now?

In today's era of agentic coding, there is zero excuse not to have an open-source password manager that can genuinely do it all.

For too long, picking a password manager has meant choosing which trade-off you hate least: clunky local tools frozen in time, or bloated commercial vaults where simple, obvious features sit trapped in backlog purgatory for months—or years. At the exact same time, most of the industry still treats **post-quantum cryptography (PQC)** like a problem for next decade, ignoring the reality that *"harvest now, decrypt later"* traffic capture is already underway.

**Coyote** starts from three convictions:

1. **Simple features shouldn't wait months or years to exist.** With a clean, headless Rust engine and modern agentic development workflows, quality-of-life improvements can go from idea to merged code in days—without turning the codebase into spaghetti.
2. **Post-quantum cryptography should be the baseline, not an enterprise upsell.** Every Coyote vault initializes with hybrid classical + NIST FIPS 203 (`X25519` + `ML-KEM-1024`) identity keys and key-committed `XChaCha20-Poly1305` + `BLAKE3` encryption from day one.
3. **Speed only counts if the security is ironclad.** Moving fast on features requires non-negotiable guardrails in the core: zero `unsafe` Rust, zero plaintext metadata on disk, RAM-pinned secret keys, and automated tamper tests gating every change.

Right now, this is just a start—a drop in the ocean. Let's see where it goes.

---

## Security & Cryptographic Foundation

- **100% Safe, Panic-Free Core:** `crates/vault-core` enforces `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/`panic!()`, and zero unchecked slice indexing.
- **Memory & Disk Hygiene:** 64 KiB page-isolated RAM pinning (`mlock`/`VirtualLock`), deterministic `zeroize` before unlock, `PRAGMA secure_delete = ON`, `PRAGMA wal_checkpoint(TRUNCATE)`, and Unix `RLIMIT_CORE = 0`.
- **Approved Primitives Only:** `Argon2id` (256 MiB, `t=3`, `p=4`), `BLAKE3` (`blake3::derive_key` unlock-time domain subkeys and 32-byte key commitments), `XChaCha20-Poly1305` (`cipher_suite = 0x01`, fresh 24-byte `XNonce` for all vault item records, synced integration settings, 64 KiB file blocks, and shared-folder bundles), `HKDF-SHA384` + single-use `AES-256-GCM` subkeys (exclusively for key-slot/manifest wrapping, `512 KiB` blind-pool outer transport framing, and local IPC envelopes), and hybrid `X25519` + `libcrux-ml-kem` (`ML-KEM-1024`).

See [`SECURITY.md`](SECURITY.md) and [`docs/architecture/CURRENT_ARCHITECTURE.md`](docs/architecture/CURRENT_ARCHITECTURE.md) for threat-model boundaries, binary wire specifications, and private vulnerability disclosure.

---

## Repository Layout & Roadmap

```text
coyote/
├── apps/
│   ├── coyote-desktop/     # Isolated Tauri v2 desktop UI (zero npm)
│   ├── coyote-extension/   # Chrome & Firefox MV3 WebExtension (zero npm, zero vault crypto)
│   ├── coyote-ios/         # Thin SwiftUI iOS app + AutoFill extension (UniFFI bindings)
│   └── coyote-android/     # Thin Jetpack Compose Android app + AutofillService (UniFFI bindings)
├── crates/
│   ├── vault-core/         # Headless zero-knowledge, PQC, autofill origin, O(1) index & SQLite engine
│   ├── vault-integrations/ # Open-core HIBP, raw-dump & SimpleLogin providers
│   ├── vault-daemon/       # `coyoted` daemon, biometrics, browser pairing, Velocity Guard & AEAD IPC
│   ├── vault-cli/          # Headless `coyote` CLI & archive import dispatcher
│   ├── vault-nm-host/      # `coyote-nm-host` Native Messaging stdio firewall proxy
│   ├── vault-browser-wasm/ # Pure-Rust `wasm32-unknown-unknown` DOM form & honeypot classifier
│   └── vault-uniffi/       # Isolated UniFFI mobile Rust controller (zero handwritten unsafe)
├── docs/                   # Architecture & Trusted Contact recovery graphics & living specs
├── AGENTS.md               # Contributor & verified-commit policy
└── SECURITY.md             # Security boundaries & disclosure policy
```

- [x] **Phase 1–3:** Core PQC engine, 16-slot key wrapping, quantized chaff, `O(1)` 100k-item delta sync, PQC shared folders, 12 MB encrypted file blocks, TOTP, rich item types, CRDT password history, `coyoted` daemon with `10-in-10s` Velocity Guard & Distress PIN, SimpleLogin & HIBP integrations, Trusted Contact Emergency Recovery, and single-file macOS/Windows/Linux desktop installers.
- [x] **Phase 4:** Origin-bound Native Messaging browser extensions (Chrome/Chromium & Firefox via `coyote-nm-host` + pure-Rust WASM) and `UniFFI`-backed iOS (SwiftUI) & Android (Jetpack Compose) apps.
- [ ] **Phase 5:** Safari App Extension wrapper and WebAuthn Passkey provider extensions.

---

## CLI & Power-User Reference

Pre-built CLI + daemon archives are published on GitHub Releases (`Standard` static musl/native, `Full Hardware -fido2`, or `Minimal --no-default-features`), or install via Cargo:

```bash
cargo install coyote-vault-cli --locked
cargo install coyote-vault-daemon --locked
cargo install coyote-vault-nm-host --locked
# Add --features fido2-hid on coyote-vault-cli and coyote-vault-daemon if using direct USB HID --yubikey-fido2
```

Verify downloaded release installers and archives before running:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify coyote-v0.2.10-aarch64-apple-darwin.dmg -R mashariqk/coyote
gh attestation verify coyote-v0.2.10-x86_64-unknown-linux-musl.tar.gz -R mashariqk/coyote
```

<details>
<summary><strong>Expand Full CLI Command Reference</strong> (all secrets prompted via echo-disabled TTY)</summary>

```bash
# Vault initialization & unified folder connection (OS keychain or 0600 disk keyfile)
coyote init --data-dir /path/to/vault-data-folder --keychain
coyote init --data-dir /path/to/vault-data-folder --no-keychain
coyote init --data-dir /path/to/vault-data-folder --keychain --yubikey-slot 2
coyote init --data-dir /path/to/vault-data-folder --keychain --yubikey-fido2  # requires --features fido2-hid
coyote connect --data-dir /path/to/vault-data-folder [--code-file recovery.txt] [--keychain | --no-keychain]
coyote profiles

# Everyday item CRUD, TOTP, and password history
coyote add --title "GitHub" --username "alice" --url "https://github.com" --totp
coyote add --title "Personal Card" --item-type payment-card --cardholder "Alice" --brand Visa
coyote add --title "Private Note" --item-type secure-note
coyote list [--folder <UUID>] [--item-type login|payment-card|secure-note|identity|ssh-key|api-credential]
coyote get <ITEM_UUID> [--reveal | --password-only]
coyote update <ITEM_UUID> --title "Renamed" --keep-password
coyote totp <ITEM_UUID> [--code-only]
coyote history <ITEM_UUID> [--reveal | --clear]
coyote trash list | item <ITEM_UUID> | restore <ITEM_UUID> | empty
coyote delete <ITEM_UUID>

# Unlock slots, master password rotation, 512-bit .key backup & CYQ1 Recovery Kit
coyote rotate-password
coyote slot list
coyote slot add --label "Backup YubiKey" --yubikey-slot 2 --new-yubikey-serial <SERIAL> --reuse-current-keyfiles
coyote slot add --label "Emergency Key" --generate-key-file emergency.key
coyote slot revoke <SLOT_UUID> [--allow-active]
coyote keyfile generate emergency.key
coyote keyfile export-backup --out emergency-backup.key
coyote keyfile qr-export [--acknowledge-tradeoff] [--out recovery.txt]
coyote personal-folder create "Work" | list | rename <FOLDER_UUID> "Ops" | delete <FOLDER_UUID>
coyote recovery-kit                         # display the immutable 37-byte CYQ1 QR + text kit
coyote rotate-recovery-kit                  # mint a new seed + cut over to a fresh 8-file 512 KiB channel

# Vault Data Folder sync, Distress PIN, PQC shared folders & encrypted files
coyote sync now
coyote sync compact
coyote distress status
coyote distress set
coyote distress verify
coyote distress clear
coyote export-pubkey --out alice.pub.json
coyote folder create --name "Engineering"
coyote folder invite <FOLDER_UUID> --pubkey bob.pub.json --label "Bob" --out bob.invite.json
coyote folder accept bob.invite.json
coyote folder members <FOLDER_UUID>
coyote folder unshare-item <ITEM_UUID>
coyote folder revoke-member <FOLDER_UUID> --fingerprint <FINGERPRINT> --out rotated.folder.json
coyote folder sync-dir <FOLDER_UUID> [--dir /path/to/shared-data-folder]
coyote file add ./document.pdf [--name "Runbook.pdf"] [--attach <ITEM_UUID>]
coyote file list [--attached-to <ITEM_UUID>]
coyote file save <FILE_UUID> --out ./verified-document.pdf
coyote file replace <FILE_UUID> ./new-document.pdf
coyote file delete <FILE_UUID>

# Migrate or export (.kdbx v4.0 encrypted, 1Password .1pux, or RFC 4180 .csv) & run step-up Lookout audits
coyote lookout [--biometric]
coyote export --format kdbx --out ./coyote-backup.kdbx [--include-trashed] [--biometric]
coyote export --format 1pux --out ./coyote-export.1pux [--include-trashed] [--biometric]
coyote export --format csv --out ./coyote-export.csv [--include-trashed] [--biometric]
coyote import-kdbx Passwords.kdbx [--kdbx-key-file key.bin] [--dry-run] [--include-recycle-bin]
coyote import-1pux Export.1pux [--dry-run] [--skip-archived] [--skip-trashed]

# Background daemon, biometrics & browser Native Messaging bridge
coyote daemon start | status | profiles | unlock [--biometric] | lock [--hard | --require-password] | stop
coyote daemon list | get <ITEM_UUID> [--reveal] | totp <ITEM_UUID>
coyote biometric status | enroll --label "MacBook" | unlock | revoke <SLOT_UUID>
coyote browser install-host [--chrome-extension-id <32_CHAR_ID>] [--firefox-extension-id security@coyotevault.com]
coyote browser pair [--label "Firefox"]
coyote browser list | revoke <PAIRING_UUID>

# Post-quantum Trusted Contact Emergency Recovery (2-of-3 default or 1-of-1 partner mode)
coyote emergency export-contact --out alice.coyote-contact
coyote emergency setup --mode 2-of-3 --cooldown-hours 48 --contact "Alice=alice.coyote-contact" --contact "Bob=bob.coyote-contact" --contact "Carol=carol.coyote-contact" --invite-dir ./invites
coyote emergency status | disable
coyote emergency accept-invite ./invites/contact-1-alice.coyote-guardian
coyote emergency passes | delete-pass <PASS_UUID> | cancel-claim <PASS_UUID>
coyote emergency inspect-request --request-file recovery.cyer1 [--pass-id <PASS_UUID>]
coyote emergency start-claim <PASS_UUID> --request-file recovery.cyer1
coyote emergency approve-locator <PASS_UUID> --request-file recovery.cyer1 --out locator.cyel1
coyote emergency approve-share <PASS_UUID> --challenge-file contact-1.cyec1 --out reply-1.cyrs1
coyote emergency recover --data-dir /path/to/vault-data-folder --request-out recovery.cyer1
coyote emergency recover --data-dir /path/to/vault-data-folder --locator-file locator.cyel1 --challenges-dir ./tickets
coyote emergency recover --data-dir /path/to/vault-data-folder --reply-file reply-1.cyrs1 --reply-file reply-2.cyrs1 --save-kit new-recovery.txt
```

</details>

### Maintainer Release Automation

To cut a verified SSH-signed release locally (updating all three Cargo workspaces—root, isolated Tauri desktop, and isolated `UniFFI` mobile—plus browser extension and iOS/Android manifests, lockfiles, guardrails, and docs, running the 10-stage `full-check.sh` gate, signing the commit on `main`, waiting for `CI` and `CodeQL` to turn green, and only then signing and pushing the annotated `vX.Y.Z` tag and watching `release.yml`):

```bash
./scripts/release.sh vX.Y.Z
# Options: --dry-run | --prepare-only | --skip-checks | --tag-only
```

---

## License & Attribution

Coyote is licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)). Any redistribution in source or binary form must retain `LICENSE` and `NOTICE`.
