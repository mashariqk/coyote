# Coyote

**Zero-knowledge by design. Post-quantum by default. Native desktop app with zero `npm`.**

[![Rust 2024](https://img.shields.io/badge/rust-edition%202024-orange.svg)](https://www.rust-lang.org/)
[![Crates.io](https://img.shields.io/crates/v/coyote-vault-cli.svg)](https://crates.io/crates/coyote-vault-cli)
[![Unsafe Forbidden](https://img.shields.io/badge/vault--core-forbid(unsafe__code)-brightgreen.svg)](#security--cryptographic-foundation)
[![PQC](https://img.shields.io/badge/PQC-X25519%20%2B%20ML--KEM--1024%20(FIPS%20203)-blue.svg)](#how-coyote-protects-your-vault)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](#license--attribution)

Coyote is an open-source, local-first password manager written in Rust. It pairs a clean native desktop UI (Tauri v2, zero Node.js/npm) with a process-isolated background daemon (`coyoted`), OS biometric unlock (Touch ID, Windows Hello, Linux Secret Service), conflict-free multi-device sync, encrypted file attachments, live TOTP authenticators, and hybrid post-quantum (`X25519` + `ML-KEM-1024`) folder sharing.

---

## How Coyote Protects Your Vault

![How Coyote Protects Your Vault & Items](docs/architecture.webp)

---

## Install or Build the Desktop App (Quickstart)

### Install on macOS (`.dmg`), Windows (`-setup.exe`), or Linux (`.deb`)
Download the single-file desktop installer for your platform from [GitHub Releases](https://github.com/mashariqk/coyote/releases)—each installer bundles **Coyote Vault**, the background daemon (`coyoted`), and the full-hardware `coyote` CLI in one package with zero binary juggling:
- **macOS (Apple Silicon M1–M4+):** `coyote-v0.2.6-aarch64-apple-darwin.dmg` (signed & Apple-notarized; drag **Coyote Vault** to `/Applications`)
- **macOS (Intel):** `coyote-v0.2.6-x86_64-apple-darwin.dmg` (signed & Apple-notarized; drag **Coyote Vault** to `/Applications`)
- **Windows (x86_64):** `coyote-v0.2.6-x86_64-pc-windows-msvc-setup.exe` (single-file per-user installer into `%LOCALAPPDATA%\Programs\Coyote Vault` with Start Menu and Desktop shortcuts; no administrator prompt required)
- **Linux (Debian / Ubuntu `.deb`):** `coyote-v0.2.6-x86_64-unknown-linux-gnu.deb` or `coyote-v0.2.6-aarch64-unknown-linux-gnu.deb` (`sudo apt install ./coyote-*.deb`, installing `/usr/bin/coyote-vault`, `/usr/bin/coyote`, and the desktop launcher)

On macOS, to expose the bundled `coyote` CLI on your terminal `PATH`, create a symlink:

```bash
ln -sf "/Applications/Coyote Vault.app/Contents/MacOS/coyote" /usr/local/bin/coyote
```

### Build from Source

The desktop app runs in an isolated Cargo workspace (`apps/coyote-desktop/src-tauri`) with **zero `npm` or Node.js dependencies** and automatically launches `coyoted` in the background.

#### Prerequisites
- **Rust `1.92+`** (Edition 2024). SQLite is bundled statically.
- **Linux only:** install WebKitGTK/Tauri system headers, `zenity` (or `kdialog`) for native file dialogs, and `wl-clipboard` (Wayland) or `xclip` (X11) for clipboard scrubbing:
  ```bash
  sudo apt-get update && sudo apt-get install -y \
    libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf pkg-config libudev-dev zenity wl-clipboard xclip
  ```

### Build & Launch

Always build in `--release` mode (`Argon2id` at 256 MiB is intentionally slow in unoptimized debug builds):

```bash
# 1. Build the background daemon (`coyoted`) and CLI (`coyote`)
cargo build --release

# 2. Launch the Coyote Desktop App (auto-discovers ./target/release/coyoted)
cargo run --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --locked --release
```

To build a standalone desktop binary—or package a self-contained single-file installer locally (`.dmg` on macOS, `-setup.exe` on Windows, `.deb` on Debian/Ubuntu):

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

### What You Get in the UI
- **Mandatory Vault Data Folder & Private Local Cache:** Every vault is created against a user-chosen Vault Data Folder (inside iCloud Drive, Dropbox, OneDrive, Syncthing, a NAS, or a local directory for single-device storage). Coyote manages each `.vault` SQLite file privately inside its local `0700` state directory and watches the Vault Data Folder automatically while unlocked—with zero opt-in sync setup or loose `.vault` file juggling.
- **Permanent Two-Factor Unlock (`.key` Never Removable):** Every human and YubiKey unlock slot permanently requires both the Master Password and a nonzero 512-bit (`64-byte`) Device Key sealed in macOS Keychain, Windows DPAPI, or Linux Secret Service (or an explicit `0600` `.key` file strictly isolated outside any Vault Data Folder). YubiKey OTP and FIDO2 `hmac-secret` add third-factor hardware presence and never replace `.key`.
- **One Immutable 37-Byte `CYQ1` Recovery Kit:** A 37-byte `CYQ1` payload (`version = 1` + 256-bit `recovery_seed` + IEEE `CRC-32`, zero password bytes on paper) pairs new devices and recovers from lost local device keys through a single unified `"Connect Existing Vault Folder"` flow (`data_dir` + `CYQ1` + current Master Password). Routine Master Password changes re-wrap the Data Folder's two-layer password-bound Setup Capsule under a fresh `.bin` filename, rejecting the old password immediately while keeping your printed `CYQ1` sheet valid. Rotating the Recovery Kit mints a new seed and cuts over to a new blind channel directory.
- **Biometric & Hardware Unlock:** Touch ID, Windows Hello, Linux fingerprint/Polkit, YubiKey OTP, and FIDO2 `hmac-secret` add convenience or hardware presence without weakening the mandatory 512-bit Device Key.
- **Rich Vault Items & Live 2FA:** Logins, Payment Cards, Secure Notes, Identities, SSH Keys, API Credentials, custom fields, live RFC 6238 TOTP codes, and 20-entry CRDT password history.
- **Native 3-Pane Spatial UX, Standalone Quick Access, `⌘,` Preferences & Menu Bar Backgrounding:** A tactile 3-pane workspace with zero-scroll single-screen onboarding, clean uncluttered list rows with progressive batched scrolling for multi-thousand-item vaults, elevated single-click-copy Inspector field cards, vibrant category squircles, 1-click **Auto / Light / Dark** appearance modes, `⌘,` (`Ctrl+,`) **Preferences** (exposing General preferences anytime while strictly gating vault security/sync/migration tabs until unlocked), and a resident macOS Menu Bar / Windows & Linux System Tray icon (`Quick Access`, `Open Coyote Vault`, `Preferences…`, `Lock Vault`, `Lock & Require Master Password`, `Quit Coyote Completely`). Triggering `Quick Access` from the menu bar opens a standalone floating launcher—without opening the main app behind it—where selecting an item shows just that item with one-click secret copy, persistent 2FA reveal with live 30-second rollover, `Open in Browser`, `Mini Window` (floating single-item card), or `Open in App`. Pressing `⌘Q` (or closing the window) scrubs transient revealed fields and keeps Coyote ready in the menu bar—locking automatically when your OS screen locks or sleeps (enabled by default, configurable in Preferences) or once system-wide keyboard/mouse/trackpad activity ceases for your configured inactivity limit (`20` minutes by default), while offering one-click **Lock & Require Master Password** (`⌥⌘L`) and a mandatory **1-week or 1-month Master Password cadence** (with a `< 2 days` homepage countdown reminder so biometrics stay convenient without letting your Master Password go stale).
- **Instant Structured Search & Sort by Size:** Pre-indexed multi-token search matches titles, website domains/URLs, usernames, tags (`tag:` / `#`), personal & shared folders (`in:`), item categories (`type:`), custom-field labels, and live credential status (`has:2fa`, `has:files`, `is:fav`, `is:active`, `is:expired`)—badging expired Payment Cards and API Credentials automatically, excluding trashed records and expired Quick Access hits by default, and supporting deterministic sorting by title, update date, item type, or exact byte size (`Size (Largest First)` / `Size (Smallest First)`).
- **Encrypted Files (Up to 12 MB) & Uniform `512 KiB` (`Quantum: 8`) Blind Object Pool:** Store standalone files or login attachments (up to 12 MB each in 64 KiB AEAD blocks). Personal and shared sync channels use flat `<blind_channel_id>/<object_id>.bin` pools of magic-free, uniformly sized `512 KiB` (`524,288`-byte) objects quantized to multiples of `8` with at least `3` pure CSPRNG chaff objects (`4 MiB` initial pool) and forward-compatible `u32` `object_bytes` anchors. Cloud providers cannot distinguish Setup Capsules, batched CRDT delta shards, checkpoints, content-addressed attachment slices, and decoys by filename, subdirectory, or byte length.
- **Anti-Harvesting Velocity Guard, Tray Activity Ring & Compromised-Item Forensics:** Because Coyote decrypts records on demand without holding a decrypted vault blob in RAM, `coyoted` monitors secret-bearing reads in a `10s` monotonic sliding window (`10` distinct secret targets—items or standalone files, with attachments grouped under their parent item—and live TOTP codes fetched only on explicit reveal or copy gestures so normal browsing never triggers false positives) while driving a `0%`-idle-CPU `2s` `#F59E0B` amber menu-bar/tray activity ring via `WatchVaultActivity`. If a compromised client attempts rapid bulk secret harvesting, Coyote blocks target #10 before decrypting its record or file chunks, persists a `DEK`-encrypted forensic incident for the 9 prior targets (automatically tracking `Rotated ✓` as you update passwords or files), scrubs active OS clipboards and DOM nodes, and immediately cold-locks the vault so your Master Password is required.
- **Open-Core Breach Intelligence & Email Aliases:** Inside `Lookout`, opt-in **Check Data Breaches** checks deduplicated password hashes via HIBP `k`-anonymity range lookups (`Add-Padding: true`, `:0` decoy filtering, CSPRNG prefix shuffling) or a zero-`mmap` positioned-read offline HIBP raw dump (`Preferences -> Integrations`), cross-references active login domains against the public HIBP site breach catalog, supports paced cancellable BYOK email breach checks, and caches non-secret BLAKE3-keyed results inside encrypted vault metadata. In the Login Composer, a draft-preserving **Alias** popover generates random (`word`/`uuid`) or custom signed-suffix SimpleLogin aliases (with `?hostname=` redacted by default and local registrable-domain prefix suggestions), syncing BYOK credentials across devices in a row-kind-bound (`0x02`, `"system:integrations:v1"`) `IntegrationSettingsRecord` while keeping host dump paths local.
- **Step-Up Full-Vault Operations & Sparse Homepage Advisories:** Full-vault operations (`Lookout` password health audits and full-vault `Export`) never auto-run unprompted—they require explicit user initiation plus cryptographically verified Touch ID / Windows Hello / Linux Polkit slot unlock or Master Password + `.key` confirmation. A quiet Homepage Advisory section stays completely hidden during normal use and surfaces alerts sparingly when needed (such as an anti-harvesting lock incident or a gentle 6-month Lookout checkup reminder with 30-day snooze).
- **Portable Multi-Format Import & Export (`.kdbx`, `.1pux`, `.csv`):** Import from KeePass (`.kdbx`) and 1Password (`.1pux`), or export your vault anytime in encrypted **KeePass KDBX 4.0** (`12+` character archive password, `Argon2id` + `ChaCha20` + `HMAC-SHA256` block stream + attachments), **1Password `.1pux`** (full folder/link/history/attachment graph), or a limited **RFC 4180 `.csv`** credential table (with explicit omission disclosures for files/history and spreadsheet formula neutralization on descriptive fields without altering passwords)—published atomically without overwriting existing files and strictly isolated outside synced Vault Data Folders.
- **Emergency Distress PIN:** Prompted optionally during vault onboarding (and configurable or non-destructively verifiable in one fast step anytime via `Verify Remembered PIN…` / `coyote distress verify`), a human-verified duress PIN locks the session, deletes and verifies removal of OS Keychain slot keys (`Result<bool>`), biometric secrets/files, and local `.key` files (including external `.key` symlink targets outside `data_dir`), clears local relay tokens, pauses directory watching, unconditionally shreds local SQLite cache unlock headers (`PRAGMA secure_delete = ON` + `WAL` truncation) so even a copied physical `.key` backup cannot unlock the seized machine's cache, self-destructs its own verifier once bricking succeeds, and returns a standard authentication error—while never touching the Vault Data Folder so recovery remains available on a clean device with `CYQ1` + Master Password.
- **Zero-Knowledge UI Boundary:** The desktop WebView never holds the Master Vault Key or a SQLite handle; secrets are decrypted on demand by `coyoted` and scrubbed on lock, close, or a configurable clipboard timeout.

---

## Why Coyote Over KeePass (`.kdbx`)?

KeePass (KDBX 4.x / KeePassXC) is battle-tested and widely supported, and Coyote ships with a built-in `.kdbx` v3/v4 importer in both the Desktop app (`Preferences -> Import & Export`) and the CLI (`coyote import-kdbx`) for seamless migration (including groups, OTP fields, custom attributes, history, and attachments up to 12 MB). Architecturally, Coyote addresses several structural limitations of the `.kdbx` format:

| Layer | KeePass (`.kdbx` 4.x) | Coyote (`.vault` v1) |
| :--- | :--- | :--- |
| **Key Hierarchy** | Direct composite key: password + keyfile + YubiKey hash directly into the payload key. Rotating a password re-encrypts the whole file; backup YubiKeys must clone the same static HMAC secret. | **LUKS-style key wrapping (up to 16 device-bound slots):** independent local slots (`Master Password + 512-bit .key`, Touch ID / Windows Hello, additive YubiKeys) wrap one random local `DEK`, while `CYQ1` recovery lives strictly in the Data Folder's password-bound Setup Capsule. Rotate passwords or revoke lost keys without re-encrypting items. |
| **Disk Layout & Metadata** | Single GZip-compressed XML blob behind an unencrypted outer TLV header; file size reflects compressed vault volume. | **4-table SQLite with `BLAKE3` + `XChaCha20-Poly1305` per-row AEAD:** unlock-time `BLAKE3` session subkeys + 32-byte `dek_commitment`, fresh 24-byte `XNonce` per write (`HChaCha20`, zero per-row `record_salt`), row-bound `coyote.record.v2\0` AAD, 512-byte padded records, 64-row quantized decoy chaff, differential write churn, and `WAL` truncation hide item counts and edit patterns. |
| **In-Memory Exposure** | Single process: titles, URLs, usernames, and notes sit parsed in plaintext RAM while unlocked. | **Process-isolated daemon (`coyoted`):** UI holds no `DEK` or DB handle; `DEK` is pinned in 64 KiB `mlock`/`VirtualLock` pages, and list queries decrypt and zeroize one row at a time. |
| **Multi-Device Sync** | Requires identical master credentials on all devices; merges at the **whole-entry** level by wall-clock timestamp. | **Field-level HLC CRDTs:** each device keeps its own unlock slots; concurrent offline edits to different fields converge automatically, and concurrent password edits preserve the loser in encrypted history. |
| **Sharing & Quantum Resistance** | Symmetric-only format; no native public-key or post-quantum sharing layer. | **Native hybrid PQC (`X25519` + `ML-KEM-1024`, FIPS 203):** anonymous encrypted folder grants with per-folder keys and forward-secure epoch rotation on member revocation. |

*(Trade-off: KeePass has decades of third-party mobile/browser clients and smaller empty files, whereas a fresh Coyote `.vault` pre-allocates decoy item and file-block buckets—~1 MiB on disk—to mask vault size from day one.)*

---

## Security & Cryptographic Foundation

- **100% Safe, Panic-Free Core:** `crates/vault-core` enforces `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/`panic!()`, and zero unchecked slice indexing.
- **Memory & Disk Hygiene:** 64 KiB page-isolated RAM pinning (`mlock`/`VirtualLock`), deterministic `zeroize` before unlock, `PRAGMA secure_delete = ON`, `PRAGMA wal_checkpoint(TRUNCATE)`, and Unix `RLIMIT_CORE = 0`.
- **Approved Primitives Only:** `Argon2id` (256 MiB, `t=3`, `p=4`), `BLAKE3` (`blake3::derive_key` unlock-time domain subkeys and 32-byte key commitments), `XChaCha20-Poly1305` (fresh 24-byte `XNonce` per record, attachment chunk, and shared-folder bundle), `HKDF-SHA384` + single-use `AES-256-GCM` subkeys (slot/manifest/blind-pool/IPC framing), and hybrid `X25519` + `libcrux-ml-kem` (`ML-KEM-1024`).

See [`SECURITY.md`](SECURITY.md) for full threat-model boundaries, build editions, and private vulnerability disclosure.

---

## Repository Layout & Roadmap

```text
coyote/
├── apps/coyote-desktop/  # Isolated Tauri v2 desktop UI (zero npm)
├── crates/
│   ├── vault-core/         # Headless zero-knowledge, PQC & SQLite engine
│   ├── vault-integrations/ # Open-core HIBP, raw-dump & SimpleLogin providers
│   ├── vault-daemon/       # `coyoted` daemon, biometrics, keychain & AEAD IPC
│   └── vault-cli/          # Headless `coyote` CLI & KDBX importer
├── docs/                 # Architecture overview graphic
├── AGENTS.md             # Contributor & verified-commit policy
└── SECURITY.md           # Security boundaries & disclosure policy
```

- [x] **Phase 1–3:** Core PQC engine, 16-slot key wrapping, quantized chaff, field-level CRDT sync, PQC shared folders, encrypted 64 KiB file blocks, TOTP, rich item types, CRDT password history, `coyoted` daemon, OS biometrics/keychain, and Tauri v2 desktop app.
- [ ] **Phase 4:** Clickjacking-proof Native Messaging browser bridge (origin-scoped, rate-limited, out-of-band confirmation) & WebAuthn Passkeys.

---

## CLI & Power-User Reference

Pre-built CLI + daemon archives are published on GitHub Releases (`Standard` static musl/native, `Full Hardware -fido2`, or `Minimal --no-default-features`), or install via Cargo:

```bash
cargo install coyote-vault-cli --locked
cargo install coyote-vault-daemon --locked
# Add --features fido2-hid on both commands if using direct USB HID --yubikey-fido2
```

Verify downloaded release installers and archives before running:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify coyote-v0.2.6-aarch64-apple-darwin.dmg -R mashariqk/coyote
gh attestation verify coyote-v0.2.6-x86_64-unknown-linux-musl.tar.gz -R mashariqk/coyote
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
coyote keyfile qr-export [--out recovery.txt]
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

# Background daemon & biometrics
coyote daemon start | status | profiles | unlock [--biometric] | lock [--hard | --require-password] | stop
coyote daemon list | get <ITEM_UUID> [--reveal] | totp <ITEM_UUID>
coyote biometric status | enroll --label "MacBook" | unlock | revoke <SLOT_UUID>
```

</details>

### Maintainer Release Automation

To cut a verified SSH-signed release locally (updating all workspace/desktop manifests, lockfiles, guardrails, and docs, running the 10-stage `full-check.sh` gate, signing the commit on `main`, waiting for `CI` and `CodeQL` to turn green, and only then signing and pushing the annotated `vX.Y.Z` tag and watching `release.yml`):

```bash
./scripts/release.sh vX.Y.Z
# Options: --dry-run | --prepare-only | --skip-checks | --tag-only
```

---

## License & Attribution

Coyote is licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)). Any redistribution in source or binary form must retain `LICENSE` and `NOTICE`.
