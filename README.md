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

## Launch the Desktop App (Quickstart)

The desktop app runs in an isolated Cargo workspace (`apps/coyote-desktop/src-tauri`) with **zero `npm` or Node.js dependencies** and automatically launches `coyoted` in the background.

### Prerequisites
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

To build a standalone desktop binary instead of running directly:

```bash
cargo build --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --locked --release
# Binary: apps/coyote-desktop/src-tauri/target/release/coyote-desktop
```

### What You Get in the UI
- **Two-Factor by Default, Zero Loose `.key` Files:** New vaults generate a 512-bit device key sealed directly into macOS Keychain, Windows DPAPI, or Linux Secret Service (with automatic `.key` fallback on headless Linux).
- **Permanent Two-Factor Unlock:** Every human and YubiKey slot requires the Master Password and a random 512-bit device key. YubiKeys add hardware presence; they never replace the `.key`. Sealed OS-keychain storage is the default, with an explicit `0600` file fallback.
- **One Immutable Recovery Kit:** A 37-byte `CYQ1` payload contains a version, a 256-bit recovery seed, and CRC-32—no password-derived material. Password-bound local and Cloud Sync capsules use the current Master Password, so password changes keep the same printed kit valid while rejecting the old password. Recovery-kit rotation changes the seed and cuts over to a new blind sync channel.
- **Biometric & Hardware Unlock:** Touch ID, Windows Hello, Linux fingerprint/Polkit, YubiKey OTP, and FIDO2 `hmac-secret` add convenience or presence without weakening the mandatory device key.
- **Rich Vault Items & Live 2FA:** Logins, Payment Cards, Secure Notes, Identities, SSH Keys, API Credentials, custom fields, live RFC 6238 TOTP codes, and 20-entry CRDT password history.
- **Encrypted Files & Blind Cloud-Folder Sync:** Store standalone files or login attachments (up to 4 MiB each). Personal and shared sync use flat pools of magic-free, uniformly sized 32 KiB `.bin` objects, quantized to multiples of 16 with random chaff. Providers such as iCloud Drive, Dropbox, Syncthing, or a NAS cannot distinguish capsules, record shards, attachments, and decoys by filename or length.
- **Emergency Distress PIN:** An optional, human-verified PIN irreversibly deletes local device-key and biometric secrets, clears local sync credentials, and cold-locks the session. It never modifies remote sync objects. Optional header shredding also prevents local recovery; retain an off-device backup or use Cloud Sync plus `CYQ1` on a safe device.
- **Zero-Knowledge UI Boundary:** The desktop WebView never holds the Master Vault Key or a SQLite handle; secrets are decrypted on demand by `coyoted` and scrubbed on lock, close, or a configurable clipboard timeout.

---

## Why Coyote Over KeePass (`.kdbx`)?

KeePass (KDBX 4.x / KeePassXC) is battle-tested and widely supported, and Coyote ships with a built-in `.kdbx` importer (`coyote import-kdbx`) for seamless migration (including OTP fields and attachments up to 4 MiB). Architecturally, Coyote addresses several structural limitations of the `.kdbx` format:

| Layer | KeePass (`.kdbx` 4.x) | Coyote (`.vault` v1) |
| :--- | :--- | :--- |
| **Key Hierarchy** | Direct composite key: password + keyfile + YubiKey hash directly into the payload key. Rotating a password re-encrypts the whole file; backup YubiKeys must clone the same static HMAC secret. | **LUKS-style key wrapping (up to 16 slots):** independent slots (OS Keychain, Touch ID / Windows Hello, backup YubiKeys, Recovery QR) each wrap one random `DEK`. Rotate passwords or revoke lost keys without re-encrypting items. |
| **Disk Layout & Metadata** | Single GZip-compressed XML blob behind an unencrypted outer TLV header; file size reflects compressed vault volume. | **4-table SQLite with per-row AEAD:** 512-byte padded records, 64-row quantized decoy chaff, differential write churn, and `WAL` truncation hide item counts and whether you added, edited, or deleted. |
| **In-Memory Exposure** | Single process: titles, URLs, usernames, and notes sit parsed in plaintext RAM while unlocked. | **Process-isolated daemon (`coyoted`):** UI holds no `DEK` or DB handle; `DEK` is pinned in 64 KiB `mlock`/`VirtualLock` pages, and list queries decrypt and zeroize one row at a time. |
| **Multi-Device Sync** | Requires identical master credentials on all devices; merges at the **whole-entry** level by wall-clock timestamp. | **Field-level HLC CRDTs:** each device keeps its own unlock slots; concurrent offline edits to different fields converge automatically, and concurrent password edits preserve the loser in encrypted history. |
| **Sharing & Quantum Resistance** | Symmetric-only format; no native public-key or post-quantum sharing layer. | **Native hybrid PQC (`X25519` + `ML-KEM-1024`, FIPS 203):** anonymous encrypted folder grants with per-folder keys and forward-secure epoch rotation on member revocation. |

*(Trade-off: KeePass has decades of third-party mobile/browser clients and smaller empty files, whereas a fresh Coyote `.vault` pre-allocates decoy item and file-block buckets—~1 MiB on disk—to mask vault size from day one.)*

---

## Security & Cryptographic Foundation

- **100% Safe, Panic-Free Core:** `crates/vault-core` enforces `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/`panic!()`, and zero unchecked slice indexing.
- **Memory & Disk Hygiene:** 64 KiB page-isolated RAM pinning (`mlock`/`VirtualLock`), deterministic `zeroize` before unlock, `PRAGMA secure_delete = ON`, `PRAGMA wal_checkpoint(TRUNCATE)`, and Unix `RLIMIT_CORE = 0`.
- **Approved Primitives Only:** `Argon2id` (256 MiB, `t=3`, `p=4`), `HKDF-SHA384`, single-use `AES-256-GCM` subkeys per write, and hybrid `X25519` + `libcrux-ml-kem` (`ML-KEM-1024`).

See [`SECURITY.md`](SECURITY.md) for full threat-model boundaries, build editions, and private vulnerability disclosure.

---

## Repository Layout & Roadmap

```text
coyote/
├── apps/coyote-desktop/  # Isolated Tauri v2 desktop UI (zero npm)
├── crates/
│   ├── vault-core/       # Headless zero-knowledge, PQC & SQLite engine
│   ├── vault-daemon/     # `coyoted` daemon, biometrics, keychain & AEAD IPC
│   └── vault-cli/        # Headless `coyote` CLI & KDBX importer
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

Verify downloaded release archives before running:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify coyote-v0.2.2-x86_64-unknown-linux-musl.tar.gz -R mashariqk/coyote
```

<details>
<summary><strong>Expand Full CLI Command Reference</strong> (all secrets prompted via echo-disabled TTY)</summary>

```bash
# Vault initialization (OS keychain or disk keyfile)
coyote init --keychain
coyote init                                        # creates coyote.vault + coyote.key (0600)
coyote init --keychain --yubikey-slot 2           # device key + YubiKey OTP slot 2
coyote init --keychain --yubikey-fido2            # requires --features fido2-hid

# Everyday item CRUD, TOTP, and password history
coyote add --title "GitHub" --username "alice" --url "https://github.com" --totp
coyote add --title "Personal Card" --item-type payment-card --cardholder "Alice" --brand Visa
coyote add --title "Private Note" --item-type secure-note
coyote list [--folder <UUID>] [--item-type login|payment-card|secure-note|identity|ssh-key|api-credential]
coyote get <ITEM_UUID> [--reveal | --password-only]
coyote update <ITEM_UUID> --title "Renamed" --keep-password
coyote totp <ITEM_UUID> [--code-only]
coyote history <ITEM_UUID> [--reveal | --clear]
coyote delete <ITEM_UUID>

# Unlock slots, master password rotation & Recovery QR
coyote rotate-password
coyote slot list
coyote slot add --label "Backup YubiKey" --yubikey-slot 2 --new-yubikey-serial <SERIAL> --reuse-current-keyfiles
coyote slot add --label "Emergency Key" --generate-key-file emergency.key
coyote slot revoke <SLOT_UUID> [--allow-active]
coyote keyfile generate emergency.key
coyote keyfile qr-export [--out recovery.txt]
coyote keyfile qr-recover [--code-file recovery.txt] [--keychain | --restore-out coyote.key]

# Sync, PQC shared folders & encrypted files
coyote sync init --dir /path/to/cloud-sync-folder [--save-kit recovery.txt]
coyote sync bootstrap --dir /path/to/cloud-sync-folder --vault ./restored.vault
coyote sync dir /path/to/cloud-sync-folder
coyote sync compact --dir /path/to/cloud-sync-folder
coyote recovery-kit                         # display the unified CYQ1 QR + text kit
coyote rotate-recovery-kit                  # new seed + automatic sync-channel cutover
coyote distress status
coyote distress set [--shred-vault-headers]
coyote distress clear
coyote export-pubkey --out alice.pub.json
coyote folder create --name "Engineering"
coyote folder invite <FOLDER_UUID> --pubkey bob.pub.json --label "Bob" --out bob.invite.json
coyote folder accept bob.invite.json
coyote folder revoke-member <FOLDER_UUID> --fingerprint <FINGERPRINT> --out rotated.folder.json
coyote folder sync-dir <FOLDER_UUID> --dir /path/to/shared-sync-folder
coyote file add ./document.pdf [--name "Runbook.pdf"] [--attach <ITEM_UUID>]
coyote file list [--attached-to <ITEM_UUID>]
coyote file save <FILE_UUID> --out ./verified-document.pdf
coyote file replace <FILE_UUID> ./new-document.pdf
coyote file delete <FILE_UUID>

# Migrate from KeePass / KeePassXC (.kdbx)
coyote import-kdbx Passwords.kdbx [--kdbx-key-file key.bin] [--dry-run] [--include-recycle-bin]

# Background daemon & biometrics
coyote daemon start | status | unlock [--biometric] | lock [--hard] | stop
coyote daemon list | get <ITEM_UUID> [--reveal] | totp <ITEM_UUID>
coyote biometric status | enroll --label "MacBook" | unlock | revoke <SLOT_UUID>
```

</details>

---

## License & Attribution

Coyote is licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)). Any redistribution in source or binary form must retain `LICENSE` and `NOTICE`.
