# Coyote

**Zero-knowledge by design. Post-quantum by default. Built to ship at modern speed.**

[![Rust 2024](https://img.shields.io/badge/rust-edition%202024-orange.svg)](https://www.rust-lang.org/)
[![Crates.io](https://img.shields.io/crates/v/coyote-vault-cli.svg)](https://crates.io/crates/coyote-vault-cli)
[![Unsafe Forbidden](https://img.shields.io/badge/vault--core-forbid(unsafe__code)-brightgreen.svg)](#memory--process-hardening)
[![PQC](https://img.shields.io/badge/PQC-X25519%20%2B%20ML--KEM--1024%20(FIPS%20203)-blue.svg)](#cryptographic-foundation)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](#license--attribution)

---

## Why Coyote?

In today's era of agentic coding, there is zero excuse not to have an open-source password manager that can genuinely do it all.

For too long, picking a password manager has meant choosing which trade-off you hate least: clunky local tools frozen in time, or bloated commercial vaults where simple, obvious features sit trapped in backlog purgatory for months—or years. At the exact same time, most of the industry still treats **post-quantum cryptography (PQC)** like a problem for next decade, ignoring the reality that *"harvest now, decrypt later"* traffic capture is already underway.

**Coyote** starts from three convictions:

1. **Simple features shouldn't wait months or years to exist.** With a clean, headless Rust engine and modern agentic development workflows, quality-of-life improvements can go from idea to merged code in days—without turning the codebase into spaghetti.
2. **Post-quantum cryptography should be the baseline, not an enterprise upsell.** Every Coyote vault initializes with hybrid classical + NIST FIPS 203 (`X25519` + `ML-KEM-1024`) identity keys and CNSA 2.0-grade symmetric encryption from day one.
3. **Speed only counts if the security is ironclad.** Moving fast on features requires non-negotiable guardrails in the core: zero `unsafe` Rust, zero plaintext metadata on disk, RAM-pinned secret keys, and automated tamper tests gating every change.

Right now, this is just a start—a drop in the ocean. Let's see where it goes.

---

## Cryptographic Foundation

Coyote assumes the underlying disk, network transport, and neighboring user-space processes will eventually be compromised.

| Layer | Primitive / Construction | What It Protects Against |
| :--- | :--- | :--- |
| **Multi-Factor Unlock** | Master Password + 512-bit generated keyfile (or arbitrary binary keyfiles / YubiKey) | Renders leaked vault files immune to offline brute-force cracking, even if a user's memorized password is weak. |
| **OS Device-Key Storage** | Per-slot device keys in macOS Keychain, Windows CurrentUser DPAPI, or Linux Secret Service | Desktop creation leaves no raw `.key` file by default; keychain read-back is verified, and headless sessions retain an explicit disk-keyfile fallback. |
| **Zero-Oracle Recovery QR** | Optional `CYQ1` Argon2id + HKDF-SHA384 masked keyfile seed, public CRC-32, ISO/IEC 18004 Version 6-M | A printed sheet restores a lost device key without exposing plaintext or providing a password-verification oracle to someone who finds only the QR. |
| **Key Derivation** | `Argon2id` (`256 MiB` RAM, `t=3`, `p=4`, RFC 9106 secret slot) → `HKDF-SHA384` | Memory-hard defense against GPU/ASIC cracking rigs paired with CNSA 2.0 hash strength. |
| **Per-Write Subkey AEAD** | `AES-256-GCM` keyed via fresh 256-bit salt + `HKDF-SHA384` on every write | No AES key ever encrypts twice—eliminating 96-bit GCM nonce-collision risks across offline edits. |
| **Post-Quantum Identity** | Hybrid `X25519` + `ML-KEM-1024` (FIPS 203 via formally verified `libcrux-ml-kem`) | Secures shared credentials against both classical cryptanalysis and quantum Shor's algorithm attacks. |
| **Opaque Disk Footprint** | Full-record encryption + `512-byte` ISO/IEC 7816-4 block padding | Conceals titles, URLs, usernames, timestamps, item revisions, and entry sizes so a 4-digit PIN and an SSH key look identical on disk. |
| **Context-Bound AAD** | AEAD Associated Data binding UUIDs, binary KDF params, and encrypted-identity commitments | Detects cross-row ciphertext swaps, KDF downgrades, and identity-envelope substitution immediately. |
| **Multi-Factor Unlock Slots** | Master Password plus arbitrary binary keyfiles, ordered multi-keyfile factors, or YubiKey OTP/FIDO2 challenge-response | Supports independent backup hardware keys and emergency recovery files without sharing one unlock secret. |
| **Slot-Registry Integrity** | Canonical binary slot hashing plus a 512-byte-padded `SlotsManifest` encrypted under the vault DEK | Keeps slot labels, timestamps, KDF parameters, and hardware configuration off the pre-auth disk; detects slot injection, deletion, and tampering. |
| **Quantized Chaff Rows** | 64-row encrypted buckets with one-, two-, and six-block decoys and symmetric write churn | Hides real credential counts and shared-folder row sizes while making add, update, and delete structurally identical. |
| **Conflict-Free Sync** | Hybrid Logical Clocks + field-level CRDTs + encrypted tombstones | Converges concurrent edits without changing either device's unlock slots. |
| **TOTP Authenticators** | RFC 6238 / RFC 4226 HMAC-SHA1/256/512, 6–8 digits, bounded otpauth/Base32 parsing | Generates live 2FA codes locally while keeping seeds encrypted; imports KeePassXC/KeePass OTP fields automatically. |
| **Rich Vault Items** | Login, Secure Note, Payment Card, Identity, SSH Key, API Credential, typed custom fields | Encrypts type-specific details and hidden fields without changing the four-table schema or ordinary-login ciphertext size. |
| **CRDT Password History** | Bounded 20-entry encrypted history, deterministic conflict capture, HLC clear floor | Preserves concurrent rotation losers, prevents cleared secrets from resurrecting, and truncates the WAL after history clearing. |
| **Anonymous PQC Folders** | Per-folder FEKs, epoch rotation, and hybrid X25519 + ML-KEM-1024 grants | Shares folders without exposing folder names, member fingerprints, or recipient identity on outer envelopes. |
| **Encrypted Files & Attachments** | 64 KiB fixed chunks, per-file locked keys, whole-file SHA-384, and 16-row block buckets | Stores standalone documents and login attachments without exposing byte lengths, local block IDs, or file keys; deleted content becomes fresh chaff. |
| **Authenticated Daemon IPC** | Per-connection IDs, monotonic sequences, fresh HKDF-SHA384 + AES-256-GCM subkeys, and a `0600` capability file | Protects local requests and responses against wrong tokens, bit flips, cross-connection substitution, and replay. |
| **OS Biometric Unlock** | Touch ID + Keychain, Windows Hello + CurrentUser DPAPI, or Linux Secret Service with fingerprint/Polkit presence | Keeps human master passwords out of OS biometric storage and supports both ephemeral soft resume and persistent split-secret slots. |

### Memory & Process Hardening

- **`#![forbid(unsafe_code)]` in `vault-core`:** Every line of cryptographic, padding, and database logic runs in safe Rust with zero `.unwrap()` or `.expect()` panic paths.
- **Physical RAM Pinning (`mlock` / `VirtualLock`):** Active 256-bit keys and the 96-byte hybrid post-quantum seed stay locked in 64 KiB-aligned, page-isolated heap allocations so the OS never flushes secrets to swap space or unlocks a neighboring key's page.
- **Deterministic Zeroization:** Secret buffers are scrubbed via compiler-fence-protected volatile writes (`zeroize`) *before* memory pages unlock on drop.
- **Disk & Crash Hygiene:** SQLite runs with `PRAGMA secure_delete = ON` and `PRAGMA wal_checkpoint(TRUNCATE);` across vault initialization, item additions/imports/updates/deletes, password rotations, and slot mutations; Unix CLI invocations disable core dumps (`RLIMIT_CORE = 0`) at startup and read secrets strictly through echo-disabled TTY prompts.

---

## Repository Layout

```text
coyote/
├── AGENTS.md                 # Verified-commit and security contribution policy
├── deny.toml                 # cargo-deny license, advisory, and source policy
├── .github/CODEOWNERS           # Owner review for security-critical files
├── .github/workflows/ci.yml     # Cross-platform anti-tamper CI guardrails
├── .github/workflows/release.yml # Signed multi-edition release pipeline
├── SECURITY.md                 # Private disclosure and build-edition boundaries
├── LICENSE                   # Apache License 2.0 full text
├── NOTICE                    # Mandatory Section 4(d) attribution notice
├── crates/
│   ├── vault-core/           # Headless zero-knowledge & PQC engine
│   ├── vault-daemon/         # `coyoted`, OS biometrics, session engine & AEAD IPC
│   └── vault-cli/            # Headless `coyote` command-line interface
└── apps/coyote-desktop/      # Lean Tauri v2 desktop UI in an isolated Cargo workspace
```

Isolating all cryptography and storage inside `vault-core` keeps one audited engine beneath every client. `coyoted` owns hardware, OS keychain operations, session timeouts, and path-based file/sync I/O; the desktop process communicates with it only through authenticated local IPC and never opens the vault database itself.

---

## Installation, Build Editions & Platform Notes

| Edition | Archive / Build Command | Included Features & Dependencies |
| :--- | :--- | :--- |
| **Standard Edition (default)** | `coyote-v0.2.2-<target>` or `cargo build --release` | Core PQC vault, single/multi-keyfiles, YubiKey OTP (`ykman`), and KeePassXC `.kdbx` import. No external C headers beyond bundled SQLite; Linux release archives are static `musl` binaries. |
| **Full Hardware (`-fido2`)** | `coyote-v0.2.2-<target>-fido2` or `cargo build --release --all-features` | Standard plus direct USB HID CTAP2 FIDO2 `hmac-secret` (`--yubikey-fido2`). Links C `hidapi` and `ring`; Linux source builds require `libudev-dev` and `pkg-config`. |
| **Minimal Pure-Core** | `cargo build --release --no-default-features` | Core PQC vault, single/multi-keyfiles, and YubiKey OTP (`ykman`). Strips KDBX/XML/deflate parsers, legacy KDBX import ciphers, `hidapi`, and `ring`. |

### crates.io Packages

The published packages are named `coyote-vault-*`, while the repository directories remain `crates/vault-core`, `crates/vault-daemon`, and `crates/vault-cli`. Install the `coyote` CLI and `coyoted` daemon with locked dependencies:

```bash
cargo install coyote-vault-cli --locked
cargo install coyote-vault-daemon --locked
```

Library consumers should depend on `coyote-vault-core`; its Rust crate identifier is `coyote_vault_core`.

### Verifying Downloaded Releases

Download `SHA256SUMS.txt` and the selected archive from the same GitHub Release:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify coyote-v0.2.2-x86_64-unknown-linux-musl.tar.gz -R mashariqk/coyote
```

### Platform-Specific Hardware & OS Notes

- **Linux:** Standard archives use static `*-linux-musl` binaries. Full Hardware uses `*-linux-gnu-fido2` and dynamically links `libudev`. Non-root FIDO2 access through `/dev/hidraw*` may require the distribution's `libfido2-udev` or `yubikey-manager` udev rules.
- **Windows:** Windows 10/11 normally blocks unprivileged direct `0xF1D0` FIDO2 USB HID access, so `--yubikey-fido2` requires an elevated Administrator shell. Keyfiles and `--yubikey-slot 1|2` (`ykman` over PC/SC) run unprivileged. Windows Hello uses KeyCredentialManager challenge-response and CurrentUser DPAPI rather than WebAuthn PRF.
- **macOS:** Pre-1.0 CLI binaries are unsigned. Verify build provenance with `gh attestation verify` before clearing Gatekeeper quarantine, then use `xattr -d com.apple.quarantine ./coyote` only if required.

## Quickstart (CLI)

### Requirements
- **Rust `1.89+`** (Edition 2024). SQLite compiles statically via `rusqlite` (`bundled`), requiring zero external system packages.

### Build & Run the Security Test Suite

Always compile and test with `--release` (`Argon2id` at 256 MiB is intentionally slow in unoptimized debug builds):

```bash
cargo test --workspace --release
cargo build --release
```

### Everyday Commands

Coyote never accepts passwords via CLI flags or environment variables—all secrets are prompted interactively over TTY:

```bash
# 1. Create a new Coyote vault and 512-bit generated keyfile (coyote.key, mode 0600)
./target/release/coyote init

# Or seal the generated device key in your OS keychain with zero .key file on disk
./target/release/coyote init --keychain

# 2. Store a new credential
./target/release/coyote add \
  --title "GitHub" \
  --username "alice" \
  --url "https://github.com"

# 3. List decrypted entry summaries (UUID, revision, title, username)
./target/release/coyote list

# 4. Inspect a credential with its password redacted by default
./target/release/coyote get <ITEM_UUID>
./target/release/coyote get <ITEM_UUID> --reveal
./target/release/coyote get <ITEM_UUID> --password-only

# Generate a live RFC 6238 authenticator code, or review/rotate password history
./target/release/coyote add --title "Example" --username "alice" --totp
./target/release/coyote totp <ITEM_UUID>
./target/release/coyote totp <ITEM_UUID> --code-only
./target/release/coyote history <ITEM_UUID>
./target/release/coyote history <ITEM_UUID> --reveal
./target/release/coyote history <ITEM_UUID> --clear

# Rich items use interactive prompts for card numbers, IDs, tokens, and hidden fields
./target/release/coyote add --title "Personal card" --item-type payment-card --cardholder "Alice" --brand Visa
./target/release/coyote add --title "Private note" --item-type secure-note
./target/release/coyote add --title "Production API" --item-type api-credential --access-key-id "client-id" --secret-field "Team label"
./target/release/coyote update <ITEM_UUID> --title "Renamed" --keep-password
./target/release/coyote update <ITEM_UUID> --totp
./target/release/coyote update <ITEM_UUID> --clear-totp

# 5. Rotate your Master Password instantly (re-wraps DEK without changing your PQC public key)
./target/release/coyote rotate-password

# 6. Export your authenticated Hybrid X25519 + ML-KEM-1024 public key bundle
./target/release/coyote export-pubkey --out alice.pub.json

# 7. Display the embedded Apache-2.0 attribution notice
./target/release/coyote notice

# Generate a high-entropy 512-bit keyfile atomically with mode 0600
./target/release/coyote keyfile generate emergency.key

# Bind multiple arbitrary binary keyfiles in an order-sensitive factor
./target/release/coyote -k primary.key -k emergency.key init

# Manage unlock slots on a keyfile-unlocked vault (omit --yubikey when unlocking without hardware)
./target/release/coyote slot list
./target/release/coyote slot add --label "Primary YubiKey" --yubikey-slot 2 --new-yubikey-serial <SERIAL> --same-password
./target/release/coyote slot add --label "Emergency Key" --generate-key-file emergency.key
./target/release/coyote slot revoke <SLOT_UUID>
# Revoking the active slot requires an explicit override to prevent accidental self-lockout
./target/release/coyote slot revoke <ACTIVE_SLOT_UUID> --allow-active

# Enroll a YubiKey-only OTP HMAC-SHA1 vault, then pass --yubikey when unlocking it
./target/release/coyote init --no-key-file --yubikey-slot 2
./target/release/coyote --yubikey list
./target/release/coyote --yubikey slot add --label "Backup YubiKey" --yubikey-slot 2 --new-yubikey-serial <SERIAL> --same-password

# Optional direct FIDO2 hmac-secret enrollment and unlock
cargo build --release --features fido2-hid
./target/release/coyote init --no-key-file --yubikey-fido2
./target/release/coyote --yubikey list

# Merge offline edits without changing either device's unlock slots
./target/release/coyote sync export --out device-a.sync.json
./target/release/coyote sync merge device-a.sync.json
# Or synchronize personal devices through an iCloud/Dropbox/Syncthing/NAS directory
./target/release/coyote sync dir /path/to/shared-sync-directory
./target/release/coyote sync compact --older-than-days 30

# Create a shared folder, invite a hybrid-PQC recipient, and synchronize encrypted items
./target/release/coyote folder create --name "Engineering"
./target/release/coyote folder invite <FOLDER_UUID> --pubkey bob.pub.json --label "Bob" --out bob.invite.json
./target/release/coyote folder accept bob.invite.json
./target/release/coyote folder sync-out <FOLDER_UUID> --out engineering.folder.json
./target/release/coyote folder sync-in engineering.folder.json
./target/release/coyote folder sync-dir <FOLDER_UUID> --dir /path/to/shared-sync-directory

# Store standalone documents or attach small files to a login (up to 4 MiB each)
./target/release/coyote file add ./document.pdf --name "Runbook.pdf"
./target/release/coyote file add ./recovery.bin --attach <ITEM_UUID>
./target/release/coyote file list --attached-to <ITEM_UUID>
./target/release/coyote file save <FILE_UUID> --out ./verified-document.pdf
./target/release/coyote file update <FILE_UUID> --name "Renamed.pdf"
./target/release/coyote file replace <FILE_UUID> ./new-document.pdf
./target/release/coyote file delete <FILE_UUID>

# KDBX binary attachments up to 4 MiB are imported automatically and linked to their entries
# Import KeePassXC entries without exposing KDBX credentials as arguments
# Valid otp/TOTP Seed/TimeOtp fields become encrypted authenticators and leave notes
./target/release/coyote import-kdbx Passwords.kdbx
./target/release/coyote import-kdbx Passwords.kdbx --kdbx-key-file kdbx-keyfile.bin
./target/release/coyote import-kdbx Passwords.kdbx --dry-run
./target/release/coyote import-kdbx Passwords.kdbx --include-recycle-bin
```

Directory sync writes one atomically replaced, per-device `.coyotesync` outbox beneath a blind `SyncChannelId`. Personal channel IDs are derived from the vault DEK and identity commitment; shared-folder IDs are derived from the folder UUID and secret epoch-1 anchor, so they remain stable across epoch rotations without exposing folder names or member fingerprints to the storage provider. The daemon's zero-trust `SyncTransport` boundary treats every pulled bundle as untrusted ciphertext. An optional permission-checked `coyote-sync-relay` helper exchanges bounded, length-prefixed encrypted frames over stdio; relay tokens use a dedicated OS-keychain service and never pass through argv or environment variables.

YubiKey OTP challenge-response uses `ykman` from `yubikey-manager` across Linux, macOS, and Windows. FIDO2 `hmac-secret` uses native HID when built with `--features fido2-hid`. Pass global `--yubikey` (or `--yubikey-serial <SERIAL>`) whenever unlocking via an existing hardware-backed slot, and omit `--yubikey` when unlocking via a keyfile-only slot (including when running `slot add` to enroll your first YubiKey). Up to 16 independent slots can protect the same DEK, allowing backup YubiKeys and offline emergency keyfiles without changing the vault's hybrid public key.

## Background Daemon & Biometric Unlock

Build both binaries with `cargo build --release`. Each release archive contains `coyote` and `coyoted`.

```bash
# Start, inspect, unlock, query, soft-lock, hard-lock, and stop the daemon
./target/release/coyote daemon start
./target/release/coyote daemon status
./target/release/coyote daemon unlock
./target/release/coyote daemon list
./target/release/coyote daemon get <ITEM_UUID> --reveal
./target/release/coyote daemon lock
./target/release/coyote daemon lock --hard
./target/release/coyote daemon stop

# Inspect or enroll this OS device after unlocking with ordinary factors
./target/release/coyote biometric status
./target/release/coyote biometric enroll --label "MacBook"
./target/release/coyote biometric unlock
./target/release/coyote biometric revoke <SLOT_UUID>
```

Use `--runtime-dir <PATH>` and `--state-dir <PATH>` to override the per-user locations. The runtime directory is `0700`; `coyoted.sock` and `coyoted.auth` are `0600` on Unix. Windows uses a random loopback TCP port with the same authenticated framing. Passwords, PINs, and IPC keys are never accepted through arguments or secret-bearing environment variables.

**Mode A — zero-disk soft-lock resume:** After an ordinary unlock, the daemon can retain credentials only in a sealed in-memory capsule guarded by a fresh page-locked key. Idle expiry drops the open `Vault`; OS presence verification restores it and rotates the seal key. Three failed resumes destroy the capsule. The eight-hour default hard lifetime always forces cold lock, even during active queries. `--no-soft-biometric` disables this capsule and makes idle expiry cold.

**Mode B — persistent split-secret biometric slot:** Enrollment creates a real independent unlock slot. The OS keychain stores one random 256-bit secret, while a separate `0600` `.bio` keyfile under the Coyote state directory supplies a different factor. Neither alone unlocks the vault, and the human master password is not stored in the biometric provider. Optional YubiKey OTP/FIDO2 factors remain mandatory. Revocation removes the SQLite slot, OS secret, and device factor.

Native backends are Touch ID + macOS Keychain, Windows Hello KeyCredentialManager + CurrentUser DPAPI, and Linux Secret Service (`secret-tool`) with `fprintd-verify` or Polkit presence. Backend availability is detected at runtime; headless CI uses deterministic simulated providers.

## Desktop App (Tauri v2, zero npm)

The desktop app uses an isolated Cargo workspace so WebKit/GTK libraries never enter the daemon/CLI supply chain or static musl builds. Install the platform's Tauri prerequisites; on Debian/Ubuntu this includes `libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf pkg-config libudev-dev`.

```bash
# Development: place coyoted next to the desktop executable or set COYOTED_BIN to its path.
cargo run --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --locked

# Release UI and its verification gates
cargo build --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --locked --release
cargo test --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --locked --release
```

Desktop vault creation uses the active OS keychain by default, with automatic manual-keyfile fallback on minimal headless Linux sessions. Security & sync can migrate and zero-wipe a legacy disk keyfile after authenticated read-back verification. The optional printable Recovery QR flow supports photo, camera, or typed-code recovery and can enroll the recovered device key without writing a `.key` file. Security mutations always re-verify a human password slot, including after Touch ID or Windows Hello unlock.

The UI verifies and caches a live daemon connection, automatically retries a lost connection, and offers an explicit Retry action if startup fails. It polls lock state every five seconds, scrubs revealed fields on lock or navigation, and clears copied passwords after 20 seconds. Native open/save dialogs select vaults, keyfiles, attachments, and sync paths without exposing file contents to WebView JavaScript; macOS uses `osascript`, Windows uses native Forms dialogs, and Linux requires `zenity` or `kdialog` at runtime. File contents and sync operations are processed by the daemon. The frontend uses local ES modules and `textContent` only, with no CDN, remote script, or HTML-string injection API.

---

## Roadmap

- [x] **Phase 1: Core Engine & Headless CLI (FORMAT_VERSION 1)** — Dual-secret `Argon2id`, single-use `HKDF-SHA384` + `AES-256-GCM` subkeys, hybrid `X25519` + `ML-KEM-1024` vault identity, arbitrary/multi-keyfile and YubiKey factors, 16 authenticated unlock slots with recovery management, quantized encrypted chaff with symmetric write churn, KeePassXC KDBX migration, 512-byte padded zero-metadata SQLite storage, and adversarial tamper suite.
- [x] **Phase 2: Conflict-Free Sync & Post-Quantum Sharing** — Encrypted item-level CRDTs / Hybrid Logical Clocks so offline edits across devices merge cleanly without corrupting vaults, plus shared folders wrapped under the v1 hybrid KEM identity while preserving independently enrolled backup slots.
- [x] **Phase 2.5: Encrypted Files & Attachment Migration** — Fixed 64 KiB encrypted blocks, quantized chaff pools, standalone documents, login attachments, CRDT/PQC file sync, and automatic KDBX binary attachment import.
- [x] **Phase 3: System Daemon, Biometrics & Native UI** — `coyoted` with authenticated local AEAD IPC, three-state auto-lock, FIDO2/OTP provider sharing, Touch ID, Windows Hello, Linux Secret Service, persistent split-secret biometric slots, and a zero-npm Tauri v2 desktop app.
- [ ] **Phase 4: Clickjacking-Proof Browser Bridge & Passkeys** — Native Messaging extension engineered against invisible DOM autofill attacks, paired with full WebAuthn / Passkey and TOTP support.

---

## Contributing (Humans & Agents Welcome)

Agentic speed is an unfair advantage—**as long as** the security invariants stay locked down. Whether a pull request is hand-crafted or built with a coding agent, every contribution must satisfy four rules:

1. No `unsafe` blocks, `.unwrap()`, or `.expect()` inside `crates/vault-core`.
2. No plaintext metadata columns or unpadded ciphertexts in SQLite.
3. No custom or unvetted cryptographic primitives.
4. Clean runs on `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace --release`.

Tired of waiting years for another password manager to build something obvious? Open an issue or ship a PR.

---

## License & Attribution

Coyote is open-source software licensed strictly under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) or <https://www.apache.org/licenses/LICENSE-2.0>).

- **Attribution Required (`Section 4(d)`):** Any redistribution of Coyote or derivative works—whether in **source code or compiled binary form**—must include a copy of [`LICENSE`](LICENSE), retain all copyright and attribution headers, mark modified files (`Section 4(b)`), and reproduce the attribution notices in [`NOTICE`](NOTICE) within the distribution, documentation, or third-party legal notices display.
- **Name & Trademarks (`Section 6`):** This license does not grant permission to use the "Coyote" name, logos, or marks to endorse or promote derivative products, except as required for reasonable and customary use in describing the origin of the work and reproducing [`NOTICE`](NOTICE).
- **Contributions (`Section 5`):** Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Coyote shall be licensed under the Apache License, Version 2.0, without any additional terms or conditions.