# AGENTS.md — Coyote Contributor & Coding Agent Guide

Coyote is a zero-knowledge, post-quantum open-source password manager written in Rust (Edition 2024) under the **Apache License, Version 2.0**.

Agentic speed is a feature here—**as long as security, attribution, and commit verification guardrails never bend**. Read and follow every rule in this file before modifying code, adding dependencies, or creating commits.

---

## 1. Mandatory Verified-Commit Policy (Hard Gate)

**Every commit in this repository MUST be both locally tested and cryptographically signed (`Verified`). Unsigned or unverified commits are strictly rejected.**

### 1.1 Cryptographic Commit Signing (`git commit -S`)
1. **Release Tag Authorization:** Agents MUST NOT create or push `v*` release tags without explicit user authorization in the current prompt. When authorized to cut a release (starting with `v0.1.0`), tags MUST be signed annotated tags (`git tag -s vX.Y.Z -m "Coyote vX.Y.Z"`), verified via `git verify-tag vX.Y.Z`, and match `[workspace.package].version` in `Cargo.toml`.
2. **Preflight Check Before Committing:** Verify that Git commit signing is active in the current environment:
   ```bash
   git config --get user.signingkey
   git config --get gpg.format   # "ssh" or "openpgp" (default)
   ```
3. **Always Sign Commits:** Create every commit explicitly with `-S` (`git commit -S -m "..."`), even if `commit.gpgsign = true` is set globally.
4. **Verify the Signature Immediately After Committing:** Run:
   ```bash
   git verify-commit HEAD
   git log -1 --show-signature
   ```
   Confirm a valid GPG or SSH signature is attached before pushing or reporting completion.
5. **Never Bypass Signing:**
   - **NEVER** pass `--no-gpg-sign` or `-c commit.gpgsign=false`.
   - **NEVER** generate throwaway/ephemeral signing keys on behalf of the user to fake a signature.
   - **NEVER** rebase, amend, or squash commits authored by the user without re-signing with their configured key.
   - **Stop on Signing Failure:** If no signing key is configured, `ssh-agent`/`gpg-agent` is locked, or a hardware YubiKey touch times out, **stop immediately** with changes staged and ask the user to unlock/touch their signing key. Never fall back to an unsigned commit.

### 1.2 Pre-Commit Verification & Staging Hygiene
- Do not create a commit while any required check in **Section 6** is failing.
- Stage only intentional files (`git add <explicit-paths>`—never `git add -A` or `git add .`).
- Never stage `.vault`, `.vault-wal`, `.vault-shm`, `.key`, `.env*`, test artifacts, or unrelated user changes.
- Use concise Conventional Commit subjects (`feat:`, `fix:`, `security:`, `test:`, `docs:`, `refactor:`, `chore:`).

---

## 2. Workspace Architecture & Crate Boundaries

```text
coyote/
├── Cargo.toml                  # Workspace manifest & release hardening profile
├── LICENSE                     # Verbatim Apache License 2.0
├── NOTICE                      # Plain-text Section 4(d) attribution notice
├── deny.toml                   # cargo-deny license/advisory/source policy
├── .github/CODEOWNERS          # Owner review for security-critical files
├── .github/workflows/ci.yml    # Verified-commit and cross-platform CI gates
├── .github/workflows/release.yml # Signed multi-edition release pipeline
├── SECURITY.md                 # Private disclosure and build-edition boundaries
├── crates/
│   ├── vault-core/             # Pure-Rust zero-knowledge, PQC & SQLite engine
│   ├── vault-daemon/           # `coyoted`, OS biometrics, sessions & authenticated IPC
│   └── vault-cli/              # Headless `coyote` CLI, TTY I/O & hardware transports
└── apps/coyote-desktop/        # Isolated Tauri v2 thin client (separate Cargo workspace)
```

- **`crates/vault-core` MUST stay headless and transport-agnostic:** Do not add terminal/TTY readers, CLI parsers, network clients, subprocess calls, OS USB/HID/PC-SC hardware crates, or KDBX migration dependencies to `vault-core`. Hardware tokens (e.g., YubiKey) must integrate through traits in `vault-core` and concrete providers in `vault-cli` (or future daemon crates). KeePassXC import stays feature-gated in `vault-cli`.
- **Daemon Boundary:** `vault-daemon` owns OS keychain/biometric commands, hardware providers, session timeouts, path-based file/sync I/O, and local AEAD IPC. Never move IPC, subprocesses, OS keyrings, or home-directory resolution into `vault-core`. Secrets may cross IPC only inside authenticated frames; never use argv or environment variables for passwords, PINs, or keys.
- **Desktop Isolation:** `apps/coyote-desktop/src-tauri` has its own `[workspace]` and committed lockfile. Keep Tauri/GTK dependencies out of the root lockfile. The desktop depends on `vault-daemon` only and must never hold `Vault`, raw DEKs, or a direct database connection.
- **Release Profile Integrity:** Never weaken `[profile.release]` (`lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true`).

---

## 3. Non-Negotiable Security & Cryptographic Invariants

Any change touching cryptography, memory handling, serialization, or SQLite storage must preserve all seven invariants:

1. **100% Safe, Panic-Free Core (`vault-core`):**
   - `#![forbid(unsafe_code)]` at the top of `crates/vault-core/src/lib.rs` is permanent. The only permitted `unsafe` blocks are Unix `libc::setrlimit(libc::RLIMIT_CORE, ...)` startup calls in `crates/vault-cli/src/main.rs` and `crates/vault-daemon/src/main.rs`. The daemon library and desktop crate forbid them completely.
   - Never use `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or unchecked slice indexing (`buf[i]`) in `crates/vault-core` library code. Return typed `Result<T, VaultError>` values.
   - `lib.rs` enforces non-overridable `forbid(...)` rules for unsafe code, unwrap/expect, panics, unfinished code, indexing/slicing, debug macros, and stdout/stderr pollution. Do not add `#[allow(...)]` bypasses.

2. **Page-Isolated Physical RAM Pinning & Zeroization:**
   - Long-lived secrets (`DEK`, `LockedHybridSeed`, derived factor keys) must reside in `LockedBuffer<N>` backed by 64 KiB page-aligned heap allocations (`#[repr(C, align(65536))]`) pinned via `region::lock` so dropping a short-lived buffer (such as `KEK`) never `munlock`s an adjacent active key sharing an OS page.
   - In `Drop`, zeroize secret bytes **before** dropping `region::LockGuard`, and unlock the page **before** `Box` deallocation.
   - Wrap all transient intermediate buffers (Argon2id outputs, HKDF outputs, JSON plaintexts, padded buffers, KEM shared secrets, expanded ML-KEM private keys, TTY reads) in `zeroize::Zeroizing<T>`. Drop `KEK` immediately after wrapping/unwrapping `DEK`.

3. **Approved CNSA 2.0 & Hybrid FIPS 203 Primitives Only:**
   - Never roll custom cryptographic primitives or use unvetted crates.
   - **Key Derivation:** `Argon2id` (`Version::V0x13`, 48-byte MUK) binding possession-factor secrets into Argon2's RFC 9106 secret slot, expanded via `HKDF-SHA384`. Always validate `KdfParams` floor and ceiling bounds (`MIN_TEST_M_COST_KIB..=MAX_M_COST_KIB`, `t_cost`, `p_cost`) **before** running Argon2id to prevent pre-auth OOM/CPU DoS attacks.
   - **Symmetric AEAD:** `AES-256-GCM` strictly via `aead_seal_with_subkey` / `aead_open_with_subkey`. Every encryption MUST sample a fresh 32-byte `salt` and 12-byte `nonce` from `getrandom::fill`, derive a single-use 256-bit AES subkey via `HKDF-SHA384`, and bind `caller_aad || salt || nonce` into AES-GCM Associated Data. Never encrypt two messages under the same AES-256-GCM key.
   - **Post-Quantum Hybrid KEM:** `X25519` (`x25519-dalek`) + `ML-KEM-1024` (`libcrux-ml-kem`), rejecting all-zero RFC 7748 low-order shared secrets in constant time (`subtle::ConstantTimeEq`), validating ML-KEM public keys before encapsulation, and binding full transcripts into `HKDF-SHA384`.
   - **Domain Separation:** `FORMAT_VERSION = 1` is permanent for the clean greenfield format. Every HKDF `info` string and AEAD `AAD` prefix must carry an explicit `coyote:v1:cnsa2:<purpose>` tag, with variable-length AAD components length-prefixed to prevent canonicalization collisions.

4. **Opaque Cryptographic Error Boundary:**
   - Collapse all wrong-password, wrong-keyfile, wrong-YubiKey, malformed-header, bad-AEAD-tag, AAD-mismatch, public-key-mismatch, and invalid-padding failures into `VaultError::AuthenticationFailed`.
   - Never include plaintext, key bytes, salts, nonces, or ciphertexts in error messages, `Debug` implementations, or stderr output.

5. **Zero Plaintext Metadata & Length Hiding on Disk:**
   - Never store plaintext titles, usernames, URLs, notes, or item timestamps in SQLite columns.
   - Pad serialized records using 512-byte ISO/IEC 7816-4 block padding (`0x80` followed by `0x00`s) before encryption.
   - List operations (`ItemSummary`) must stream and scrub each entry's `password` and `notes` per row—never hold all decrypted passwords in unlocked heap memory simultaneously.
   - Preserve encrypted chaff invariants: 64-row bucket quantization, at least 16 decoy rows, random one-/two-/six-block records, full-table AEAD verification, and symmetric structural deltas for add/update/delete. Never add metadata columns or reveal chaff UUIDs through the public API.
   - `vault_header` contains only encrypted identity and manifest envelopes. Derive the hybrid public key from the authenticated seed after unlock; never store public keys in SQLite. `vault_key_slots` uses binary KDF/YubiKey configuration, while labels and timestamps live only inside the 512-byte-padded encrypted `SlotsManifest`. `vault_items` stores revisions only inside encrypted records.
   - Phase 2 personal sync uses field-level HLC/CRDT records and encrypted tombstones without modifying unlock slots. Shared folders use page-locked FEKs, epoch rotation, hybrid PQC grants, grant-hash-bound AEAD, and strict folder-scope collision checks. All bundle plaintexts use minimal 4096-byte padding and bounded Base64 JSON envelopes.
   - Phase 2.5 adds `RecordKind::File` and a fourth table, `vault_blocks`, initialized with 16 authenticated 64 KiB chaff blocks. Files use random tail padding, per-file page-locked keys, whole-file SHA-384, 16-block pool quantization, and an identity-bound encrypted `BlocksManifest`. Sync transports bytes separately from records and never exports local file keys or block IDs. Login attachments are limited to eight 4 MiB files; KDBX imports preserve attachments up to that limit and report oversized skips.
   - Phase 3 keeps these four tables unchanged. `coyoted` uses page-locked IPC and soft-lock seal keys, fresh single-use AEAD subkeys, per-connection IDs, and monotonic frame sequences. Soft-lock credentials exist only in an authenticated sealed capsule; persistent biometric slots split a random OS-held secret from a separate `0600` device keyfile. Three failed soft resumes or hard lifetime expiry force cold lock.

6. **SQLite & Filesystem Hardening:**
   - Pre-create new vault and generated keyfiles atomically (`create_new(true)`) with `0600` permissions on Unix, and clean up partial files if initialization fails.
   - Open existing vaults without `SQLITE_OPEN_CREATE` so typos never create phantom files.
   - Enforce `HARDENING_PRAGMAS` (`journal_mode = WAL`, `synchronous = FULL`, `secure_delete = ON`, `foreign_keys = ON`, `temp_store = MEMORY`) plus `busy_timeout` on every connection.
   - Execute `PRAGMA wal_checkpoint(TRUNCATE);` across vault initialization, item additions/imports/updates/deletes, password/credential rotations, and slot mutations so superseded ciphertexts do not linger in `-wal` files.

7. **CLI & Terminal Hygiene:**
   - Never accept passwords, PINs, or raw secret keys as CLI arguments or environment variables (which leak via `/proc`, `ps`, and shell history). Always prompt via `rpassword`.
   - Redact passwords on stdout by default (`coyote get`), revealing plaintext only on explicit `--reveal` or `--password-only`.

---

## 4. License & Attribution Rules (`Apache-2.0`)

1. **SPDX File Headers:** Every `.rs` file in the workspace must begin with:
   ```rust
   // Copyright 2026 Mashariq Khan and Coyote Contributors
   // SPDX-License-Identifier: Apache-2.0
   ```
2. **Mirrored `LICENSE` and `NOTICE` Files:** Because `cargo package` bundles each crate directory independently, these three file groups MUST remain byte-for-byte identical at all times:
   - `LICENSE`, `crates/vault-core/LICENSE`, `crates/vault-daemon/LICENSE`, and `crates/vault-cli/LICENSE`
   - `NOTICE`, `crates/vault-core/NOTICE`, `crates/vault-daemon/NOTICE`, and `crates/vault-cli/NOTICE`
3. **Clean Plain-Text `NOTICE`:** Keep `NOTICE` strictly informational plain text (no `[url](url)` Markdown links and no legal directives modifying Apache-2.0).
4. **Dependency License Policy:** Any new dependency added to `Cargo.toml` must be actively maintained, audited/well-vetted for its role, and use a license allowed by `deny.toml` (`Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib`, or `CC0-1.0`). Never add `GPL`, `AGPL`, `LGPL`, `MPL`, or noncommercial/source-available crates.

---

## 5. Adversarial Testing Expectations

Every security-relevant feature or bugfix must ship with regression tests in `crates/vault-core/tests/security_invariants.rs` (using `KdfParams::new_for_testing()` for fast execution, while keeping at least one assertion verifying `KdfParams::new_default()` production costs). `architecture_guardrails.rs` must reject legacy domains, unsafe/panic exceptions, manifest patches, forbidden files, and schema drift. CI in `.github/workflows/ci.yml` enforces verified commits, cargo-deny, cargo-audit, packaging, and cross-platform default/all-feature builds:

- Test **both** the happy path and adversarial failure modes: 1-bit flips across every new SQLite column or envelope field, cross-row swaps, downgrade/rollback attempts, malformed lengths/encodings, and raw on-disk byte scans confirming zero plaintext sentinel leakage in `.vault` and `.vault-wal`.

---

## 6. Required Verification Pipeline (Run Before Every Commit)

Run every applicable check locally and require zero warnings or failures before creating a signed commit:

```bash
cargo fmt --all -- --check
cargo package --workspace --list --allow-dirty
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release
cargo clippy -p coyote-vault-cli --all-targets --no-default-features -- -D warnings
cargo test -p coyote-vault-cli --no-default-features --release
cargo deny check
cargo audit

# Isolated desktop workspace; install platform WebKit/GTK development headers first.
cargo fmt --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --all -- --check
cargo clippy --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --locked --release

# Create a cryptographically signed commit and verify its signature.
git commit -S -m "<type>: <concise summary>"
git verify-commit HEAD
```

Daemon integration tests must exercise wrong IPC capabilities, tampering, replay, soft/hard expiry, biometric failure thresholds, persistent slot restart, combined hardware factors, and revocation. Frontend guardrails must reject HTML-string injection APIs and remote script loads.