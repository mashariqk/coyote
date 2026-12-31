---
description: "Core security invariants, crate trust boundaries, pre-launch policy, and commit rules for Coyote."
---

# Coyote Architecture & Global Invariants

Coyote is a zero-knowledge, post-quantum password manager written in Rust 2024 under Apache-2.0. Security, attribution, and verified commits are hard gates.

## 1. Pre-Launch Greenfield Policy

- Coyote has no legacy production vaults. Delete superseded wire formats, IPC variants, CLI flags, UI paths, and fallback full-table scans outright. Never add compatibility shims, version fallbacks, migration branches, or deprecated aliases.
- The only forward-compatibility mechanisms are the four `object_bytes: u32` blind-sync hooks in @docs/architecture/CURRENT_ARCHITECTURE.md (`524,288`-byte objects supported today).
- Read @docs/architecture/DECISIONS.md before proposing alternatives so rejected designs are never reintroduced.
- No root `GEMINI.md` or `.agents/workflows/` directory is permitted.

## 2. Crate Trust Boundaries

- `crates/vault-core`: Headless pure-Rust cryptography, SQLite cache, `CYQ1` QR codec, and blind-sync framing. Zero OS keychain, network, env-var, subprocess, terminal, hardware, or filesystem-watcher integration.
- `crates/vault-integrations`: `#![forbid(unsafe_code)]` open-core traits (`PasswordBreachProvider`, `AccountBreachProvider`, `EmailAliasProvider`), SSRF-guarded `rustls` client, offline positioned-read raw-dump search, and `ProviderRegistry`.
- `crates/vault-daemon` (`coyoted`): Authenticated local IPC, `profiles.json` registry, sessions, OS Keychain / DPAPI / Secret Service, biometric split-secrets, background `data_dir` watching, Anti-Harvesting Velocity Guard, and Distress PIN execution.
- `crates/vault-cli`: Thin `coyote` TTY client. Secrets use `rpassword` or explicit zeroizing `stdin` flows—never CLI arguments or environment variables. Preserve default and `--no-default-features` builds.
- `apps/coyote-desktop`: Zero-knowledge Tauri bridge and air-gapped ES-module WebView (`src-tauri/Cargo.toml` isolated outside the root workspace; holds zero `Vault`, raw DEKs, or SQLite connections).
- `crates/vault-nm-host` (`coyote-nm-host`): `#![forbid(unsafe_code)]` Native Messaging `stdio` firewall (`<= 64 KiB` in / `<= 256 KiB` out) binding browser `argv` origins to `coyoted` browser RPCs (zero `Vault`, DEK, or `.key`).
- `crates/vault-browser-wasm` & `apps/coyote-extension`: Pure-Rust `wasm32` DOM/honeypot classifier (`#![forbid(unsafe_code)]` non-`wasm32`/`classifier`, `#![deny(unsafe_code)]` `wasm32`, zero `unsafe {}`) + Chrome/Firefox MV3 extension (`HMAC-SHA256`, zero vault crypto).
- `crates/vault-uniffi`, `apps/coyote-ios` & `apps/coyote-android`: Isolated `UniFFI` mobile controller (`#[forbid(unsafe_code)]` on `keystore`/`mobile_sync`/`coyote-uniffi-bindgen`, zero handwritten `unsafe {}`) + thin SwiftUI/Compose AutoFill shells (zero DEK/SQLite/ciphers).

Load @.agents/rules/vault-core-crypto.md, @.agents/rules/daemon-cli-ipc.md, and @.agents/rules/desktop-webview-tauri.md for touched crates, plus @.agents/rules/blind-pool-and-cyq1-spec.md and @.agents/rules/auth-coercion-and-device-key.md for cross-cutting security work.

## 3. Core Architectural Invariants

- **Mandatory Vault Data Folder:** Every vault uses a `data_dir` containing a uniform `512 KiB` (`524,288` B) `.bin` blind pool quantized to multiples of `8` with `>= 3` decoys tracked locally in `local_chaff_ids`. Private `.vault` caches live strictly under `state_dir/vaults/`; `data_dir`, `state_dir`, and runtime state remain disjoint.
- **Permanent 512-Bit Device Key:** Every human and YubiKey slot binds a nonzero 64-byte `.key` with the Master Password (YubiKey challenge-response is additive). `.key` cannot be skipped, detached, or placed inside `data_dir`.
- **Immutable 37-Byte `CYQ1` Recovery Kit:** Binary payload is `version = 1 || recovery_seed[32] || crc32_le[4]` with zero password-derived bytes or AEAD tags on paper. Password binding lives strictly inside the blind pool's two-layer Setup Capsule (`sealed_capsule_box`); password rotation preserves the printed kit while kit rotation changes the recovery seed and blind channel.
- **Emergency Distress PIN Stealth:** Screen candidates pre-slot via the `identity_commitment` locator and a 256-bit keychain-peppered production Argon2id one-way verifier. On match, cold-lock, destroy and verify removal of local keychain/biometric/`.key` credentials without touching `data_dir`, shred local SQLite unlock headers, self-destruct verifier artifacts strictly after the local cache is provably bricked, and always return opaque `VaultError::AuthenticationFailed`.
- **Velocity Guard & Step-Up:** Cold-lock on `10` distinct secret targets within `10s` before returning target #10. `Lookout` and `.kdbx`/`.1pux`/`.csv` exports require `StepUpAuth` (human password + `.key` + active YubiKey, or cryptographic biometric split-secret slot re-derivation). Credential, slot, recovery, shared-promotion, and Distress mutations require the non-biometric human path.

## 4. Memory, Storage, and Cryptography

- Keep `#![forbid(unsafe_code)]` and panic/indexing/I/O lints in `vault-core`; only the two Unix binary entry points carry their approved `setrlimit(RLIMIT_CORE, 0)` blocks.
- Pin long-lived keys and identity seeds in page-isolated `LockedBuffer` regions (`region::lock`), zeroizing before unlock/drop; wrap transient plaintexts, KDF outputs, and sync buffers in `Zeroizing`.
- Use Argon2id, BLAKE3 (`blake3::derive_key` session subkeys and 32-byte commitments), XChaCha20-Poly1305 (`cipher_suite = 0x01`, fresh 24-byte `XNonce`), HKDF-SHA384 + single-use AES-256-GCM subkeys, and hybrid X25519 + ML-KEM-1024. Prefix HKDF `info` / AES-GCM AAD with `coyote:v1:cnsa2:` and v2 XChaCha/BLAKE3 contexts with `coyote.record.v2\0`, `coyote.file.v2\0`, and `coyote.v2.*`; validate untrusted bounds pre-KDF and collapse auth failures to `AuthenticationFailed`.
- Keep the four SQLite tables (`vault_header`, `vault_key_slots`, `vault_items`, `vault_blocks`) unchanged with zero plaintext metadata, public keys, password-only slots, or `CYQ1` slots, preserving chaff, WAL truncation, and `secure_delete = ON`.

## 5. File, Test, and Commit Hygiene

- Every `.rs` file starts with the two-line Coyote copyright / `Apache-2.0` SPDX header; keep `LICENSE`/`NOTICE` copies byte-identical and dependencies within `deny.toml`.
- Never weaken release LTO, single codegen unit, abort-on-panic, or stripping. Never create or push release tags without explicit authorization in the current request.
- Guardrails live in @crates/vault-core/tests/architecture_guardrails.rs. Apply @.agents/skills/adversarial-implementation/SKILL.md, @.agents/skills/cross-platform-parity/SKILL.md, and @.agents/skills/pre-commit-self-audit/SKILL.md during coding and pre-commit review, and sync docs via @.agents/skills/update-architecture-state/SKILL.md when invariants change.
- Run `bash .agents/skills/verify-and-commit/scripts/full-check.sh` per @.agents/skills/verify-and-commit/SKILL.md, inspect `git status -sb` and diffs, stage explicit paths only (never `git add .` / `-A` or vault/key artifacts), sign with `git commit -S`, and verify with `git verify-commit HEAD`.
