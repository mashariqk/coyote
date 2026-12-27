---
description: "Core security invariants, crate trust boundaries, pre-launch policy, and commit rules for Coyote."
---

# Coyote Architecture & Global Invariants

Coyote is a zero-knowledge, post-quantum password manager written in Rust 2024 and licensed under Apache-2.0. Security, attribution, and verified commits are hard gates.

## 1. Pre-Launch Greenfield Policy

- Coyote has no legacy production vaults. Delete superseded wire formats, IPC variants, CLI flags, UI paths, and obsolete tests outright. Do not add compatibility shims, version fallbacks, migration branches, or deprecated aliases.
- The only forward-compatibility mechanisms are the four `object_bytes: u32` blind-sync hooks documented in @docs/architecture/CURRENT_ARCHITECTURE.md. The current release supports only `524,288`-byte objects.
- Before proposing architectural alternatives, read @docs/architecture/DECISIONS.md so rejected designs are not reintroduced.
- No root `GEMINI.md` or legacy `.agents/workflows/` directory is permitted.

## 2. Crate Trust Boundaries

- `crates/vault-core`: Headless, pure-Rust cryptography, local SQLite cache, `CYQ1` QR codec, and blind-sync framing. No OS keychain, network, environment-variable, subprocess, terminal, hardware, or filesystem-watcher integration.
- `crates/vault-integrations`: `#![forbid(unsafe_code)]` open-core provider traits (`PasswordBreachProvider`, `AccountBreachProvider`, `EmailAliasProvider`), SSRF-guarded `rustls` HTTP client, offline positioned-read raw-dump search, and `ProviderRegistry` composition root.
- `crates/vault-daemon` (`coyoted`): Authenticated local IPC, the multi-vault `profiles.json` registry, sessions, OS Keychain / Windows DPAPI / Linux Secret Service, biometric split-secrets, background `data_dir` watching, the Anti-Harvesting Velocity Guard, and Emergency Distress PIN execution.
- `crates/vault-cli`: Thin `coyote` TTY client. Passwords, PINs, recovery codes, and raw keys must use `rpassword` prompts or explicitly selected zeroizing `stdin` flows—never arguments or environment variables. Preserve default and `--no-default-features` builds.
- `apps/coyote-desktop`: Zero-knowledge Tauri bridge and vanilla ES-module WebView. Its `src-tauri/Cargo.toml` is an isolated manifest outside the root workspace; it must not hold `Vault`, raw DEKs, or a direct database connection.

Load the scoped guidance in @.agents/rules/vault-core-crypto.md, @.agents/rules/daemon-cli-ipc.md, and @.agents/rules/desktop-webview-tauri.md for the applicable files. Cross-cutting security changes also require @.agents/rules/blind-pool-and-cyq1-spec.md and @.agents/rules/auth-coercion-and-device-key.md.

## 3. Core Architectural Invariants

- **Mandatory Vault Data Folder:** Every vault has a user-selected `data_dir` containing a uniform `512 KiB` (`524,288` B) `.bin` blind pool, quantized to multiples of `8` with at least `3` decoys tracked locally through `local_chaff_ids`. Private `.vault` caches live only under `state_dir/vaults/`. `data_dir`, `state_dir`, and runtime state must remain disjoint.
- **Permanent 512-Bit Device Key:** Every human and YubiKey unlock slot requires a nonzero 64-byte Device Key with the Master Password. YubiKey challenge-response is additive. `.key` cannot be detached, skipped, or stored in `data_dir`.
- **Immutable 37-Byte `CYQ1` Recovery Kit:** The binary payload is `version = 1 || recovery_seed[32] || crc32_le[4]`, with no password-derived bytes or AEAD tags on paper. Password binding belongs exclusively to the two-layer Setup Capsule (`sealed_capsule_box`) in the blind pool. Password rotation preserves the printed kit; kit rotation changes the recovery seed and blind channel.
- **Emergency Distress PIN Stealth:** Before normal slot authentication, derive the enrollment locator from `identity_commitment` and verify the candidate using a 256-bit keychain-peppered, production-cost Argon2id verifier. On a match, lock the session, destroy local keychain, biometric, and `.key` credentials without touching `data_dir`, verify deletions, and unconditionally shred local SQLite cache unlock headers. Self-destruct verifier artifacts only after the local cache is provably bricked, retain them for retry otherwise, and always return opaque `VaultError::AuthenticationFailed`.
- **Velocity Guard and Step-Up:** Cold-lock on `10` distinct secret-bearing target reads within `10s` before returning target #10. `Lookout` and `.kdbx`/`.1pux`/`.csv` exports require explicit `StepUpAuth`: either human password + `.key` (+ active YubiKey) verification, or cryptographic re-derivation of an enrolled biometric split-secret slot. Credential, slot, recovery, and Distress mutations require the non-biometric human path. Neither soft-lock state nor mere biometric presence is sufficient.

## 4. Memory, Storage, and Cryptography

- Keep `#![forbid(unsafe_code)]` and the non-overridable panic/indexing/I/O lints in `vault-core`. Only the two Unix binaries may contain their approved `setrlimit(RLIMIT_CORE, 0)` unsafe blocks.
- Long-lived keys and identity seeds use page-isolated `LockedBuffer` allocations pinned with `region::lock`; zeroize before unlocking and deallocation. Wrap transient plaintext, KDF/HKDF output, decoded payloads, and sync buffers in `Zeroizing`.
- Use Argon2id, BLAKE3 (`blake3::derive_key` session subkeys and 32-byte key commitments), XChaCha20-Poly1305 (`cipher_suite = 0x01`, fresh 24-byte `XNonce` per record, chunk, and shared bundle), HKDF-SHA384 + single-use AES-256-GCM subkeys, and hybrid X25519 + ML-KEM-1024. Prefix HKDF `info` and AES-GCM AAD with `coyote:v1:cnsa2:` and v2 XChaCha/BLAKE3 contexts with `coyote.record.v2\0`, `coyote.file.v2\0`, and `coyote.v2.*`; validate untrusted bounds pre-KDF and collapse auth failures to `AuthenticationFailed`.
- Keep the four SQLite tables—`vault_header`, `vault_key_slots`, `vault_items`, `vault_blocks`—unchanged. No plaintext item metadata, public keys, password-only slots, or `CYQ1` recovery slots belong in SQLite. Preserve encrypted chaff, WAL truncation, and `secure_delete = ON`.

## 5. File, Test, and Commit Hygiene

- Every `.rs` file begins with the two-line Coyote copyright / `Apache-2.0` SPDX header. Keep root and crate `LICENSE`/`NOTICE` copies byte-identical and dependencies within `deny.toml` policy.
- Never weaken release LTO, single codegen unit, abort-on-panic, or stripping settings. Do not create or push release tags without explicit authorization in the current request.
- Architecture, DOM, CSP, and context-layout invariants live in @crates/vault-core/tests/architecture_guardrails.rs. Apply @.agents/skills/adversarial-implementation/SKILL.md during design and coding; security changes need happy-path, tamper, failure, and on-disk leakage tests, skipping workspace checks cleanly in standalone packages.
- When wire formats, storage, IPC, CLI, or security/UX invariants change, follow @.agents/skills/update-architecture-state/SKILL.md to sync @docs/architecture/CURRENT_ARCHITECTURE.md, @docs/architecture/DECISIONS.md, and guardrails.
- Before finishing, follow @.agents/skills/verify-and-commit/SKILL.md and run `bash .agents/skills/verify-and-commit/scripts/full-check.sh`, resolving every failure before committing.
- Inspect `git status -sb` and diffs; stage explicit paths only (never `git add .` or `git add -A`). Never stage vaults, keys, credentials, or test artifacts. Sign with `git commit -S`, verify with `git verify-commit HEAD`, and never bypass failed signing.
