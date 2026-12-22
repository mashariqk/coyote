---
trigger: glob
globs: "crates/vault-core/**/*.rs"
description: "Memory safety, panic-free Rust, CNSA 2.0 domains, SQLite schema, and heap-buffer rules for vault-core."
---

# `vault-core` Cryptography & Storage Rules

- Keep `#![forbid(unsafe_code)]` and every `forbid(clippy::...)` lint intact. Never add an allow bypass.
- Production code forbids `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, unchecked slice/array indexing, `println!`/`eprintln!`/`dbg!`, `std::env`, `std::net`, and `std::process::Command`. Use checked accessors such as `.get(...)`, `.get_mut(...)`, and `.split_at_checked(...)`, returning `Result<_, VaultError>`.
- Keep long-lived keys in dedicated 64 KiB-aligned heap pages pinned by `region::lock`; zeroize secret bytes before dropping the lock guard. Wrap transient plaintext, KDF/HKDF output, decoded payloads, JSON, and sync buffers in `Zeroizing`; implement `ZeroizeOnDrop` for secret carriers.
- Use only the approved Argon2id / HKDF-SHA384 / AES-256-GCM / X25519 / ML-KEM-1024 constructions. Sample a fresh 32-byte salt and 12-byte nonce for each AEAD encryption and derive a single-use AES key.
- Prefix every HKDF `info` and AEAD AAD label with `coyote:v1:cnsa2:`. Preserve length-prefixing and fixed-width context fields used to avoid canonicalization collisions.
- Validate untrusted lengths, versions, checksums, and Argon2id floor/ceiling/work-factor bounds before invoking Argon2id or allocating large buffers.
- Collapse wrong credentials, malformed authenticated headers, bad tags, AAD mismatches, public-key mismatches, and invalid padding to `VaultError::AuthenticationFailed`; errors and debug output must not reveal secret material.
- Allocate `512 KiB` (`524,288` B) blind-sync buffers on the heap in `Zeroizing<Vec<u8>>`, never as `[u8; 524_288]` stack arrays.
- Preserve exactly four SQLite tables: `vault_header`, `vault_key_slots`, `vault_items`, and `vault_blocks`. Do not add password-only or `CYQ1` unlock slots, plaintext public keys, or plaintext item metadata.
- Preserve 512-byte record padding, 64-row item chaff quantization with at least 16 decoys, and 16-block file-pool quantization. Run hardening pragmas on every connection and truncate WAL after mutations.
- Guard workspace-relative (`../../`) filesystem checks in `crates/vault-core/tests/` with the workspace-root existence check so unpacked `.crate` test suites skip root-only assertions cleanly.
- Read @docs/architecture/CURRENT_ARCHITECTURE.md before changing binary framing, QR encoding, key derivation, or storage.
