---
trigger: glob
globs: "crates/vault-core/**/*.rs"
description: "Memory safety, panic-free Rust, CNSA 2.0 domains, SQLite schema, and heap-buffer rules for vault-core."
---

# `vault-core` Cryptography & Storage Rules

- Keep `#![forbid(unsafe_code)]` and every `forbid(clippy::...)` lint intact. Never add an allow bypass.
- Production code forbids `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, unchecked slice/array indexing, `println!`/`eprintln!`/`dbg!`, `std::env`, `std::net`, and `std::process::Command`. Use checked accessors such as `.get(...)`, `.get_mut(...)`, and `.split_at_checked(...)`, returning `Result<_, VaultError>`.
- Keep long-lived keys in dedicated 64 KiB-aligned heap pages pinned by `region::lock`; zeroize secret bytes before dropping the lock guard. Wrap transient plaintext, KDF/HKDF output, decoded payloads, JSON, and sync buffers in `Zeroizing`; implement `ZeroizeOnDrop` for secret carriers.
- Use only the approved Argon2id / BLAKE3 (`blake3::derive_key`) / XChaCha20-Poly1305 / HKDF-SHA384 / AES-256-GCM / X25519 / ML-KEM-1024 constructions. Derive `SessionSubkeys` (`coyote.v2.record-xchacha20`, `coyote.v2.attachment-xchacha20`, `coyote.v2.watchtower-hmac`) once on unlock into 64 KiB `LockedKey` pages, verify 32-byte `coyote.v2.key-commit` header (`dek_commitment`), shared-bundle (`fek_commitment`), and `0x07` emergency (`kemg_commitment`) commitments in constant time, and sample a fresh 24-byte `XNonce` on every `XChaCha20-Poly1305` `INSERT`/`UPDATE` (and fresh 32-byte salt + 12-byte nonce on every `AES-256-GCM` `aead_seal_with_subkey` frame).
- Prefix every HKDF `info` and AES-256-GCM AAD label with `coyote:v1:cnsa2:` (never `coyote:v2:`), and bind v2 XChaCha20-Poly1305 record/file AAD (`coyote.record.v2\0 || [cipher_suite, record_kind] || \0 || row_id` with `"system:integrations:v1"` `0x02`, `"system:emergency-policy:v1"` `0x03`, vs `VaultItem` `0x01`, and `coyote.file.v2\0 || file_uuid || chunk_index_u32_le || is_final_chunk_u8`). Preserve length-prefixing and fixed-width context fields used to avoid canonicalization collisions.
- Validate untrusted lengths, versions, checksums, and Argon2id floor/ceiling/work-factor bounds before invoking Argon2id or allocating large buffers.
- Collapse wrong credentials, malformed authenticated headers, bad tags, AAD mismatches, public-key mismatches, and invalid padding to `VaultError::AuthenticationFailed`; errors and debug output must not reveal secret material.
- Allocate `512 KiB` (`524,288` B) blind-sync buffers on the heap in `Zeroizing<Vec<u8>>`, never as `[u8; 524_288]` stack arrays.
- Preserve exactly four SQLite tables: `vault_header` (with `cipher_suite = 1` and 32-byte `dek_commitment`), `vault_key_slots`, `vault_items` (`id, nonce, ciphertext`), and `vault_blocks` (`block_id, nonce, ciphertext`). Do not add password-only or `CYQ1` unlock slots, plaintext public keys, or plaintext item metadata.
- Preserve 512-byte record padding, 64-row item chaff quantization with at least 16 decoys, and 16-block file-pool quantization. Run hardening pragmas on every connection and truncate WAL after mutations.
- Guard workspace-relative (`../../`) filesystem checks in `crates/vault-core/tests/` with the workspace-root existence check so unpacked `.crate` test suites skip root-only assertions cleanly.
- Read @docs/architecture/CURRENT_ARCHITECTURE.md before changing binary framing, QR encoding, key derivation, or storage.
