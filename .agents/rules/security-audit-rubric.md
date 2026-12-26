---
trigger: manual
description: "Comprehensive security, cryptography, path-isolation, coercion, and WebView audit rubric (@security-audit-rubric)."
---

# Coyote Security & UX Audit Rubric

Audit a target diff or the full workspace against all six gates. Report `Critical`, `High`, `Medium`, and `Low` findings with exact `file:line` citations, exploitability/regression impact, and concrete remediation. Distinguish confirmed defects from hypotheses and unresolved platform failures.

1. **Cryptographic and memory hygiene (`vault-core`)**
   - No unsafe Rust, panics, unchecked indexing, unwrap/expect, stdout/stderr, OS I/O, or transport code in the core library.
   - Every HKDF `info` and AES-256-GCM AAD label starts with `coyote:v1:cnsa2:` (binding version, slot/object context, and `u32::le(object_bytes)` where applicable), while v2 BLAKE3/XChaCha20-Poly1305 contexts use `coyote.v2.*`, `coyote.record.v2\0`, and `coyote.file.v2\0`.
   - Use locked page-isolated long-term keys, zeroizing transient buffers, heap allocation for 512 KiB objects, pre-KDF validation, and opaque authentication errors.
2. **Blind pool, `.key`, and `CYQ1`**
   - Current objects are `524,288` bytes, with Quantum-8 and at least three decoys. Only known `local_chaff_ids` may be trimmed; compaction is write-first and increments `capsule_seq`.
   - Every human/YubiKey slot requires nonzero 64-byte `.key`; no password-only/CYQ1 SQLite slots or paper password oracle exist.
3. **Filesystem and cross-platform isolation**
   - Check raw, canonical, and case-insensitive macOS/Windows path containment in daemon, CLI, and Tauri. Prevent state/data overlap, `.key` storage in `data_dir`, symlink smuggling, unsafe attachment reads, and export overwrites.
   - Verify atomic `0600` files/`0700` directories, fsync ordering, safe replacement, bounded reads, and verified secret deletion.
4. **Coercion, sessions, and velocity controls**
   - Verify pre-slot Distress ordering, keychain pepper, bounded Argon2id, local-only wipe, forced shred fallback, retry/self-destruct ordering, and zero UI/error side channels.
   - Verify secret-read velocity enforcement and Step-Up cryptographic slot re-verification for Lookout/exports and human verification for credential mutations.
5. **WebView and Tauri zero-knowledge boundary**
   - Require `createElement`/`textContent`, single-definition handlers, strict CSP, `contentProtected`, and no forbidden HTML/remote-content APIs.
   - Check direct Rust concealed copy, generation-checked clipboard timers, explicit secret reveal, Large Type/modal scrubbing, enrolled-only biometric UI, and safe background editor/inspector updates.
6. **CI and supply-chain parity**
   - Run `bash .agents/skills/verify-and-commit/scripts/full-check.sh`; require all ten stages without failures or warnings.
   - Cover root default/all-feature and minimal CLI builds, documentation, packaging, isolated Tauri tests, Node UI tests/wordlist validation, `cargo deny`, and `cargo audit` on both lockfiles.

Read @docs/architecture/CURRENT_ARCHITECTURE.md before judging protocol/storage behavior and @docs/architecture/DECISIONS.md before recommending rejected alternatives.
