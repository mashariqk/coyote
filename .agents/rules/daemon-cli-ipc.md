---
trigger: glob
globs: "crates/vault-daemon/**/*.rs,crates/vault-cli/**/*.rs"
description: "IPC framing, canonical path isolation, keychain/biometrics, background sync, and TTY secret hygiene."
---

# `vault-daemon` & `vault-cli` Rules

- Treat user- and IPC-supplied paths as adversarial. Validate raw and canonical paths, including component-wise case-insensitive containment on macOS and Windows. Reject `data_dir`/`state_dir` overlap in either direction, `.key` paths inside any registered or selected `data_dir`, and protected runtime, socket, sidecar, keychain, and biometric paths in imports/exports.
- Write secret, keyfile, and configuration files with `create_new(true)` or a private temp file followed by the shared atomic replacement helper. Use `0600` on Unix files and `0700` on private directories, `fsync` appropriately, and zero-wipe small secret files before unlinking.
- Never accept passwords, Distress/FIDO2 PINs, recovery seeds, or raw `.key` material via arguments or environment variables. Use echo-disabled `rpassword` TTY prompts or an explicit zeroizing `stdin` flow. Validate non-secret output paths, export format limits, and archive-password requirements before expensive unlock/KDF work where possible.
- Coalesce each IPC length prefix and JSON payload into one `Zeroizing<Vec<u8>>` write. Enforce 4 MiB request and 128 MiB response caps before allocation, authenticate per-connection monotonic sequences, and call `set_nodelay(true)` on Windows TCP streams.
- Keep session unlock state distinct from security-operation credential verification:
  - Human security operations select a non-biometric slot and verify its password + `.key` (+ enrolled YubiKey) using `verify_slot`, the primitive beneath `reverify_current_slot`; never substitute soft-lock material.
  - Biometric `StepUpAuth` must load the enrolled slot's OS-held and device-file split secrets and re-derive/compare its DEK, including required YubiKey response. Presence alone is insufficient.
  - `SetSoftLockPolicy` is gated by `biometric_enrolled && !lock_requires_password`. Clear soft capsules on credential rotation, relevant revocation, hard lock, and shutdown; check shutdown while holding the session mutex.
- Serialize foreground/background sync with per-profile `profile_sync_locks` (`ProfileSyncMutex`) before `session`. Background merges must use non-activity-touching session helpers, never extend idle auto-lock, and advance `vault_generation` atomically when state changes.
- Track only locally provable decoys in `local_chaff_ids`; never delete unknown peer objects as chaff. Surface persistent sync failures without exposing plaintext, and ensure settled corrupt entries in `ObservedPeers` keep their non-secret warning active across subsequent watcher ticks (without re-reading 512 KiB bodies) until the file changes or is removed.
- Preserve strict `#[cfg(target_os = ...)]` / `#[cfg(unix)]` / `#[cfg(windows)]` symmetry: scope OS-specific imports, constants, helpers, and `let mut` test bindings to the exact branches that use them, verify `io::Error -> VaultError::Io` conversions in non-host branches, filter `.tmp-*.part` atomic staging files out of test directory listings, stop peer background watchers during offline pool assertions, and size fixture timeouts for Windows CI (`RUST_TEST_THREADS=1` + DPAPI/Argon2id).
- Keep `coyote-vault-cli` compiling and passing tests with default features and `--no-default-features`. `kdbx-import` is the default feature; `fido2-hid` is opt-in on CLI and daemon.
- Unix core-dump suppression is confined to the approved `setrlimit` blocks in the daemon and CLI binary entry points; daemon library code forbids unsafe Rust.
