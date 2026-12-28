---
name: adversarial-implementation
description: "Mandatory pre-implementation and pre-commit adversarial checklist eliminating lock-release/epoch races, stale same-connection caches, same-epoch grant replays, asymmetric read/write bounds, greenfield fallbacks, uncancellable loops, Windows DACL gaps, and 100k scale cliffs."
---

# Adversarial Implementation & Defect-Prevention Gate

Use this skill whenever implementing or modifying any feature, fix, IPC command, storage mutation, background loop, integration provider, or Desktop WebView interaction in Coyote. Every post-feature defect flagged across recent audits fell into the **nine recurring bug classes** below—check all nine *while designing and writing the code*, not after a follow-up review.

## 1. Lock-Release, Background-Worker & Async Epoch Races

Whenever a mutex is released mid-operation (such as `Session`'s mutex during `PreparedSyncDelta::seal()`, biometric/hardware prompts, or network/raw-dump I/O) or a JS `await` / timer / modal continuation yields control:

- **Never re-acquire by asking "is *any* vault unlocked?":** Capture `(profile_id, unlock_epoch)` (`SyncSessionBinding`) in Rust—or `const epoch = workspaceEpoch;` in `apps/coyote-desktop/ui/app.js`—*before* releasing the lock or awaiting.
- **Re-verify exact epoch before every read, write, and disk publication:** Re-check `(profile_id, unlock_epoch)` inside `Session`'s mutex (`with_vault_bound` / `with_vault_mut_bound`) and check `!watcher_paused && !shutdown && session_matches_epoch(...)` immediately before writing any `.bin` file to `data_dir` or persisting background cache results.
- **Synchronize destructive transitions against background workers (`sync_lock -> session`):**
  - Strictly obey the global lock hierarchy: acquire `sync_lock` **before** `session` (never `lock_sync` while holding `lock_session`).
  - On `Lock { hard: true }`, `LockRequireMasterPassword`, and `Distress` matches: lock `Session` first (incrementing `unlock_epoch` and setting `watcher_paused = true` on Distress), drop `Session`'s guard, and then acquire `drop(lock_sync(inner))` so any in-flight `coyoted-autosync` pass aborts and zeroizes its `PreparedSyncDelta` before the lock/Distress call returns.
  - Hold `sync_lock` across profile-adopting swaps (`adopt_vault`) and clear `ObservedPeers` whenever `(profile_id, unlock_epoch)` changes.
- **Bind UI continuations and debounce timers to `workspaceEpoch`:** Store `{ action, epoch: workspaceEpoch }` on deferred modal continuations (such as `#unsaved-changes-modal`) and check `sessionState === "unlocked" && epoch === workspaceEpoch` before firing; cancel all debounce/poll timers inside `scrubDetail()` and `scrubAllSecrets()`.
- **Keep same-connection `Vault` caches coherent & clear stale lock snapshots:** Because SQLite's `PRAGMA data_version` does *not* increment on commits made by `self.conn`, **every** mutator touching `SlotsManifest` (including `security_state` posture/breach-cache updates) or `BlocksManifest` (`CachedBlocksState`) MUST update or invalidate its `(salt, nonce, hash, data_version)` cache atomically on commit. Clear `IdleProbeCache` on lock transitions so pre-lock `ScreenLockState::Locked` samples never immediately re-lock a freshly unlocked session.

## 2. Zero Legacy Fallbacks (Strict Greenfield Policy)

- **Never add "if unpopulated, fall back to full scan / accept anyway" branches:** Pre-1.0 Coyote has zero legacy production vaults (`AGENTS.md` §1). Defensive shims (like accepting empty `trashed_record_ids_base64` when `total_real_items > active_real_items`) silently degrade `O(1)` operations back to `O(N)` and create authenticated-manifest tamper bypasses.
- Delete superseded fields, branches, and dead helpers outright so there is exactly one invariant path on read and write.

## 3. Symmetric Write-vs-Read Validation (Never Commit Unreadable State)

A recurring catastrophic failure mode is checking a bound on `Vault::open` / read that was *not* checked before `Transaction::commit()` on write—allowing a valid mutation or large import to commit a manifest or row that permanently bricks the vault on next open.

- **Single shared validator:** Route `from_persisted` (`is_write = false` -> `VaultError::AuthenticationFailed`) and `to_persisted` (`is_write = true` -> `VaultError::Crypto(...)` clean transaction rollback) through one shared `validate_structural_invariants(is_write)` function enforcing every `MAX_INDEX_*` ceiling, quantization rule, reserved-ID check, and disjointness invariant.
- **Envelope size parity:** Enforce `MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES` inside `wrap_slots_manifest` (matching `unwrap_slots_manifest`) and `validate_wire_record` on every local SQLite write.
- **Composite & 100k+ capacity sizing:** Size union sets and caches for full vault scale (`MAX_INDEX_TRASHED_RECORDS = MAX_CHECKPOINT_RECORDS + MAX_INDEX_FILES`, `MAX_CACHED_BREACH_ENTRIES = MAX_CHECKPOINT_RECORDS`, `MAX_SYNC_BUNDLE_PLAINTEXT_BYTES = MAX_CHECKPOINT_BYTES`), interning repeated strings + zigzag-ULEB128 deltas in `CYBC1` (`<= 8 MiB` raw inside `16 MiB` `MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES`), rejecting duplicate/reserved IDs, priority-sorting positive findings first, and pruning deleted/tombstoned IDs across every purge/sync path.
- **Post-error vault survivability:** Any failed import, distress verify, export, or capacity-limit error must roll back cleanly and leave the open `Vault` and on-disk `.vault` 100% unlockable.

## 4. Step-Up Ordering & Constant-Time Tag Discipline

- **Verify Step-Up *before* unwrapping secrets:** Call `reverify_current_slot` / `verify_step_up_auth` **before** reading `recovery_seed()`, decrypting export items, or mutating slots/Distress state so unauthenticated callers never materialize secrets in RAM—even transiently.
- **Constant-time tag comparisons & monotonic same-epoch sequences:** Compare all keyed HMAC tags (`password_hmac_tag`, `email_hmac_tag`), key commitments (`dek_commitment`, `fek_commitment`), and SHA-1 digests using `subtle::ConstantTimeEq` (`ct_eq`). Whenever signed grants or metadata can be re-issued within the same cryptographic epoch (such as `FolderKeyGrant` invites/renames/revocations within `key_epoch`), bind a strictly monotonic `grant_seq: u64` (`>= 1`) into the authenticated transcript and reject downgrades across **every** entry point (`merge_shared_folder_bundle` AND `accept_folder_invite`).

## 5. Cooperative Cancellation on Loops & Coalesced Subprocesses

- **No uncancellable loops over vault-proportional work:** Any loop issuing network prefix queries (`HibpOnlinePasswordProvider`), positioned raw-dump binary searches (`RawDumpPasswordProvider`), or paced requests must accept an `on_step(done, total) -> Result<(), Error>` hook polled before every I/O unit and every `<= 50 ms` during HTTP `429` `Retry-After` backoffs (`250..=30_000 ms`).
- **Hook every lock path:** Wire background coordinators (`BreachAuditCoordinator::request_cancel`) into `VaultActivityNotifier`'s `on_lock_hook` so idle auto-lock, OS screen lock, sleep jumps, cadence expiry, Velocity Guard locks, soft/hard locks, and Distress locks abort background jobs within `<= 50 ms` without requiring a manual `Cancel` click.
- **Bounded, single-flight OS helpers:** Route all child processes through `run_command_with_timeout_bounded` (capped `stdout`/`stderr` in `Zeroizing<Vec<u8>>`), coalesce user-triggered audio/helper previews (`>= 250 ms` cooldown + `AtomicBool` single-flight guard), and debounce high-frequency UI filter inputs (`120 ms`).

## 6. Intermediate `Drop` Zeroization & Failed-Write Zero-Wiping

- **`Drop` zeroization on intermediate containers:** Implement `ZeroizeOnDrop` / `impl Drop` on intermediate structs (`VaultRecord`, `ItemSummary`, `FileSummary`, `CollectedStructure`, `PreparedBreachJob`, `PreparedItemDigest`, `ParsedQuery`, `ScannedItems`) so early `?` returns, iterator `.filter(...)` drops, and cancelled background jobs scrub heap strings automatically.
- **Zero-wipe every failed plaintext file path:** In atomic file/export writers (`write_atomic_export_file`), if hard-link publication falls back to exclusive `create_new` on `EXDEV`/FAT/exFAT and `write_all` or `sync_all` fails mid-stream, call `zero_wipe_and_remove_file` on the exclusively created destination *before* unlinking so partial plaintext bytes never survive on disk.

## 7. 100k Scale Cliffs, Calibrated Frame Caps & Test Isolation

- **Deep-offset pagination (`O(N + W log W)`):** Never sort `0..end` when paginating `[offset..end]` at `offset = 75,000`: partition at `end - 1` (`select_nth_unstable_by`), partition `..end` at `offset`, and sort only the visible `limit` window (`offset..end`). Preserve `FilteredOrderCache` across predicate-invariant `ExistingSortAction::InPlace` updates.
- **Pre-clone IPC frame guards calibrated to actual wire limits:** Check item count (`<= 131,072`) and estimated JSON bytes (`<= 90 MiB` raw JSON `< 128 MiB` Base64-AEAD `MAX_IPC_FRAME_BYTES`) *before* cloning summaries in unpaged `ListItems`, without setting arbitrary low thresholds that break 50k–100k callers.
- **Deterministic, path-scoped tests:** Scope `CoreFailpoint` rules, `DbDecryptCounterGuard`, and `DbBlockReadCounterGuard` to `Some(vault_path)` (never process-global counters in parallel tests), synchronize concurrency tests with explicit `Condvar`/channel failpoints instead of timing sleeps, and observe guardrails (`///` 3-part Rustdoc + `/** @param/@returns */` JSDoc, zero forbidden WebView tokens, and zero raw `.windows(` calls in guarded test suites).

## 8. Cross-Platform Permission Parity, Pre-Auth IPC Deadlines & Least-Privilege Entitlements

- **Windows NTFS DACL parity with Unix `0600`/`0700`:** `fs::OpenOptions` sets `0600` on Unix only; on Windows, custom directories, standalone `.key` files, and vault exports inherit parent NTFS ACLs unless restricted explicitly. Walk and harden every missing ancestor step-by-step in `create_private_directory`, apply `restrict_windows_path_to_current_user` on the `0`-byte `create_new` handle **before** writing bytes (`create_new_private_file_sync` / `private_create_new`), and normalize `\\?\` / `\\?\UNC\` verbatim prefixes (rejecting `\\.\`, `/`, `*`, `?`, BiDi, and control chars) before invoking `System32\icacls.exe /inheritance:r`.
- **Tight pre-auth, flood & shutdown IPC hygiene:** Keep pre-authentication `sequence == 0` socket deadlines short (`<= 1,000 ms`) across `MAX_CONCURRENT_IPC_CLIENTS = 32` slots, tighten post-auth `idle_timeout` (`60s -> 5s`) when `>= 16` clients are connected, sleep `5 ms` on connection-cap saturation so floods never spin `accept_loop`, and retry `wake_accept_listener` in a bounded loop before `join()`.
- **Entitlement & live-sensor hygiene:** Never leave unused OS entitlements (`com.apple.security.automation.apple-events`) in `entitlements.plist`, verify active callers before removing capabilities (`com.apple.security.device.camera` + `mediastream:` for `CYQ1` QR recovery), and stop `MediaStreamTrack`s immediately on `visibilitychange` (`document.hidden`), `pagehide`, lock, and post-`await` modal close.

## 9. Second-Order Call-Site & Worker-Lifecycle Sweep

- **Grep every sibling entry point before finishing:** Whenever adding a sequence counter, cache, or file helper, grep every mutator/consumer across `vault-core`, `vault-daemon`, `vault-cli`, and `coyote-desktop` so no sibling path (`accept_folder_invite`, `delete_item`, CLI file writers, or Tauri prefs) is left behind.
- **Separate cold-compile handshakes from steady-state timeouts & reap on lock:** Give cold-compiled workers (`WindowsIdleWorker` `Add-Type`) an explicit `"READY"` startup budget (`12s`, zero same-tick retry storms) distinct from steady-state query timeouts (`1.5s`), and tear down warm helpers via `SystemIdleProvider::on_session_locked()` whenever the vault locks.
