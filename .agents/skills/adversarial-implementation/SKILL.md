---
name: adversarial-implementation
description: "Mandatory pre-implementation and pre-commit adversarial checklist eliminating lock-release/epoch races, stale same-connection caches, same-epoch grant replays, asymmetric read/write bounds, greenfield fallbacks, uncancellable loops, Windows DACL gaps, and 100k scale cliffs."
---

# Adversarial Implementation & Defect-Prevention Gate

Use this skill whenever implementing or modifying any IPC command, storage mutation, background loop, integration provider, or Desktop WebView interaction in Coyote. Check all **nine recurring bug classes** *while writing code*, not after review.

## 1. Lock-Release, Background-Worker & Async Epoch Races

Whenever a mutex is released mid-operation (`PreparedSyncDelta::seal()`, biometric/hardware prompts, archive workers, or network/raw-dump I/O) or a JS `await` / timer / dialog yields control:

- **Capture & re-verify `(profile_id, unlock_epoch)` (`SyncSessionBinding`) / `workspaceEpoch`:** Never ask "is *any* vault unlocked?". Bind every multi-stage foreground IPC flow (`verify_step_up_auth`, `require_human_step_up_for_*`, `verify_human_credentials_for_security_op`, archive worker imports, `enroll_biometric`, `rotate_recovery_kit`) to `with_vault_bound` / `with_vault_mut_bound` so mid-prompt locks or profile switches fail closed with `AuthenticationFailed`.
- **Check epoch pre-write & screen Distress outside `Session`:** Re-check `!watcher_paused && !shutdown && session_matches_epoch(...)` (`ensure_sync_write_allowed`) immediately before every `.bin` write or unlink in `data_dir` (`BlindSyncPool::*_guarded`, including `rotate_recovery_kit` Stage-2/3 rollback purges) or persisting background caches. Run `verify_distress_candidate` Argon2id *outside* `Session`'s mutex and *before* any hardware FIDO2 enrollment (`add_unlock_slot`, `enroll_biometric`).
- **Obey `sync_lock -> session` lock order, never wrap Distress verifiers in `sync_lock`, & drain boundedly on lock/Distress:** Never acquire `sync_lock` while holding `session`, and **never** hold `sync_lock` on the calling thread before invoking `verify_human_credentials_for_security_op` (e.g. `rotate_recovery_kit`). On a matched Distress PIN (`execute_matched_distress`), immediately cold-lock `session`, bump `distress_epoch`, wipe local `.key`/keychain/biometrics + SQLite headers *without* waiting on `sync_lock`, and drain active `SyncLockGuard`s via bounded `wait_for_inflight_sync_bounded(250ms)` (`500ms` on `Lock { hard: true }` / `LockRequireMasterPassword`) so offline SMB/NFS `<data_dir>` mounts never stall Distress stealth or UI lock replies. Run post-mutation `sync_summary_index_*` under the *same* `Session` guard as `with_vault_mut`, and wrap `process_request_inner`'s `match request` in an IIFE closure (plus `stop()` and `run_auto_sync` drains) so `pending_forced_password_profiles` persists to `profiles.json` even on early `?` (`HarvestLocked`, `MasterPasswordPeriodic`) and `Shutdown`—never clearing `force_master_password_unlock` on biometric unlock.
- **Guard WebView dialogs & timers with `workspaceEpoch`:** Capture `const epoch = workspaceEpoch` on deferred modals (`#unsaved-changes-modal`), native dialogs (`choose_*`), and `get_item` continuations (checking `epoch === workspaceEpoch && sessionState === "unlocked"` and painting off-DOM QR export canvases strictly *after* `choose_save_file` resolves); cancel timers in `scrubDetail()` / `scrubAllSecrets()`.
- **Keep same-connection `Vault` caches coherent:** SQLite's `PRAGMA data_version` does not increment on same-connection commits; every `SlotsManifest` or `BlocksManifest` mutator must update or invalidate its `(salt, nonce, hash, data_version)` cache atomically. Clear `IdleProbeCache` on lock.

## 2. Zero Legacy Fallbacks (Strict Greenfield Policy)

- Pre-1.0 Coyote has zero legacy production vaults (`AGENTS.md` §1). Never add fallback full-scans or legacy-format branches; delete superseded fields and helpers outright so read and write share one canonical path.

## 3. Symmetric Write-vs-Read Validation (Never Commit Unreadable State)

- **Single shared validator & composite sum-of-caps math:** Route `from_persisted` (`is_write = false` -> `AuthenticationFailed`) and `to_persisted` (`is_write = true` -> `Crypto(...)` clean rollback) through one `validate_structural_invariants(is_write)` enforcing every `MAX_INDEX_*` / `MAX_PACKED_*` ceiling, quantization rule, reserved-ID check, folder-key existence (`shared_folder_members.keys() ⊆ shared_folder_ids` with fixed-point out-of-order delta deferral in both `merge_sync_frames` and `merge_sync_frames_isolated_with_budget`), and **pairwise member disjointness** across folders and chaff/file/folder sets. Whenever adding a field to `SlotsManifest`, verify `sum(max_serialized_subfield_bytes) + json_overhead <= MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES` (`96 MiB`) and pack 50k–100k maps (`personal_folder_members_base64`, `pending_file_manifests`) as bounded binary-Base64 strings instead of per-key JSON maps.
- **Envelope, CRDT file & 100k sizing parity:** Enforce `MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES` in `wrap_slots_manifest` and `validate_wire_record` on every local SQLite write. Pre-seal re-keyed `SharedFolderSyncBundle`s in `revoke_folder_member` *before* committing epoch/FEK mutations, and reconcile CRDT `RecordKind::File` payloads + `pending_file_manifests` against the committed winner so out-of-order older `T_old` deltas neither fail `AuthenticationFailed` nor wedge recovery rotation. Size union sets to the sum of their member record-kind ceilings (`MAX_INDEX_TRASHED_RECORDS = MAX_INDEX_SHARED_MEMBERS = MAX_CHECKPOINT_RECORDS + MAX_INDEX_FILES`, `MAX_UNION_DIRTY_RECORDS = 348,160`, `MAX_CACHED_BREACH_ENTRIES = MAX_CHECKPOINT_RECORDS`, `MAX_SYNC_BUNDLE_PLAINTEXT_BYTES = MAX_CHECKPOINT_BYTES`), interning strings + zigzag-ULEB128 deltas in `CYBC1` (`<= 8 MiB` raw inside `96 MiB` `SlotsManifest`), sorting positive findings first, and pruning deleted/tombstoned IDs across every purge/sync path. Any failed import, distress verify, export, or limit error must leave the `.vault` 100% unlockable.

## 4. Step-Up Ordering, One-Way Verifiers & Constant-Time Discipline

- **Verify Step-Up *before* unwrapping secrets & store strictly one-way verifiers:** Call `reverify_current_slot` / `verify_step_up_auth` before reading `recovery_seed()`, decrypting export items, or mutating slots/Distress state. Never store reversible secrets (`distress_pin`, recovery codes, Master Passwords) in `state_dir` blobs even under an OS keychain pepper—store strictly one-way Argon2id + HKDF verifiers, and pin stored BYOK API keys (`SimpleLogin`) to their configured `base_url` unless re-entered or cleared.
- **Constant-time comparisons & monotonic `grant_seq`:** Compare all HMAC tags, key commitments, and digests via `subtle::ConstantTimeEq` (`ct_eq`). Bind a strictly monotonic `grant_seq: u64` (`>= 1`) into same-epoch `FolderKeyGrant` transcripts across **both** `merge_shared_folder_bundle` and `accept_folder_invite`.

## 5. Cooperative Cancellation on Loops & Coalesced Subprocesses

- Pass an `on_step(done, total) -> Result<(), Error>` hook into every vault-proportional network (`HibpOnlinePasswordProvider`) or positioned raw-dump (`RawDumpPasswordProvider`) loop, polling every `<= 50 ms` during `429` `Retry-After` backoffs (`250..=30_000 ms`) and wiring `request_cancel` into `VaultActivityNotifier`'s `on_lock_hook`.
- Route all child processes through `run_command_with_timeout_bounded` (`Zeroizing<Vec<u8>>` pipes), coalesce audio/helper previews (`>= 250 ms` + `AtomicBool`), and debounce high-frequency UI filters (`120 ms`).

## 6. Intermediate `Drop` Zeroization & Failed-Write Zero-Wiping

- Derive/implement `ZeroizeOnDrop` on intermediate containers (`VaultRecord`, `ItemSummary`, `FileSummary`, `CollectedStructure`, `PreparedBreachJob`, `PreparedItemDigest`, `ParsedQuery`, `ScannedItems`, folder lists).
- In `write_atomic_export_file`, if `EXDEV`/FAT/exFAT fallback `create_new` fails mid-write or `sync_all`, call `zero_wipe_and_remove_file` before unlinking.

## 7. 100k Scale Cliffs, Worker Framing & Test Isolation

- **Deep-offset pagination (`O(N + W log W)`):** Dual-partition via `select_nth_unstable_by` at `end - 1` and `offset`, sorting only `offset..end`, and preserve `FilteredOrderCache` across predicate-invariant `InPlace` updates.
- **Frame caps, streaming binary worker pipes, symlink/standalone discovery & `300s` timeouts:** Pre-check `ListItems` (`<= 131,072` items, `<= 90 MiB` JSON `< 128 MiB` `MAX_IPC_FRAME_BYTES`) before cloning, keep server post-auth socket timeouts (`300s`) symmetric with `DaemonClient`, stream archive-worker multi-part `stdout` directly (`read_worker_multipart_stream` dropping the `<= 256 MiB` JSON buffer immediately before reading `<= 256 MiB` raw attachment chunks, zero retention on `dry_run`), canonicalize `current_exe()` in `locate_archive_worker` and fall back to self-spawning `coyote --internal-parse-archive` when `coyoted` is absent, and update `VaultSummaryIndex` incrementally (`O(|imported|)`).
- **Path-scoped deterministic tests:** Scope failpoints and DB read/decrypt counters to `Some(vault_path)`, synchronize concurrency tests via barriers/hooks, and observe `///` / JSDoc and WebView token guardrails.

## 8. Cross-Platform Permission Parity, IPC Deadlines & Entitlements

- **Windows NTFS DACLs:** Walk and harden every missing ancestor in `create_private_directory`, apply `restrict_windows_path_to_current_user` on `0`-byte `create_new` handles *before* writing bytes, and normalize `\\?\` / `\\?\UNC\` paths before `System32\icacls.exe /inheritance:r`.
- **IPC flood & sensor hygiene:** Enforce `<= 1,000 ms` pre-auth `sequence == 0` deadlines across `32` client slots (`5s` idle timeout at `>= 16` clients, `5 ms` saturation sleep, bounded `wake_accept_listener` join retries), keep `entitlements.plist` minimal (`camera` only), and stop `MediaStreamTrack`s on `visibilitychange`, `pagehide`, lock, and modal close.

## 9. Second-Order Call-Site & Worker-Lifecycle Sweep

- Grep every sibling mutator/consumer across `vault-core`, `vault-daemon`, `vault-cli`, and `coyote-desktop` whenever adding a sequence counter, cache, or file helper.
- Give cold-compiled workers (`WindowsIdleWorker` `Add-Type`) an explicit `"READY"` startup budget (`12s`, zero same-tick retry storms) distinct from steady-state query timeouts (`1.5s`), and reap them on lock via `on_session_locked()`.
