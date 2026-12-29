---
name: pre-commit-self-audit
description: "Mandatory cross-boundary pre-commit self-audit eliminating status-poll/post-edit O(N) decrypts & header BLOB reads, 3-zone exFAT/SMB DACL mismatches, ephemeral vs SQLite sync drift, unsigned app helpers, unrevoked Tauri capabilities, and CI workflow drift."
---

# Coyote Pre-Commit Cross-Boundary Self-Audit

Run this checklist **before** `full-check.sh` on any storage, sync, daemon IPC, filesystem, Tauri, packaging, or CI change. Execute `python3 .agents/skills/pre-commit-self-audit/scripts/self-audit.py --emit-delta-brief` first (`< 1s`, verifying SPDX headers, context budgets, 3-part `///`/JSDoc, WebView token bans, Zone-1/2/3 `.create_new`, `O(1)` hot-path `fn` bodies free of full-vault scans, cache-unlink quiescing, and IPC lock/epoch bindings), then audit the seams below.

## 1. Zero-Decrypt Polling, `O(|matched|)` Projections & Inline Header Stamps

- **Zero-read warm polls:** `Status`, `GetBreachAuditStatus`, `WatchVaultActivity`, `Ping`, `ListProfiles`, and `InspectProfile` MUST run in `O(1)` with **`0` `vault_items`, `0` `vault_blocks`, and `0` `vault_header` overflow-BLOB reads** when warm (proven via path-scoped `install_db_decrypt_counter`, `install_db_block_read_counter`, and `install_db_header_blob_read_counter`).
- **`O(|compromised|)` post-edit refreshes & inline Page-1 stamps:** Never invoke `collect_breach_audit_candidates()`, `list_summaries()`, `scan_metadata()`, `scan_items_matching_inner()`, full `InMemoryRuntimeIndex::from_persisted` (when only `shared_folder_ids` is needed), or `SELECT COUNT(*) FROM vault_blocks` on single-record CRUD, status, or CRDT merges. Use `Vault::project_with_security_state` + `collect_breach_candidates_for_ids(&positive_ids)` (`0` decrypts when clean, failing closed on `RecordKind::Chaff`), probe inline fixed-width `salt`/`nonce` columns (`read_verified_header_manifest_stamps`), and preserve warm `items_mutation_epoch` across `0`-change sync merges and `compact_tombstones`.

## 2. Three-Zone Filesystem Matrix & Five-Path Lifecycle Symmetry

- **Zone 1 (`state_dir` & `runtime_dir`):** `create_private_directory` (`0700` / `(OI)(CI)F` NTFS) + `create_new_private_file_sync` (`allow_non_acl_volume = false`).
- **Zone 2 (`<data_dir>/<blind_channel_id>/`):** `ensure_sync_channel_directory` + `write_new_sync_ciphertext_file` (`create_new(true)` + non-symlink + `sync_all`; never strip POSIX/SMB/cloud ACLs).
- **Zone 3 (external user exports & `.key` backups):** `create_new_external_user_file_sync` / `private_create_new` (`allow_non_acl_volume = true` across daemon, CLI, and Tauri, tolerating only `FAT32`/`exFAT` codes `1 | 50`).
- **Five-path record symmetry:** Update derived `SlotsManifest`/`Session` state (`breach_cache`, `runtime_index` including `personal_folder_members` & `unresolved_personal_folder_members`, `dirty_shared_records`, `summary_index`, `breach_projection`) across: (1) local CRUD & bulk imports, (2) `empty_trash_entries`, (3) `compact_tombstones`, (4) `merge_records_atomic`, and (5) `merge_shared_folder_bundle`.

## 3. Durable Sync Queues, Per-Profile Locks, Handle Quiescing & Activity Channels

- Persist personal and shared dirty queues (`dirty_record_ids`, `dirty_shared_records`, `full_shared_checkpoint_folders`, `pending_capsule`) in `CloudSyncState` (acknowledged via HLC/revision receipts; `retry_pending_files_isolated` runs even when `applied_frames > 0`), set `busy_timeout(5_000 ms)`, isolate `profile_sync_locks` (`flush_profile_before_switch` returns immediately when `ColdLocked`/unchanged and bounds outgoing flush waits to `1s`), gate `BlindSyncPool` writes/unlinks via `*_guarded`, drain lock/Distress/shutdown via `wait_for_inflight_sync_bounded` + `auto_sync_exited`, and cold-lock `Session` + drain in-flight sync *before* unlinking superseded `.vault` caches.
- Keep `WatchVaultActivity.seq` strictly for secret reads (`on_secret_access` amber ring + chime) while waking UI mutation listeners via `ServerInner::bump_vault_generation` (`since_vault_generation`).

## 4. Bundled Helper Provenance, Tauri Capability Revocation & 3-Workflow CI

- **Bundled macOS Touch ID helper:** Stage `Contents/Helpers/Coyote Vault Auth.app` (`LSBackgroundOnly` + `LSUIElement`) deterministically from `build.rs`-embedded slices (`--internal-stage-touchid-helper` / `daemon_bytes` subslice parity, never recompiling via `clang` or re-signing ad-hoc bundles; inside-out `--options runtime --timestamp` on Developer ID builds). Verify non-symlink hierarchy, `euid`/`root` ownership, `mode & 0o022 == 0`, single-line `Identifier=com.coyote.vault.touchid` + `TeamIdentifier` parity, `/usr/bin/codesign --verify --deep --strict` (`anchor apple generic` when `TeamIdentifier` is present), and `HELPER_MACHO`/`HELPER_PLIST` `SHA-384` on ad-hoc builds.
- **Tauri session capabilities:** Gate `reveal_in_folder` on `authorize_reveal_target_path` (`<= 256` entries), require `require_unlocked_session` on `save_recovery_png` and `backup_keyfile` (`onboarding_backup_keyfile` only), sync soft-lock policy (`!lock_requires_password`) pre-channel on bootstrap/reconnect, guard cross-profile `inspect_profile`, call `syncGenerationAfterLocalMutation()` before `refreshAll()`, and revoke `onboarding_backup_keyfile` + `approved_reveal_paths` on every lock, switch, and exit.
- **CI & packaging parity:** Keep `credential.helper ""`, `EXIT` extraheader cleanup traps, and `-c protocol.file.allow=never` across `ci.yml`, `release.yml`, and `codeql.yml`; pair `RUSTDOCFLAGS="-D warnings"` with `--document-private-items`; set `RUST_TEST_THREADS=1` on Windows; set `umask 022` / `CARGO_TARGET_DIR` in packaging scripts (`taskkill.exe` before Windows NSIS overwrite); and guard monorepo-root test paths with `is_monorepo(&root)`.

## 5. Pre-Commit Patch Self-Interrogation (Catch Fix-Induced Seams Before Running `full-check.sh`)

Verify all five questions on every diff before running `full-check.sh`:

1. **No Boolean-Proxy Fallback Scans (`O(|touched|)` under mixed populations):** Never gate a scan behind aggregate count inequalities (`total > indexed`). Test every new sync/CRUD branch on a vault populated with *unfiled items + shared items + unrelated tombstones* under `install_db_decrypt_counter`, asserting `<= O(|touched|)` decrypts.
2. **Sibling Map & Dual-Path Symmetry:** Whenever adding an invariant or step to one map/path (`shared_folder_members`, `merge_sync_frames`, `coyoted`, `macOS`), mirror it immediately on its sibling (`personal_folder_members` / `unresolved_personal_folder_members`, `merge_sync_frames_isolated_with_budget`, `vault-cli`, `Windows`/`Linux`).
3. **Quiesce-Before-Unlink (Windows Handle Discipline):** Always cold-lock/drop in-memory `Session`/`Vault` SQLite handles (persisting pending forced-password profiles) and run bounded worker drains *before* unlinking or replacing on-disk cache files.
4. **Selective Cache-Epoch Bumping:** Increment `items_mutation_epoch` strictly when user-visible records (`Real`, `File`, `PersonalFolder`, `SharedFolder`, `IntegrationSettings`) or attachment blocks change—never on `0`-change sync merges or tombstone-to-chaff GC.
5. **Single Build Source & Gate Promotion:** Stage digest-pinned binaries strictly from single-compile `build.rs` artifacts, and promote every newly discovered seam class into a `< 0.2s` check in `self-audit.py`.

## 6. Token-Lean Iterative Multi-Domain Review Protocol

1. **Static Gate First:** Run `python3 .agents/skills/pre-commit-self-audit/scripts/self-audit.py --emit-delta-brief`.
2. **Cycle 1 — 4-Domain Full-Repo Review:** Fan out 4 parallel `research` subagents using targeted Python/`rg` structural queries before deep reads: (a) `vault-core` & `vault-integrations`, (b) `vault-daemon` IPC/auth/coercion, (c) archive worker, importers/exporters & `vault-cli`, and (d) `coyote-desktop`, packaging & CI.
3. **Cycles 2+ — Fresh-Context Delta Re-Audit:** After patching findings and adding tests, re-run `self-audit.py --emit-delta-brief` and spawn a **fresh** subagent (never re-messaging bloated Cycle-1 subagents) scoped to `git diff` plus full callers/callees of touched functions until **zero findings** remain.
