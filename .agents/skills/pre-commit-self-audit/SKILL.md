---
name: pre-commit-self-audit
description: "Mandatory cross-boundary pre-commit self-audit eliminating status-poll/post-edit O(N) decrypts & header BLOB reads, 3-zone exFAT/SMB DACL mismatches, ephemeral vs SQLite sync drift, unsigned app helpers, unrevoked Tauri capabilities, and CI workflow drift."
---

# Coyote Pre-Commit Cross-Boundary Self-Audit

Run this checklist **before** executing `full-check.sh` on any change touching storage, daemon IPC, filesystem permissions, desktop Tauri commands, packaging scripts, or `.github/workflows/`. First run `python3 .agents/skills/pre-commit-self-audit/scripts/self-audit.py --emit-delta-brief` to execute all seven deterministic static gates (`< 1s`, zero LLM file-paging turns) and print the changed-function + caller map, then audit all eight cross-boundary seams below.

## 1. Zero-Decrypt Polling, `O(|matched|)` Post-Edit Projections & Inline Header Stamps

- **Zero-read periodic polls:** Every periodic UI/CLI polling endpoint (`Status`, `GetBreachAuditStatus`, `WatchVaultActivity`, `Ping`, `ListProfiles`, `InspectProfile`) MUST execute in `O(1)` with **`0` `vault_items`, `0` `vault_blocks`, and `0` `vault_header` overflow-BLOB reads** on warm polls.
- **`O(|compromised|)` post-edit refreshes & targeted manifest decodes:** Never call `collect_breach_audit_candidates()`, `list_summaries()`, `scan_metadata()`, `InMemoryRuntimeIndex::from_persisted` (when only `shared_folder_ids` is needed, e.g. `commit_shared_folder_push`), or `SELECT COUNT(*) FROM vault_blocks` on single-item edits or warm transactions. Borrow `VaultSecurityState` via `Vault::project_with_security_state`, return with **`0` decrypts** when `positive_ids.is_empty()`, and fetch strictly `Vault::collect_breach_candidates_for_ids(&positive_ids)` (sorted ascending by primary key and failing closed with `AuthenticationFailed` if any queried row is `RecordKind::Chaff`) on post-edit `GetBreachAuditStatus` misses.
- **Inline SQLite Page-1 stamp probes:** Never call `read_header` (which copies multi-megabyte `wrapped_slots_manifest` / `wrapped_blocks_manifest` overflow-page chains) just to validate cache freshness; probe fixed-size inline `salt`/`nonce` columns (`read_verified_header_manifest_stamps` / `read_header_manifest_stamps`) and populate `manifest_cache` via `with_verified_manifest`.
- **Prove `0` reads with path-scoped counters:** Assert `install_db_decrypt_counter`, `install_db_block_read_counter`, and `install_db_header_blob_read_counter` report `0` across `10+` warm polls/reads.

## 2. Three-Zone Filesystem & Volume Portability Matrix (Audit All 3 Binaries)

Never apply one blanket ACL helper across distinct filesystem trust zones—grep `vault-daemon`, `vault-cli`, and `src-tauri` for every file-creation call:

1. **Zone 1 — Machine-Local Secret Roots (`state_dir` & `runtime_dir`):** Use `create_private_directory` (`HARDENED_PRIVATE_DIRS`, `0700` Unix / `(OI)(CI)F` Windows NTFS) and `create_new_private_file_sync` (`allow_non_acl_volume = false`, failing closed if private state is placed on `FAT32`/`exFAT`).
2. **Zone 2 — Shared Blind-Pool Ciphertext Folder (`<data_dir>/<blind_channel_id>/`):** Use `ensure_sync_channel_directory` and `write_new_sync_ciphertext_file` (`create_new(true)` + non-symlink + `sync_all`)—**NEVER** force `0700`/`0600` or `icacls.exe /inheritance:r` on `data_dir`.
3. **Zone 3 — User-Chosen External Exports & `.key` Backups:** Use `create_new_external_user_file_sync` / `private_create_new` (`allow_non_acl_volume = true`) across daemon, CLI (`--out`, `--key-file`), and Tauri (`.pub`, `.png`, `.json` invites, `.key` backups), hardening `0`-byte handles pre-write on NTFS/ReFS while tolerating only `FAT32`/`exFAT` codes `1` and `50`.

## 3. Five-Path Record-Lifecycle & Shared-Transition Symmetry Sweep

Whenever maintaining derived per-item or sync state in `SlotsManifest` or `Session` (`breach_cache`, `runtime_index`, `dirty_shared_records`, `summary_index`, `breach_projection`), grep and update **all** record-transition paths:

1. Local CRUD (`add_item`, `update_item`, `set_item_favorite`, `trash_item`, `delete_item`, `add_file`, `replace_file`, `delete_file`, bulk `import_*`, `delete_personal_folder`)
2. `Vault::empty_trash` / `empty_trash_entries`
3. `Vault::compact_tombstones`
4. `Vault::merge_records_atomic` (incoming personal-sync tombstones + attachment reconciliation)
5. `Vault::merge_shared_folder_bundle` (incoming shared-folder sync tombstones + `full_shared_checkpoint_folders`)

## 4. Durable SQLite Sync State, Per-Profile Sync Locks & Activity Channel Separation

- **Per-profile sync locks & durable SQLite dirty queues:** Persist personal AND shared-folder dirty queues (`dirty_record_ids`, `dirty_shared_records`, `full_shared_checkpoint_folders`, `pending_capsule`) inside `DEK`-encrypted `CloudSyncState` (acknowledged via HLC/revision receipts; `retry_pending_files` materializes `0x04` CAS blobs even when `applied_frames > 0`), set `busy_timeout(5_000 ms)` on every SQLite connection, isolate sync locks per `profile_id` (`profile_sync_locks` + `SyncInFlightState`, returning immediately in `flush_profile_before_switch` when `ColdLocked`/unchanged and bounding outgoing flush wait to `1s`), drain `Lock { hard: true }`, `LockRequireMasterPassword`, and `execute_matched_distress` via `wait_for_inflight_sync_bounded` (bumping `distress_epoch` immediately on lock), and gate every `BlindSyncPool` write/unlink via `*_guarded`.
- **Keep `WatchVaultActivity.seq` separate from `vault_generation`:** Increment `ActivitySnapshotView.seq` strictly on secret reads (`on_secret_access`, driving the `2s` amber ring + chime without false alarms), and wake mutation subscribers via `ServerInner::bump_vault_generation` -> `VaultActivityNotifier::notify_mutation` (`since_vault_generation`).

## 5. OS App-Bundle & Helper Signing Provenance

- **Deterministic single-source helper staging & inside-out signing:** Never recompile embedded native helpers in packaging scripts—stage `Contents/Helpers/Coyote Vault Auth.app` (`LSBackgroundOnly` + `LSUIElement`) directly from `coyoted`'s `build.rs`-embedded slices (`--internal-stage-touchid-helper` / `daemon_bytes` subslice parity, keeping ad-hoc signatures intact and signing `--force --options runtime --timestamp` **before** `Coyote Vault.app` on Developer ID builds).
- **Fail-closed `codesign` + `anchor apple generic` + `Identifier` + `TeamIdentifier` + ad-hoc `SHA-384` verification:** Inside `<Bundle>.app/Contents/MacOS/`, reject `\n`/`\r` paths, verify non-symlink hierarchy, `euid`/`root` ownership, `mode & 0o022 == 0`, single-line `Identifier=com.coyote.vault.touchid` + `TeamIdentifier` parity, `/usr/bin/codesign --verify --deep --strict` (`-R "=anchor apple generic ... certificate leaf[subject.OU]"` when `TeamIdentifier` is present), and `HELPER_MACHO`/`HELPER_PLIST` `SHA-384` parity on ad-hoc builds.
- **Plist/entitlement parity:** Keep `entitlements.plist` and `NS*UsageDescription` keys in `scripts/package-macos-dmg.sh` synchronized.

## 6. Session-Scoped Tauri OS-Launcher & Path Capability Revocation

- Authorize `reveal_in_folder` through `DesktopState::authorize_reveal_target_path` against registered/active `data_dir`s and bounded `approved_reveal_paths` (`<= 256`), require an active unlocked `coyoted` session (`require_unlocked_session`) on `save_recovery_png` and `backup_keyfile` (restricting `backup_keyfile` strictly to `onboarding_backup_keyfile`), sync policies *before* opening a request channel on reconnect so `PRE_AUTH_FIRST_FRAME_TIMEOUT` (`1,000 ms`) never trips, and guard cross-profile `inspect_profile` calls so an unlocked/soft-locked profile's context is never clobbered.
- **Revoke capabilities on every session boundary & keep soft-lock policy app-scoped:** Send `SetSoftLockPolicy { allow_soft_lock: !lock_requires_password }` from Desktop (including `desktop_bootstrap` and reconnects so newly enrolled biometric vaults seal `SoftCapsule`s), fail `inspect_profile` context adoption closed on `Status` errors, call `syncGenerationAfterLocalMutation()` before `refreshAll()` after sync/trash bulk transitions, and call `set_onboarding_backup_keyfile(..., None)` + `DesktopInner::clear_approved_reveal_paths` on every lock (including `tray_animator` `!activity.unlocked` and repeat `status_with_cold_launch_guard_via` checks), profile switch, and exit.

## 7. Three-Workflow CI, Packaging & Standalone `.crate` Parity

- Every custom SHA-256 `git fetch` checkout across `ci.yml`, `release.yml`, and `codeql.yml` must set `git config --local credential.helper ""`, install `trap 'git config --local --unset-all http.https://github.com/.extraheader >/dev/null 2>&1 || true' EXIT`, and pass `-c protocol.file.allow=never`. Keep `RUSTDOCFLAGS="-D warnings"` paired with `--document-private-items` and `RUST_TEST_THREADS=1` on Windows across both `test-matrix` and `desktop-ui`.
- Packaging scripts must set `umask 022` (`0755` staged dirs / `0644` plists on macOS & Linux), escape/reject NSIS quote/`$`/backtick tokens and terminate `coyote-desktop.exe` + `coyoted.exe` before overwriting binaries on Windows, and keep crate integration tests free of monorepo-root assertions outside `is_monorepo(&root)` guards so standalone `cargo package` tarballs test cleanly.

## 8. Token-Lean Iterative Multi-Domain Review Protocol (Before Committing)

- **Zero-Token Static Sweep First:** Run `python3 .agents/skills/pre-commit-self-audit/scripts/self-audit.py --emit-delta-brief` before spawning any audit subagent so SPDX headers, context byte budgets, 3-part `///`/JSDoc + `<placeholder>` escaping, WebView DOM/URL bans, Zone-1/2/3 `.create_new` boundaries, `ipc.rs` `sync_lock -> session` & multi-lock `(profile_id, unlock_epoch)` bindings, and 3-workflow CI checkouts are verified in `< 1s` without paging 14,000-line files in LLM turns.
- **Cycle 1 — Full-Codebase 4-Domain Deep Review:** On non-trivial changes, fan out 4 parallel `research` subagents across the entire repository (instructing each subagent to use targeted `ripgrep`/Python structural queries first and read full logic only for state machines, security boundaries, and flagged functions):
  1. `vault-core` & `vault-integrations` (AEAD/KDF/PQC, composite `96 MiB` `SlotsManifest` sum-of-caps headroom, binary-packed `personal_folder_members_base64` & `pending_file_manifests`, pairwise member disjointness, symmetric write/read bounds, 5-path transitions, SSRF/calendar/TLS checks)
  2. `vault-daemon` IPC, Auth & Coercion (`sync_lock -> session` hierarchy, bounded `wait_for_inflight_sync_bounded` on lock/Distress, universal `(profile_id, unlock_epoch)` binding, out-of-lock Distress KDF, one-way `DistressEnrollment`, `ForcedPasswordState` durability, `300s` socket timeouts, BYOK URL key-pinning)
  3. Archive Worker, Importers/Exporters & `vault-cli` (streaming zero-duplication multi-part worker `stdout`, canonicalized symlink + standalone `coyote --internal-parse-archive` discovery, zero-retention `dry_run`, `O(|imported|)` `VaultSummaryIndex` updates, `state_dir`-wide protected-path rejection)
  4. `apps/coyote-desktop`, Packaging & CI (`require_unlocked_session`, `onboarding_backup_keyfile`, pre-channel reconnect policy sync, `workspaceEpoch` on every `choose_*`/`get_item` continuation, off-DOM QR canvas lifetime, packaging hygiene, and CI parity)
- **Cycles 2+ — Fresh-Context Delta & Call-Graph Re-Audit (Never Re-Message Bloated Subagents):** After fixing Cycle-1 findings and adding regression tests, re-run `self-audit.py --emit-delta-brief` and verify fixes in a **fresh** subagent context (never `send_message` to a 200k–450k-token Cycle-1 subagent) scoped strictly to `git diff` plus full callers/callees and shared-state invariants of every touched function until **zero findings** remain.
