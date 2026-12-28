---
name: pre-commit-self-audit
description: "Mandatory cross-boundary pre-commit self-audit eliminating status-poll/post-edit O(N) decrypts & header BLOB reads, 3-zone exFAT/SMB DACL mismatches, ephemeral vs SQLite sync drift, unsigned app helpers, unrevoked Tauri capabilities, and CI workflow drift."
---

# Coyote Pre-Commit Cross-Boundary Self-Audit

Run this checklist **before** executing `full-check.sh` on any change touching storage, daemon IPC, filesystem permissions, desktop Tauri commands, packaging scripts, or `.github/workflows/`. External audits repeatedly surfaced defects not in core AEAD math, but at **seams between subsystems**—check all eight gates explicitly on your diff.

## 1. Zero-Decrypt Polling, `O(|matched|)` Post-Edit Projections & Inline Header Stamps

- **Zero-read periodic polls:** Every periodic UI/CLI polling endpoint (`Status`, `GetBreachAuditStatus`, `WatchVaultActivity`, `Ping`, `ListProfiles`, `InspectProfile`) MUST execute in `O(1)` with **`0` `vault_items`, `0` `vault_blocks`, and `0` `vault_header` overflow-BLOB reads** on warm polls.
- **`O(|compromised|)` post-edit refreshes:** Never call `collect_breach_audit_candidates()`, `list_summaries()`, `scan_metadata()`, or `SELECT COUNT(*) FROM vault_blocks` on single-item edits or warm transactions. Borrow `VaultSecurityState` via `Vault::project_with_security_state`, return with **`0` decrypts** when `positive_ids.is_empty()`, and fetch strictly `Vault::collect_breach_candidates_for_ids(&positive_ids)` (sorted ascending by primary key) on post-edit `GetBreachAuditStatus` misses.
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

## 4. Durable SQLite Sync State vs. Daemon RAM & Activity Channel Separation

- **Never hold outbound sync queues only in `ServerInner` RAM:** Persist personal AND shared-folder dirty queues (`dirty_record_ids`, `dirty_shared_records`, `full_shared_checkpoint_folders`, `pending_capsule`) inside `DEK`-encrypted `CloudSyncState` (acknowledged atomically via HLC/revision receipts so mid-sync mutations are never dropped), and set `busy_timeout(5_000 ms)` on every SQLite connection so restarts, profile switches (`flush_profile_before_switch`), and standalone `coyote` CLI writes never drop outbound sync.
- **Keep `WatchVaultActivity.seq` separate from `vault_generation`:** Increment `ActivitySnapshotView.seq` strictly on secret reads (`on_secret_access`, driving the `2s` amber ring + chime without false alarms), and wake mutation subscribers via `ServerInner::bump_vault_generation` -> `VaultActivityNotifier::notify_mutation` (`since_vault_generation`).

## 5. OS App-Bundle & Helper Signing Provenance

- **Inside-out macOS bundle signing:** Nested helper bundles (`Contents/Helpers/Coyote Vault Auth.app`) MUST set `<key>LSBackgroundOnly</key><true/>` + `<key>LSUIElement</key><true/>` and be signed with `--force --options runtime --timestamp` **before** signing `Coyote Vault.app`.
- **Fail-closed `codesign` + `TeamIdentifier` verification inside `.app` bundles:** When `current_exe()` runs inside `<Bundle>.app/Contents/MacOS/`, verify non-symlink hierarchy, `euid`/`root` ownership, `mode & 0o022 == 0`, `/usr/bin/codesign --verify --deep --strict`, AND `TeamIdentifier` parity against `codesign -dv <resolved_exe>` (cached by `(dev, ino, len, mtime, ctime)` stamps), failing closed with `AuthenticationFailed` rather than falling back to `state_dir/macos-auth/`.
- **Plist/entitlement parity:** Keep `entitlements.plist` and `NS*UsageDescription` keys in `scripts/package-macos-dmg.sh` synchronized.

## 6. Session-Scoped Tauri OS-Launcher & Path Capability Revocation

- Authorize `reveal_in_folder` through `DesktopState::authorize_reveal_target_path` against registered/active `data_dir`s and bounded `approved_reveal_paths` (`<= 256`), rejecting symlinks and control/BiDi characters and passing Windows Explorer `/select,<path>` via standard `Command::arg`.
- **Revoke capabilities on every session boundary:** Call `DesktopInner::clear_approved_reveal_paths` on every lock (`lock_vault`, `lock_and_scrub_with_policy`, tray `!activity.unlocked`, `HarvestLocked`, `scrub_if_session_ended`, non-unlocked `ensure_daemon`/`daemon_status`/`status_with_cold_launch_guard`), profile switch (`set_active_profile_context` when `profile_id` changes—calling `remember_profile` *before* `set_active_keyfile` on create/connect/unlock!), and exit.

## 7. Three-Workflow CI Parity (`ci.yml`, `release.yml`, `codeql.yml`)

- Every custom SHA-256 `git fetch` checkout across `ci.yml`, `release.yml`, and `codeql.yml` must set `git config --local credential.helper ""`, install `trap 'git config --local --unset-all http.https://github.com/.extraheader >/dev/null 2>&1 || true' EXIT`, and pass `-c protocol.file.allow=never`.
- Keep `RUSTDOCFLAGS="-D warnings"` paired with `--document-private-items` across `full-check.sh` and `ci.yml`.

## 8. Mandatory Iterative Deep-Dive Review Loop (Before Committing)

- After code and regression tests compile—and **before** staging or committing—perform an explicit deep-dive security & 100k-performance audit over the complete `git diff` (via parallel `research` subagents or systematic cross-crate review across core crypto/SQLite/sync, 100k `O(1)`/`O(|matched|)` complexity, 3-zone cross-OS permissions, daemon lock/epoch/Distress races, and Tauri/WebView capability lifetimes).
- Fix every issue uncovered, add regression coverage, and repeat the audit cycle until **zero** findings remain.
