---
name: pre-commit-self-audit
description: "Mandatory cross-boundary pre-commit self-audit eliminating status-poll O(N) decrypts, filesystem/exFAT/SMB DACL mismatches, 5-path record-lifecycle omissions, CLI-vs-daemon sync drift, unsigned app helpers, unapproved Tauri shell paths, and CI workflow drift."
---

# Coyote Pre-Commit Cross-Boundary Self-Audit

Run this checklist **before** executing `full-check.sh` on any change touching storage, daemon IPC, filesystem permissions, desktop Tauri commands, packaging scripts, or `.github/workflows/`. External audits repeatedly surfaced defects not in core AEAD math, but at **seams between subsystems**—check all seven seams explicitly on your diff.

## 1. Zero-Decrypt Status & Polling Endpoints

Every periodic UI/CLI polling endpoint (`Status`, `GetBreachAuditStatus`, `WatchVaultActivity`, `Ping`, `ListProfiles`, `InspectProfile`) MUST execute in `O(1)` with **`0` `vault_items` and `0` `vault_blocks` SQLite reads** on warm polls:

- **Never call `collect_breach_audit_candidates()`, `list_summaries()`, `scan_metadata()`, or `SELECT COUNT(*) FROM vault_blocks` inside a polling endpoint or warm transaction:** Serve `GetBreachAuditStatus` from `Session::Unlocked`'s zeroize-on-drop `CachedBreachProjection` keyed by `(items_mutation_epoch, breach_cache_mutation_epoch, sqlite_data_version, last_breach_audit_at_unix)` (short-circuiting immediately when `breach_cache` is empty via `Vault::breach_cache_meta()` without cloning `100k` `PersistedBreachEntry` vectors), and trust `cached.row_tags.len()` on verified `StagedBlockPool::load` hits.
- **Populate `manifest_cache` on cold read misses:** Route `SlotsManifest` readers (`security_state`, `breach_cache_meta`, `has_pending_outbound_sync`) through `Vault::with_verified_manifest` so a post-open or post-mutation cold read populates `manifest_cache` once instead of re-decrypting a multi-megabyte manifest on every call.
- **Prove `0` reads with path-scoped counters:** Assert `install_db_decrypt_counter(vault_path).evaluations() == 0` and `install_db_block_read_counter(vault_path).reads() == 0` across `10+` consecutive warm status polls.

## 2. Three-Zone Filesystem & Volume Portability Matrix

Never apply one blanket ACL/permission helper across distinct filesystem trust zones:

1. **Zone 1 — Machine-Local Secret Roots (`state_dir` & `runtime_dir`):** Enforce `0700` dirs / `0600` files on Unix and `(OI)(CI)F` current-user NTFS DACLs on Windows via `create_private_directory` (including `write_desktop_preferences` in `src-tauri`). Cache verified canonical directories in `HARDENED_PRIVATE_DIRS` (evicting if Unix `0700` drifts) so repeat writes inside `state_dir` inherit `(OI)(CI)F` DACLs from NTFS at `CreateFileW` time with **`0` per-file `icacls.exe` spawns**.
2. **Zone 2 — Shared Blind-Pool Ciphertext Folder (`<data_dir>/<blind_channel_id>/`):** Contains uniform `512 KiB` encrypted `.bin` objects synced across cloud agents and multi-user SMB/POSIX shares. Use `ensure_sync_channel_directory` and `write_new_sync_ciphertext_file` (`create_new(true)` + non-symlink check + `sync_all`)—**NEVER** force `0700`/`0600` or `icacls.exe /inheritance:r` on `data_dir`, which breaks multi-user SMB/POSIX shares and spawns ~775 `icacls.exe` processes per `384 MiB` checkpoint.
3. **Zone 3 — User-Chosen External Exports & `.key` Backups:** Harden the `0`-byte `create_new(true)` handle pre-write on NTFS/ReFS (`allow_non_acl_volume = true`), treating only `FAT32`/`exFAT` volume-capability exit codes (`ERROR_INVALID_FUNCTION = 1`, `ERROR_NOT_SUPPORTED = 50`) as non-fatal so USB flash-drive exports/keys work while NTFS symlink, syntax, and `ERROR_ACCESS_DENIED (5)` failures still fail closed.

## 3. Five-Path Record-Lifecycle Symmetry Sweep

Whenever maintaining derived per-item state in `SlotsManifest` or `Session` (`breach_cache`, `runtime_index`, `summary_index`, `breach_projection`), grep and update **all five** record-removal/transition paths:

1. `Vault::delete_item` / `Vault::delete_file`
2. `Vault::empty_trash` / `empty_trash_entries`
3. `Vault::compact_tombstones`
4. `Vault::merge_records_atomic` (incoming personal-sync tombstones)
5. `Vault::merge_shared_folder_bundle` (incoming shared-folder sync tombstones)

## 4. Multi-Process Coherency (`coyote` CLI + Live `coyoted` + `coyote-desktop`)

A standalone `coyote` CLI process may open `cache_vault_path` directly while `coyoted` is running:

- **SQLite contention:** Every SQLite connection (`open_connection` and `open_readonly_query_connection`) MUST set `conn.busy_timeout(Duration::from_millis(5_000))` so concurrent `F_FULLFSYNC` commits wait instead of failing with `SQLITE_BUSY`.
- **External-write wakeup:** Never gate background outbound sync solely on in-memory `inner.outbound_dirty`. Poll `(vault.current_sqlite_data_version(), vault.has_pending_outbound_sync())` in `run_auto_sync` / `sync_pool`: advance `vault_generation` whenever external `PRAGMA data_version` changes and flush `dirty_record_ids` / `pending_capsule` to `data_dir`.

## 5. OS App-Bundle & Helper Signing Provenance

- **Inside-out macOS bundle signing:** Nested helper bundles (`Contents/Helpers/Coyote Vault Auth.app`) MUST set both `<key>LSBackgroundOnly</key><true/>` and `<key>LSUIElement</key><true/>` (so LaunchServices/Dock never index a duplicate app) and be signed with `--force --options runtime --timestamp` **before** signing the outer `Coyote Vault.app`.
- **Prefer bundled signed helpers over `~/.coyote` staging:** When `current_exe()` runs inside `<Bundle>.app/Contents/MacOS/`, execute `../Helpers/Coyote Vault Auth.app/Contents/MacOS/Coyote Vault` after verifying non-symlink hierarchy, `euid`/`root` ownership, and `mode & 0o022 == 0`, reserving `state_dir/macos-auth/` strictly for standalone CLI/daemon installs.
- **Plist/entitlement parity:** Whenever removing an entitlement (such as `apple-events`), also remove its stale `NS*UsageDescription` (`NSAppleEventsUsageDescription`) from `scripts/package-macos-dmg.sh`.

## 6. Tauri OS-Launcher & Path Capability Allowlisting

- Never allow WebView commands (`reveal_in_folder`, `open_item_url`) to launch or highlight arbitrary unapproved filesystem paths or unvalidated URLs.
- Authorize `reveal_in_folder` through `DesktopState::authorize_reveal_target_path` against registered/active `data_dir`s and bounded `approved_reveal_paths` (`<= 256` user-saved exports, attachments, `.key` files, QR PNGs, pubkeys, and invites), rejecting symlinks and control/BiDi characters, and pass Windows Explorer arguments via standard `Command::arg(format!("/select,{}", resolved.display()))` without `raw_arg` quote-stripping.

## 7. Three-Workflow CI Parity (`ci.yml`, `release.yml`, `codeql.yml`)

Whenever hardening any CI command or `full-check.sh` stage, audit **all three** workflow files in `.github/workflows/`:

- Every custom SHA-256 `git fetch` checkout across `ci.yml`, `release.yml`, and `codeql.yml` must set `git config --local credential.helper ""`, install `trap 'git config --local --unset-all http.https://github.com/.extraheader >/dev/null 2>&1 || true' EXIT`, and pass `-c protocol.file.allow=never`.
- Keep `RUSTDOCFLAGS="-D warnings"` paired with `--document-private-items` across `full-check.sh` and `ci.yml`.
