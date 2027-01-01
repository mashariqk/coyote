---
name: pre-commit-self-audit
description: "Mandatory 6-domain cross-boundary pre-commit self-audit eliminating O(N) decrypts, 3-zone DACL mismatches, sync/epoch races, cross-FFI split-brain parsers, hostile cloud virtual-FS hazards, and dead CI conditions."
---

# Coyote Pre-Commit Cross-Boundary Self-Audit

Run this checklist **per phase** (`<= 20` touched files) and **before** `full-check.sh` on any storage, sync, daemon IPC, mobile `UniFFI`, browser extension, Tauri, packaging, or CI change. Execute `python3 .agents/skills/pre-commit-self-audit/scripts/self-audit.py --emit-delta-brief` first (`< 1s`), then audit all six seams below.

## 1. Zero-Decrypt Polling, `O(|matched|)` Projections & Inline Header Stamps

- **Zero-read warm polls:** `Status`, `GetBreachAuditStatus`, `WatchVaultActivity`, `Ping`, `ListProfiles`, `InspectProfile`, `SSH_AGENTC_REQUEST_IDENTITIES`, `BrowserListAutofillCandidates`, `BrowserListPasskeyCandidates`, and mobile `autofill_candidates_for_origin` MUST run with **`0` `vault_items`, `0` `vault_blocks`, and `0` `vault_header` overflow-BLOB reads** when warm (proven via path-scoped `install_db_decrypt_counter`, `install_db_block_read_counter`, and `install_db_header_blob_read_counter`).
- **`O(|compromised|)` refreshes & inline Page-1 stamps:** Never invoke `collect_breach_audit_candidates()`, `list_summaries()`, `scan_metadata()`, `scan_items_matching_inner()`, or `SELECT COUNT(*) FROM vault_blocks` on single-record CRUD, status, or CRDT merges. Use `Vault::project_with_security_state` + `collect_breach_candidates_for_ids(&positive_ids)`, probe fixed-width `salt`/`nonce` columns (`read_verified_header_manifest_stamps`), and preserve warm `items_mutation_epoch` across `0`-change sync merges and `compact_tombstones`.

## 2. Three-Zone Filesystem Matrix & Five-Path Lifecycle Symmetry

- **Zone 1 (`state_dir` & `runtime_dir`):** `create_private_directory` (`0700` / `(OI)(CI)F` NTFS) + `create_new_private_file_sync` (`allow_non_acl_volume = false`).
- **Zone 2 (`<data_dir>/<blind_channel_id>/`):** `ensure_sync_channel_directory` + `write_new_sync_ciphertext_file` (`create_new(true)` + non-symlink + `sync_all`; never strip POSIX/SMB/cloud ACLs).
- **Zone 3 (external user exports & `.key` backups):** `create_new_external_user_file_sync` / `private_create_new` (`allow_non_acl_volume = true` across daemon, CLI, and Tauri, tolerating only `FAT32`/`exFAT` codes `1 | 50`).
- **Five-path record symmetry:** Update derived `SlotsManifest`/`Session` state (`breach_cache`, `runtime_index` including `personal_folder_members` & `unresolved_personal_folder_members`, `dirty_shared_records`, `file_cas_blobs`, `summary_index`, `breach_projection`) across: (1) local CRUD, bulk imports & atomic `unshare_item`/`unshare_file`, (2) `empty_trash_entries`, (3) `compact_tombstones`, (4) `merge_records_atomic`, and (5) `merge_shared_folder_bundle`.

## 3. Durable Sync Queues, Per-Profile Locks, Handle Quiescing & Activity Channels

- Persist personal and shared dirty queues in `CloudSyncState` (retaining `file_cas_blobs[file_id]` on `None -> Some(shared_id)` promotion so personal-pool quantization preserves `0x04` CAS slices), set `busy_timeout(5_000 ms)`, isolate `profile_sync_locks` (`flush_profile_before_switch` returns immediately when `ColdLocked`/unchanged and bounds outgoing flush waits to `1s`), gate `BlindSyncPool` writes/unlinks via `*_guarded`, drain lock/Distress/shutdown via `wait_for_inflight_sync_bounded` + `auto_sync_exited`, and cold-lock `Session` + drain in-flight sync *before* unlinking superseded `.vault` caches.
- Keep `WatchVaultActivity.seq` strictly for secret reads (`on_secret_access` amber ring + chime) while waking UI mutation listeners via `ServerInner::bump_vault_generation`.

## 4. Desktop/Helper Provenance, Tauri Capabilities & Reachable 3-Workflow CI

- **Bundled macOS Touch ID helper & Tauri capabilities:** Stage `Contents/Helpers/Coyote Vault Auth.app` deterministically from `build.rs` slices (`Identifier=com.coyotevault.touchid`). Keep extracted `ui/modules/*.js` stateless (never caching `window`/`document` at module evaluation time), gate `reveal_in_folder` / `save_recovery_png` / `backup_keyfile` on unlocked session capabilities, and revoke capabilities on lock, switch, and exit.
- **Reachable CI & reproducible artifacts:** Keep SHA-256 checkout hardening across `ci.yml`, `release.yml`, and `codeql.yml`; ensure every `runner.os == '...'` step condition is reachable from its job's `runs-on` / `matrix` set; verify `coyote-uniffi-bindgen` `diff -u`, `.wasm` sysroot/repo/cargo remap (`0` `/Users/` or `/home/` strings in packaged `.wasm`) + `cmp -s` (`full-check.sh`) + dual smoke tests (`ci.yml`), iOS Simulator `swiftc -typecheck`, Android Gradle `:app:compileDebugKotlin :app:testDebugUnitTest` (`targetSdk >= 36`, `max-page-size=16384` in `build-android-jni.sh`), and explicit Kotlin `import uniffi.coyote_mobile.Mobile*` coverage.

## 5. Cross-FFI Split-Brain, Hostile Cloud Virtual-FS & Browser Zero-Trust Gates

- **Zero pre-FFI parser split-brain & soft-lock probe grace:** Never write ASCII-only or hand-rolled URL/domain/PSL filters in Swift, Kotlin, or JS ahead of Rust; route mobile/extension origin validation through canonical Rust (`canonicalize_autofill_origin` / `idna`-backed WASM `inspect_autofill_tab_url`) and test identical IDN/IPv6/cloud-PSL vectors across surfaces. Clear stale `IdleProbeCache` samples on lock and anchor `State::Unlocked` screen-lock probe grace at `screen_grace_floor` (never solely original pre-soft-lock `unlocked_at`) so resuming a parked `SoftLocked` session after `>= 15s` never flashes and re-locks.
- **Hostile cloud virtual-FS & singleton leases:** Never delete an existing Android SAF document before replacement bytes are `fsync`ed (`openFileDescriptor(existing.uri, "wt")` in-place overwrite + shadow-URI deduplication); require exact `values?.fileSize == expectedBytes` before returning from iOS `hydrateUbiquitousFile`; and track `unlockedByThisActivity` / `(profile_id, unlock_epoch)` leases on shared runtimes so overlays never stomp an unlocked main-app session.
- **Browser extension zero-trust boundary:** Treat `world: "MAIN"` scripts (`webauthn_page.js`) as untrusted input; require `event.isTrusted === true` clicks inside `content.js`'s closed Shadow Root, construct and sign canonical `clientDataJSON` inside `coyoted` from `verifySenderTabOrigin(sender)` (`frameId === 0`), and keep pairing/session keys non-extractable (`extractable === false`) in IndexedDB.

## 6. Pre-Commit Patch Self-Interrogation & Cold-Context 6-Domain Red-Team Loop

1. **Five-Question Self-Check:** (a) Zero boolean-proxy fallback scans (`total > indexed`); (b) sibling map & cross-OS/browser/mobile symmetry; (c) quiesce handles before cache unlinks; (d) selective `items_mutation_epoch` bumping; (e) promote every new bug class into `< 0.2s` `self-audit.py`.
2. **Per-Phase Cold-Context Red-Team Pass (Mandatory Before Every Commit):**
   - Run `python3 .agents/skills/pre-commit-self-audit/scripts/self-audit.py --emit-delta-brief` (which maps changed Rust, JS, Swift, Kotlin, and YAML symbols plus cross-FFI camelCase callers).
   - Spawn a **fresh, zero-history red-team subagent** (never reusing the builder context or bloated prior subagents) covering affected surfaces across all **6 domains** (`vault-core`/`integrations`, `vault-daemon`/`ssh-agent`, `archive_worker`/`cli`, `desktop`/`CI`, `mobile UniFFI`/Swift/Kotlin, and `extension`/WASM/`nm-host`) with explicit instructions to falsify boundary, boolean-short-circuit, FFI, and crash-recovery assumptions until **zero findings** remain.
