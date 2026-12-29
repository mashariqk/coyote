---
name: performance-engineering
description: "Profile, engineer, and review O(1) mutations, 50,000+-item vault scalability, daemon IPC pagination, WebView virtualization, and 0%-idle-CPU subprocess hygiene without weakening Coyote's zero-knowledge or crash-durability invariants."
---

# Coyote Performance Engineering

Use this skill whenever modifying SQLite queries, `SlotsManifest` / sync state, daemon IPC endpoints, background workers, OS helper subprocesses, clipboard bridges, or WebView list/search/form rendering, and when diagnosing latency, RAM, or CPU regressions.

## 1. Non-Negotiable Security & Durability Red Lines

1. **Zero Plaintext Metadata in SQLite:** Keep the four tables (`vault_header`, `vault_key_slots`, `vault_items`, `vault_blocks`) unchanged—never add plaintext `title`, `url`, `item_type`, `folder_id`, `favorite`, `trashed_at`, or FTS columns on disk. Structural topology lives strictly in `DEK`-encrypted `SlotsManifest` (`VaultRuntimeIndex`), and searchable summaries live strictly in unlocked, `ZeroizeOnDrop` daemon RAM (`VaultSummaryIndex`).
2. **Zero Plaintext Secrets in Summary Indices or WebView JS:** Cache only non-secret `ItemSummary` projections. Passwords, `SecureNote` bodies, card PAN/CVV/PINs, TOTP seeds, SSH keys, hidden custom fields, and file blocks decrypt strictly per single-target request under `HarvestMonitor` (`10` distinct targets in `10s`).
3. **Full Crash Durability:** Preserve `journal_mode = WAL`, `synchronous = FULL`, `fullfsync = ON`, `checkpoint_fullfsync = ON`, and `secure_delete = ON`. Cut latency by eliminating `O(N)` scans, batching bulk imports into one `TransactionBehavior::Immediate` transaction, and deferring only post-commit `PRAGMA wal_checkpoint(TRUNCATE)` on additive interactive writes.

## 2. Diagnostic Workflow (Measure Before Tuning)

- **Verify Process Contention & Binary Identity First:** Check `ps -axo pid,pcpu,etime,command` for orphaned helpers starving `Argon2id` (`256 MiB, t=3, p=4`) or multi-core scans, and confirm the live `coyoted` on `runtime_dir` is the current `--release` build.
- **Benchmark in `--release` at `>= 50,000` Items:** Measure cold unlock, first index hydration, warm `QueryItems` paging/search/sort, single-item `GetItem`, single-item CRUD, and `50,000`-item import separately. Supply live-vault benchmark passwords strictly via PTY, never log user titles/secrets, and remove synthetic probe items afterward.

## 3. Core & SQLite Scalability Patterns (`crates/vault-core`)

1. **Keep CRUD, `Status`, and CRDT Delta Sync Strictly `O(1)` / `O(|affected|)`:**
   - Never invoke `scan_metadata`, `scan_items_matching_inner`, `scan_items_filtered`, `list_summaries`, or `collect_breach_audit_candidates` inside single-record CRUD, `status_posture()`, `item_count()`, `breach_cache_meta()`, `export_sync_delta()`, `merge_records_atomic()`, `merge_shared_folder_bundle()`, or chaff selection (enforced statically by `self-audit.py`).
   - Track both resolved (`personal_folder_members_base64`) and out-of-order unarrived (`unresolved_personal_folder_members_base64`) personal-folder memberships in `VaultRuntimeIndex` so delayed `PersonalFolder` creations self-heal in `O(|waiting|)` with **`0` SQLite reads** and folder tombstones unfile items via `O(|affected|)` point reads—storing zero per-item entries for unfiled items (`~2 KiB` manifest at `100,000` unfiled items) and serving `list_files` in `O(|Files|)` with `0` warm block reads.
2. **Binary-Packed Manifests, In-Place AEAD & Single-Transaction Bulk Imports:**
   - Pack UUID/blob sets (`dirty_record_ids`, `applied_op_ids`, `ignored_object_ids`, `local_chaff_ids`, `file_cas_blobs`, `pending_file_manifests`, resolved/unresolved `personal_folder_members_base64`) and `CYBC1` string-interned breach caches (`< 8 MiB` raw inside `96 MiB` `SlotsManifest`) as `STANDARD_NO_PAD` Base64, and seal/open `SlotsManifest` in place (`pad_vec_in_place_bounded` + `aead_seal_owned_with_subkey` / `aead_open_in_place_with_subkey`).
   - Commit `.1pux`/`.kdbx` imports in one `BEGIN IMMEDIATE` transaction (`import_prepared_entries_with_folders`), maintaining `BlocksManifest` via incremental per-row `BLAKE3` tags (`StagedBlockPool`) in `O(blocks_touched)`.
3. **Bounded Deferred `wal_checkpoint(TRUNCATE)`:**
   - Keep `Vault::set_defer_wal_checkpoint(true)` on unlocked `coyoted` sessions (`<= 512` commits / `<= 32 MiB` `.vault-wal`), flushing `flush_deferred_wal_checkpoint()` immediately on secret-rotating `update_item`, `delete_item`/`delete_file`/`replace_file`, `clear_password_history`, `empty_trash`, `compact_tombstones`, slot/recovery rotations, idle `auto_sync_loop` ticks, `CoreFailpoint::WalCheckpoint`, and `Vault::drop`.
4. **Multi-Core Streamed Full Scans & Sorted Batch Reads:**
   - Stream `vault_items` in `4,096`-row batches across `std::thread::scope` (`available_parallelism().clamp(1, 8)`) with per-worker `Zeroizing<Vec<u8>>` scratch buffers across `scan_metadata`, `scan_items_matching_inner`, `audit_lookout` (`BTreeMap<Uuid, LookoutItem>`), `collect_breach_audit_candidates`, and `get_items_batch` (`1,024`-ID primary-key-sorted chunks paired with `peek_fresh_export_summaries` so `100k` exports decrypt once).
5. **Selective Dual-Epoch Cache Validation (`items_mutation_epoch` + `PRAGMA data_version`):**
   - Validate `VaultSummaryIndex` and `CachedBreachProjection` against `(vault.items_mutation_epoch(), vault.current_sqlite_data_version())` (plus `breach_cache_mutation_epoch`), and use `take_mutation_cache_probe_without_epoch` + `finish_local_mutation_with_manifest_scoped` so `0`-change sync merges and `compact_tombstones` (`Tombstone -> Chaff` GC) never invalidate warm `100k` caches.

## 4. Daemon IPC, Workers & `0%`-Idle-CPU Hygiene (`crates/vault-daemon` & `src-tauri`)

- **Paged `QueryItems` Windows:** Serve desktop views from `VaultSummaryIndex` via `QueryItems` (`<= 200` items, `~90 KB`, `< 2 ms` warm, dual-partitioned via `select_nth_unstable_by`), `GetLinkedItems`, and `GetItemSummaries` (`<= 512` IDs), updating summaries in `O(1)` on mutations.
- **Bounded Workers & Lock-Time Reaping:** Reap `MacosPasteboardWorker` and `WindowsIdleWorker` (`"READY"` within `12s`, `1.5s` steady-state queries, torn down via `on_session_locked()`) on lock/`Drop` and `stdin` EOF; run one-shot helpers via `run_command_with_timeout_bounded` outside `Session`.
- **Zero-Poll Locked Threads & Blocking `accept()`:** Park `coyoted-idle-probe` (`0` polls while locked; `2s` screen-lock + `~6s` idle sampling when unlocked, accelerating to `2s` within `15s` of timeout), `coyoted-autolock` (`10s` locked wait), `coyoted-autosync`, and tray loops on `Condvar`; use blocking `UnixListener`/`TcpListener` woken on shutdown via local self-connect; and answer liveness probes via lock-free `Ping` (`< 1 ms`).

## 5. WebView Responsiveness (`apps/coyote-desktop/ui/`)

- Coalesce `Promise.all` loads with `{ deferRender: true }` and activate `pagedVaultMode` above `PAGED_VAULT_THRESHOLD = 2000` (`0` `list_items` calls, `<= 1,000`-entry `itemsById` cache scrubbed in `scrubAllSecrets()`).
- Virtualize `#item-list` (`60 px` pitch, `<= 90` button-free `.item-row` nodes), paginate `#lookout-results` (`150`/page, skipping DOM rebuilds on progress-only ticks) and off-screen `#file-list` (`200`/page), cap parent/link `<select>` menus at `200` live-searched options, hydrate `#item-form` lazily on edit/new, and route concealed copies through `copy_item_secret` while yielding tray-ring startup (`35 ms`).
