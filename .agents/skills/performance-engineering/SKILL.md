---
name: performance-engineering
description: "Profile, engineer, and review O(1) mutations, 50,000+-item vault scalability, daemon IPC pagination, WebView virtualization, and 0%-idle-CPU subprocess hygiene without weakening Coyote's zero-knowledge or crash-durability invariants."
---

# Coyote Performance Engineering

Use this skill whenever adding or modifying SQLite queries, `SlotsManifest` / sync state, daemon IPC endpoints, background workers, OS helper subprocesses, clipboard bridges, or WebView list/search/form rendering, and whenever diagnosing latency, memory, or CPU regressions.

## 1. Non-Negotiable Security & Durability Red Lines

Never trade away these invariants for speed:

1. **Zero Plaintext Metadata in SQLite:** Keep the four tables (`vault_header`, `vault_key_slots`, `vault_items`, `vault_blocks`) unchanged. Never add plaintext `title`, `url`, `item_type`, `folder_id`, `favorite`, `trashed_at`, or FTS columns on disk. Persistent structural indices belong strictly inside `DEK`-encrypted `SlotsManifest` (`VaultRuntimeIndex`), and searchable summary indices belong strictly in unlocked-only, `Zeroize`-on-`Drop` daemon RAM (`VaultSummaryIndex`).
2. **Never Cache Plaintext Secrets in Summary Indices or WebView JS:** `VaultSummaryIndex` and WebView caches may hold only non-secret `ItemSummary` projections. Passwords, `SecureNote` bodies, card numbers/CVVs/PINs, TOTP seeds, SSH private keys, hidden custom fields, and file blocks must decrypt strictly on demand per single-target request so `HarvestMonitor` (`10` distinct secret targets in `10s`) and zero-RAM-blob guarantees hold.
3. **Never Weaken SQLite Crash Durability:** Keep `journal_mode = WAL`, `synchronous = FULL`, `fullfsync = ON`, `checkpoint_fullfsync = ON`, and `secure_delete = ON`. Cut write latency by removing `O(N)` scans, batching bulk imports into one `TransactionBehavior::Immediate` transaction, and deferring *only* post-commit `PRAGMA wal_checkpoint(TRUNCATE)` truncation in interactive `coyoted` sessions.

## 2. Diagnostic Workflow (Measure Before Tuning)

1. **Check Host Process Contention & Binary Identity First:**
   - Run `ps -axo pid,pcpu,etime,command | grep -E "coyote|osascript"` before profiling KDF or AEAD paths. Orphaned `osascript` / PowerShell / D-Bus helpers spinning on closed pipes starve `Argon2id` (`256 MiB, t=3, p=4`) and parallel `scan_metadata` threads, doubling unlock times.
   - Confirm the live `coyoted` on `runtime_dir` (and any mounted `.dmg` under `/Volumes/Coyote Vault`) is executing the freshly built `--release` binary rather than a stale daemon PID.
2. **Benchmark in `--release` at `>= 50,000` Items:**
   - Never extrapolate from 50-item debug runs (`XChaCha20-Poly1305`, `BLAKE3`, and `Argon2id` are 10–30x slower unoptimized, and `O(N)` regressions hide below `1,000` items).
   - Measure six paths separately: (a) cold unlock, (b) first post-unlock index hydration, (c) warm `QueryItems` page/search/sort/scroll, (d) single-item `GetItem`, (e) single-item mutations (`add`, `update`, `favorite`, `trash`, `restore`, `delete`), and (f) `50,000`-item bulk import.
   - When benchmarking live vaults via `coyote`, supply passwords strictly via PTY (never CLI flags, env vars, or persisted scripts), never log real item titles or secrets, and delete any synthetic probe item before finishing.

## 3. Core & SQLite Scalability Patterns (`crates/vault-core`)

1. **Keep Single-Item CRUD, `Status`, and Delta Sync Strictly `O(1)`:**
   - Never call `list_summaries()` or `scan_items_filtered()` inside `add_item`, `update_item`, `trash_item`, `delete_item`, `DaemonRequest::Status`, `item_count()`, `export_sync_delta()`, `sync_structured_object_ids()`, or decoy chaff selection.
   - Use `VaultRuntimeIndex` for `O(1)` aggregate counts (`status_posture()`, `item_count()`), packed chaff IDs, folder IDs, and file-parent links—storing **zero per-item entries** for personal `RecordKind::Real` items so `SlotsManifest` stays `~2–6 KiB` at `50,000+` items.
   - Use primary-key `WHERE id = ?1` point queries (`get_item`, `get_item_summary`) for single-record reads, UI point refreshes, dirty-ID delta exports, and `Vault::list_files` (`O(|Files|)` via `runtime_index.file_parents` + `verify_cached_block_pool_partition`, performing `0` `vault_items` and `0` `vault_blocks` reads when warm).
2. **Pack Sync & Manifest Sets, String-Interned `CYBC1`, Incremental `BLAKE3` Blocks & Bulk Imports:**
   - Encode `UUID` / `[u8; 16]` sets (`dirty_record_ids`, `applied_op_ids`, `ignored_object_ids`, `local_chaff_ids`, `file_cas_blobs`, `pending_file_manifests`, `personal_folder_members_base64`) and `PersistedBreachEntry` caches (`compact_breach_cache` `CYBC1` with `u16` deduplicated breach-title string interning + `base_checked_at_unix` zigzag-ULEB128 deltas, fitting `100k` breached items in `< 8 MiB` raw inside `96 MiB` `SlotsManifest`) as binary `STANDARD_NO_PAD` Base64 rather than per-item JSON objects.
   - Commit `.1pux` and `.kdbx` imports inside one `TransactionBehavior::Immediate` transaction (`import_prepared_entries_with_folders`, validating existing folder IDs against an in-memory `BTreeSet<Uuid>` rather than per-item SQLite decrypts), and maintain `BlocksManifest` via sorted per-row `BLAKE3` tags (`CachedBlocksState` / `StagedBlockPool`: `"coyote.v2.block-row\0"` -> `"coyote.v2.blocks-table\0"`) so `vault_blocks` mutations execute in `O(blocks_touched)` with `0` unmodified block reads.
3. **Defer `wal_checkpoint(TRUNCATE)` in Interactive Daemon Sessions:**
   - Each macOS `F_FULLFSYNC` costs `~25–35 ms`. Running synchronous `PRAGMA wal_checkpoint(TRUNCATE)` after every single-item commit adds `50–70 ms` per write.
   - Keep `Vault::set_defer_wal_checkpoint(true)` enabled on unlocked `coyoted` sessions (`adopt_vault`, `finish_soft_lock_resume`) for additive/metadata writes while flushing `flush_deferred_wal_checkpoint()` immediately on secret-rotating `update_item`, `delete_item`/`delete_file`/`replace_file`, `clear_password_history`, `empty_trash`, `compact_tombstones`, slot/recovery rotations, idle `auto_sync_loop` ticks (`!outbound_dirty`), armed `CoreFailpoint::WalCheckpoint` tests, and `Vault::drop`.
4. **Streamed, Zero-Alloc, Multi-Core Scans & Batched Exports (`scan_metadata`, Lookout, Exports):**
   - Never leave secondary full-vault scans or exports single-threaded or `O(N^2)`. Stream `vault_items` in `4,096`-row batches across `std::thread::scope` (`available_parallelism().clamp(1, 8)`) with per-worker `Zeroizing<Vec<u8>>` scratch buffers across `scan_metadata`, `scan_items_matching_inner`, `audit_lookout` (folding into `BTreeMap<Uuid, LookoutItem>`, never `Vec::iter().find`), `collect_breach_audit_candidates`, and `Vault::get_items_batch` (`1,024`-ID chunks sorted ascending by `canonical_record_row_id` for sequential SQLite B-tree leaf reads before restoring caller order, paired with `Session::peek_fresh_export_summaries` so unlocked `100k` exports decrypt `vault_items` once instead of `3x`).
5. **Dual-Epoch Cache Validation (`items_mutation_epoch` + `PRAGMA data_version`):**
   - SQLite's `PRAGMA data_version` increments *only* when a *different* database connection writes to the file—never on commits made by `self.conn`. Conversely, invalidating on every `SlotsManifest` write causes background sync ticks (`export_sync_delta`, `record_sync_pool_maintenance`) to thrash summary caches.
   - Always validate in-memory summary caches against `(vault.items_mutation_epoch(), vault.current_sqlite_data_version())`.

## 4. Daemon IPC, Workers & `0%`-Idle-CPU Hygiene (`crates/vault-daemon` & `src-tauri`)

1. **Stream Paged `QueryItems` Windows Instead of Multi-Megabyte `ListItems` Snapshots:**
   - Serializing `50,000` `ItemSummaryView` structs produces `~26.8 MB` of JSON (`200–350 ms` IPC + `JSON.parse` overhead).
   - Serve desktop views from `Session::Unlocked`'s boxed, zeroize-on-drop `VaultSummaryIndex` via `DaemonRequest::QueryItems` (`<= 200`-item slices, `~90 KB`, `< 2 ms` warm, optional `SidebarMetricsView`), `GetLinkedItems` (`O(degree)` outgoing + incoming backlinks), and `GetItemSummaries` (`<= 512` IDs), updating the index in `O(1)` (`< 10 µs`) on single-item/file/folder mutations.
2. **Reap Warm Subprocesses on Lock/`Drop`, Separate Cold Handshakes & Self-Exit on Pipe EOF:**
   - Persistent workers (`MacosPasteboardWorker` JXA and Windows `WindowsIdleWorker` PowerShell emitting `"READY"` within `12s` after one-time `Add-Type` compilation, queried at `1.5s` steady-state deadlines without same-tick cold retry storms, and torn down immediately via `SystemIdleProvider::on_session_locked()`) MUST implement `Drop` (`child.kill()` + `wait()`), dispose per-tick `.NET` `Process` handles, and self-exit immediately on `stdin` EOF (`0` bytes).
   - One-shot OS helpers (`security`, `secret-tool`, `ykman`, `ioreg`, `icacls`, Linux clipboard/dialog tools) must execute through `run_command_with_timeout_bounded` / `run_desktop_command_bounded` *outside* `Session`'s mutex.
3. **Zero-Poll Locked Threads, Low-Fork Unlocked Sampling, Blocking `accept()` & Lock-Free Liveness:**
   - Park `coyoted-idle-probe` (`wait_until_unlocked_or_shutdown`, `0` OS polls while locked; while unlocked, check `screen_lock_state` every `2s` and sample `system_idle_duration` every `3rd` tick `~6s`—accelerating to `2s` within `15s` of `idle_timeout`), `coyoted-autolock` (`10s` locked wait), `coyoted-autosync`, and tray-activity loops on `Condvar`, and bind `coyoted-ipc`'s `UnixListener`/`TcpListener` in **blocking** mode (`set_nonblocking(false)`) woken on shutdown via bounded local self-connect retries—never `20 ms` `WouldBlock` busy-polling.
   - Answer desktop liveness checks with lock-free `DaemonRequest::Ping` (`< 1 ms`) so long KDBX imports, exports, or Argon2id KDFs never trigger false daemon restarts.

## 5. WebView & UX Responsiveness Guardrails (`apps/coyote-desktop/ui/`)

1. **Coalesce Parallel Refreshes & Switch to `pagedVaultMode` Above `2,000` Items:**
   - Pass `{ deferRender: true }` inside `Promise.all` in `refreshAll()` and `refreshWorkspaceFromBackground()` so folder and item loads coalesce into **one** post-load index/render pass (never `3x` back-to-back `rebuildSearchIndex()`).
   - Above `PAGED_VAULT_THRESHOLD = 2000` (`currentStatus.item_count > 2000`), activate `pagedVaultMode` (`query_items`, `get_linked_items`, `get_item_summaries`) with `0` `list_items` calls and a bounded `itemsById` cache (`<= 1,000` summaries), scrubbing all paged maps/counters in `scrubAllSecrets()`.
2. **Constant-DOM Virtualization, Secondary-View Pagination & Lazy Form Hydration:**
   - Render `#item-list` above `1,000` items (and throughout `pagedVaultMode`) via `renderVirtualItemWindow` (`60 px` row pitch, `<= 90` mounted button-free `.item-row` nodes), paginate `#lookout-results` (`LOOKOUT_PAGE_SIZE = 150`, hydrating `ensureSummariesCachedForIds` *only* for the visible `<= 150`-ID slice and skipping DOM rebuilds on progress-only breach ticks), and defer `#file-list` rendering (`filesTableDirty = true` while off-screen, paginated in `FILES_PAGE_SIZE = 200` increments).
   - Cap `#file-parent` and `CustomFieldKind::ItemLink` `<select>` elements at `MAX_SELECT_ITEM_OPTIONS = 200` with live search inputs backed by `query_items`, and hydrate `#item-form`'s 35+ inputs lazily on `Edit Item` (`Mod+E`) or `New Item`—never on read-only Inspector clicks.
   - Cache `Intl.Collator` (`{ sensitivity: "base", numeric: true }`) sort index arrays on small local vaults and match natural numeric ordering in Rust (`natural_case_insensitive_cmp`) on paged vaults.
3. **Decouple Clipboard Writes from Visual Cues:**
   - Route unrevealed copies directly through `copy_item_secret` into the pre-warmed native concealed clipboard without hydrating secrets into JS, and yield tray-ring animation startup (`35 ms`) so visual cues never delay pasteboard readiness.
