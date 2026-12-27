# Coyote Architecture Decisions

These ADRs lock the current pre-launch architecture. Read them before proposing alternatives. Each change requires live-source verification and corresponding updates to @docs/architecture/CURRENT_ARCHITECTURE.md and @crates/vault-core/tests/architecture_guardrails.rs.

## ADR-001: Delete superseded formats before launch

**Decision:** Coyote has one canonical current implementation; obsolete vault, sync, IPC, CLI, and UI paths are deleted rather than retained.
**Why:** There are no production users to migrate, and unused parsers/fallbacks enlarge the attack and maintenance surface.
**Why NOT the alternative:** Compatibility branches add untested privilege/error paths and obscure current invariants without delivering user value.
**Boundary:** The sole forward hooks are channel size fields, sender capability metadata, authenticated upgrade notices, and the persisted upgrade pause; current sync still supports only 512 KiB objects.

## ADR-002: Mandatory data folder and uniform blind pool

**Decision:** Each profile combines a user-selected `data_dir` with a private local SQLite cache and a flat pool of identical 512 KiB `.bin` objects.
**Why:** Providers see neither item metadata nor operation type/length; local device caches remain independent of sync folders and device unlock state.
**Why NOT the alternative:** Standalone vault files expose snapshots and key-management coupling; monolithic JSON/Base64 exports expose transport size and encourage extra parsers.
**Details:** Pools quantize to multiples of eight with at least three decoys, track only local `local_chaff_ids`, and use write-first compaction with capsule sequence increments.

## ADR-003: Permanent 512-bit Device Key

**Decision:** Every human/YubiKey slot requires a nonzero 64-byte `.key` plus Master Password; YubiKey response is an additional factor.
**Why:** Password-only slots create avoidable offline attack paths, while substituting hardware for the device key would make factor composition depend on enrollment count.
**Why NOT the alternative:** Optional/removable keyfiles enable silent downgrades and complicate recovery, revocation, and UI explanations.
**Storage:** Use the per-slot OS keychain or a private `0600` file outside every `data_dir`; biometric slots instead use their independent OS-held and `.bio` split secrets.

## ADR-004: Immutable passwordless CYQ1 plus password-bound capsule

**Decision:** Paper carries exactly `[0x01 | 32-byte recovery_seed | 4-byte CRC-32]`; password binding stays in the two-layer Setup Capsule.
**Why:** The printed kit survives routine password changes and contains no password ciphertext, tag, or verifier usable as an offline password oracle.
**Why NOT the alternative:** Password-masked QR material or an AEAD tag on paper turns a photographed sheet into a guessing oracle and requires reprinting after rotation.
**Lifecycle:** Capsule inner rewrap handles password changes, outer-only rotation handles compaction without a password, and explicit kit rotation changes seed and channel.

## ADR-005: Pre-slot Distress PIN with verified local destruction

**Decision:** A keychain-peppered Argon2id Distress verifier runs before ordinary unlock, destroys local credentials, and leaves `data_dir` untouched.
**Why:** The seized device's caches and device factors should become unusable without destroying the clean-device recovery source or revealing that duress occurred.
**Why NOT the alternative:** Synced wipe tombstones destroy remote recovery data; distinct errors/UI changes expose the distress action; best-effort unverified deletion can fail open.
**Failure policy:** Unconditionally shred local SQLite cache unlock headers (`vault_header` and `vault_key_slots.wrapped_dek`), retain verifier state until shredding and external daemon cold-lock succeed, then self-destruct it and return opaque authentication failure.

## ADR-006: Explicit Step-Up plus 10-in-10s Pre-Decryption Velocity Guard

**Decision:** Sensitive bulk operations require explicit Step-Up; accessing 10 distinct secret targets within 10 seconds triggers pre-decryption blocking, encrypted forensics for the 9 prior items, and a fresh human unlock requirement while unrevealed metadata browsing remains unrestricted.
**Why:** Possession of an unlocked/soft-locked UI must not silently authorize a full-vault sweep or high-value credential mutation, while ordinary Inspector browsing (`GetItem { reveal: false }`) must never trigger false-positive lockouts.
**Why NOT the alternative:** Unattended-session access or a mere presence prompt is weaker than human credential verification or cryptographic biometric slot re-derivation; decrypting target #10 before checking velocity exposes an extra secret, and counting unrevealed Inspector clicks punishes normal human navigation.
**Scope:** Lookout (plus opt-in Lookout data-breach checks) and KDBX/1PUX/CSV exports accept verified human or biometric Step-Up; credential, slot, recovery, Distress, shared-folder membership, and personal-to-shared promotion mutations require the non-biometric human path; TOTP and `SecureNote` bodies require explicit reveal/copy.

## ADR-007: Thin Tauri bridge and vanilla WebView

**Decision:** Desktop uses a vanilla ES-module WebView over an isolated Tauri manifest, with `textContent`-only dynamic DOM and direct native concealed copy.
**Why:** Keeping vault state in `coyoted` reduces secret exposure; a small dependency/UI surface makes DOM, CSP, and lifecycle guardrails auditable.
**Why NOT the alternative:** HTML-string rendering, remote scripts, duplicate handlers, direct SQLite access, or UI-owned DEKs create injection, race, and secret-lifetime risks.
**UX policy:** Preserve three-pane inspector/composer separation, lock-isolated profile switching, safe background refreshes, and the product name `Lookout`; use plain `Locked`/`Unlocked` labels.

## ADR-008: Self-healing CRDT folder links and fault-isolated blind-pool batches

**Decision:** Unresolved `personal_folder_id` links resolve non-fatally to `None` on user reads and deterministically clear against folder tombstones during merge; blind-pool openers isolate invalid shards/groups without aborting valid groups or deferred partial multi-shard arrivals.
**Why:** Out-of-order cloud sync delivery and concurrent offline folder deletion vs. item filing must converge without locking out vault open/read paths, and a revoked shared-folder member who still knows `discovery_key` must not be able to stall valid merges or pushes with a poisoned `.bin` shard.
**Why NOT the alternative:** Failing `scan_metadata` on dangling folder IDs bricks cold open under normal eventual-consistency reordering, wall-clock merge timestamps cause sync ping-pong, and all-or-nothing batch decryption turns one corrupt or malicious shard into a channel denial of service.

## ADR-009: 12 MiB encrypted files, menu-bar background lifecycle, dual-theme tokens, and pre-indexed search

**Decision:** Cap encrypted files at 12 MiB (`192` 64 KiB AEAD blocks, 128 MiB IPC response cap sizing 131k-item summary lists and 12 MiB file frames, 192 MiB shared-bundle/checkpoint cap), expose non-secret size/expiration/label summaries for size sorting and pre-indexed conjunctive search, support semantic Dark/Light/System themes, and keep Coyote resident in the Menu Bar / System Tray on `Cmd+Q` / window close by default.
**Why:** Real-world certificates, key bundles, and PDFs routinely exceed 4 MiB; users expect instant Quick Access from the menu bar without losing clipboard/session scrubbing on hide, accurate multi-token domain/tag/expiry search that never surfaces trashed or stale items, and crisp Light and Dark modes.
**Why NOT the alternative:** Streaming unauthenticated file chunks over IPC or indexing unrevealed secret values in WebView RAM would weaken zero-knowledge boundaries, while letting default macOS `PredefinedMenuItem::quit` terminate the app on `Cmd+Q` defeats quick menu-bar access.

## ADR-010: OS-wide inactivity auto-lock, fail-closed Distress verification, and 256 MiB sync batch budgets

**Decision:** Gate idle auto-lock on OS-wide user-input inactivity (`SystemIdleProvider`, 20-minute default, fixed wall-clock ceiling disabled `0` unless explicitly configured) while keeping `Cmd+Q` menu-bar sessions unlocked by default; reject symlinked `.key` files, verify keychain absence via `Result<bool>`, stage/rollback Distress PIN replacements, expose non-destructive `VerifyDistressPin` plus post-onboarding Distress setup, route `CYQ1` copies through concealed retry-safe clipboards, and cap per-pass sync reassembly at 256 MiB (`MAX_BATCH_REASSEMBLED_BYTES`).
**Why:** Users backgrounding Coyote via `Cmd+Q` expect the vault to stay unlocked while they actively work on their computer and lock once machine activity ceases, without fixed-timer interruptions; Distress execution must never fail open on symlinked keys or transient keyring lookup errors; and large or adversarial shard backlogs must not retain unbounded RAM.
**Why NOT the alternative:** Locking unconditionally on `Cmd+Q` or after a hardcoded 8-hour wall-clock timer punishes active workdays, `bool` keychain existence probes conflate D-Bus/`security` errors with successful deletion, overwriting peppers before staging enrollments can brick unlock on disk failure, and retaining all decoded shard groups in one vector risks OOM termination.

## ADR-011: Separate binaries inside single-file macOS `.dmg`, Windows `-setup.exe`, and Linux `.deb` desktop installers

**Decision:** Ship one single-file desktop installer per platform—signed/notarized/stapled macOS `.dmg` (`Coyote Vault.app/Contents/MacOS/`), per-user Windows NSIS `-setup.exe` (`%LOCALAPPDATA%\Programs\Coyote Vault\`), and Linux `.deb` (`/usr/lib/coyote-vault/`)—each bundling `coyote-desktop`, `coyoted`, and `coyote` as separate sibling executables.
**Why:** End users download and install one file with zero binary juggling (`locate_daemon` resolves `coyoted` from its sibling directory automatically), while `coyoted` stays a minimal headless process free of WebKit/AppKit/GTK frameworks and GUI entitlements.
**Why NOT the alternative:** Merging the Tauri GUI and `coyoted` into one multicall binary links WebView UI frameworks into the `DEK`-holding executable image and broadens Hardened Runtime entitlements on the daemon, while shipping only loose CLI archives forces Windows/Linux/macOS desktop users to juggle binaries or compile from source.

## ADR-012: Single-input `VerifyDistressPin`, lock-gated `Cmd+,` Preferences, and standalone Quick Access windows

**Decision:** Make Distress header shredding unconditional and `VerifyDistressPin` a rate-limited (`5`/`60s`), single-input unlocked check with no Master Password field; gate `[data-vault-only]` sections inside `Preferences` (`Cmd+,` / `Ctrl+,`) to unlocked sessions; and run menu-bar/tray `Quick Access` and `Mini Window` in dedicated `contentProtected` auxiliary Tauri windows with Rust-validated `open_item_url`.
**Why:** Mounting a second password prompt inside `Verify Remembered PIN` ran triple Argon2id and allowed a user typing their remembered Distress PIN into both fields to accidentally wipe their vault; keeping `main` hidden during Quick Access provides focused item/browser/mini-window workflows without exposing the 3-pane workspace.
**Why NOT the alternative:** Optional header-shred checkboxes leave seized caches vulnerable to physical `.key` backups without helping `CYQ1` clean-device recovery, showing vault security tabs while locked flashes broken state, and opening `main` behind Quick Access or embedding `http://`/`https://` strings in WebView UI violates focus and CSP guardrails.

## ADR-013: Open-core integration providers, synced `IntegrationSettingsRecord` vs. local preferences, and `2s` procedural tray cue

**Decision:** Store cross-device integration API keys in a 512-byte-padded, row-class-AAD-bound singleton `RecordKind::IntegrationSettings` while keeping `hibp_raw_dump_path` and `keep_in_background` in private `0600` local preferences; isolate outbound HTTPS (`rustls`, zero redirects, SSRF-guarded DNS) and zero-`mmap` positioned-read HIBP raw dumps behind declarative `coyote-vault-integrations` traits and `IntegrationCapabilities`; and drive a `0%`-idle-CPU `2s` `#F59E0B` procedural `64x64` tray ring sweep from `WatchVaultActivity`.
**Why:** Syncing host filesystem paths across macOS/Windows/Linux breaks peers, projecting raw API keys over IPC or `if is_paid` forks pollutes UI/core boundaries, `mmap` risks `SIGBUS` crashes on truncated/disconnected external drives, and a quiet 2-second peripheral tray ring surfaces real-time secret access without noisy OS notification banners.
**Why NOT the alternative:** Unbound record AAD permits SQLite row-swap disclosure of API keys as item fields, HTTP redirects on custom SimpleLogin hosts can leak `Authentication` headers cross-origin, polling `Status` for tray animation wastes CPU and resets idle timers, and `connect-src` in the WebView would violate Coyote's offline UI boundary.

## ADR-014: `XChaCha20-Poly1305` + `BLAKE3` v2 record/chunk encryption, key commitments, warm pasteboard, and `0%`-idle-CPU daemon lifecycle

**Decision:** Standardize `vault_items` (including `"system:integrations:v1"`), `vault_blocks`, and `SharedFolderSyncBundle.encrypted_items` on `XChaCha20-Poly1305` (`cipher_suite = 0x01`, fresh 24-byte `XNonce` per write, no `record_salt`/`block_salt`) under unlock-time `BLAKE3` `SessionSubkeys` with 32-byte `coyote.v2.key-commit` header/folder key commitments; configure `RootCerts::PlatformVerifier` in `HardenedHttpClient`; pre-warm a persistent macOS concealed pasteboard worker with a `35 ms` initial tray-animation yield; and park `coyoted` background loops on `Condvar` while terminating `coyoted` cleanly on full desktop quit.
**Why:** `HChaCha20` over 192-bit CSPRNG nonces eliminates 50,000 per-row HKDF + AES key-schedule expansions during `scan_metadata` while staying collision-safe across offline multi-device merges; explicit BLAKE3 key commitments close multi-key AEAD ambiguity; `ureq` with `platform-verifier` requires explicit `RootCerts::PlatformVerifier` to avoid panicking on `https://`; pre-warming JXA cuts concealed copy latency from ~175 ms to ~5 ms; and `Condvar` parking + 60s provider caching + `DaemonRequest::Shutdown` on quit eliminates orphaned `coyoted` processes and idle CPU burn.
**Why NOT the alternative:** Counter-based 96-bit nonces risk catastrophic reuse across offline sync peers, `reduced-round` stream ciphers weaken symmetric margins, cold-spawning `osascript` on every click blocks secret copy UX, and leaving `coyoted` alive on full quit or polling OS keyring/biometric helpers every few seconds accumulates high-CPU background daemons.

## ADR-016: Non-destructive write gates, lock-free daemon liveness, and IPC-hosted KDBX import

**Decision:** Enforce `validate_wire_record` on every local SQLite write, commit imported folders/items/attachments/blocks in one `TransactionBehavior::Immediate` transaction (`import_prepared_entries_with_folders`) with adaptive multi-batch `export_sync_delta` splitting, answer desktop liveness probes via lock-free `DaemonRequest::Ping` without killing live `coyoted` children, treat unreadable Distress verifier artifacts as non-matching during pre-unlock screening, and host `.kdbx` v3/v4 import inside `coyoted` (`default = ["kdbx-import"]`, disabled on `src-tauri`).
**Why:** Any write path that could persist an unvalidated record or overflow `dirty_record_ids`, any liveness probe that blocked behind a long-running `Session` mutex and killed `coyoted`, or any unreadable `distress/<locator>.bin` / keychain pepper could render a healthy vault unable to unlock. Hosting `.kdbx` parsing in `coyoted` exposes KeePassXC migration in Desktop UI while keeping `src-tauri`'s isolated lockfile lean.
**Why NOT the alternative:** Multi-transaction folder-then-item imports leave partial state on error, `Status`-based liveness checks time out under large imports/exports, failing closed on corrupt local distress artifacts permanently locks out valid Master Passwords, and linking `keepass` directly into `src-tauri` duplicates crypto dependencies in the zero-knowledge WebView bridge.

## ADR-017: Screen-lock auto-lock, 7/30-day Master Password cadence, and uncluttered list/2FA UX

**Decision:** Auto-lock on OS screen lock or sleep by default (`lock_on_screen_lock = true`, UID-scoped `IOConsoleUsers` on macOS, `LogonUI.exe` on Windows, `loginctl`/`ScreenSaver` on Linux), expose explicit `LockRequireMasterPassword` (`⌥⌘L` / `--require-password`), enforce a `DEK`-authenticated `7`-day or `30`-day Master Password cadence (`<= 2`-day countdown banner + post-open `SlotsManifest` check in `unlock_with_biometric`), remove hover copy buttons from `.item-row` with 200-item batched scrolling, and keep revealed 2FA visible across background refreshes and targeted `emit_to` auxiliary-window hides.
**Why:** Leaving an unlocked vault active across a locked screen or indefinitely on biometrics weakens unattended-device posture and lets users forget their Master Password; row hover buttons crowd selection, unbounded DOM rendering stalls large vaults, and global window-hide broadcasts or background polls prematurely re-masked 2FA codes.
**Why NOT the alternative:** Naive macOS global `ioreg` regexes false-lock under Fast User Switching, relying solely on unencrypted `profiles.json` allows local JSON edits to bypass an expired cadence, and disabling periodic Master Password checks (> 30 days) risks permanent data loss if biometrics fail.

## ADR-018: `DEK`-encrypted `O(1)` `VaultRuntimeIndex`, packed sync sets, primary-key delta sync, and idle-gated compaction

**Decision:** Persist a compact `O(1)` `VaultRuntimeIndex` (aggregate counts, HLC floors, packed decoy chaff entries, folder IDs, file-parent links, and shared-folder member sets—with zero per-item personal entries) plus binary-Base64 `CloudSyncState` sets (including `file_cas_blobs`) inside `DEK`-encrypted `SlotsManifest`; execute single-item CRUD, `Status` (`Vault::status_posture`), `export_sync_delta`, `export_shared_folder_delta` (`0x05`), `merge_records_atomic`, and `sync_structured_object_ids` via primary-key point lookups; bound background write-coalescing to `1,500 ms` quiet / `5,000 ms` max age; and defer automatic `0x03` checkpoint compaction (`512..=639` delta groups) until `30s` of write quiet (`2,048` ceiling).
**Why:** Decrypting all `N` rows in `vault_items` on `DaemonRequest::Status`, `export_sync_delta`, `sync_structured_object_ids`, or first post-open chaff loading degraded single-item `coyote add` / `coyote update` latency linearly with vault size (`~450 ms/item` at 4.5k items and multiple seconds at 50k items), while pure trailing-edge debounce and 32-delta compactions stalled sustained write streams.
**Why NOT the alternative:** Adding plaintext type/count/folder columns to SQLite violates Coyote's four-table zero-metadata on-disk invariant, storing per-item personal index entries bloats `SlotsManifest` linearly with `N`, and keeping `list_summaries()` inside `Status` or `sync_structured_object_ids` reintroduces `O(N)` full-vault decryption on every CLI command.

## ADR-019: Two-phase recovery rotation, post-commit non-rollback semantics, non-blocking OS probes, and isolated archive workers

**Decision:** Execute `RotateRecoveryKit` in two explicit phases (`prepare` + `publish` `<new_channel>/` before SQLite `commit` with persisted `pending_recovery_rotation`, `RetrievePendingRecoveryKit`, and post-acknowledgment `FinalizeRecoveryKitRotation` that clears `pending_recovery_rotation` strictly after `purge_channel` removes `<old_channel>/`—including partial/conflict cloud artifacts—with background `auto_sync_loop` retry); commit rotated Setup Capsules and record superseded `previous_id` into `local_chaff_ids` in SQLite *before* unlinking `previous_id.bin`; enable macOS `fullfsync` pragmas and refresh `VaultRuntimeIndex` immediately after `Transaction::commit()` while downgrading post-commit WAL checkpoint errors to `Vault::take_maintenance_warning()`; move bounded-output (`stdout`/`stderr`-capped) OS subprocesses onto `coyoted-idle-probe` outside `Session`'s mutex (`ScreenLockState::Unknown` failing closed after `15s`); parse `.1pux`/`.kdbx` archives in an owner/parent-verified `coyoted --internal-parse-archive` child (`RLIMIT_CORE = 0`, `180s` watchdog, zero-copy decode + error zeroization); enforce an 8-character Distress PIN floor, bidirectional rotation similarity checks, and `2 × kdf_params` failed-password parity across `UnlockWithFactors` and `StepUpAuth::HumanCredentials`; cap concurrent DNS resolver threads (`MAX_CONCURRENT_DNS_LOOKUPS = 8`) while rejecting numeric/hex IPv4 authority aliases; require `StepUpAuth::HumanCredentials` on `AcknowledgeHarvestIncident`; and preserve unsaved desktop drafts across transient IPC outages while failing closed on cold-launch lock confirmation.
**Why:** Mutating SQLite or purging `<old_channel>/` before the user receives a rotated `CYQ1` kit creates an unrecoverable crash window; returning `Err` after `Transaction::commit()` causes duplicate retries and skipped sync/capsule hooks; running unbounded OS helpers under `Session`'s mutex lets hung D-Bus/PowerShell/`ioreg` probes stall IPC and auto-lock; in-process archive parser panics would drop the daemon; and single-glitch WebView resets destroy unsaved edits.
**Why NOT the alternative:** Adding dummy Argon2id runs to healthy unenrolled unlocks penalizes everyday login latency by `2×`, unauthenticated `AcknowledgeHarvestIncident` lets a compromised WebView silence its own forensic alert, and retrying cold-launch checks with a fire-and-forget `AtomicBool` fails open if the initial `Status` or `Lock` call errors transiently.

## ADR-020: Configurable amber + OS-chime secret-access cues and context-aware split creation UX

**Decision:** Enable both the `2s` `#F59E0B` amber tray ring (`secret_access_amber_cue = true`) and a rate-limited OS system chime (`secret_access_sound_cue = true`, selectable from regular non-symlink OS system sounds via `list_system_chimes` / `preview_system_chime`) by default in `DesktopPreferences`; remove numeric `<kbd>` pills from `#item-type-picker` cards; and replace the standalone `New Item` toolbar button with a context-aware split control (`#new-item-split`) that creates the active sidebar category directly (defaulting to `#item-type-picker` in `All Items` and multi-type scopes) with a chevron menu (`#new-item-menu`) for any other category.
**Why:** Pairing an audible OS chime with the peripheral amber ring alerts users to unexpected background secret reads even when the menu bar or tray is off-screen, while keeping both user-configurable respects quiet environments; right-aligned `<kbd>1</kbd>` pills on `Login` in `#item-type-picker` visually mimic sidebar item-count badges; and users browsing `Secure Notes` expect one-click `New Secure Note` creation with a split dropdown for other types.
**Why NOT the alternative:** Accepting arbitrary sound file paths in `desktop-prefs.json` enlarges helper/path attack surface compared to allowlisting canonical OS sound stems, and forcing the multi-category modal on every creation inside a dedicated category view adds an unnecessary click.

## ADR-021: Multi-algorithm pure-Rust SSH keygen, zero-flash auxiliary windows, offline website avatars, and inset-grouped composer UX

**Decision:** Support `Ed25519`, `ECDSA NIST P-256`, and `ECDSA NIST P-384` OpenSSH keypair generation/inspection via pure-Rust `ed25519-dalek`, `p256`, and `p384`; spawn `quick-access` and `mini-item` Tauri windows with `.visible(false)` and reveal via `reveal_auxiliary_window` only after item DOM hydration; render website login icons offline from embedded vector brand marks and deterministic domain monograms; expose quick-copy actions strictly inside the Inspector (single-click field cards + `#inspector-more-menu`) while keeping `.item-row` completely free of copy buttons/menus; and organize `#item-form` into inset-grouped cards with two-tier stacked custom fields and an inline Hide-My-Email Alias Studio sheet.
**Why:** Cloud/hardware environments sometimes require FIPS-approved NIST P-256/P-384 SSH keys alongside Ed25519; showing auxiliary windows before async IPC hydration flashes `#auth-view` on an unlocked vault; users expect recognizable website icons, uncluttered button-free list rows, and stacked field cards without horizontal button collisions.
**Why NOT the alternative:** RustCrypto's `rsa` crate carries unpatched `RUSTSEC-2023-0071` (Marvin timing side-channel) and fails supply-chain advisories; fetching remote favicons leaks vault domains over the network and violates `connect-src 'none'`; and list-row copy buttons or overflow triggers crowd list selection and multiply DOM node counts at 50k items.

## ADR-022: Zero-alloc 50k summary scan, virtualized list window, `O(1)` UI point refreshes, and friction-free alias/draft UX

**Decision:** Decrypt `scan_metadata` rows in-place inside one reusable `Zeroizing<Vec<u8>>` scratch buffer (`decrypt_record_with_scratch` + stack `build_stack_record_aad`, `O(N + F)` attachment HashMap) while refreshing single-item UI edits in `O(1)` via `DaemonRequest::GetItemSummary`; switch `#item-list` above `1,000` items to a constant-DOM `60 px`-pitch virtualized window backed by single-pass `sidebarMetrics`, `Intl.Collator` `cachedSortOrder`, lazy `Edit Item` form hydration, and `200`-item filterable `<select>` pickers; expand offline icons to URL-less/IP/localhost logins with `item_icon_seeds` regeneration; auto-save/verify SimpleLogin BYOK keys on `blur`/`change` and expose `#alias-advanced-options` (domain filter, multi-mailbox checklist, `From:` `name`, editable `note`); guard dirty `#item-form` exits with `#unsaved-changes-modal`; pair Quick Lock + `#cryo-lock-symbol` Deep Lock icons; and replace inline Personal Folder Rename/Delete bars with `#folder-context-menu` + `#delete-personal-folder-modal`.
**Why:** Per-row heap allocations, full 50k `list_items` re-fetches on single edits, `O(N log N)` `localeCompare` sorts on every keystroke, 50k `<option>` selects, and eager 35-input form hydration make 50k-item vaults sluggish; forcing separate Refresh + Save clicks on SimpleLogin keys or dropping unsaved form edits creates avoidable user friction.
**Why NOT the alternative:** Storing plaintext SQLite search/sort index columns would leak titles, domains, and counts on disk, `window.confirm` violates offline WebView dialog guardrails, and inline Rename/Delete action bars under active sidebar folders clutter navigation.
