---
name: cross-platform-parity
description: "Enforce strict 1:1 UX, feature, wire-format, security, and 100k-scale parity across Chrome/Firefox browser extensions, iOS/Android UniFFI mobile apps, and Coyote Desktop/CLI."
---

# Cross-Platform UX, Wire & Functional Parity Gate

Use this skill whenever adding, changing, or reviewing features in `apps/coyote-extension`, `crates/vault-browser-wasm`, `crates/vault-nm-host`, `crates/vault-uniffi`, `apps/coyote-ios`, `apps/coyote-android`, `crates/vault-daemon`, or `crates/vault-cli`. **Never ship a capability, shortcut, item type, recovery step, or security control that works in one browser or mobile OS and silently degrades or disappears in its sibling.**

## 1. Canonical Cross-Platform Wire & Cryptographic Formats

1. **Single Canonical Wire Formats (`AGENTS.md` §1):**
   - `.coyote-contact` cards MUST serialize directly as `coyote_vault_core::pqc::RecipientKeyBundle` JSON across CLI, Desktop, iOS, and Android—never wrap in platform-only envelope structs.
   - `CYQ1-...` (`37`-byte immutable recovery kit), `CYGI1-...` / `CYER1-...` / `CYEL1-...` / `CYEC1-...` / `CYRS1-...` (`ADR-036` Trusted Contact tokens), `0x01..0x07` `524,288`-byte blind-pool objects, and `32`-hex `HybridPublicKey::short_fingerprint()` (accepting both grouped `ABCD-1234-...` and raw lowercase hex on input) MUST be byte-for-byte interchangeable across Desktop, CLI, iOS, and Android.
2. **Symmetric Origin & Multi-URL Matching (`0` SQLite Decrypts):**
   - Both `coyoted` (`VaultSummaryIndex::autofill_candidates`) and `vault-uniffi` (`CoyoteMobileVault::autofill_candidates_for_origin`) MUST index primary `record.url` **and** `ItemSummary.additional_urls` (`CustomFieldKind::Url`) with conjunctive whitespace token filtering, matching `record_matches_autofill_origin` symmetrically on fill.
   - Allow `https://` and loopback `http://localhost`, `http://127.0.0.1`, `http://[::1]` identically across Chrome, Firefox, iOS AutoFill, and Android AutoFill; fail closed on non-loopback `http://`.

## 2. Chrome/Chromium vs. Mozilla Firefox MV3 Parity (`apps/coyote-extension`)

1. **Manifest & Runtime Arity Symmetry:**
   - Keep `permissions` (`nativeMessaging`, `storage`, `activeTab`, `tabs`, `clipboardWrite`, `scripting`), `commands`, `icons` (`16`, `32`, `48`, `128` matching exact PNG pixel dimensions), `all_frames: false`, and `content_security_policy` (`connect-src 'self'`) symmetric between `manifest.json` (`background.service_worker`) and `manifest.firefox.json` (`background.scripts`, `strict_min_version: "128.0"`, `data_collection_permissions.required: ["none"]`).
   - Branch explicitly on `globalThis.browser` (strict Promise arity: 2-arg `sendNativeMessage`, 1-arg `sendMessage`/`tabs.query`/`tabs.get`, 2-or-3-arg `tabs.sendMessage`—never trailing callbacks) vs `globalThis.chrome` (`void chrome.runtime.lastError`).
2. **Serialized Monotonic `seq` & Anti-Self-Unpair Resilience:**
   - Persist `nextSeq` (`+1` integer counter, never `Date.now() * 1000`) inside `storage.local` alongside the pairing record and serialize all signed Native Messaging RPCs through one background Promise queue so concurrent popup + content-script calls never race `coyoted`'s `64`-slot replay window.
   - Never auto-delete `storage.local` pairings on transient `watcher_paused`, skew, or locked states; clear local pairing strictly on user `Disconnect` (which calls `BrowserRevokeSelf`) or explicit `pairing_revoked: true` from `coyoted`.
3. **Host Manifests, Tab Injection, Concealed Copy & Form UX:**
   - `install-host` MUST always default `firefox_extension_ids` to `["coyote-vault@coyote.security"]` even when `--chrome-extension-id` is supplied, writing manifests for Chrome, Chromium, Brave, Edge, Vivaldi, Arc (macOS), Firefox, and LibreWolf across macOS, Linux, and Windows.
   - Probe/inject `content.js` on demand via `scripting.executeScript` on pre-existing Chrome tabs and `http://[::1]` *before* calling `fill_credential` so unreachable tabs never burn a `10-in-10s` Velocity Guard slot.
   - Route secret copies through `coyoted`'s concealed 30s auto-clearing OS clipboard (surviving popup close), stage submitted logins in volatile 60s background RAM across HTTP POST redirects (skipping just-autofilled credentials and updating existing `(origin, username)` logins), separate Change-Password (`new` + `confirm`) from Login fill, and support 6-box split OTP inputs, open Shadow DOM, `<label>` text, and keyboard navigation (`Escape`/Arrows/`Enter`).

## 3. Coyote iOS vs. Coyote Android 1:1 Parity (`crates/vault-uniffi`, `apps/coyote-ios`, `apps/coyote-android`)

1. **Zero Crypto in Swift/Kotlin & Shared 4-Tab Information Architecture:**
   - Keep 100% of vault crypto, SQLite, blind-pool sync, generator, Lookout, Velocity Guard, Distress PIN, and Trusted Contact ceremonies in `crates/vault-uniffi`.
   - Both iOS and Android MUST present the exact same 4-tab unlocked workspace (`Vault`, `Generator`, `Lookout`, `Security & Sync`) and the exact same 3-flow pre-vault onboarding (`New Vault` with optional Data Folder picker, `Pair Folder` with `CYQ1` + Biometric toggle, and pre-auth `Emergency Recovery` cutover wizard).
2. **All 6 Item Types, Folders, Files, Trash & Live TOTP:**
   - Both iOS and Android MUST view, reveal, 30s-concealed-copy, create, and edit **all 6 `MobileItemType`s** (`Login`, `SecureNote`, `PaymentCard`, `Identity`, `SshKey` with `Ed25519`/`P-256`/`P-384` keygen, `ApiCredential`), `CustomField`s (`Text`, `Hidden`, `Url`), Personal & Shared Folders, Encrypted File Attachments, live 1s rolling TOTP countdowns, and full Trash actions (`Move to Trash`, `Restore`, `Delete Permanently`, `Empty Trash`). Strip bare `"https://"`/`"http://"` placeholder URLs before saving.
3. **Mobile Security, Keyboard Hygiene, Lifecycle & AutoFill Parity:**
   - **Android:** Set `KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false)` + `PasswordVisualTransformation` + reveal toggle on every password/PIN input, `setUnlockedDeviceRequired(true)` in `AndroidKeystoreStore`, and suppress `MainActivity.onStop()` auto-lock while an internal SAF/document picker contract is active.
   - **iOS:** Query `LAContext().biometryType` dynamically (`Face ID` / `Touch ID` / `Optic ID`), shield on both `scenePhase != .active` and `UIScreen.isCaptured`, avoid `fatalError` on container init, and never destroy unacknowledged `createdKit` on backgrounding.
   - **AutoFill (`CredentialProviderViewController` & `CoyoteAutofillService` + `AutofillAuthActivity`):** Both OSes MUST support biometric unlock **plus** Master Password fallback (with pre-slot Distress PIN screening), live candidate search, clear empty/cancel UI, `ShowsConfigurationUI` handling on iOS, automatic 30s expiring TOTP clipboard copy on fill, and cross-process persistent `10-in-10s` Velocity Guard enforcement (`velocity-window.bin` + encrypted `record_harvest_incident` forensics).
4. **`100k` Mobile Scale & Cloud Transport Hygiene:**
   - Use lazy, dual-epoch `(items_mutation_epoch, sqlite_data_version)` `MobileSummaryIndex` (`< 20 MB` Jetsam-safe streaming AutoFill without eager `100k` `list_summaries()` on `unlock_with_biometric_fast`), infinite-scroll `offset += 200` UI pagination, debounced off-main-thread search, single-pass SAF child URI maps on Android (`0` `O(M²)` `DocumentFile.findFile` loops), lazy on-demand `.icloud` hydration in `readChannelObject` on iOS (`0` eager hydration in `listChannelObjects`), and non-blocking `lock()` preemption during sync.

## 4. CLI vs. Unlocked `coyoted` Parity (`crates/vault-cli`)

- Whenever `coyoted` has the target profile unlocked, CLI item (`list`, `get`, `add`, `update`, `delete`, `trash`, `totp`, `history`), file (`add`, `list`, `info`, `save`, `update`, `replace`, `delete`), `export-pubkey`, `slot list`, and `distress` commands MUST route through `coyoted` IPC so CLI users never hit redundant `256 MiB` Argon2id prompts or bypass `HarvestMonitor` / 2s secret-access cues.

## 5. Prevented Cross-Platform Seam Classes (`self-audit.py` Enforced)

1. **CSS `[hidden]` & Async DOM Snapshot Races (`apps/coyote-extension`):** Always declare `[hidden] { display: none !important; }` whenever author CSS uses `display: flex`/`grid`; clamp DOM metrics (`clampI32`, `max_length <= 1_000_000`) before WASM JSON deserialization; index autofill plans strictly against immutable local `nodes` snapshots (`popoverRenderSeq` / `classifySeq`); and clear per-tab `"LOCK"` badge overrides across `badgedTabIds` on unlock.
2. **Non-Blocking Lock Hooks & Null-Stdio Clipboard Helpers (`crates/vault-daemon`):** Never block on mutexes or spawn OS subprocesses inside `on_lock_hook` / Distress teardown (`request_scrub_nonblocking()` only, also invoked on direct `Profile A -> Profile B` adoption), and always use `Stdio::null()` (`run_command_stdin_null_io_with_timeout`) for clipboard helpers so forked Linux `xclip`/`wl-copy` selection owners never hang pipes.
3. **Jetsam-Safe Streaming AutoFill, Pre-Mutation Cache Checks & Slot-Stamp Hygiene (`crates/vault-uniffi`):** Stream `100k` summaries in bounded `512`-row batches (`Vault::visit_summaries_streaming` + cached origin candidates, `< 20 MB` RAM, `0` repeat-keystroke decrypts), invalidate stale `MobileSummaryIndex` *before* local mutations or preemptible sync steps, normalize canonical `MobileItemInput` `username`/`password` fields per `MobileItemType`, and wipe `PRIMARY_SLOT_STAMP_ACCOUNT` whenever a Keystore stamp write fails.
