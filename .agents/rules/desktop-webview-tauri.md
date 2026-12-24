---
trigger: glob
globs: "apps/coyote-desktop/**/*"
description: "Three-pane desktop UX, DOM secret hygiene, single-definition JavaScript, and isolated Tauri bridge rules."
---

# Desktop WebView & Tauri Bridge Rules

- Build dynamic DOM exclusively with `document.createElement` and `textContent`.
- Forbidden substrings in `apps/coyote-desktop/ui/`: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `createContextualFragment`, `document.write`, `window.alert`, `window.confirm`, `window.prompt`, `eval(`, `new Function`, `srcdoc`, `http://`, `https://`, inline SVG namespace URLs, and case-insensitive `watchtower`. The local Step-Up audit is named `Lookout`.
- Declare every top-level `ui/app.js` function once using `function name(...)` or `async function name(...)` before listener bindings. Never use later function-expression reassignment or duplicate HTML IDs. Bind every form by literal ID and give every button a listener or a bound-form submit role.
- Preserve the three-pane layout and lifecycle invariants:
  - Keep `#vault-switcher` and `#sidebar-preferences` hidden and inert whenever `sessionState !== "unlocked"`; `Preferences` (`Cmd+,` / `Ctrl+,`) exposes only app-level General preferences when locked and hides all `[data-vault-only]` sections until unlocked. Guard async workspace list refreshes (`list_items`, `list_files`, `list_folders`, `list_personal_folders`, `list_slots`) with `workspaceEpoch` + monotonic sequence counters so post-lock or post-switch responses never repopulate stale state.
  - Disable item-list ArrowUp/ArrowDown navigation while `#item-form` is open; never scrub an open editor during background `vault_generation` refreshes, and scrub the read-only Inspector if the selected item was deleted or moved across the active/Trash boundary.
  - Exclude trashed entries from active scopes, sidebar counts, Lookout, and Quick Access; expose them only in Trash. Pre-indexed conjunctive search must index titles, URL hosts/full URLs, usernames, tags, folders, and custom-field labels, badge expired cards/API credentials live, and exclude expired credentials from Quick Access by default unless `is:expired` is queried.
  - Use targeted atomic commands such as `set_item_favorite` rather than editing hidden form fields. Copy unrevealed secrets directly from daemon/Rust to the concealed native clipboard instead of hydrating them into WebView JavaScript.
  - Fetch live TOTP only on explicit reveal/copy gestures. Scrub revealed fields, recovery codes, Large Type, modals, and active clipboards on lock or window hide.
  - Show biometric unlock only for available, enrolled biometrics when `!lock_requires_password` and no harvest lock requires human authentication. Use human labels `Unlocked`, `Locked`, and `Lock`, not daemon-state jargon.
  - A failed unlock must not refresh Device Key/Biometric lock-screen pills; Distress execution must look like an ordinary failure.
- Run blocking IPC, dialogs, and path/filesystem work through `spawn_blocking` in `src-tauri`. Resolve Linux clipboard, dialog, and folder-reveal helpers strictly from trusted system directories, and validate `http`/`https` hostnames and ports in Rust (`normalize_browser_url`) before launching system browsers (`open_item_url`). Support Dark/Light/System (`theme_mode`), size sorting (`size_desc`/`size_asc`), standalone floating `quick-access` and `mini-item` windows (so tray Quick Access never opens the 3-pane main window behind it), and Menu Bar / System Tray backgrounding (`keep_in_background`, where `Cmd+Q`/close hides all windows into the menu bar/tray, scrubs transient revealed DOM secrets, and stays unlocked until OS-wide inactivity `auto_lock_seconds` unless `lock_on_window_close` is enabled, while `Quit Coyote Completely` locks, scrubs, and exits). Apply raw/canonical/case-insensitive path checks to dialogs. Keep `contentProtected: true` and the restrictive CSP intact.
- The desktop bridge never owns `Vault`, DEKs, or SQLite handles. `apps/coyote-desktop/src-tauri/Cargo.toml` has its own workspace and committed lockfile; keep its dependencies out of the root lockfile.
- Explicitly run desktop `cargo fmt`, `clippy`, `test`, `deny`, and `audit` with its manifest or working directory, plus JavaScript syntax checks and `node --test apps/coyote-desktop/tests/ui_smoke.test.mjs`.
- Follow @.agents/rules/security-audit-rubric.md for security/UX reviews and @docs/architecture/CURRENT_ARCHITECTURE.md for current state transitions.
