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
  - Keep `#vault-switcher` hidden and inert whenever `sessionState !== "unlocked"`.
  - Disable item-list ArrowUp/ArrowDown navigation while `#item-form` is open; never scrub an open editor during background `vault_generation` refreshes.
  - Exclude trashed entries from active scopes, sidebar counts, Lookout, and Quick Access; expose them only in Trash.
  - Use targeted atomic commands such as `set_item_favorite` rather than editing hidden form fields. Copy unrevealed secrets directly from daemon/Rust to the concealed native clipboard instead of hydrating them into WebView JavaScript.
  - Fetch live TOTP only on explicit reveal/copy gestures. Scrub revealed fields, recovery codes, Large Type, modals, and active clipboards on lock or window hide.
  - Show biometric unlock only for available, enrolled biometrics when `!lock_requires_password` and no harvest lock requires human authentication. Use human labels `Unlocked`, `Locked`, and `Lock`, not daemon-state jargon.
  - A failed unlock must not refresh Device Key/Biometric lock-screen pills; Distress execution must look like an ordinary failure.
- Run blocking IPC, dialogs, and path/filesystem work through `spawn_blocking` in `src-tauri`. Apply raw/canonical/case-insensitive path checks to dialogs. Keep `contentProtected: true` and the restrictive CSP intact.
- The desktop bridge never owns `Vault`, DEKs, or SQLite handles. `apps/coyote-desktop/src-tauri/Cargo.toml` has its own workspace and committed lockfile; keep its dependencies out of the root lockfile.
- Explicitly run desktop `cargo fmt`, `clippy`, `test`, `deny`, and `audit` with its manifest or working directory, plus JavaScript syntax checks and `node --test apps/coyote-desktop/tests/ui_smoke.test.mjs`.
- Follow @.agents/rules/security-audit-rubric.md for security/UX reviews and @docs/architecture/CURRENT_ARCHITECTURE.md for current state transitions.
