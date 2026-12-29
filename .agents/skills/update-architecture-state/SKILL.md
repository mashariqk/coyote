---
name: update-architecture-state
description: "Synchronize living architecture docs, decisions, guardrails, and Antigravity loader checks after protocol, storage, IPC, CLI, or UX invariant changes."
---

# Update Architecture State

1. Inspect the changed source and callers before editing documentation. Diff behavior against `docs/architecture/CURRENT_ARCHITECTURE.md`; update affected byte layouts, domain labels, SQLite columns, IPC request/response variants, CLI flags, and UI state transitions until no stale descriptions remain.
2. Record each architectural trade-off or rejected alternative as a concise 5–10 line `Decision` / `Why` / `Why NOT the alternative` entry in `docs/architecture/DECISIONS.md`. Do not preserve superseded implementation branches merely for compatibility.
3. Add or tighten structural assertions in `crates/vault-core/tests/architecture_guardrails.rs`. Preserve the `is_monorepo` early return so root-only filesystem checks skip cleanly in standalone packaged crates.
4. Check `wc -c AGENTS.md .agents/rules/*.md .agents/skills/*/SKILL.md`. Keep the root constitution between 4,000 and 7,300 bytes (hard assertion ceiling 12,000), each rule below 12,000 bytes, each `SKILL.md` at or below 10,500 bytes, and all context Markdown safely below 24,000 bytes.
5. Use plain `@path/to/file` pointers. Do not use labelled link forms that expand target files into the limited rule context.
6. Verify flat `.agents/rules/`, exact snake_case trigger values, required frontmatter, matching skill names, and absence of root `GEMINI.md` and `.agents/workflows/`.
7. Run `cargo test -p coyote-vault-core --test architecture_guardrails --locked --release`, then the complete verification skill before committing.
