---
name: security-audit
description: "Audit Coyote's cryptographic, recovery, coercion, sync, filesystem, desktop, and CI boundaries using the versioned rubric and current architecture."
---

# Run Coyote Security Audit

1. Read @.agents/rules/security-audit-rubric.md and @docs/architecture/CURRENT_ARCHITECTURE.md. Read @docs/architecture/DECISIONS.md before proposing alternatives to settled designs.
2. Inspect the full repository across four parallel domains (not merely changed files) covering all six domains in @.agents/rules/security-audit-rubric.md plus all eight gates in @.agents/skills/pre-commit-self-audit/SKILL.md: (a) `vault-core` & `vault-integrations` cryptographic/memory hygiene, symmetric write/read bounds, blind pool/CRDTs, and SSRF/calendar validation; (b) `vault-daemon` IPC, universal foreground/background `(profile_id, unlock_epoch)` binding, one-way Distress PIN verifiers, Velocity Guard, and Step-Up; (c) binary-framed archive worker, pre-unlock CLI `.1pux`/`.kdbx` isolation, `O(|imported|)` summary updates, and 3-zone DACL/path containment; and (d) WebView DOM/CSP/`workspaceEpoch` dialog guards, session-scoped Tauri `reveal_in_folder`/`onboarding_backup_keyfile` capabilities, signed macOS helper provenance, and 3-workflow CI/packaging parity.
3. Trace active profile paths, unlock mode, human re-verification target, and session state independently. Check failure ordering, rollback, partial I/O, races, and cross-platform target gates rather than relying on happy-path tests.
4. Run `bash .agents/skills/verify-and-commit/scripts/full-check.sh` for dynamic and static evidence. If a required platform or external integration cannot be exercised, state that limitation instead of implying coverage.
5. Report findings ordered by `Critical`, `High`, `Medium`, and `Low`, with exact `file:line` references, exploitability or regression impact, supporting evidence, and concrete remediations. Clearly separate confirmed defects, design risks, and unresolved hypotheses. If no findings remain, explicitly say so and summarize residual risk.
