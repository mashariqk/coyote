---
name: security-audit
description: "Audit Coyote's cryptographic, recovery, coercion, sync, filesystem, desktop, and CI boundaries using the versioned rubric and current architecture."
---

# Run Coyote Security Audit

1. Read @.agents/rules/security-audit-rubric.md and @docs/architecture/CURRENT_ARCHITECTURE.md. Read @docs/architecture/DECISIONS.md before proposing alternatives to settled designs.
2. Inspect the requested diff, or the full workspace for a release audit, across all six domains in @.agents/rules/security-audit-rubric.md plus all seven cross-boundary seams in @.agents/skills/pre-commit-self-audit/SKILL.md: cryptographic/memory hygiene; blind pool, `.key`, and `CYQ1`; 3-zone `state_dir` vs `data_dir` vs removable `exFAT` DACLs and raw/canonical/case-insensitive path isolation; Distress PIN, Velocity Guard, and Step-Up; 5-path record-lifecycle & CLI-to-daemon sync coherency; WebView DOM/CSP, Tauri `reveal_in_folder` allowlisting, and signed nested macOS bundle provenance; and 3-workflow CI/supply-chain parity.
3. Trace active profile paths, unlock mode, human re-verification target, and session state independently. Check failure ordering, rollback, partial I/O, races, and cross-platform target gates rather than relying on happy-path tests.
4. Run `bash .agents/skills/verify-and-commit/scripts/full-check.sh` for dynamic and static evidence. If a required platform or external integration cannot be exercised, state that limitation instead of implying coverage.
5. Report findings ordered by `Critical`, `High`, `Medium`, and `Low`, with exact `file:line` references, exploitability or regression impact, supporting evidence, and concrete remediations. Clearly separate confirmed defects, design risks, and unresolved hypotheses. If no findings remain, explicitly say so and summarize residual risk.
