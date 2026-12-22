---
name: verify-and-commit
description: "Run the full Rust feature matrix, documentation, packaging, desktop, supply-chain, and UI checks before a verified signed Coyote commit."
---

# Verify and Signed Commit

1. From the repository root, run `bash .agents/skills/verify-and-commit/scripts/full-check.sh`. Resolve every formatting, Clippy, rustdoc, test, packaging, supply-chain, or UI failure before proceeding.
2. If wire formats, storage schemas, IPC commands, CLI flags, or security/UX invariants changed, follow @.agents/skills/update-architecture-state/SKILL.md and rerun the full check.
3. Inspect `git status -sb`, `git diff`, and `git diff --cached`. Confirm no config regressions, debug output, vault/key files, or test artifacts are included.
4. Confirm `git config --get user.signingkey` and the configured signing mechanism. Stage explicit intentional paths only; never use broad add-all commands.
5. Create a signed commit using `git commit -S -m "<type>: <concise summary>"`, then run `git verify-commit HEAD` and `git log -1 --show-signature`.
6. Never bypass signing. If no signing key is configured or the agent/hardware key is locked, stop with intentional changes staged and ask the user to unlock or touch the signing key. Do not amend, squash, or rebase another author's commit without authorization and a valid signature.
7. When push/CI monitoring is requested, push only after the local matrix and signature pass, identify the run for the pushed SHA, and fix any failure without weakening a gate. Do not create release tags without explicit authorization in the current request.
