---
name: verify-and-commit
description: "Run the full Rust feature matrix, documentation, packaging, desktop, supply-chain, and UI checks before a verified signed Coyote commit."
---

# Verify and Signed Commit

0. Run `python3 .agents/skills/pre-commit-self-audit/scripts/self-audit.py --emit-delta-brief` first, then audit against BOTH @.agents/skills/adversarial-implementation/SKILL.md AND @.agents/skills/pre-commit-self-audit/SKILL.md: run Cycle 1 across all 4 repository domains (using targeted ripgrep/Python sweeps before deep file reads), and run Cycle 2+ fix verifications in **fresh** subagent contexts scoped to `git diff` + full callers/callees of touched functions (never re-messaging bloated Cycle-1 subagents) until **zero** findings remain before running `full-check.sh`.
1. Keep non-host Rust targets installed (`rustup target add x86_64-pc-windows-msvc x86_64-unknown-linux-gnu x86_64-apple-darwin` on macOS) so `full-check.sh` runs cross-target Windows, Linux, and x86_64 macOS `--lib --bins --tests -D warnings` Clippy locally before any commit.
2. Audit cross-platform `#[cfg]` and watcher/CI determinism on every diff before running the gate:
   - In any file with `#[cfg(target_os = ...)]`, `#[cfg(unix)]`, or `#[cfg(windows)]` (especially `fido2-hid` C-linked paths and `apps/coyote-desktop/src-tauri`), verify every `use` import, `const`, helper, `let mut` test binding, and `io::Error -> VaultError::Io` conversion across `macos`, `windows`, and `linux`.
   - For background watcher or status-warning tests, assert state persists across *multiple subsequent ticks* while the condition holds on disk and clears when resolved; filter out `.tmp-*.part` atomic staging files when scanning pool directories; stop peer `DaemonServer` watchers before offline pool/chaff assertions; keep multi-daemon fixture timeouts generous enough for Windows CI (`RUST_TEST_THREADS=1` + DPAPI/Argon2id); and ensure any GitHub Actions step referencing `$GITHUB_ENV` or `$GITHUB_OUTPUT` declares `shell: bash` (default Windows `pwsh` treats `$VAR` as an unset PowerShell variable instead of `$env:VAR`).
3. From the repository root, run `bash .agents/skills/verify-and-commit/scripts/full-check.sh`. Resolve every formatting, host/cross-target Clippy, rustdoc, test, packaging, supply-chain, or UI failure before proceeding.
4. If wire formats, storage schemas, IPC commands, CLI flags, or security/UX invariants changed, follow @.agents/skills/update-architecture-state/SKILL.md and rerun the full check.
5. Inspect `git status -sb`, `git diff`, and `git diff --cached`. Confirm no config regressions, debug output, vault/key files, or test artifacts are included.
6. Confirm `git config --get user.signingkey` and the configured signing mechanism. Stage explicit intentional paths only; never use broad add-all commands.
7. Create a signed commit using `git commit -S -m "<type>: <concise summary>"`, then run `git verify-commit HEAD` and `git log -1 --show-signature`.
8. Never bypass signing. If no signing key is configured or the agent/hardware key is locked, stop with intentional changes staged and ask the user to unlock or touch the signing key. Do not amend, squash, or rebase another author's commit without authorization and a valid signature.
9. When push/CI monitoring is requested, push only after the local matrix and signature pass, identify the run for the pushed SHA, and fix any failure without weakening a gate. Do not create release tags without explicit authorization in the current request. When a release tag IS explicitly authorized, push `main` first and wait until the `CI` workflow run for that exact commit SHA completes 100% green before creating and pushing the signed annotated release tag (`git tag -s`).
