#!/usr/bin/env python3
# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0
#
# File Purpose: Deterministic sub-second static security, lock-hierarchy, 3-zone DACL, Rustdoc/JSDoc,
# WebView guardrail, and 3-workflow CI parity pre-audit scanner (+ `--emit-delta-brief` generator for
# token-lean Cycle-2+ fresh-context diff/call-graph re-audits).
#
# Inputs: Optional `--emit-delta-brief` CLI flag; reads repository sources under `git rev-parse --show-toplevel`.
# Outputs: Exits 0 when all 7 static invariant gates pass (optionally printing changed functions and
# cross-crate callers for delta review), or prints exact `file:line` violations and exits 1.

from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys

COPYRIGHT_LINE = "// Copyright 2026 Mashariq Khan and Coyote Contributors"
SPDX_LINE = "// SPDX-License-Identifier: Apache-2.0"

SANCTIONED_CREATE_NEW_FILES = {
    "crates/vault-core/src/storage.rs",
    "crates/vault-daemon/src/biometrics.rs",
    "crates/vault-daemon/src/export_vault.rs",
    "crates/vault-daemon/src/sync_transport.rs",
}

SESSION_CREATION_IPC_FNS = {
    "process_request_inner",
    "unlock_with_factors",
    "unlock_with_biometric",
    "create_vault",
    "connect_vault_data_folder",
}

EPOCH_GUARD_TOKENS = (
    "unlock_epoch",
    "with_vault_bound",
    "with_vault_mut_bound",
    "SyncSessionBinding",
    "unlocked_protected_paths_with_epoch",
    "with_vault_monitored_file_bound",
)

FORBIDDEN_UI_SUBSTRINGS = (
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "createContextualFragment",
    "document.write",
    "window.alert",
    "window.confirm",
    "window.prompt",
    "eval(",
    "new Function",
    "srcdoc",
    "http://",
    "https://",
)

ALLOWED_HTML_DOC_TAGS = {
    "a",
    "b",
    "br",
    "code",
    "dd",
    "div",
    "dl",
    "dt",
    "em",
    "h1",
    "h2",
    "h3",
    "h4",
    "hr",
    "i",
    "img",
    "kbd",
    "li",
    "ol",
    "p",
    "pre",
    "s",
    "small",
    "span",
    "strong",
    "sub",
    "sup",
    "table",
    "tbody",
    "td",
    "th",
    "thead",
    "tr",
    "u",
    "ul",
}


def repo_root() -> pathlib.Path:
    out = subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"], text=True
    ).strip()
    return pathlib.Path(out)


def rust_files_under(base: pathlib.Path) -> list[pathlib.Path]:
    results: list[pathlib.Path] = []
    for path in sorted(base.rglob("*.rs")):
        if "target" not in path.parts and "node_modules" not in path.parts:
            results.append(path)
    return results


def find_cfg_test_lines(lines: list[str]) -> set[int]:
    test_lines: set[int] = set()
    index = 0
    n = len(lines)
    while index < n:
        stripped = lines[index].strip()
        if stripped == "#[cfg(test)]" or stripped.startswith("#[cfg(all(test,"):
            start = index
            cursor = index + 1
            while cursor < n:
                cand = lines[cursor].strip()
                if cand.startswith("#[") or cand.startswith("//") or not cand:
                    cursor += 1
                else:
                    break
            if cursor >= n:
                test_lines.add(start)
                break
            depth = 0
            saw_open = False
            scan = cursor
            while scan < n:
                code_part = lines[scan].split("//", 1)[0]
                for ch in code_part:
                    if ch == "{":
                        depth += 1
                        saw_open = True
                    elif ch == "}":
                        depth -= 1
                if saw_open and depth <= 0:
                    test_lines.update(range(start, scan + 1))
                    index = scan + 1
                    break
                if not saw_open and ";" in code_part:
                    test_lines.update(range(start, scan + 1))
                    index = scan + 1
                    break
                scan += 1
            else:
                test_lines.update(range(start, n))
                break
            continue
        index += 1
    return test_lines


def extract_rust_fn_name(line: str) -> str | None:
    rest = line.lstrip()
    if not rest or rest[0] in ("/", "*", "#", '"'):
        return None
    if rest.startswith("pub"):
        after_pub = rest[3:]
        if after_pub.startswith("("):
            close = after_pub.find(")")
            if close == -1:
                return None
            rest = after_pub[close + 1 :].lstrip()
        elif after_pub and after_pub[0].isspace():
            rest = after_pub.lstrip()
    while True:
        matched = False
        for kw in ("default", "const", "async", "unsafe"):
            if rest.startswith(kw) and len(rest) > len(kw) and rest[len(kw)].isspace():
                rest = rest[len(kw) :].lstrip()
                matched = True
                break
        if matched:
            continue
        if rest.startswith("extern"):
            after_ext = rest[6:]
            trimmed_ext = after_ext.lstrip()
            if trimmed_ext.startswith('"'):
                end_q = trimmed_ext.find('"', 1)
                if end_q == -1:
                    return None
                rest = trimmed_ext[end_q + 1 :].lstrip()
                continue
            if after_ext and after_ext[0].isspace():
                rest = trimmed_ext
                continue
        break
    if not rest.startswith("fn") or len(rest) <= 2 or not rest[2].isspace():
        return None
    ident = rest[2:].lstrip()
    m = re.match(r"^([A-Za-z0-9_]+)", ident)
    return m.group(1) if m else None


def strip_backticked_spans(text: str) -> str:
    return re.sub(r"`[^`]*`", "", text)


def check_unescaped_doc_angle_tokens(
    rel: str, lines: list[str], errors: list[str]
) -> None:
    in_fence = False
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("///") and not stripped.startswith("////"):
            doc = stripped[3:]
        elif stripped.startswith("//!"):
            doc = stripped[3:]
        else:
            in_fence = False
            continue
        if doc.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        scrubbed = strip_backticked_spans(doc)
        for m in re.finditer(r"<(/?)([A-Za-z][A-Za-z0-9_-]*)([^>\n]*)>", scrubbed):
            tag = m.group(2).lower()
            rest = m.group(3)
            if tag in ("http", "https", "mailto", "file"):
                continue
            if rest.startswith("://"):
                continue
            if tag not in ALLOWED_HTML_DOC_TAGS:
                errors.append(
                    f"{rel}:{idx}: unbackticked `<{m.group(1)}{m.group(2)}{rest}>` in Rustdoc will fail `-D warnings`"
                )


def gate_1_context_budgets(root: pathlib.Path, errors: list[str]) -> None:
    if (root / "GEMINI.md").exists():
        errors.append("GEMINI.md is forbidden at repository root")
    if (root / ".agents/workflows").exists():
        errors.append(".agents/workflows/ legacy directory is forbidden")

    agents_md = root / "AGENTS.md"
    size = agents_md.stat().st_size
    if not (4_000 <= size <= 7_500):
        errors.append(
            f"AGENTS.md byte size {size} outside recommended [4000, 7500] budget"
        )
    if "@[" in agents_md.read_text():
        errors.append("AGENTS.md contains forbidden `@[` inline expansion link")

    for md_path in sorted((root / ".agents/rules").glob("*.md")) + sorted(
        (root / ".agents/skills").glob("*/SKILL.md")
    ):
        rel = md_path.relative_to(root).as_posix()
        b_len = md_path.stat().st_size
        if b_len >= 12_000:
            errors.append(f"{rel} byte size {b_len} exceeds 12,000-byte ceiling")
        txt = md_path.read_text()
        if "@[" in txt:
            errors.append(f"{rel} contains forbidden `@[` inline expansion link")


def gate_2_and_3_rust_headers_safety_and_docs(
    root: pathlib.Path, errors: list[str]
) -> int:
    checked_fns = 0
    src_dirs = [
        ("crates/vault-core/src", True),
        ("crates/vault-integrations/src", True),
        ("crates/vault-daemon/src", True),
        ("crates/vault-cli/src", True),
        ("apps/coyote-desktop/src-tauri/src", True),
        ("crates/vault-core/tests", False),
        ("crates/vault-daemon/tests", False),
        ("crates/vault-cli/tests", False),
    ]
    extra_files = [
        ("crates/vault-daemon/build.rs", True),
        ("apps/coyote-desktop/src-tauri/build.rs", True),
    ]

    all_targets: list[tuple[pathlib.Path, bool]] = []
    for d_rel, check_fns in src_dirs:
        for p in rust_files_under(root / d_rel):
            all_targets.append((p, check_fns))
    for f_rel, check_fns in extra_files:
        all_targets.append((root / f_rel, check_fns))

    approved_unsafe_files = {
        "crates/vault-daemon/src/main.rs",
        "crates/vault-cli/src/main.rs",
    }

    for path, check_fns in all_targets:
        rel = path.relative_to(root).as_posix()
        text = path.read_text()
        lines = text.splitlines()
        if len(lines) < 2 or lines[0] != COPYRIGHT_LINE or lines[1] != SPDX_LINE:
            errors.append(f"{rel}:1: missing two-line Coyote Apache-2.0 SPDX header")

        mod_docs = sum(1 for ln in lines[:220] if ln.lstrip().startswith("//!"))
        if mod_docs < 3:
            errors.append(
                f"{rel}:1: requires >= 3 `//!` file-purpose doc lines (found {mod_docs})"
            )

        check_unescaped_doc_angle_tokens(rel, lines, errors)
        if rel.startswith("crates/vault-daemon/src/"):
            expected_unsafe_substr = (
                1 if rel in ("crates/vault-daemon/src/main.rs", "crates/vault-daemon/src/lib.rs") else 0
            )
            if text.count("unsafe") != expected_unsafe_substr:
                errors.append(
                    f"{rel}: expected {expected_unsafe_substr} occurrence(s) of substring `unsafe` (architecture_guardrails), found {text.count('unsafe')}"
                )

        if not check_fns:
            continue

        cfg_test = find_cfg_test_lines(lines)
        for idx, line in enumerate(lines):
            if idx in cfg_test:
                continue
            code = line.split("//", 1)[0]
            if re.search(r"\bunsafe\s*\{", code) and rel not in approved_unsafe_files:
                errors.append(f"{rel}:{idx + 1}: unauthorized `unsafe` block")
            if rel in SANCTIONED_CREATE_NEW_FILES:
                pass
            elif ".create_new(" in code:
                errors.append(
                    f"{rel}:{idx + 1}: raw `.create_new(` outside sanctioned Zone-1/2/3 helpers"
                )

            fn_name = extract_rust_fn_name(line)
            if not fn_name:
                continue
            checked_fns += 1
            doc_lines: list[str] = []
            cursor = idx
            while cursor > 0:
                cursor -= 1
                prev = lines[cursor].strip()
                if prev.startswith("///") and not prev.startswith("////"):
                    doc_lines.append(prev[3:].strip())
                    continue
                if prev.startswith("#["):
                    continue
                if prev.endswith(")]") and not prev.startswith("//"):
                    while cursor > 0 and not lines[cursor].strip().startswith("#["):
                        cursor -= 1
                    continue
                break
            doc_lines.reverse()
            if not doc_lines:
                errors.append(
                    f"{rel}:{idx + 1}: non-test fn `{fn_name}` missing `///` doc comment"
                )
                continue
            blob = "\n".join(doc_lines)
            has_summary = any(
                ln and not ln.startswith("# ") and not ln.startswith("- ")
                for ln in doc_lines
            )
            has_args = "# Arguments" in blob or "# Inputs" in blob
            has_ret = "# Returns" in blob or "# Outputs" in blob
            if not (has_summary and has_args and has_ret):
                errors.append(
                    f"{rel}:{idx + 1}: fn `{fn_name}` doc comment needs summary, `# Arguments`, and `# Returns`"
                )
    return checked_fns


def gate_4_webview_guardrails(root: pathlib.Path, errors: list[str]) -> int:
    ui_dir = root / "apps/coyote-desktop/ui"
    for p in sorted(ui_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        txt = p.read_text()
        for tok in FORBIDDEN_UI_SUBSTRINGS:
            if tok in txt:
                errors.append(f"{rel}: contains forbidden WebView token `{tok}`")
        if "watchtower" in txt.lower():
            errors.append(f"{rel}: contains forbidden legacy token `watchtower`")

    app_js = ui_dir / "app.js"
    rel_js = app_js.relative_to(root).as_posix()
    lines = app_js.read_text().splitlines()
    seen_fns: dict[str, int] = {}
    for idx, line in enumerate(lines):
        m = re.match(r"^(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(", line)
        if not m:
            continue
        fn_name = m.group(1)
        if fn_name in seen_fns:
            errors.append(
                f"{rel_js}:{idx + 1}: duplicate top-level function `{fn_name}` (first at {seen_fns[fn_name]})"
            )
        seen_fns[fn_name] = idx + 1
        if idx == 0 or not lines[idx - 1].strip().endswith("*/"):
            errors.append(
                f"{rel_js}:{idx + 1}: top-level function `{fn_name}` missing `/** ... */` JSDoc"
            )
            continue
        c = idx - 1
        block: list[str] = []
        found_open = False
        while c >= 0:
            t = lines[c].strip()
            block.append(t)
            if t.startswith("/**"):
                found_open = True
                break
            c -= 1
        blob = "\n".join(reversed(block))
        if not found_open or not (
            ("@param" in blob or "Inputs:" in blob)
            and ("@returns" in blob or "Outputs:" in blob)
        ):
            errors.append(
                f"{rel_js}:{idx + 1}: JSDoc on `{fn_name}` must include `@param`/`Inputs:` and `@returns`/`Outputs:`"
            )
    return len(seen_fns)


def gate_5_and_6_greenfield_zones_and_ipc_locks(
    root: pathlib.Path, errors: list[str]
) -> None:
    if (root / "crates/vault-cli/src/import_kdbx.rs").exists():
        errors.append("crates/vault-cli/src/import_kdbx.rs must remain deleted")

    cli_toml = (root / "crates/vault-cli/Cargo.toml").read_text()
    deps_sec = cli_toml.split("[dependencies]", 1)[1].split("\n[", 1)[0]
    if "keepass" in deps_sec:
        errors.append("crates/vault-cli/Cargo.toml [dependencies] must not include `keepass`")

    distress = (root / "crates/vault-daemon/src/distress.rs").read_text()
    m_struct = re.search(r"struct\s+DistressEnrollment\s*\{([^}]*)\}", distress, re.S)
    if not m_struct or "distress_pin" in m_struct.group(1):
        errors.append(
            "crates/vault-daemon/src/distress.rs: DistressEnrollment must store one-way verifier_hash only"
        )

    sync_tr = (root / "crates/vault-daemon/src/sync_transport.rs").read_text()
    if "write_new_private_file" in sync_tr or "create_new_private_file_sync" in sync_tr:
        errors.append(
            "crates/vault-daemon/src/sync_transport.rs: Zone-2 blind pool must not strip NTFS/0600 local-secret DACLs"
        )

    envelope_txt = (root / "crates/vault-core/src/envelope.rs").read_text()
    if "MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES: usize = 96 * 1024 * 1024;" not in envelope_txt:
        errors.append(
            "crates/vault-core/src/envelope.rs: MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES must remain >= 96 MiB for composite sum-of-caps manifests"
        )

    sync_bin_txt = (root / "crates/vault-core/src/sync/binary.rs").read_text()
    if 'with = "packed_pending_file_manifests"' not in sync_bin_txt:
        errors.append(
            "crates/vault-core/src/sync/binary.rs: pending_file_manifests must use bounded binary-Base64 packed_pending_file_manifests"
        )

    crypto_txt = (root / "crates/vault-core/src/crypto.rs").read_text()
    if (
        "pub personal_folder_members_base64: String," not in crypto_txt
        or "pub fn aead_seal_owned_with_subkey(" not in crypto_txt
        or "pub fn aead_open_in_place_with_subkey(" not in crypto_txt
    ):
        errors.append(
            "crates/vault-core/src/crypto.rs: SlotsManifest must keep packed personal_folder_members_base64 and in-place AES-256-GCM helpers"
        )

    storage_txt = (root / "crates/vault-core/src/storage.rs").read_text()
    if (
        "!self.shared_folder_ids.contains(folder_id)" not in storage_txt
        or "!self.personal_folder_ids.contains(folder_id)" not in storage_txt
    ):
        errors.append(
            "crates/vault-core/src/storage.rs: validate_structural_invariants must enforce folder-key subset checks on both shared and personal folder members"
        )

    worker_txt = (root / "crates/vault-daemon/src/archive_worker.rs").read_text()
    if (
        "fn read_worker_multipart_stream(" not in worker_txt
        or "fn validate_created_folders_pre_lock(" not in worker_txt
        or "run_command_with_timeout_bounded(" in worker_txt
        or "fs::canonicalize(" not in worker_txt
        or "out_rx.recv_timeout(Duration::from_secs(1))" in worker_txt
    ):
        errors.append(
            "crates/vault-daemon/src/archive_worker.rs: must stream multi-part stdout with pre-lock UUID validation, remaining-timeout drain budget, and canonicalized current_exe()"
        )

    cli_main_txt = (root / "crates/vault-cli/src/main.rs").read_text()
    if "maybe_run_internal_archive_worker_from_args()" not in cli_main_txt:
        errors.append(
            "crates/vault-cli/src/main.rs: must dispatch --internal-parse-archive before Cli::parse() for standalone installs"
        )
    if ".merge_sync_frames(" in cli_main_txt or ".retry_pending_files(" in cli_main_txt:
        errors.append(
            "crates/vault-cli/src/main.rs: production CLI sync/connect flows must use merge_sync_frames_isolated and retry_pending_files_isolated"
        )

    bio_txt = (root / "crates/vault-daemon/src/biometrics.rs").read_text()
    if (
        'EXPECTED_TOUCHID_HELPER_BUNDLE_ID: &str = "com.coyote.vault.touchid"' not in bio_txt
        or "fn parse_codesign_identity_info(" not in bio_txt
        or "anchor apple generic" not in bio_txt
        or "pub fn stage_embedded_macos_touchid_helper_bundle(" not in bio_txt
    ):
        errors.append(
            "crates/vault-daemon/src/biometrics.rs: bundled macOS Touch ID helper must pin Identifier=com.coyote.vault.touchid and expose deterministic embedded staging"
        )

    ipc_full = (root / "crates/vault-daemon/src/ipc.rs").read_text()
    if (
        "profile_sync_locks:" not in ipc_full
        or "sync_lock: Mutex<()>" in ipc_full
        or "auto_sync_exited:" not in ipc_full
        or ".merge_sync_frames(" in ipc_full
        or ".retry_pending_files(" in ipc_full
    ):
        errors.append(
            "crates/vault-daemon/src/ipc.rs: ServerInner must isolate sync locks per profile_id, bound auto_sync_thread join, and use isolated sync merge/retry"
        )
    ipc_lines = ipc_full.splitlines()
    cfg_test = find_cfg_test_lines(ipc_lines)
    i = 0
    n = len(ipc_lines)
    while i < n:
        if i in cfg_test:
            i += 1
            continue
        fn_name = extract_rust_fn_name(ipc_lines[i])
        if not fn_name:
            i += 1
            continue
        start = i
        depth = 0
        saw = False
        j = i
        while j < n:
            code = ipc_lines[j].split("//", 1)[0]
            for ch in code:
                if ch == "{":
                    depth += 1
                    saw = True
                elif ch == "}":
                    depth -= 1
            if saw and depth <= 0:
                break
            j += 1
        body = "\n".join(line.split("//", 1)[0] for line in ipc_lines[start : j + 1])
        if (
            "lock_sync" in body
            and "verify_human_credentials_for_security_op(" in body
            and body.find("lock_sync")
            < body.find("verify_human_credentials_for_security_op(")
        ):
            errors.append(
                f"crates/vault-daemon/src/ipc.rs:{start + 1}: `{fn_name}` acquires `lock_sync*` before `verify_human_credentials_for_security_op` (re-entrant Distress deadlock)"
            )
        if fn_name == "flush_profile_before_switch":
            u_pos = body.find("unlocked_profile_with_epoch_background(")
            l_pos = body.find("lock_sync_for_profile")
            if u_pos == -1 or l_pos == -1 or l_pos < u_pos:
                errors.append(
                    f"crates/vault-daemon/src/ipc.rs:{start + 1}: `flush_profile_before_switch` must inspect `unlocked_profile_with_epoch_background` before acquiring any per-profile sync lock"
                )
        lock_count = len(re.findall(r"\block_session\s*\(", body))
        if lock_count >= 2 and fn_name not in SESSION_CREATION_IPC_FNS:
            if not any(tok in body for tok in EPOCH_GUARD_TOKENS):
                errors.append(
                    f"crates/vault-daemon/src/ipc.rs:{start + 1}: `{fn_name}` acquires `lock_session` {lock_count}x without `(profile_id, unlock_epoch)` binding"
                )
        if fn_name == "get_breach_audit_status" and "collect_breach_audit_candidates(" in body:
            errors.append(
                f"crates/vault-daemon/src/ipc.rs:{start + 1}: `get_breach_audit_status` must not run O(N) `collect_breach_audit_candidates`"
            )
        if fn_name == "execute_matched_distress" and (
            "lock_sync" in body or ".sync_lock" in body or ".profile_sync_locks" in body
        ):
            errors.append(
                f"crates/vault-daemon/src/ipc.rs:{start + 1}: `execute_matched_distress` must use bounded `wait_for_inflight_sync_bounded`, never blocking sync locks"
            )
        i = j + 1


def gate_7_workflows_and_packaging(root: pathlib.Path, errors: list[str]) -> None:
    for wf_name in ("ci.yml", "release.yml", "codeql.yml"):
        wf_path = root / ".github/workflows" / wf_name
        rel = wf_path.relative_to(root).as_posix()
        txt = wf_path.read_text()
        inits = txt.count("git init --object-format=sha256")
        creds = txt.count('credential.helper ""')
        traps = txt.count("http.https://github.com/.extraheader")
        no_file = txt.count("protocol.file.allow=never")
        if inits == 0 or creds < inits or no_file < inits or traps < inits * 2:
            errors.append(
                f"{rel}: SHA-256 checkout hardening mismatch (inits={inits}, cred_helper={creds}, file_allow_never={no_file})"
            )
        runs_windows = "windows-latest" in txt
        for step_match in re.finditer(
            r"(?m)^(?P<indent>[ ]*)- (?:name|run|uses):[^\n]*(?:\n(?P=indent)  (?!- ).*)*",
            txt,
        ):
            step_block = step_match.group(0)
            line_no = txt[: step_match.start()].count("\n") + 1
            if (
                "$GITHUB_ENV" in step_block
                or "$GITHUB_OUTPUT" in step_block
                or "$GITHUB_PATH" in step_block
            ) and "shell: bash" not in step_block:
                errors.append(
                    f"{rel}:{line_no}: step uses `$GITHUB_ENV`/`$GITHUB_OUTPUT`/`$GITHUB_PATH` without explicit `shell: bash`"
                )
            if (
                runs_windows
                and "run: |" in step_block
                and step_block.count("cargo ") >= 2
                and "if: runner.os == 'Linux'" not in step_block
                and "shell: bash" not in step_block
                and "shell: pwsh" not in step_block
            ):
                errors.append(
                    f"{rel}:{line_no}: multi-command `cargo` `run: |` step on Windows-capable job must declare `shell: bash` + `set -euo pipefail`"
                )

    for sh_rel in ("scripts/package-macos-dmg.sh", "scripts/package-linux-deb.sh"):
        if "umask 022" not in (root / sh_rel).read_text():
            errors.append(f"{sh_rel}: missing `umask 022`")
    dmg_txt = (root / "scripts/package-macos-dmg.sh").read_text()
    if (
        "--internal-stage-touchid-helper" not in dmg_txt
        or "touchid_helper.macho" not in dmg_txt
        or "daemon_bytes.find(blob)" not in dmg_txt
        or "/usr/bin/clang" in dmg_txt
    ):
        errors.append(
            "scripts/package-macos-dmg.sh: must deterministically stage and subslice-verify the build.rs embedded Touch ID helper without recompiling via clang"
        )
    ps1_txt = (root / "scripts/package-windows-installer.ps1").read_text()
    if "taskkill.exe" not in ps1_txt or "coyoted.exe" not in ps1_txt:
        errors.append(
            "scripts/package-windows-installer.ps1: NSIS installer must terminate running `coyoted.exe` / `coyote-desktop.exe` before overwrite"
        )


def emit_delta_brief(root: pathlib.Path) -> None:
    diff_out = subprocess.check_output(
        ["git", "diff", "HEAD", "--unified=0"], cwd=root, text=True
    )
    if not diff_out.strip():
        diff_out = subprocess.check_output(
            ["git", "diff", "HEAD~1", "HEAD", "--unified=0"], cwd=root, text=True
        )
    changed_files: dict[str, set[int]] = {}
    current_file: str | None = None
    for line in diff_out.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            changed_files.setdefault(current_file, set())
        elif line.startswith("@@ ") and current_file:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                if count > 0:
                    changed_files[current_file].update(range(start, start + count))

    print("\n=== DELTA AUDIT BRIEF (Changed Functions & Direct Callers) ===")
    changed_symbols: list[tuple[str, str, int]] = []
    for rel, touched_lines in sorted(changed_files.items()):
        full = root / rel
        if not full.is_file() or not touched_lines:
            print(f"- {rel} (deleted or header-only)")
            continue
        lines = full.read_text().splitlines()
        fns_in_file: list[str] = []
        if rel.endswith(".rs"):
            for idx, ln in enumerate(lines):
                fn = extract_rust_fn_name(ln)
                if not fn:
                    continue
                end = min(len(lines), idx + 120)
                if any((k + 1) in touched_lines for k in range(idx, end)):
                    fns_in_file.append(f"{fn} (L{idx + 1})")
                    changed_symbols.append((fn, rel, idx + 1))
        elif rel.endswith(".js"):
            for idx, ln in enumerate(lines):
                m = re.match(r"^(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(", ln)
                if m:
                    fn = m.group(1)
                    end = min(len(lines), idx + 90)
                    if any((k + 1) in touched_lines for k in range(idx, end)):
                        fns_in_file.append(f"{fn} (L{idx + 1})")
                        changed_symbols.append((fn, rel, idx + 1))
        summary = ", ".join(fns_in_file[:14]) + (
            f" (+{len(fns_in_file) - 14} more)" if len(fns_in_file) > 14 else ""
        )
        print(f"- {rel}: {summary or 'constants/types/tests'}")

    if changed_symbols:
        print("\nDirect Call-Site Sample (top 20 modified symbols):")
        all_code_files = (
            rust_files_under(root / "crates")
            + rust_files_under(root / "apps/coyote-desktop/src-tauri")
            + [root / "apps/coyote-desktop/ui/app.js"]
        )
        cached_texts = {
            p.relative_to(root).as_posix(): p.read_text().splitlines()
            for p in all_code_files
            if p.is_file()
        }
        seen_names: set[str] = set()
        for sym, origin_rel, origin_line in changed_symbols:
            if sym in seen_names or sym in ("new", "default", "drop", "from", "fmt"):
                continue
            seen_names.add(sym)
            if len(seen_names) > 20:
                break
            pat = re.compile(rf"\b{re.escape(sym)}\s*\(")
            hits: list[str] = []
            for c_rel, c_lines in cached_texts.items():
                for lno, cln in enumerate(c_lines, 1):
                    if c_rel == origin_rel and lno == origin_line:
                        continue
                    if pat.search(cln) and not cln.lstrip().startswith("//"):
                        hits.append(f"{c_rel}:{lno}")
                        if len(hits) >= 5:
                            break
                if len(hits) >= 5:
                    break
            print(f"  * {sym} ({origin_rel}:{origin_line}) <- {', '.join(hits) or 'entry/test-only'}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Coyote deterministic static pre-audit gate.")
    parser.add_argument(
        "--emit-delta-brief",
        action="store_true",
        help="Print compact changed-function and caller inventory for fresh-context Cycle-2+ delta audits.",
    )
    args = parser.parse_args()

    root = repo_root()
    errors: list[str] = []

    gate_1_context_budgets(root, errors)
    rust_fn_count = gate_2_and_3_rust_headers_safety_and_docs(root, errors)
    js_fn_count = gate_4_webview_guardrails(root, errors)
    gate_5_and_6_greenfield_zones_and_ipc_locks(root, errors)
    gate_7_workflows_and_packaging(root, errors)

    if errors:
        print(f"SELF-AUDIT FAILED ({len(errors)} violation(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"==> Static self-audit passed (7/7 gates green: {rust_fn_count} Rust fns, {js_fn_count} WebView JS fns)."
    )
    if args.emit_delta_brief:
        emit_delta_brief(root)
    return 0


if __name__ == "__main__":
    os._exit(main())
