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
    "crates/vault-core/src/storage/slots.rs",
    "crates/vault-daemon/src/biometrics.rs",
    "crates/vault-daemon/src/export_vault.rs",
    "crates/vault-daemon/src/sync_transport.rs",
    "crates/vault-uniffi/src/keystore.rs",
    "crates/vault-uniffi/src/mobile_sync.rs",
}

SESSION_CREATION_IPC_FNS = {
    "process_request_inner",
    "unlock_with_factors",
    "unlock_with_biometric",
    "create_vault",
    "connect_vault_data_folder",
    "complete_emergency_recovery",
}

EPOCH_GUARD_TOKENS = (
    "unlock_epoch",
    "with_vault_bound",
    "with_vault_mut_bound",
    "SyncSessionBinding",
    "unlocked_protected_paths_with_epoch",
    "with_vault_monitored_file_bound",
)

HOT_STORAGE_O1_FNS = {
    "add_item",
    "update_item",
    "get_item",
    "get_item_summary",
    "set_item_favorite",
    "set_item_favorite_with_summary",
    "trash_item",
    "trash_item_with_summary",
    "restore_item",
    "restore_item_with_summary",
    "delete_item",
    "add_file",
    "replace_file",
    "update_file_metadata",
    "list_files",
    "file_count",
    "trash_file",
    "restore_file",
    "delete_file",
    "delete_personal_folder",
    "unshare_item",
    "unshare_file",
    "merge_records_atomic",
    "merge_shared_folder_bundle",
    "commit_shared_folder_push",
    "mark_shared_folder_full_checkpoint_needed",
    "has_pending_outbound_sync",
    "pending_shared_folder_pushes",
    "collect_breach_candidates_for_ids",
    "item_count",
    "status_posture",
    "breach_cache_meta",
    "insert_covered",
    "update_covered",
    "change_trash_state",
    "empty_trash",
    "empty_trash_entries",
    "export_sync_delta",
    "prepare_sync_delta_batch",
    "sync_structured_object_ids",
    "merge_sync_frames",
    "merge_sync_frames_isolated",
    "merge_sync_frames_isolated_with_budget",
    "retry_pending_files",
    "retry_pending_files_isolated",
    "retry_pending_files_inner",
    "reconcile_post_merge_personal_folders_targeted",
    "reconcile_post_merge_attachments_targeted",
    "emergency_policy",
    "configure_emergency_recovery",
    "disable_emergency_recovery",
    "accept_guardian_invite",
    "list_guardian_passes",
    "get_guardian_pass",
    "update_guardian_pass_claim",
    "delete_guardian_pass",
}

HOT_SESSION_O1_FNS = {
    "project_breach_audit_status_background",
    "status",
    "status_without_item_scan",
    "poll_external_sqlite_mutation_background",
}

HOT_IPC_O1_FNS = {
    "get_breach_audit_status",
    "list_profiles",
    "inspect_profile",
    "sync_pool",
    "sync_shared_pool",
    "run_auto_sync",
    "flush_profile_before_switch",
    "get_emergency_recovery_status",
    "list_guardian_passes",
    "delete_guardian_pass",
    "inspect_emergency_recovery_request",
    "start_guardian_recovery_claim",
    "export_guardian_locator_token",
    "approve_guardian_recovery_share",
    "cancel_guardian_recovery_claim",
}

FORBIDDEN_FULL_VAULT_SCAN_CALLS = (
    "scan_metadata(",
    "scan_items_matching_inner(",
    "scan_items_filtered(",
    "scan_items_filtered_inner(",
    "list_summaries(",
    "collect_breach_audit_candidates(",
    "audit_lookout(",
    "run_full_lookout_scan(",
    "stream_blocks_row_tags(",
    "verify_block_pool_partition(",
    "verify_blocks_manifest_with_tags(",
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
        ["git", "rev-parse", "--show-toplevel"], text=True, encoding="utf-8"
    ).strip()
    return pathlib.Path(out)


def rust_files_under(base: pathlib.Path) -> list[pathlib.Path]:
    results: list[pathlib.Path] = []
    for path in sorted(base.rglob("*.rs")):
        if "target" not in path.parts and "node_modules" not in path.parts:
            results.append(path)
    return results


def strip_rust_non_code_lines(text: str) -> list[str]:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i + 2)
            if end == -1:
                out.append(" " * (n - i))
                break
            out.append(" " * (end - i))
            i = end
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                elif text[i] == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue
        if ch in ("r", "b", "c") and not (
            i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")
        ):
            prefix_end = i
            if text[prefix_end] in ("b", "c") and prefix_end + 1 < n and text[prefix_end + 1] == "r":
                prefix_end += 2
            elif text[prefix_end] == "r":
                prefix_end += 1
            else:
                prefix_end = -1
            if prefix_end != -1 and prefix_end < n:
                hashes = 0
                while prefix_end + hashes < n and text[prefix_end + hashes] == "#":
                    hashes += 1
                if prefix_end + hashes < n and text[prefix_end + hashes] == '"':
                    quote_open = prefix_end + hashes
                    out.append(" " * (quote_open - i + 1))
                    i = quote_open + 1
                    closer = '"' + ("#" * hashes)
                    while i < n:
                        if text.startswith(closer, i):
                            out.append(" " * len(closer))
                            i += len(closer)
                            break
                        out.append("\n" if text[i] == "\n" else " ")
                        i += 1
                    continue
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                if text[i] == "\\":
                    if i + 1 < n:
                        out.append(" ")
                        out.append("\n" if text[i + 1] == "\n" else " ")
                        i += 2
                    else:
                        out.append(" ")
                        i += 1
                    continue
                if text[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        if ch == "'":
            if i + 2 < n and text[i + 1] == "\\" and text[i + 2] != "\n":
                end_q = i + 3
                while end_q < n and text[end_q] != "\n" and text[end_q] != "'":
                    end_q += 1
                if end_q < n and text[end_q] == "'":
                    out.append(" " * (end_q - i + 1))
                    i = end_q + 1
                    continue
            elif i + 2 < n and text[i + 2] == "'" and text[i + 1] != "\n":
                out.append("   ")
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out).splitlines()


def scan_rust_item_end(code_lines: list[str], start_line: int) -> int:
    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    saw_open = False
    n = len(code_lines)
    scan = start_line
    while scan < n:
        for ch in code_lines[scan]:
            if ch == "{":
                brace_depth += 1
                saw_open = True
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
            elif ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth = max(0, paren_depth - 1)
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif (
                ch == ";"
                and not saw_open
                and brace_depth == 0
                and paren_depth == 0
                and bracket_depth == 0
            ):
                return scan
        if saw_open and brace_depth == 0:
            return scan
        scan += 1
    return max(start_line, n - 1)


def find_cfg_test_lines(lines: list[str], code_lines: list[str] | None = None) -> set[int]:
    if code_lines is None:
        code_lines = strip_rust_non_code_lines("\n".join(lines))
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
            end_line = scan_rust_item_end(code_lines, cursor)
            test_lines.update(range(start, end_line + 1))
            index = end_line + 1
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
    if not (4_000 <= size <= 7_300):
        errors.append(
            f"AGENTS.md byte size {size} outside enforced [4000, 7300] budget"
        )
    if "@[" in agents_md.read_text(encoding="utf-8"):
        errors.append("AGENTS.md contains forbidden `@[` inline expansion link")

    for md_path in sorted((root / ".agents/rules").glob("*.md")):
        rel = md_path.relative_to(root).as_posix()
        b_len = md_path.stat().st_size
        if b_len >= 12_000:
            errors.append(f"{rel} byte size {b_len} exceeds 12,000-byte ceiling")
        if "@[" in md_path.read_text(encoding="utf-8"):
            errors.append(f"{rel} contains forbidden `@[` inline expansion link")

    for md_path in sorted((root / ".agents/skills").glob("*/SKILL.md")):
        rel = md_path.relative_to(root).as_posix()
        b_len = md_path.stat().st_size
        if b_len > 10_500:
            errors.append(
                f"{rel} byte size {b_len} exceeds 10,500-byte headroom ceiling"
            )
        if "@[" in md_path.read_text(encoding="utf-8"):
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
        ("crates/vault-nm-host/src", True),
        ("crates/vault-browser-wasm/src", True),
        ("crates/vault-uniffi/src", True),
        ("apps/coyote-desktop/src-tauri/src", True),
        ("crates/vault-core/tests", False),
        ("crates/vault-daemon/tests", False),
        ("crates/vault-cli/tests", False),
        ("crates/vault-nm-host/tests", False),
        ("crates/vault-uniffi/tests", False),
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
        "crates/vault-nm-host/src/main.rs",
        "apps/coyote-desktop/src-tauri/src/main.rs",
    }
    forbid_unsafe_libs = {
        "crates/vault-core/src/lib.rs",
        "crates/vault-integrations/src/lib.rs",
        "crates/vault-daemon/src/lib.rs",
        "crates/vault-nm-host/src/lib.rs",
        "apps/coyote-desktop/src-tauri/src/lib.rs",
    }

    for path, check_fns in all_targets:
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        if len(lines) < 2 or lines[0] != COPYRIGHT_LINE or lines[1] != SPDX_LINE:
            errors.append(f"{rel}:1: missing two-line Coyote Apache-2.0 SPDX header")

        mod_docs = sum(1 for ln in lines[:220] if ln.lstrip().startswith("//!"))
        if mod_docs < 3:
            errors.append(
                f"{rel}:1: requires >= 3 `//!` file-purpose doc lines (found {mod_docs})"
            )

        check_unescaped_doc_angle_tokens(rel, lines, errors)
        if rel in forbid_unsafe_libs and "#![forbid(unsafe_code)]" not in text:
            errors.append(f"{rel}: library root must declare `#![forbid(unsafe_code)]`")
        if rel in approved_unsafe_files and text.count("unsafe") != 1:
            errors.append(
                f"{rel}: binary entrypoint must contain at most 1 occurrence of substring `unsafe` (found {text.count('unsafe')})"
            )
        if rel.startswith("crates/vault-daemon/src/"):
            expected_unsafe_substr = (
                1 if (rel in approved_unsafe_files or rel in forbid_unsafe_libs) else 0
            )
            if text.count("unsafe") != expected_unsafe_substr:
                errors.append(
                    f"{rel}: expected {expected_unsafe_substr} occurrence(s) of substring `unsafe` (architecture_guardrails), found {text.count('unsafe')}"
                )

        if not check_fns:
            continue

        code_lines = strip_rust_non_code_lines(text)
        cfg_test = find_cfg_test_lines(lines, code_lines)
        non_test_unsafe_blocks = 0
        for idx, line in enumerate(lines):
            if idx in cfg_test:
                continue
            code = code_lines[idx] if idx < len(code_lines) else ""
            if re.search(r"\bunsafe\s*\{", code):
                non_test_unsafe_blocks += 1
                if rel not in approved_unsafe_files:
                    errors.append(f"{rel}:{idx + 1}: unauthorized `unsafe` block")
            if rel in SANCTIONED_CREATE_NEW_FILES:
                pass
            elif ".create_new(" in code:
                errors.append(
                    f"{rel}:{idx + 1}: raw `.create_new(` outside sanctioned Zone-1/2/3 helpers"
                )

            fn_name = extract_rust_fn_name(code)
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
            has_summary = any(
                ln and not ln.startswith("# ") and not ln.startswith("- ")
                for ln in doc_lines
            )
            args_count = sum(1 for ln in doc_lines if ln in ("# Arguments", "# Inputs"))
            ret_count = sum(1 for ln in doc_lines if ln in ("# Returns", "# Outputs"))
            if not (has_summary and args_count == 1 and ret_count == 1):
                errors.append(
                    f"{rel}:{idx + 1}: fn `{fn_name}` doc comment needs summary and exactly one `# Arguments` and `# Returns` heading (got args={args_count}, ret={ret_count})"
                )
        if rel in approved_unsafe_files and non_test_unsafe_blocks > 1:
            errors.append(
                f"{rel}: contains {non_test_unsafe_blocks} `unsafe` blocks (at most 1 approved startup hardening block permitted)"
            )
    return checked_fns


def rust_module_tree_files(root: pathlib.Path, root_rel: str, sub_rel: str) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    root_path = root / root_rel
    if root_path.is_file():
        files.append(root_path)
    sub_dir = root / sub_rel
    if sub_dir.is_dir():
        for p in rust_files_under(sub_dir):
            if p != root_path:
                files.append(p)
    return files


def read_rust_module_tree_text(root: pathlib.Path, root_rel: str, sub_rel: str) -> str:
    return "\n".join(
        p.read_text(encoding="utf-8")
        for p in rust_module_tree_files(root, root_rel, sub_rel)
    )


def gate_4_webview_guardrails(root: pathlib.Path, errors: list[str]) -> int:
    ui_dir = root / "apps/coyote-desktop/ui"
    for p in sorted(ui_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        txt = p.read_text(encoding="utf-8")
        for tok in FORBIDDEN_UI_SUBSTRINGS:
            if tok in txt:
                errors.append(f"{rel}: contains forbidden WebView token `{tok}`")
        if "watchtower" in txt.lower():
            errors.append(f"{rel}: contains forbidden legacy token `watchtower`")

    js_targets: list[pathlib.Path] = [ui_dir / "app.js"]
    modules_dir = ui_dir / "modules"
    if modules_dir.is_dir():
        js_targets.extend(sorted(modules_dir.rglob("*.js")))
    seen_fns: dict[str, tuple[str, int]] = {}
    for js_file in js_targets:
        rel_js = js_file.relative_to(root).as_posix()
        lines = js_file.read_text(encoding="utf-8").splitlines()
        if js_file == ui_dir / "app.js":
            if len(lines) > 4500:
                errors.append(
                    f"{rel_js}: root WebView orchestrator length {len(lines)} exceeds 4,500-line ceiling"
                )
        elif len(lines) > 3500:
            errors.append(
                f"{rel_js}: JS submodule length {len(lines)} exceeds 3,500-line ceiling"
            )
        for idx, line in enumerate(lines):
            m = re.match(r"^(?:export\s+)?(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(", line)
            if not m:
                continue
            fn_name = m.group(1)
            if fn_name in seen_fns:
                prev_rel, prev_line = seen_fns[fn_name]
                errors.append(
                    f"{rel_js}:{idx + 1}: duplicate top-level function `{fn_name}` (first at {prev_rel}:{prev_line})"
                )
            seen_fns[fn_name] = (rel_js, idx + 1)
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

    ext_dir = root / "apps/coyote-extension"
    for ext_file in sorted(ext_dir.glob("*.js")):
        rel = ext_file.relative_to(root).as_posix()
        txt = ext_file.read_text(encoding="utf-8")
        for tok in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "eval(",
            "new Function",
            "XChaCha20",
            "Argon2id",
            "ML-KEM",
            "rusqlite",
        ):
            if tok in txt:
                errors.append(f"{rel}: browser extension JS contains forbidden token `{tok}`")

    ios_mobile_files = [
        p
        for p in sorted((root / "apps/coyote-ios").rglob("*.swift"))
        if "Generated" not in p.relative_to(root / "apps/coyote-ios").parts
    ]
    android_mobile_files = [
        p
        for p in sorted((root / "apps/coyote-android/app/src/main").rglob("*.kt"))
        if "uniffi" not in p.relative_to(root / "apps/coyote-android/app/src/main").parts
    ]
    for mobile_files, lang_label in (
        (ios_mobile_files, "iOS Swift"),
        (android_mobile_files, "Android Kotlin"),
    ):
        for m_path in mobile_files:
            rel = m_path.relative_to(root).as_posix()
            txt = m_path.read_text(encoding="utf-8")
            m_lines = txt.splitlines()
            if len(m_lines) > 4500:
                errors.append(
                    f"{rel}: {lang_label} source length {len(m_lines)} exceeds 4,500-line ceiling"
                )
            if len(m_lines) < 2 or m_lines[0] != COPYRIGHT_LINE or m_lines[1] != SPDX_LINE:
                errors.append(f"{rel}:1: missing two-line Coyote Apache-2.0 SPDX header")
            for forbidden_crypto in ("XChaCha20", "Argon2id", "ML-KEM-1024", "rusqlite"):
                if forbidden_crypto in txt:
                    errors.append(
                        f"{rel}: {lang_label} UI shell must remain free of core vault cipher `{forbidden_crypto}`"
                    )

    return len(seen_fns)


def gate_5_and_6_greenfield_zones_and_ipc_locks(
    root: pathlib.Path, errors: list[str]
) -> None:
    if (root / "crates/vault-cli/src/import_kdbx.rs").exists():
        errors.append("crates/vault-cli/src/import_kdbx.rs must remain deleted")

    cli_toml = (root / "crates/vault-cli/Cargo.toml").read_text(encoding="utf-8")
    deps_sec = cli_toml.split("[dependencies]", 1)[1].split("\n[", 1)[0]
    if "keepass" in deps_sec:
        errors.append("crates/vault-cli/Cargo.toml [dependencies] must not include `keepass`")

    distress = (root / "crates/vault-daemon/src/distress.rs").read_text(encoding="utf-8")
    m_struct = re.search(r"struct\s+DistressEnrollment\s*\{([^}]*)\}", distress, re.S)
    if (
        not m_struct
        or "distress_pin" in m_struct.group(1)
        or "fn collect_matching_distress_caches(" not in distress
        or "wipe_emergency_ceremony_artifacts(" not in distress
    ):
        errors.append(
            "crates/vault-daemon/src/distress.rs: DistressEnrollment must store one-way verifier_hash only and execute_verified_distress must shred all matching identity_commitment caches and wipe emergency ceremony artifacts"
        )

    emg_txt = (root / "crates/vault-core/src/emergency.rs").read_text(encoding="utf-8")
    m_chal = re.search(r"pub\s+struct\s+EmergencyShareChallenge\s*\{([^}]*)\}", emg_txt, re.S)
    m_inv = re.search(r"pub\s+struct\s+GuardianInvitePayload\s*\{([^}]*)\}", emg_txt, re.S)
    if (
        not m_chal
        or "sealed_bootstrap_box" in m_chal.group(1)
        or not m_inv
        or "sealed_locator_key: SealedShareEnvelope" not in m_inv.group(1)
    ):
        errors.append(
            "crates/vault-core/src/emergency.rs: EmergencyShareChallenge (CYEC1) must omit sealed_bootstrap_box and GuardianInvitePayload (CYGI1) must hybrid-KEM-seal locator_key"
        )

    sync_tr = (root / "crates/vault-daemon/src/sync_transport.rs").read_text(encoding="utf-8")
    if "write_new_private_file" in sync_tr or "create_new_private_file_sync" in sync_tr:
        errors.append(
            "crates/vault-daemon/src/sync_transport.rs: Zone-2 blind pool must not strip NTFS/0600 local-secret DACLs"
        )

    envelope_txt = (root / "crates/vault-core/src/envelope.rs").read_text(encoding="utf-8")
    if "MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES: usize = 96 * 1024 * 1024;" not in envelope_txt:
        errors.append(
            "crates/vault-core/src/envelope.rs: MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES must remain >= 96 MiB for composite sum-of-caps manifests"
        )

    sync_bin_txt = (root / "crates/vault-core/src/sync/binary.rs").read_text(encoding="utf-8")
    if 'with = "packed_pending_file_manifests"' not in sync_bin_txt:
        errors.append(
            "crates/vault-core/src/sync/binary.rs: pending_file_manifests must use bounded binary-Base64 packed_pending_file_manifests"
        )

    crypto_txt = (root / "crates/vault-core/src/crypto.rs").read_text(encoding="utf-8")
    if (
        "pub personal_folder_members_base64: String," not in crypto_txt
        or "pub unresolved_personal_folder_members_base64: String," not in crypto_txt
        or "pub fn aead_seal_owned_with_subkey(" not in crypto_txt
        or "pub fn aead_open_in_place_with_subkey(" not in crypto_txt
    ):
        errors.append(
            "crates/vault-core/src/crypto.rs: SlotsManifest must keep packed resolved/unresolved personal_folder_members_base64 and in-place AES-256-GCM helpers"
        )

    storage_files = rust_module_tree_files(
        root, "crates/vault-core/src/storage.rs", "crates/vault-core/src/storage"
    )
    ipc_files = rust_module_tree_files(
        root, "crates/vault-daemon/src/ipc.rs", "crates/vault-daemon/src/ipc"
    )
    ctrl_files = rust_module_tree_files(
        root, "crates/vault-uniffi/src/controller.rs", "crates/vault-uniffi/src/controller"
    )
    for root_rel in (
        "crates/vault-core/src/storage.rs",
        "crates/vault-daemon/src/ipc.rs",
        "crates/vault-uniffi/src/controller.rs",
        "crates/vault-cli/src/main.rs",
        "apps/coyote-desktop/src-tauri/src/lib.rs",
    ):
        root_rs = root / root_rel
        if root_rs.is_file():
            root_lines = len(root_rs.read_text(encoding="utf-8").splitlines())
            if root_lines > 4500:
                errors.append(
                    f"{root_rel}: root Rust orchestrator length {root_lines} exceeds 4,500-line ceiling"
                )
    for sub_dir_rel, excluded_rel in (
        ("crates/vault-core/src/storage", None),
        ("crates/vault-daemon/src/ipc", None),
        ("crates/vault-uniffi/src/controller", None),
        ("crates/vault-cli/src", "crates/vault-cli/src/main.rs"),
        ("apps/coyote-desktop/src-tauri/src", "apps/coyote-desktop/src-tauri/src/lib.rs"),
    ):
        sub_dir = root / sub_dir_rel
        if sub_dir.is_dir():
            for sub_rs in rust_files_under(sub_dir):
                rel_sub = sub_rs.relative_to(root).as_posix()
                if excluded_rel is not None and rel_sub == excluded_rel:
                    continue
                sub_lines = len(sub_rs.read_text(encoding="utf-8").splitlines())
                if sub_lines > 3500:
                    errors.append(
                        f"{rel_sub}: Rust submodule length {sub_lines} exceeds 3,500-line ceiling"
                    )

    storage_txt = "\n".join(p.read_text(encoding="utf-8") for p in storage_files)
    if (
        "!self.shared_folder_ids.contains(folder_id)" not in storage_txt
        or "!self.personal_folder_ids.contains(folder_id)" not in storage_txt
        or storage_txt.count("MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES") < 3
        or "LockedBuffer<160>" not in storage_txt
    ):
        errors.append(
            "crates/vault-core/src/storage(.rs|/*.rs): validate_structural_invariants must enforce folder-key subset checks, Stage-1/2 shredders must size wrapped_slots_manifest up to MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES, and CachedManifestState must pin locator_key in LockedBuffer<160>"
        )

    for hot_paths, hot_fn_set in (
        (storage_files, HOT_STORAGE_O1_FNS),
        ([root / "crates/vault-daemon/src/session.rs"], HOT_SESSION_O1_FNS),
        (ipc_files, HOT_IPC_O1_FNS),
    ):
        seen_hot_fns: set[str] = set()
        for hot_path in hot_paths:
            hot_rel = hot_path.relative_to(root).as_posix()
            hot_text = hot_path.read_text(encoding="utf-8")
            hot_lines = hot_text.splitlines()
            hot_code_lines = strip_rust_non_code_lines(hot_text)
            hot_cfg_test = find_cfg_test_lines(hot_lines, hot_code_lines)
            ci = 0
            cn = len(hot_code_lines)
            while ci < cn:
                if ci in hot_cfg_test:
                    ci += 1
                    continue
                cfn = extract_rust_fn_name(hot_code_lines[ci])
                if not cfn:
                    ci += 1
                    continue
                cstart = ci
                cend = scan_rust_item_end(hot_code_lines, ci)
                cbody = "\n".join(hot_code_lines[cstart : cend + 1])
                if (
                    "{" in cbody
                    and hot_rel.startswith("crates/vault-core/src/storage")
                    and cfn
                    in {
                        "inspect_preauth_slots",
                        "inspect_preauth_slot_dek_stamp",
                        "inspect_preauth_first_slot_dek_stamp",
                        "inspect_preauth_all_slot_dek_stamps",
                        "slot_requires_yubikey",
                    }
                    and "read_header(" in cbody
                ):
                    errors.append(
                        f"{hot_rel}:{cstart + 1}: `{cfn}` must use inline Page-1 `read_header_manifest_stamps` instead of overflow-BLOB `read_header`"
                    )
                if "{" in cbody and cfn in hot_fn_set:
                    seen_hot_fns.add(cfn)
                    for scan_tok in FORBIDDEN_FULL_VAULT_SCAN_CALLS:
                        if scan_tok in cbody:
                            errors.append(
                                f"{hot_rel}:{cstart + 1}: O(1)/O(|affected|) hot-path fn `{cfn}` must not invoke full-vault scan `{scan_tok})`"
                            )
                    raw_slice = "\n".join(hot_lines[cstart : cend + 1])
                    if "SELECT COUNT(*) FROM vault_blocks" in raw_slice:
                        errors.append(
                            f"{hot_rel}:{cstart + 1}: O(1)/O(|affected|) hot-path fn `{cfn}` must not scan `SELECT COUNT(*) FROM vault_blocks`"
                        )
                ci += 1
        missing_hot = sorted(hot_fn_set - seen_hot_fns)
        if missing_hot:
            label = ", ".join(p.relative_to(root).as_posix() for p in hot_paths[:3])
            errors.append(
                f"{label}: HOT_*_O1_FNS symbol(s) not found during scan gate: {', '.join(missing_hot)}"
            )

    worker_txt = (root / "crates/vault-daemon/src/archive_worker.rs").read_text(encoding="utf-8")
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

    cli_main_txt = (root / "crates/vault-cli/src/main.rs").read_text(encoding="utf-8")
    cli_tree_txt = read_rust_module_tree_text(
        root, "crates/vault-cli/src/main.rs", "crates/vault-cli/src"
    )
    if "maybe_run_internal_archive_worker_from_args()" not in cli_main_txt:
        errors.append(
            "crates/vault-cli/src/main.rs: must dispatch --internal-parse-archive before Cli::parse() for standalone installs"
        )
    if ".merge_sync_frames(" in cli_tree_txt or ".retry_pending_files(" in cli_tree_txt:
        errors.append(
            "crates/vault-cli/src/: production CLI sync/connect flows must use merge_sync_frames_isolated and retry_pending_files_isolated"
        )

    bio_txt = (root / "crates/vault-daemon/src/biometrics.rs").read_text(encoding="utf-8")
    if (
        'EXPECTED_TOUCHID_HELPER_BUNDLE_ID: &str = "com.coyotevault.touchid"' not in bio_txt
        or "fn parse_codesign_identity_info(" not in bio_txt
        or "anchor apple generic" not in bio_txt
        or "pub fn stage_embedded_macos_touchid_helper_bundle(" not in bio_txt
    ):
        errors.append(
            "crates/vault-daemon/src/biometrics.rs: bundled macOS Touch ID helper must pin Identifier=com.coyotevault.touchid and expose deterministic embedded staging"
        )

    session_txt = (root / "crates/vault-daemon/src/session.rs").read_text(encoding="utf-8")
    session_lines = session_txt.splitlines()
    session_code = strip_rust_non_code_lines(session_txt)
    session_test = find_cfg_test_lines(session_lines, session_code)
    non_test_session = "\n".join(
        ln for idx, ln in enumerate(session_code) if idx not in session_test
    )
    if (
        "self.state =" in non_test_session
        or non_test_session.count("std::mem::replace(&mut self.state") != 1
    ):
        errors.append(
            "crates/vault-daemon/src/session.rs: all non-test `self.state` transitions must funnel through `Session::replace_state` so displaced keyfile paths/profiles are stashed during active Distress"
        )

    ipc_full = "\n".join(p.read_text(encoding="utf-8") for p in ipc_files)
    if (
        re.search(r"if\s+did_lock\s*\{\s*inner\.distress_epoch\.fetch_add", ipc_full)
        or ipc_full.count("distress_epoch.fetch_add(") != 4
    ):
        errors.append(
            "crates/vault-daemon/src/ipc(.rs|/*.rs): shredded-manifest `if did_lock` cold-locks must call `inner.bump_distress_wipe_epoch()` (leaving `distress_epoch.fetch_add` strictly to `bump_distress_wipe_epoch`, `if unlocks`, `set_distress_pin`, and `clear_distress_pin`)"
        )
    if (
        "let displaced_inner = Arc::downgrade(&inner);" not in ipc_full
        or "let lock_inner = Arc::downgrade(&inner);" not in ipc_full
    ):
        errors.append(
            "crates/vault-daemon/src/ipc(.rs|/*.rs): `displaced_resident_hook` and `on_lock_hook` must capture `Weak<ServerInner>` via `Arc::downgrade(&inner)` so `ServerInner` drops and zeroizes cleanly"
        )
    if (
        "profile_sync_locks:" not in ipc_full
        or "sync_lock: Mutex<()>" in ipc_full
        or "auto_sync_exited:" not in ipc_full
        or "distress_artifact_lock:" not in ipc_full
        or ".merge_sync_frames(" in ipc_full
        or ".retry_pending_files(" in ipc_full
    ):
        errors.append(
            "crates/vault-daemon/src/ipc(.rs|/*.rs): ServerInner must isolate sync locks per profile_id, serialize Distress artifact mutations via distress_artifact_lock, bound auto_sync_thread join, and use isolated sync merge/retry"
        )
    for ipc_path in ipc_files:
        ipc_rel = ipc_path.relative_to(root).as_posix()
        ipc_text = ipc_path.read_text(encoding="utf-8")
        ipc_lines = ipc_text.splitlines()
        ipc_code_lines = strip_rust_non_code_lines(ipc_text)
        cfg_test = find_cfg_test_lines(ipc_lines, ipc_code_lines)
        i = 0
        n = len(ipc_code_lines)
        while i < n:
            if i in cfg_test:
                i += 1
                continue
            fn_name = extract_rust_fn_name(ipc_code_lines[i])
            if not fn_name:
                i += 1
                continue
            start = i
            j = scan_rust_item_end(ipc_code_lines, i)
            body = "\n".join(ipc_code_lines[start : j + 1])
            if "{" not in body:
                i += 1
                continue
            if (
                "lock_sync" in body
                and "verify_human_credentials_for_security_op(" in body
                and body.find("lock_sync")
                < body.find("verify_human_credentials_for_security_op(")
            ):
                errors.append(
                    f"{ipc_rel}:{start + 1}: `{fn_name}` acquires `lock_sync*` before `verify_human_credentials_for_security_op` (re-entrant Distress deadlock)"
                )
            if fn_name == "flush_profile_before_switch":
                u_pos = body.find("unlocked_profile_with_epoch_background(")
                l_pos = body.find("lock_sync_for_profile")
                if u_pos == -1 or l_pos == -1 or l_pos < u_pos:
                    errors.append(
                        f"{ipc_rel}:{start + 1}: `flush_profile_before_switch` must inspect `unlocked_profile_with_epoch_background` before acquiring any per-profile sync lock"
                    )
            if fn_name in {"connect_vault_data_folder", "complete_emergency_recovery"}:
                lock_pos = body.find("session.lock(true")
                drain_pos = body.find("wait_for_inflight_sync_bounded(")
                forced_pos = body.find("take_pending_forced_password_profiles(")
                unlink_pos = body.find(
                    "cleanup_vault_cache_and_sidecars(&previous.cache_vault_path)"
                )
                if (
                    lock_pos == -1
                    or drain_pos == -1
                    or forced_pos == -1
                    or unlink_pos == -1
                    or not (lock_pos < drain_pos < unlink_pos and forced_pos < unlink_pos)
                ):
                    errors.append(
                        f"{ipc_rel}:{start + 1}: `{fn_name}` must cold-lock `Session`, persist pending forced-password flags, and call `wait_for_inflight_sync_bounded` before `cleanup_vault_cache_and_sidecars(&previous.cache_vault_path)`"
                    )
            if fn_name == "create_vault":
                err_idx = body.find("if outcome.is_err()")
                if err_idx != -1:
                    err_tail = body[err_idx:]
                    c_lock = err_tail.find("session.lock(true")
                    c_drain = err_tail.find("wait_for_inflight_sync_bounded(")
                    c_unlink = err_tail.find("cleanup_vault_cache_and_sidecars(&vault_path)")
                    if (
                        c_lock == -1
                        or c_drain == -1
                        or c_unlink == -1
                        or not (c_lock < c_drain < c_unlink)
                    ):
                        errors.append(
                            f"{ipc_rel}:{start + 1}: `create_vault` error rollback must cold-lock `Session` and drain in-flight sync before `cleanup_vault_cache_and_sidecars(&vault_path)`"
                        )
            lock_count = len(re.findall(r"\block_session\s*\(", body))
            if lock_count >= 2 and fn_name not in SESSION_CREATION_IPC_FNS:
                if not any(tok in body for tok in EPOCH_GUARD_TOKENS):
                    errors.append(
                        f"{ipc_rel}:{start + 1}: `{fn_name}` acquires `lock_session` {lock_count}x without `(profile_id, unlock_epoch)` binding"
                    )
            if fn_name == "get_breach_audit_status" and "collect_breach_audit_candidates(" in body:
                errors.append(
                    f"{ipc_rel}:{start + 1}: `get_breach_audit_status` must not run O(N) `collect_breach_audit_candidates`"
                )
            if fn_name in {"execute_matched_distress", "neutralize_external_distress"} and (
                "lock_sync" in body
                or ".sync_lock" in body
                or ".profile_sync_locks" in body
                or "ActiveDistressGuard(inner)" not in body
            ):
                errors.append(
                    f"{ipc_rel}:{start + 1}: `{fn_name}` must bind `ActiveDistressGuard(inner)` and use bounded `wait_for_inflight_sync_bounded`, never blocking sync locks"
                )
            if fn_name == "revoke_slot":
                v_pos = body.find("verify_human_credentials_for_security_op(")
                l_pos = body.find("lock_session(")
                s_pos = body.find("list_slots(")
                if (
                    v_pos == -1
                    or l_pos == -1
                    or s_pos == -1
                    or not (v_pos < l_pos < s_pos)
                    or "revoke_biometric_slot(" in body
                ):
                    errors.append(
                        f"{ipc_rel}:{start + 1}: `revoke_slot` must run `verify_human_credentials_for_security_op` before `lock_session` / `list_slots` and delete OS biometric/keychain secrets after `drop(session)`"
                    )
            if fn_name in {"set_distress_pin", "clear_distress_pin"} and (
                "ensure_bound_manifest_intact_for_distress_mutation(" not in body
            ):
                errors.append(
                    f"{ipc_rel}:{start + 1}: `{fn_name}` must verify on-disk `SlotsManifest` integrity under `distress_artifact_lock` via `ensure_bound_manifest_intact_for_distress_mutation`"
                )
            if fn_name == "verify_distress_pin" and (
                body.count("list_slots(") < 2
                or "cold_lock_if_cache_manifest_shredded(" not in body
            ):
                errors.append(
                    f"{ipc_rel}:{start + 1}: `verify_distress_pin` must verify `SlotsManifest` integrity pre- and post-KDF and cold-lock if Stage-1 shredded"
                )
            if fn_name in {
                "create_vault",
                "connect_vault_data_folder",
                "complete_emergency_recovery",
            }:
                d_snap = body.find("let start_distress_epoch = inner.distress_wipe_epoch.load(")
                d_prep = body.find("prepare_bootstrap_distress_guard(")
                d_guard = body.find("ensure_bootstrap_distress_intact(")
                d_post = body.find("bootstrap_interrupted_by_distress(")
                k_pos = body.find(".store_slot_key(")
                s_pos = body.find(".save(&inner.state_dir)")
                a_pos = body.find("session.adopt_vault(")
                if (
                    d_snap == -1
                    or d_prep == -1
                    or d_guard == -1
                    or d_post == -1
                    or k_pos == -1
                    or s_pos == -1
                    or a_pos == -1
                    or not (d_snap < d_prep < d_guard < k_pos < s_pos < a_pos < body.rfind("bootstrap_interrupted_by_distress("))
                    or "detect_external_cache_slot_shred(" not in body
                ):
                    errors.append(
                        f"{ipc_rel}:{start + 1}: `{fn_name}` must snapshot `distress_wipe_epoch` at entry and verify both in-process and external CLI Distress intactness (`detect_external_cache_slot_shred`) before persisting keychain/disk keys, `profiles.json`, `session.adopt_vault`, and final return"
                    )
            if fn_name in {"unlock_with_factors", "unlock_with_biometric"}:
                d_snap = body.find("let start_distress_epoch = inner.distress_wipe_epoch.load(")
                d_prep = body.find("prepare_bootstrap_distress_guard(")
                d_guard = body.find("ensure_bootstrap_distress_intact(")
                d_post = body.find("bootstrap_interrupted_by_distress(")
                ok_ordering = (
                    d_snap != -1
                    and d_prep != -1
                    and d_guard != -1
                    and d_post != -1
                    and d_snap < d_prep < d_guard
                    and "detect_external_cache_slot_shred(" in body
                )
                if fn_name == "unlock_with_factors":
                    v_cand = body.find("verify_distress_candidate(")
                    ok_ordering = ok_ordering and v_cand != -1 and d_snap < v_cand < d_prep
                if not ok_ordering:
                    errors.append(
                        f"{ipc_rel}:{start + 1}: `{fn_name}` must snapshot `distress_wipe_epoch` at handler entry (before `verify_distress_candidate`) and bind session adoption against `bootstrap_interrupted_by_distress`"
                    )
            if fn_name in {"validate_export_output", "validate_new_output"}:
                if (
                    "resolved_state" not in body
                    or "resolved_runtime" not in body
                    or "VaultProfileRegistry::load(&inner.state_dir)" not in body
                ):
                    errors.append(
                        f"{ipc_rel}:{start + 1}: `{fn_name}` must reject ancestor-resolved overlap with `resolved_state`, `resolved_runtime`, and every registered `profile.data_dir`"
                    )
            if ".save(&inner.state_dir)" in body and "profile_registry_lock" not in body:
                errors.append(
                    f"{ipc_rel}:{start + 1}: `{fn_name}` writes `VaultProfileRegistry::save(&inner.state_dir)` without acquiring `profile_registry_lock`"
                )
            if (
                "VaultProfileRegistry::load(" in body
                and ".unwrap_or_default()" in body
                and ".save(" in body
            ):
                errors.append(
                    f"{ipc_rel}:{start + 1}: `{fn_name}` pairs `VaultProfileRegistry::load(...).unwrap_or_default()` with `.save(...)`, risking wiping `profiles.json` on transient load error"
                )
            i += 1


def _runner_token_to_os(token: str) -> str | None:
    t = token.strip().strip("'\"").lower()
    if t.startswith("ubuntu") or "linux" in t:
        return "Linux"
    if t.startswith("macos"):
        return "macOS"
    if t.startswith("windows"):
        return "Windows"
    return None


def check_workflow_reachable_runner_os(rel: str, txt: str, errors: list[str]) -> None:
    lines = txt.splitlines()
    in_jobs = False
    job_starts: list[tuple[str, int]] = []
    for idx, ln in enumerate(lines):
        if re.match(r"^jobs:\s*$", ln):
            in_jobs = True
            continue
        if in_jobs and re.match(r"^\S", ln):
            in_jobs = False
        if in_jobs:
            m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", ln)
            if m:
                job_starts.append((m.group(1), idx))
    for j_idx, (job_name, start) in enumerate(job_starts):
        end = job_starts[j_idx + 1][1] if j_idx + 1 < len(job_starts) else len(lines)
        job_lines = lines[start:end]
        job_block = "\n".join(job_lines)
        m_runs = re.search(r"(?m)^    runs-on:\s*(.+?)\s*$", job_block)
        if not m_runs:
            continue
        runs_raw = m_runs.group(1).split("#", 1)[0].strip()
        allowed_oses: set[str] = set()
        m_var = re.match(r"^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$", runs_raw)
        if m_var:
            var_name = m_var.group(1)
            for m_inline in re.finditer(
                rf"(?m)^\s+{re.escape(var_name)}:\s*\[([^\]]+)\]", job_block
            ):
                for item in m_inline.group(1).split(","):
                    mapped = _runner_token_to_os(item)
                    if mapped:
                        allowed_oses.add(mapped)
            for m_inc in re.finditer(
                rf"(?m)^\s+(?:-\s+)?{re.escape(var_name)}:\s*([^\s#\[\]]+)", job_block
            ):
                mapped = _runner_token_to_os(m_inc.group(1))
                if mapped:
                    allowed_oses.add(mapped)
        else:
            mapped = _runner_token_to_os(runs_raw)
            if mapped:
                allowed_oses.add(mapped)
        if not allowed_oses:
            continue
        for offset, jln in enumerate(job_lines):
            stripped = jln.split("#", 1)[0]
            for m_eq in re.finditer(
                r"runner\.os\s*==\s*['\"](Linux|Windows|macOS)['\"]", stripped
            ):
                target_os = m_eq.group(1)
                if target_os not in allowed_oses:
                    errors.append(
                        f"{rel}:{start + offset + 1}: job `{job_name}` checks unreachable `runner.os == '{target_os}'` (reachable: {sorted(allowed_oses)})"
                    )
            for m_ne in re.finditer(
                r"runner\.os\s*!=\s*['\"](Linux|Windows|macOS)['\"]", stripped
            ):
                target_os = m_ne.group(1)
                if allowed_oses == {target_os}:
                    errors.append(
                        f"{rel}:{start + offset + 1}: job `{job_name}` checks always-false `runner.os != '{target_os}'` on `{target_os}`-only job"
                    )


def _snake_to_camel(name: str) -> str:
    parts = name.split("_")
    if len(parts) <= 1:
        return name
    return parts[0] + "".join(p[:1].upper() + p[1:] for p in parts[1:] if p)


def _scan_kotlin_segment(text: str, start: int, stop_on_rbrace: bool) -> tuple[str, int]:
    out: list[str] = []
    i = start
    n = len(text)
    brace_depth = 0
    while i < n:
        ch = text[i]
        if stop_on_rbrace:
            if ch == "{":
                brace_depth += 1
                out.append(ch)
                i += 1
                continue
            if ch == "}":
                if brace_depth == 0:
                    return ("".join(out), i + 1)
                brace_depth -= 1
                out.append(ch)
                i += 1
                continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i + 2)
            if end == -1:
                out.append(" " * (n - i))
                i = n
                break
            out.append(" " * (end - i))
            i = end
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                elif text[i] == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue
        if text.startswith('"""', i):
            out.append("   ")
            i += 3
            while i < n:
                if text.startswith("${", i):
                    out.append("  ")
                    i += 2
                    inner, next_i = _scan_kotlin_segment(text, i, stop_on_rbrace=True)
                    out.append("".join("\n" if c == "\n" else " " for c in inner))
                    out.append(" ")
                    i = next_i
                    continue
                if text.startswith('"""', i):
                    j = i + 3
                    while j < n and text[j] == '"':
                        j += 1
                    out.append(" " * (j - i))
                    i = j
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if text[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if text.startswith("${", i):
                    out.append("  ")
                    i += 2
                    inner, next_i = _scan_kotlin_segment(text, i, stop_on_rbrace=True)
                    out.append("".join("\n" if c2 == "\n" else " " for c2 in inner))
                    out.append(" ")
                    i = next_i
                    continue
                if c == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue
        if ch == "'":
            out.append(" ")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if text[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if c == "'":
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return ("".join(out), i)


def _strip_kotlin_comments_and_strings(text: str) -> str:
    cleaned, _ = _scan_kotlin_segment(text, 0, stop_on_rbrace=False)
    return cleaned


def _js_slash_starts_regex(prev_sig_tok: str, prev_ident: str) -> bool:
    if prev_sig_tok == "":
        return True
    if prev_sig_tok in ("++", "--"):
        return False
    if len(prev_sig_tok) == 1 and prev_sig_tok in "([{:;,=!?&|+-*%^~<>":
        return True
    if prev_ident in ("return", "case", "throw", "typeof", "void", "delete", "in", "of", "else", "do"):
        return True
    return False


def _scan_js_segment(text: str, start: int, stop_on_rbrace: bool) -> tuple[str, int]:
    out: list[str] = []
    i = start
    n = len(text)
    brace_depth = 0
    prev_sig_tok = ""
    prev_ident = ""
    ident_open = False
    while i < n:
        ch = text[i]
        if stop_on_rbrace:
            if ch == "{":
                brace_depth += 1
                out.append(ch)
                prev_sig_tok = "{"
                prev_ident = ""
                ident_open = False
                i += 1
                continue
            if ch == "}":
                if brace_depth == 0:
                    return ("".join(out), i + 1)
                brace_depth -= 1
                out.append(ch)
                prev_sig_tok = "}"
                prev_ident = ""
                ident_open = False
                i += 1
                continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i + 2)
            if end == -1:
                out.append(" " * (n - i))
                i = n
                break
            out.append(" " * (end - i))
            ident_open = False
            i = end
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                out.append("".join("\n" if c == "\n" else " " for c in text[i:]))
                i = n
                break
            out.append("".join("\n" if c == "\n" else " " for c in text[i : end + 2]))
            ident_open = False
            i = end + 2
            continue
        if ch == "/" and _js_slash_starts_regex(prev_sig_tok, prev_ident):
            out.append("/")
            i += 1
            in_class = False
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif c == "/" and not in_class:
                    i += 1
                    break
                elif c == "\n":
                    i += 1
                    break
                i += 1
            prev_sig_tok = "/"
            prev_ident = ""
            ident_open = False
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            prev_sig_tok = quote
            prev_ident = ""
            ident_open = False
            continue
        if ch == "`":
            out.append("`")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(c)
                    out.append(text[i + 1])
                    i += 2
                    continue
                if text.startswith("${", i):
                    out.append("${")
                    i += 2
                    inner, next_i = _scan_js_segment(text, i, stop_on_rbrace=True)
                    out.append(inner)
                    if next_i <= n and next_i > i and text[next_i - 1] == "}":
                        out.append("}")
                    i = next_i
                    continue
                out.append(c)
                i += 1
                if c == "`":
                    break
            prev_sig_tok = "`"
            prev_ident = ""
            ident_open = False
            continue
        if ch in ("+", "-") and i + 1 < n and text[i + 1] == ch:
            out.append(ch + ch)
            prev_sig_tok = ch + ch
            prev_ident = ""
            ident_open = False
            i += 2
            continue
        out.append(ch)
        if ch.isalnum() or ch in ("_", "$"):
            if ident_open:
                prev_ident += ch
            else:
                prev_ident = ch
                ident_open = True
            prev_sig_tok = ch
        elif ch.isspace():
            ident_open = False
        else:
            prev_sig_tok = ch
            prev_ident = ""
            ident_open = False
        i += 1
    return ("".join(out), i)


def _strip_js_comments(text: str) -> str:
    cleaned, _ = _scan_js_segment(text, 0, stop_on_rbrace=False)
    return cleaned


def _strip_rust_comments_keep_strings(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i + 2)
            if end == -1:
                out.append(" " * (n - i))
                break
            out.append(" " * (end - i))
            i = end
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                elif text[i] == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue
        if ch in ("r", "b", "c") and not (
            i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")
        ):
            prefix_end = -1
            if text[i] in ("b", "c") and i + 1 < n and text[i + 1] == "r":
                prefix_end = i + 2
            elif text[i] == "r":
                prefix_end = i + 1
            if prefix_end != -1:
                hashes = 0
                while prefix_end + hashes < n and text[prefix_end + hashes] == "#":
                    hashes += 1
                if prefix_end + hashes < n and text[prefix_end + hashes] == '"':
                    q_open = prefix_end + hashes
                    out.append(text[i : q_open + 1])
                    i = q_open + 1
                    closer = '"' + ("#" * hashes)
                    while i < n:
                        if text.startswith(closer, i):
                            out.append(closer)
                            i += len(closer)
                            break
                        out.append(text[i])
                        i += 1
                    continue
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        if ch == "'":
            if i + 2 < n and text[i + 1] == "\\" and text[i + 2] != "\n":
                end_q = i + 3
                while end_q < n and text[end_q] != "\n" and text[end_q] != "'":
                    end_q += 1
                if end_q < n and text[end_q] == "'":
                    out.append(text[i : end_q + 1])
                    i = end_q + 1
                    continue
            elif i + 2 < n and text[i + 2] == "'" and text[i + 1] != "\n":
                out.append(text[i : i + 3])
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _scan_swift_segment(text: str, start: int, stop_on_rparen: bool) -> tuple[str, int, bool]:
    out: list[str] = []
    i = start
    n = len(text)
    paren_depth = 0
    while i < n:
        ch = text[i]
        if stop_on_rparen:
            if ch == "(":
                paren_depth += 1
                out.append(ch)
                i += 1
                continue
            if ch == ")":
                if paren_depth == 0:
                    return ("".join(out), i + 1, True)
                paren_depth -= 1
                out.append(ch)
                i += 1
                continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i + 2)
            if end == -1:
                out.append(" " * (n - i))
                i = n
                break
            out.append(" " * (end - i))
            i = end
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                elif text[i] == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue
        hashes = 0
        if ch == "#":
            j = i
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                hashes = j - i
        if hashes > 0 or ch == '"':
            q_start = i + hashes
            is_multiline = text.startswith('"""', q_start)
            quote_token = '"""' if is_multiline else '"'
            close_token = quote_token + ("#" * hashes)
            esc_prefix = "\\" + ("#" * hashes)
            interp_prefix = esc_prefix + "("
            out.append(" " * hashes + " " * len(quote_token))
            i = q_start + len(quote_token)
            while i < n:
                if text.startswith(interp_prefix, i):
                    out.append(" " * len(esc_prefix) + "(")
                    i += len(interp_prefix)
                    inner_code, next_i, closed = _scan_swift_segment(
                        text, i, stop_on_rparen=True
                    )
                    out.append(inner_code)
                    if closed:
                        out.append(")")
                    i = next_i
                    continue
                if text.startswith(esc_prefix, i):
                    out.append(" " * len(esc_prefix))
                    i += len(esc_prefix)
                    if i < n:
                        out.append("\n" if text[i] == "\n" else " ")
                        i += 1
                    continue
                if text.startswith(close_token, i):
                    out.append(" " * len(close_token))
                    i += len(close_token)
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return ("".join(out), i, False)


def strip_swift_comments_and_strings(text: str) -> str:
    cleaned, _, _ = _scan_swift_segment(text, 0, stop_on_rparen=False)
    return cleaned


def _split_top_level_commas(text: str, track_angles: bool = False) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    paren = 0
    bracket = 0
    brace = 0
    angle = 0
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if track_angles and ch == "-" and i + 1 < n and text[i + 1] == ">":
            cur.append("->")
            i += 2
            continue
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif track_angles and ch == "<":
            angle += 1
        elif track_angles and ch == ">":
            angle = max(0, angle - 1)
        elif ch == "," and paren == 0 and bracket == 0 and brace == 0 and angle == 0:
            parts.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur)
    if tail.strip() or parts:
        parts.append(tail)
    return parts


def _parse_swift_param_label_sets(params_src: str) -> set[tuple[str, ...]]:
    if not params_src.strip():
        return {()}
    parsed_params: list[tuple[str, bool]] = []
    for chunk in _split_top_level_commas(params_src, track_angles=True):
        c = chunk.strip()
        if not c:
            continue
        head, _, tail = c.partition(":")
        tokens = head.strip().split()
        if not tokens or tokens[0] == "_":
            lbl = ""
        else:
            lbl = tokens[0]
        has_default = "=" in tail
        parsed_params.append((lbl, has_default))
    # Generate all valid label combinations allowing optional omission of defaulted parameters.
    results: set[tuple[str, ...]] = {()}
    for lbl, has_default in parsed_params:
        next_results: set[tuple[str, ...]] = set()
        for existing in results:
            next_results.add(existing + (lbl,))
            if has_default:
                next_results.add(existing)
        results = next_results
    return results


def _parse_swift_call_labels(args_src: str) -> tuple[str, ...]:
    if not args_src.strip():
        return ()
    labels: list[str] = []
    for chunk in _split_top_level_commas(args_src, track_angles=False):
        c = chunk.strip()
        if not c:
            continue
        m_lbl = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:(?!:)", c)
        labels.append(m_lbl.group(1) if m_lbl else "")
    return tuple(labels)


def _scan_matching_paren(text: str, open_idx: int) -> int:
    depth = 0
    n = len(text)
    i = open_idx
    while i < n:
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _extract_swift_brace_body(clean: str, open_brace_end: int) -> str:
    brace_depth = 1
    pos = open_brace_end
    n = len(clean)
    while pos < n and brace_depth > 0:
        if clean[pos] == "{":
            brace_depth += 1
        elif clean[pos] == "}":
            brace_depth -= 1
        pos += 1
    return clean[open_brace_end : max(open_brace_end, pos - 1)]


def check_ios_swift_ffi_signatures(root: pathlib.Path, errors: list[str]) -> None:
    gen_path = root / "apps/coyote-ios/Generated/coyote_mobile.swift"
    if not gen_path.is_file():
        errors.append("apps/coyote-ios/Generated/coyote_mobile.swift: missing generated Swift bindings")
        return
    gen_clean = strip_swift_comments_and_strings(gen_path.read_text(encoding="utf-8"))
    m_proto = re.search(r"public\s+protocol\s+CoyoteMobileVaultProtocol\b[^{]*\{", gen_clean)
    if not m_proto:
        errors.append(
            "apps/coyote-ios/Generated/coyote_mobile.swift: unable to locate CoyoteMobileVaultProtocol"
        )
        return
    proto_body = _extract_swift_brace_body(gen_clean, m_proto.end())

    protocol_methods: dict[str, set[tuple[str, ...]]] = {}
    for m_fn in re.finditer(r"\bfunc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", proto_body):
        fn_name = m_fn.group(1)
        close_idx = _scan_matching_paren(proto_body, m_fn.end() - 1)
        if close_idx != -1:
            protocol_methods.setdefault(fn_name, set()).update(
                _parse_swift_param_label_sets(proto_body[m_fn.end() : close_idx])
            )

    init_signatures: set[tuple[str, ...]] = set()
    m_cls = re.search(r"open\s+class\s+CoyoteMobileVault\b[^{]*\{", gen_clean)
    if m_cls:
        cls_body = _extract_swift_brace_body(gen_clean, m_cls.end())
        for m_fn in re.finditer(r"\bopen\s+func\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", cls_body):
            fn_name = m_fn.group(1)
            close_idx = _scan_matching_paren(cls_body, m_fn.end() - 1)
            if close_idx != -1:
                protocol_methods.setdefault(fn_name, set()).update(
                    _parse_swift_param_label_sets(cls_body[m_fn.end() : close_idx])
                )
        for m_init in re.finditer(r"\bpublic\s+convenience\s+init\s*\(", cls_body):
            close_idx = _scan_matching_paren(cls_body, m_init.end() - 1)
            if close_idx != -1:
                init_signatures.update(
                    _parse_swift_param_label_sets(cls_body[m_init.end() : close_idx])
                )

    if not protocol_methods:
        errors.append(
            "apps/coyote-ios/Generated/coyote_mobile.swift: parsed 0 methods from CoyoteMobileVaultProtocol"
        )
        return

    free_ffi_funcs: dict[str, set[tuple[str, ...]]] = {}
    for m_free in re.finditer(
        r"(?m)^public\s+func\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", gen_clean
    ):
        fn_name = m_free.group(1)
        if fn_name.startswith(("uniffi", "FfiConverter")):
            continue
        close_idx = _scan_matching_paren(gen_clean, m_free.end() - 1)
        if close_idx != -1:
            free_ffi_funcs.setdefault(fn_name, set()).update(
                _parse_swift_param_label_sets(gen_clean[m_free.end() : close_idx])
            )
    if "canonicalizeAutofillOrigin" not in free_ffi_funcs:
        errors.append(
            "apps/coyote-ios/Generated/coyote_mobile.swift: missing top-level `public func canonicalizeAutofillOrigin`"
        )

    file_handle_skip = {
        "read",
        "readToEnd",
        "write",
        "synchronize",
        "close",
        "seek",
        "seekToEnd",
        "offset",
        "truncate",
        "availableData",
    }
    swift_files = sorted((root / "apps/coyote-ios/CoyoteVault").rglob("*.swift")) + sorted(
        (root / "apps/coyote-ios/AutoFillExtension").rglob("*.swift")
    )
    for sw_path in swift_files:
        rel = sw_path.relative_to(root).as_posix()
        clean = strip_swift_comments_and_strings(sw_path.read_text(encoding="utf-8"))
        uses_vault = "CoyoteMobileVault" in clean
        has_file_handle_var = bool(re.search(r"\b(?:let|var)\s+handle\s*=\s*try\??\s*FileHandle\s*\(", clean))
        check_handle_receiver = uses_vault and not has_file_handle_var
        recv_pat = (
            r"(?<![A-Za-z0-9_.])(?:self[?!]?\s*\.\s*)?(vault|handle)[?!]?\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\("
            if check_handle_receiver
            else r"(?<![A-Za-z0-9_.])(?:self[?!]?\s*\.\s*)?(vault)[?!]?\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\("
        )
        for m_call in re.finditer(recv_pat, clean):
            receiver = m_call.group(1)
            method = m_call.group(2)
            if receiver == "handle" and method in file_handle_skip:
                continue
            line_no = clean[: m_call.start()].count("\n") + 1
            close_idx = _scan_matching_paren(clean, m_call.end() - 1)
            if close_idx == -1:
                errors.append(
                    f"{rel}:{line_no}: unbalanced parentheses while inspecting Swift FFI call `{receiver}.{method}(...`"
                )
                continue
            if method not in protocol_methods:
                errors.append(
                    f"{rel}:{line_no}: Swift FFI call `{receiver}.{method}(...)` does not exist on `CoyoteMobileVaultProtocol`"
                )
                continue
            actual_labels = _parse_swift_call_labels(clean[m_call.end() : close_idx])
            expected_sets = protocol_methods[method]
            if actual_labels not in expected_sets:
                errors.append(
                    f"{rel}:{line_no}: Swift FFI call `{receiver}.{method}` label mismatch: got {actual_labels}, expected one of {sorted(expected_sets)}"
                )
        if init_signatures:
            for m_init_call in re.finditer(r"(?<![A-Za-z0-9_.])CoyoteMobileVault\s*\(", clean):
                line_no = clean[: m_init_call.start()].count("\n") + 1
                close_idx = _scan_matching_paren(clean, m_init_call.end() - 1)
                if close_idx == -1:
                    errors.append(
                        f"{rel}:{line_no}: unbalanced parentheses while inspecting `CoyoteMobileVault(...`"
                    )
                    continue
                actual_labels = _parse_swift_call_labels(clean[m_init_call.end() : close_idx])
                if actual_labels not in init_signatures:
                    errors.append(
                        f"{rel}:{line_no}: Swift FFI `CoyoteMobileVault(...)` init label mismatch: got {actual_labels}, expected one of {sorted(init_signatures)}"
                    )
        for free_fn, expected_sets in free_ffi_funcs.items():
            for m_call in re.finditer(
                rf"(?<![A-Za-z0-9_.]){re.escape(free_fn)}\s*\(", clean
            ):
                prefix = clean[max(0, m_call.start() - 12) : m_call.start()]
                if re.search(r"\bfunc\s+$", prefix):
                    continue
                line_no = clean[: m_call.start()].count("\n") + 1
                close_idx = _scan_matching_paren(clean, m_call.end() - 1)
                if close_idx == -1:
                    errors.append(
                        f"{rel}:{line_no}: unbalanced parentheses while inspecting Swift FFI call `{free_fn}(...`"
                    )
                    continue
                actual_labels = _parse_swift_call_labels(clean[m_call.end() : close_idx])
                if actual_labels not in expected_sets:
                    errors.append(
                        f"{rel}:{line_no}: Swift FFI call `{free_fn}` label mismatch: got {actual_labels}, expected one of {sorted(expected_sets)}"
                    )


def gate_7_workflows_and_packaging(root: pathlib.Path, errors: list[str]) -> None:
    for wf_name in ("ci.yml", "release.yml", "codeql.yml"):
        wf_path = root / ".github/workflows" / wf_name
        rel = wf_path.relative_to(root).as_posix()
        txt = wf_path.read_text(encoding="utf-8")
        inits = txt.count("git init --object-format=sha256")
        creds = txt.count('credential.helper ""')
        traps = txt.count("http.https://github.com/.extraheader")
        no_file = txt.count("protocol.file.allow=never")
        if inits == 0 or creds < inits or no_file < inits or traps < inits * 2:
            errors.append(
                f"{rel}: SHA-256 checkout hardening mismatch (inits={inits}, cred_helper={creds}, file_allow_never={no_file})"
            )
        check_workflow_reachable_runner_os(rel, txt, errors)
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

    for sh_rel in (
        "scripts/package-macos-dmg.sh",
        "scripts/package-linux-deb.sh",
        "scripts/build-browser-wasm.sh",
        "scripts/package-browser-extensions.sh",
        "scripts/generate-mobile-bindings.sh",
        "scripts/build-ios-xcframework.sh",
        "scripts/build-android-jni.sh",
    ):
        sh_path = root / sh_rel
        if sh_path.is_file() and "umask 022" not in sh_path.read_text(encoding="utf-8"):
            errors.append(f"{sh_rel}: missing `umask 022`")
    deb_txt = (root / "scripts/package-linux-deb.sh").read_text(encoding="utf-8")
    if "${DEBIAN_DIR}/md5sums" not in deb_txt or "coyote-nm-host" not in deb_txt:
        errors.append(
            "scripts/package-linux-deb.sh: must bundle `coyote-nm-host` and generate `${DEBIAN_DIR}/md5sums` before `dpkg-deb --build`"
        )
    dmg_txt = (root / "scripts/package-macos-dmg.sh").read_text(encoding="utf-8")
    if (
        "--internal-stage-touchid-helper" not in dmg_txt
        or "touchid_helper.macho" not in dmg_txt
        or "daemon_bytes.find(blob)" not in dmg_txt
        or "/usr/bin/clang" in dmg_txt
    ):
        errors.append(
            "scripts/package-macos-dmg.sh: must deterministically stage and subslice-verify the build.rs embedded Touch ID helper without recompiling via clang"
        )
    ps1_txt = (root / "scripts/package-windows-installer.ps1").read_text(encoding="utf-8")
    if (
        "taskkill.exe" not in ps1_txt
        or "coyoted.exe" not in ps1_txt
        or "coyote-nm-host.exe" not in ps1_txt
    ):
        errors.append(
            "scripts/package-windows-installer.ps1: NSIS installer must bundle and terminate running `coyoted.exe`, `coyote-nm-host.exe`, and `coyote-desktop.exe` before overwrite"
        )
    uninst_section = (
        ps1_txt.split('Section "Uninstall"', 1)[1]
        if 'Section "Uninstall"' in ps1_txt
        else ""
    )
    required_uninst_tokens = (
        "coyote-nm-host.exe",
        r"Coyote\NativeMessaging\chromium.com.coyotevault.nm.json",
        r"Coyote\NativeMessaging\firefox.com.coyotevault.nm.json",
        r'RMDir "`$LOCALAPPDATA\Coyote\NativeMessaging"',
        r'RMDir "`$LOCALAPPDATA\Coyote"',
        r'DeleteRegKey HKCU "Software\Google\Chrome\NativeMessagingHosts\com.coyotevault.nm"',
        r'DeleteRegKey HKCU "Software\Chromium\NativeMessagingHosts\com.coyotevault.nm"',
        r'DeleteRegKey HKCU "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.coyotevault.nm"',
        r'DeleteRegKey HKCU "Software\Microsoft\Edge\NativeMessagingHosts\com.coyotevault.nm"',
        r'DeleteRegKey HKCU "Software\Vivaldi\NativeMessagingHosts\com.coyotevault.nm"',
        r'DeleteRegKey HKCU "Software\Mozilla\NativeMessagingHosts\com.coyotevault.nm"',
        r'DeleteRegKey HKCU "Software\LibreWolf\NativeMessagingHosts\com.coyotevault.nm"',
    )
    if any(tok not in uninst_section for tok in required_uninst_tokens):
        errors.append(
            r'scripts/package-windows-installer.ps1: Section "Uninstall" must clean up `coyote-nm-host.exe`, `%LOCALAPPDATA%\Coyote\NativeMessaging\{chromium,firefox}.com.coyotevault.nm.json`, and all 7 HKCU `NativeMessagingHosts\com.coyotevault.nm` browser keys'
        )
    guardrails_txt = (root / "crates/vault-core/tests/architecture_guardrails.rs").read_text(
        encoding="utf-8"
    )
    if "fn read_lf(" not in guardrails_txt or guardrails_txt.count("fs::read_to_string(") != 1:
        errors.append(
            "crates/vault-core/tests/architecture_guardrails.rs: must route all text reads through `read_lf(...)` (`fs::read_to_string` count == 1) so Windows `core.autocrlf` CRLF checkouts never fail multi-line assertions"
        )

    # Cross-platform Chrome/Firefox & iOS/Android 1:1 parity gate (ADR-038).
    import json as _json

    chrome_manifest = _json.loads(
        (root / "apps/coyote-extension/manifest.json").read_text(encoding="utf-8")
    )
    firefox_manifest = _json.loads(
        (root / "apps/coyote-extension/manifest.firefox.json").read_text(encoding="utf-8")
    )
    for key in (
        "version",
        "homepage_url",
        "permissions",
        "icons",
        "commands",
        "content_scripts",
        "content_security_policy",
    ):
        if chrome_manifest.get(key) != firefox_manifest.get(key):
            errors.append(
                f"apps/coyote-extension/manifest.json vs manifest.firefox.json: mismatched `{key}` breaks Chrome/Firefox parity"
            )
    if chrome_manifest.get("action", {}).get("default_icon") != firefox_manifest.get(
        "action", {}
    ).get("default_icon"):
        errors.append(
            "apps/coyote-extension: `action.default_icon` mismatch between Chrome and Firefox manifests"
        )
    bg_js = (root / "apps/coyote-extension/background.js").read_text(encoding="utf-8")
    if (
        "Date.now() * 1000" in bg_js
        or "pairing_revoked" not in bg_js
        or '"copy_credential"' in bg_js
    ):
        errors.append(
            "apps/coyote-extension/background.js: must use serialized `+1` persistent `nextSeq` (never `Date.now() * 1000`), gate auto-unpair on `pairing_revoked`, and carry zero dead `copy_credential` aliases"
        )
    popup_css = (root / "apps/coyote-extension/popup.css").read_text(encoding="utf-8")
    content_js = (root / "apps/coyote-extension/content.js").read_text(encoding="utf-8")
    if "[hidden]" not in popup_css or "[hidden]" not in content_js or "clampI32(" not in content_js:
        errors.append(
            "apps/coyote-extension/{popup.css,content.js}: must declare `[hidden] { display: none !important; }` and clamp DOM coordinates via `clampI32(...)`"
        )
    ipc_src = read_rust_module_tree_text(
        root, "crates/vault-daemon/src/ipc.rs", "crates/vault-daemon/src/ipc"
    )
    if (
        "live_inner.clipboard.scrub_active()" in ipc_src
        or "run_command_stdin_null_io_with_timeout" not in ipc_src
    ):
        errors.append(
            "crates/vault-daemon/src/ipc(.rs|/*.rs): `on_lock_hook` must use `request_scrub_nonblocking()` (never blocking `scrub_active()` under `Session` lock) and clipboard helpers must use `run_command_stdin_null_io_with_timeout`"
        )
    uniffi_ctrl = read_rust_module_tree_text(
        root, "crates/vault-uniffi/src/controller.rs", "crates/vault-uniffi/src/controller"
    )
    if (
        "struct PortableContactCard" in uniffi_ctrl
        or ".list_summaries(" in uniffi_ctrl
        or "let _ = seal_authenticated_slot_stamp(" in uniffi_ctrl
    ):
        errors.append(
            "crates/vault-uniffi/src/controller.rs: must use canonical `RecipientKeyBundle`, Jetsam-safe `visit_summaries_streaming` (never `.list_summaries(`), and `sync_or_wipe_authenticated_slot_stamp` on Keystore stamp writes"
        )
    ios_vm = (
        root / "apps/coyote-ios/CoyoteVault/ViewModel/CoyoteMobileViewModel.swift"
    ).read_text(encoding="utf-8")
    if "fatalError(" in ios_vm or "Data(contentsOf: fileURL)" in ios_vm:
        errors.append(
            "apps/coyote-ios/CoyoteVault/ViewModel/CoyoteMobileViewModel.swift: `fatalError(` and unbounded main-thread `Data(contentsOf: fileURL)` are forbidden"
        )
    android_ks = (
        root
        / "apps/coyote-android/app/src/main/java/com/coyotevault/android/security/AndroidKeystoreStore.kt"
    ).read_text(encoding="utf-8")
    if "setUnlockedDeviceRequired(true)" not in android_ks:
        errors.append(
            "apps/coyote-android/.../AndroidKeystoreStore.kt: must enforce `setUnlockedDeviceRequired(true)`"
        )
    for kt_path in sorted(
        (root / "apps/coyote-android/app/src/main/java/com/coyotevault/android").rglob("*.kt")
    ):
        kt_txt = kt_path.read_text(encoding="utf-8")
        if "PasswordVisualTransformation(" in kt_txt and "KeyboardType.Password" not in kt_txt:
            errors.append(
                f"{kt_path.relative_to(root).as_posix()}: uses `PasswordVisualTransformation` without `KeyboardType.Password` IME learning protection"
            )

    # ADR-039 static invariants: authoritative PSL/IDNA2008 domain parsing (zero hardcoded
    # public-suffix lists), non-extractable IndexedDB WebCrypto `CryptoKey` pairing storage, and
    # Android browser APK SHA-256 certificate verification (`VERIFIED_BROWSER_SIGNERS`).
    for crate_rs in rust_files_under(root / "crates"):
        crate_txt = crate_rs.read_text(encoding="utf-8")
        for legacy_psl_tok in (
            "TWO_LABEL_PUBLIC_SUFFIXES",
            "THREE_LABEL_PUBLIC_SUFFIXES",
            "MULTI_LABEL_PUBLIC_SUFFIXES",
        ):
            if legacy_psl_tok in crate_txt:
                errors.append(
                    f"{crate_rs.relative_to(root).as_posix()}: hardcoded `{legacy_psl_tok}` is forbidden; use authoritative `psl` + `idna`"
                )
    if (
        "function openPairingKeyDb(" not in bg_js
        or "candidate.extractable === false" not in bg_js
        or re.search(r"subtle\.(?:importKey|generateKey)\([^)]*,\s*true\s*,", bg_js)
    ):
        errors.append(
            "apps/coyote-extension/background.js: must persist non-extractable (`extractable === false`) WebCrypto `CryptoKey` handles in IndexedDB (`openPairingKeyDb`)"
        )
    autofill_kt = (
        root
        / "apps/coyote-android/app/src/main/java/com/coyotevault/android/autofill/CoyoteAutofillService.kt"
    ).read_text(encoding="utf-8")
    if "VERIFIED_BROWSER_PACKAGES" in autofill_kt or "VERIFIED_BROWSER_SIGNERS" not in autofill_kt:
        errors.append(
            "apps/coyote-android/.../CoyoteAutofillService.kt: must verify browser APK SHA-256 signing certificates via `VERIFIED_BROWSER_SIGNERS` (never package-name-only `VERIFIED_BROWSER_PACKAGES`)"
        )
    gradle_props_path = root / "apps/coyote-android/gradle.properties"
    gradle_props_txt = (
        gradle_props_path.read_text(encoding="utf-8") if gradle_props_path.is_file() else ""
    )
    if (
        "android.useAndroidX=true" not in gradle_props_txt
        or "kotlin.daemon.jvmargs=-Xmx" not in gradle_props_txt
    ):
        errors.append(
            "apps/coyote-android/gradle.properties: must exist, enable `android.useAndroidX=true`, and size `kotlin.daemon.jvmargs=-Xmx...` for K2 + Compose + UniFFI compilation"
        )
    for kt_file in sorted(
        (root / "apps/coyote-android/app/src/main/java/com/coyotevault/android").rglob("*.kt")
    ):
        kt_txt = kt_file.read_text(encoding="utf-8")
        if re.search(r"\bby\s+remember\s*\([^)\n]*\?\.", kt_txt):
            errors.append(
                f"{kt_file.relative_to(root)}: lift nullable `?.` keys into a local `val` or draft class instead of `by remember(foo?.bar)` (avoids K2 FirDataFlowAnalyzer OOM)"
            )
    ci_yml = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    if "android-actions/setup-android" in ci_yml or "sdkmanager tools" in ci_yml:
        errors.append(
            ".github/workflows/ci.yml: android-app must provision Android SDK packages directly via preinstalled sdkmanager (never android-actions/setup-android requesting removed `tools`)"
        )
    icloud_swift = (
        root / "apps/coyote-ios/CoyoteVault/Sync/ICloudFolderTransport.swift"
    ).read_text(encoding="utf-8")
    if "|| values?.isUbiquitousItem == true" in icloud_swift:
        errors.append(
            "apps/coyote-ios/CoyoteVault/Sync/ICloudFolderTransport.swift: `hydrateUbiquitousFile` must verify exact `values?.fileSize == expectedBytes` without `|| values?.isUbiquitousItem == true` short-circuit"
        )
    ios_autofill_swift = (
        root / "apps/coyote-ios/AutoFillExtension/CredentialProviderViewController.swift"
    ).read_text(encoding="utf-8")
    if "func sanitizeBareDomain(" in ios_autofill_swift:
        errors.append(
            "apps/coyote-ios/AutoFillExtension/CredentialProviderViewController.swift: pre-FFI ASCII-only `sanitizeBareDomain` is forbidden; delegate IDNA/origin canonicalization to Rust `canonicalizeAutofillOrigin`"
        )
    if "fun isSanitizedWebDomain(" in autofill_kt:
        errors.append(
            "apps/coyote-android/.../CoyoteAutofillService.kt: pre-FFI ASCII-only `isSanitizedWebDomain` is forbidden; delegate IDNA/origin canonicalization to Rust `canonicalizeAutofillOrigin`"
        )
    app_gradle_txt = (root / "apps/coyote-android/app/build.gradle.kts").read_text(
        encoding="utf-8"
    )
    m_compile_sdk = re.search(r"\bcompileSdk\s*=\s*(\d+)", app_gradle_txt)
    m_target_sdk = re.search(r"\btargetSdk\s*=\s*(\d+)", app_gradle_txt)
    if (
        not m_compile_sdk
        or int(m_compile_sdk.group(1)) < 36
        or not m_target_sdk
        or int(m_target_sdk.group(1)) < 36
        or "androidx.documentfile:documentfile" in app_gradle_txt
    ):
        errors.append(
            "apps/coyote-android/app/build.gradle.kts: must target Google Play Android 16+ (`compileSdk >= 36`, `targetSdk >= 36`) and omit unused `androidx.documentfile:documentfile`"
        )
    for snap_rel in (
        "crates/vault-daemon/src/main.rs",
        "crates/vault-cli/src/main.rs",
        "crates/vault-nm-host/src/main.rs",
    ):
        snap_txt = (root / snap_rel).read_text(encoding="utf-8")
        if "fn is_confined_linux_snap(" in snap_txt and "/proc/self/cgroup" not in snap_txt:
            errors.append(
                f"{snap_rel}: `is_confined_linux_snap()` must verify both `/proc/self/exe` and `/proc/self/cgroup`"
            )
        if "WinBuiltinAdministratorsSid" in snap_txt:
            errors.append(
                f"{snap_rel}: Windows process DACL must not grant `PROCESS_ALL_ACCESS` to `WinBuiltinAdministratorsSid`"
            )
    android_jni_script = (root / "scripts/build-android-jni.sh").read_text(encoding="utf-8")
    if (
        "CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS" not in android_jni_script
        or "CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS" not in android_jni_script
        or "max-page-size=16384" not in android_jni_script
    ):
        errors.append(
            "scripts/build-android-jni.sh: must pass `-Wl,-z,max-page-size=16384` for both `aarch64-linux-android` and `x86_64-linux-android` to satisfy Google Play 16 KB ELF alignment"
        )
    wasm_path = root / "apps/coyote-extension/wasm/coyote_browser_wasm.wasm"
    if wasm_path.is_file():
        wasm_bytes = wasm_path.read_bytes()
        for leaked in (b"/Users/", b"/home/", b"C:\\Users\\"):
            if leaked in wasm_bytes:
                errors.append(
                    f"apps/coyote-extension/wasm/coyote_browser_wasm.wasm: leaked host path `{leaked.decode('ascii', 'ignore')}`; rebuild via scripts/build-browser-wasm.sh"
                )
    kt_app_root = root / "apps/coyote-android/app/src/main/java/com/coyotevault"
    if kt_app_root.is_dir():
        for kt_file in sorted(kt_app_root.rglob("*.kt")):
            kt_txt = kt_file.read_text(encoding="utf-8")
            if re.search(r"^\s*import\s+uniffi\.coyote_mobile\.\*\s*$", kt_txt, re.M):
                continue
            imported_syms = set(
                re.findall(r"^\s*import\s+uniffi\.coyote_mobile\.([A-Za-z0-9_]+)\s*$", kt_txt, re.M)
            )
            local_decls = set(
                re.findall(
                    r"\b(?:class|interface|object|enum\s+class|data\s+class|typealias)\s+(Mobile[A-Z][A-Za-z0-9_]*|CoyoteMobileVault)\b",
                    kt_txt,
                )
            )
            code_only = re.sub(r"//[^\n]*", "", kt_txt)
            code_only = re.sub(r"/\*.*?\*/", "", code_only, flags=re.S)
            code_only = re.sub(r'"(?:\\.|[^"\\])*"', '""', code_only)
            code_only = re.sub(r"^\s*import\s+[^\n]+$", "", code_only, flags=re.M)
            used_syms = set(
                re.findall(
                    r"(?<![A-Za-z0-9_.])(Mobile[A-Z][A-Za-z0-9_]*|CoyoteMobileVault)\b",
                    code_only,
                )
            )
            missing = sorted(used_syms - imported_syms - local_decls)
            if missing:
                errors.append(
                    f"{kt_file.relative_to(root)}: missing `import uniffi.coyote_mobile.*` for {', '.join(missing)}"
                )

    # Post-audit v0.2.10 static bug-class & No-Xcode Swift FFI signature guards:
    check_ios_swift_ffi_signatures(root, errors)

    ios_autofill_clean = strip_swift_comments_and_strings(ios_autofill_swift)
    if (
        not re.search(
            r"\bfunc\s+prepareCredentialList\s*\([^)]*\brequestParameters(?:\s+[A-Za-z_][A-Za-z0-9_]*)?\s*:\s*(?:AuthenticationServices\.)?ASPasskeyCredentialRequestParameters\b",
            ios_autofill_clean,
            re.S,
        )
        or ".supportedAlgorithms" not in ios_autofill_clean
        or ".excludedCredentials" not in ios_autofill_clean
        or "syncPasskeyCredentialIdentityStore" not in ios_autofill_clean
        or ".milliseconds(800)" not in ios_autofill_clean
    ):
        errors.append(
            "apps/coyote-ios/AutoFillExtension/CredentialProviderViewController.swift: must implement `prepareCredentialList(for:requestParameters: ASPasskeyCredentialRequestParameters)`, inspect `.supportedAlgorithms`/`.excludedCredentials`, sync QuickType identities via `syncPasskeyCredentialIdentityStore`, and use `.milliseconds(800)` XPC registration fallback"
        )

    webauthn_page_clean = _strip_js_comments(
        (root / "apps/coyote-extension/webauthn_page.js").read_text(encoding="utf-8")
    )
    if (
        not (
            re.search(r"\bObject\.(?:create|setPrototypeOf)\s*\(", webauthn_page_clean)
            or (
                "Object.create" in webauthn_page_clean
                and re.search(r"\bobjectCreate\s*\(", webauthn_page_clean)
            )
        )
        or not re.search(r"\bPublicKeyCredential\??\.prototype\b", webauthn_page_clean)
        or not re.search(
            r"\bAuthenticatorAttestationResponse\??\.prototype\b", webauthn_page_clean
        )
        or not re.search(
            r"\bAuthenticatorAssertionResponse\??\.prototype\b", webauthn_page_clean
        )
        or not re.search(
            r"excludeCredentialIds\.length\s*>\s*64\s*\)\s*\{\s*return\s+origCreate\s*\(",
            webauthn_page_clean,
            re.S,
        )
        or not re.search(
            r"allowCredentialIds\.length\s*>\s*64\s*\)\s*\{\s*return\s+origGet\s*\(",
            webauthn_page_clean,
            re.S,
        )
    ):
        errors.append(
            "apps/coyote-extension/webauthn_page.js: must bind WebIDL prototypes via `Object.create(` and pass `excludeCredentialIds.length > 64` / `allowCredentialIds.length > 64` cleanly through to `origCreate(` / `origGet(`"
        )

    content_js_clean = _strip_js_comments(
        (root / "apps/coyote-extension/content.js").read_text(encoding="utf-8")
    )
    m_unpaired = re.search(r"const\s+isUnpairedOrMissing\s*=[^;]+;", content_js_clean, re.S)
    if (
        not m_unpaired
        or '"daemon_offline"' not in m_unpaired.group(0)
        or len(
            re.findall(
                r'code\s*===\s*"invalid_input"\s*\|\|[^\{]+\{\s*finishPasskeyReply\([^)]*domErrorName:\s*"SecurityError"',
                content_js_clean,
                re.S,
            )
        )
        < 2
    ):
        errors.append(
            "apps/coyote-extension/content.js: `isUnpairedOrMissing` must include `daemon_offline`, and both get/create must return `domErrorName: \"SecurityError\"` on `invalid_input`/`ineligible_tab`"
        )

    browser_handlers_path = root / "crates/vault-daemon/src/ipc/browser_handlers.rs"
    browser_handlers_raw = browser_handlers_path.read_text(encoding="utf-8")
    m_list_pk = re.search(
        r"fn\s+browser_list_passkey_candidates\b.*?^pub\(super\)\s+fn\s+browser_create_passkey\b",
        browser_handlers_raw,
        re.S | re.M,
    )
    if (
        not m_list_pk
        or "verify_rp_id_for_origin" not in m_list_pk.group(0)
        or m_list_pk.group(0).find("verify_rp_id_for_origin")
        > m_list_pk.group(0).find("lock_session(")
        or "VaultError::Crypto(" not in m_list_pk.group(0)
    ):
        errors.append(
            "crates/vault-daemon/src/ipc/browser_handlers.rs: `browser_list_passkey_candidates` must call `verify_rp_id_for_origin` before `lock_session(` and map invalid `rpId` to `VaultError::Crypto(` (`DaemonErrorKind::InvalidInput`)"
        )

    summary_index_path = root / "crates/vault-daemon/src/summary_index.rs"
    summary_index_raw = summary_index_path.read_text(encoding="utf-8")
    summary_index_lines = summary_index_raw.splitlines()
    summary_index_code = strip_rust_non_code_lines(summary_index_raw)
    summary_index_tests = find_cfg_test_lines(summary_index_lines, summary_index_code)
    summary_index_non_test = "\n".join(
        cln
        for idx, cln in enumerate(summary_index_code)
        if idx not in summary_index_tests
    )
    m_ssh_find = re.search(
        r"pub\s+fn\s+find_ssh_agent_key_by_blob\b.*?^\s*pub\s+fn\s+match_passkey_candidates\b",
        summary_index_non_test,
        re.S | re.M,
    )
    ssh_find_compact = re.sub(r"\s+", "", m_ssh_find.group(0)) if m_ssh_find else ""
    if "!req&&s.require_step_up{(s.id,true)}" not in ssh_find_compact:
        errors.append(
            "crates/vault-daemon/src/summary_index.rs: `find_ssh_agent_key_by_blob` must switch matched `item_id` to `(s.id, true)` when `!req && s.require_step_up`"
        )

    passkey_activity_clean = _strip_kotlin_comments_and_strings(
        (
            root
            / "apps/coyote-android/app/src/main/java/com/coyotevault/android/autofill/PasskeyAuthActivity.kt"
        ).read_text(encoding="utf-8")
    )
    if (
        not re.search(r"\bGetPublicKeyCredentialDomException\s*\(", passkey_activity_clean)
        or not re.search(r"\bCreatePublicKeyCredentialDomException\s*\(", passkey_activity_clean)
        or not re.search(r"\bSecurityError\s*\(\s*\)", passkey_activity_clean)
        or not re.search(r"\bselectMatchingOption\s*\(", passkey_activity_clean)
        or "EXTRA_OPTION_REQUEST_SHA256" not in passkey_activity_clean
        or "EXTRA_OPTION_INDEX" not in passkey_activity_clean
    ):
        errors.append(
            "apps/coyote-android/.../PasskeyAuthActivity.kt: must call `selectMatchingOption(` with `EXTRA_OPTION_REQUEST_SHA256`/`EXTRA_OPTION_INDEX` and construct `GetPublicKeyCredentialDomException`/`CreatePublicKeyCredentialDomException` with `SecurityError()` on unverified origins"
        )

    cred_provider_clean = _strip_kotlin_comments_and_strings(
        (
            root
            / "apps/coyote-android/app/src/main/java/com/coyotevault/android/autofill/CoyoteCredentialProviderService.kt"
        ).read_text(encoding="utf-8")
    )
    if (
        not re.search(r"\bAuthenticationAction\s*\(", cred_provider_clean)
        or not re.search(r"\bmayHavePasskeyForRp\s*\(", cred_provider_clean)
        or not re.search(r"\bGetPublicKeyCredentialDomException\s*\(", cred_provider_clean)
        or not re.search(r"\bCreatePublicKeyCredentialDomException\s*\(", cred_provider_clean)
        or not re.search(r"\bSecurityError\s*\(\s*\)", cred_provider_clean)
        or "EXTRA_OPTION_REQUEST_SHA256" not in cred_provider_clean
        or "EXTRA_OPTION_INDEX" not in cred_provider_clean
        or not re.search(
            r"(?:(?<!!)!\s*\(*\s*[A-Za-z_][A-Za-z0-9_]*(?:\s*\([^)]*\)|\s*[?!]*\.\s*[A-Za-z_][A-Za-z0-9_]*)*\s*[?!]*\.\s*vaultExists\b|\bvaultExists\s*(?:!=\s*true|==\s*false))",
            cred_provider_clean,
        )
    ):
        errors.append(
            "apps/coyote-android/.../CoyoteCredentialProviderService.kt: must gate on `!status.vaultExists`, check `mayHavePasskeyForRp`, emit `EXTRA_OPTION_REQUEST_SHA256`/`EXTRA_OPTION_INDEX`, construct `SecurityError()` DOM exceptions on unverified origins, and use `AuthenticationAction` when locked"
        )

    app_gradle_clean = _strip_kotlin_comments_and_strings(app_gradle_txt)
    if not re.search(
        r"\ballWarningsAsErrors\s*(?:=\s*true|\.\s*set\s*\(\s*true\s*\))",
        app_gradle_clean,
    ):
        errors.append(
            "apps/coyote-android/app/build.gradle.kts: must enable `allWarningsAsErrors = true` in `kotlinOptions`"
        )

    ssh_agent_path = root / "crates/vault-daemon/src/ssh_agent.rs"
    ssh_agent_raw = ssh_agent_path.read_text(encoding="utf-8")
    ssh_agent_lines = ssh_agent_raw.splitlines()
    ssh_agent_code = strip_rust_non_code_lines(ssh_agent_raw)
    ssh_agent_tests = find_cfg_test_lines(ssh_agent_lines, ssh_agent_code)
    ssh_agent_no_comments_lines = _strip_rust_comments_keep_strings(ssh_agent_raw).splitlines()
    ssh_agent_non_test = "\n".join(
        ln
        for idx, ln in enumerate(ssh_agent_no_comments_lines)
        if idx not in ssh_agent_tests
    )
    if (
        not re.search(r"(?i)WaitForConnectionAsync", ssh_agent_non_test)
        or not re.search(r"(?i)GetProcessById\s*\(\s*\$\w+\s*\)", ssh_agent_non_test)
        or "WellKnownSidType.NetworkSid" not in ssh_agent_non_test
        or "AccessControlType.Deny" not in ssh_agent_non_test
        or re.search(r"(?i)['\"]InOut['\"]\s*,\s*1\b", ssh_agent_non_test)
        or re.search(r"(?i)\.WaitForConnection\s*\(\s*\)", ssh_agent_non_test)
    ):
        errors.append(
            "crates/vault-daemon/src/ssh_agent.rs: Windows pipe relay must use `WaitForConnectionAsync`, `$parentPid` liveness polling, `WellKnownSidType.NetworkSid` `AccessControlType.Deny` SMB protection, and multi-instance capacity"
        )

    passkey_rs_path = root / "crates/vault-core/src/passkey.rs"
    passkey_lines = passkey_rs_path.read_text(encoding="utf-8").splitlines()
    passkey_code = strip_rust_non_code_lines("\n".join(passkey_lines))
    passkey_tests = find_cfg_test_lines(passkey_lines, passkey_code)
    passkey_non_test_code = "\n".join(
        "" if idx in passkey_tests else cln for idx, cln in enumerate(passkey_code)
    )
    for m_seed in re.finditer(
        r"\blet\s+(?:mut\s+)?[A-Za-z_][A-Za-z0-9_]*\s*:\s*\[\s*u8\s*;\s*32\s*\]|<\s*\[\s*u8\s*;\s*32\s*\]\s*>::try_from",
        passkey_non_test_code,
    ):
        line_no = passkey_non_test_code[: m_seed.start()].count("\n") + 1
        errors.append(
            f"crates/vault-core/src/passkey.rs:{line_no}: unzeroized stack `[u8; 32]` key-seed binding is forbidden; wrap in `Zeroizing::new([0u8; 32])`"
        )

    drop_share_path = root / "crates/vault-core/src/drop_share.rs"
    drop_share_raw = drop_share_path.read_text(encoding="utf-8")
    drop_share_lines = drop_share_raw.splitlines()
    drop_share_code = strip_rust_non_code_lines(drop_share_raw)
    drop_share_tests = find_cfg_test_lines(drop_share_lines, drop_share_code)
    drop_share_non_test = "\n".join(
        cln for idx, cln in enumerate(drop_share_code) if idx not in drop_share_tests
    )
    m_drop_from = re.search(
        r"pub\s+fn\s+from_record\b.*?pub\s+fn\s+validate\b",
        drop_share_non_test,
        re.S,
    )
    m_drop_validate = re.search(
        r"pub\s+fn\s+validate\b.*?^\}",
        drop_share_non_test,
        re.S | re.M,
    )
    if (
        not m_drop_from
        or "CustomFieldKind::ItemLink" not in m_drop_from.group(0)
        or not m_drop_validate
        or "CustomFieldKind::ItemLink" not in m_drop_validate.group(0)
    ):
        errors.append(
            "crates/vault-core/src/drop_share.rs: `CoyoteDropPayload::from_record` must strip `CustomFieldKind::ItemLink` and `CoyoteDropPayload::validate` must reject `CustomFieldKind::ItemLink`"
        )

    sharing_files_path = root / "crates/vault-uniffi/src/controller/sharing_files.rs"
    sharing_files_raw = sharing_files_path.read_text(encoding="utf-8")
    sharing_files_lines = sharing_files_raw.splitlines()
    sharing_files_code = strip_rust_non_code_lines(sharing_files_raw)
    sharing_files_tests = find_cfg_test_lines(sharing_files_lines, sharing_files_code)
    sharing_files_non_test = "\n".join(
        cln for idx, cln in enumerate(sharing_files_code) if idx not in sharing_files_tests
    )
    for fn_name in (
        "create_coyote_drop_for_contact_impl",
        "create_coyote_drop_with_passphrase_impl",
    ):
        m_fn = re.search(
            rf"fn\s+{fn_name}\b.*?(?:pub\(super\)\s+fn\s+|^\}})",
            sharing_files_non_test,
            re.S | re.M,
        )
        body = m_fn.group(0) if m_fn else ""
        pos_pre = body.find("verify_drop_source_item_pre_charge(")
        pos_vel = body.find("check_and_record_velocity_guard(")
        if (
            pos_pre < 0
            or pos_vel < 0
            or pos_pre > pos_vel
            or "record.trashed_at_unix.is_some()" not in body
        ):
            errors.append(
                f"crates/vault-uniffi/src/controller/sharing_files.rs: `{fn_name}` must verify item existence/Trash pre-charge before `check_and_record_velocity_guard` and re-check `record.trashed_at_unix.is_some()`"
            )

    ios_workspace_raw = (
        root / "apps/coyote-ios/CoyoteVault/Views/VaultWorkspaceView.swift"
    ).read_text(encoding="utf-8")
    def _extract_brace_block(src: str, header_regex: str) -> str:
        m_hdr = re.search(header_regex, src)
        if not m_hdr:
            return ""
        open_idx = src.find("{", m_hdr.end() - 1)
        if open_idx < 0:
            return ""
        depth = 0
        for pos in range(open_idx, len(src)):
            ch = src[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return src[m_hdr.start() : pos + 1]
        return ""

    ios_workspace_clean = strip_swift_comments_and_strings(ios_workspace_raw)
    for swift_drop_call in (
        "openCoyoteDrop(",
        "createCoyoteDropWithPassphrase(",
        "createCoyoteDropForContact(",
        "saveOpenedCoyoteDrop(",
    ):
        if swift_drop_call not in ios_workspace_clean:
            errors.append(
                f"apps/coyote-ios/CoyoteVault/Views/VaultWorkspaceView.swift: missing `{swift_drop_call}` Coyote Drop UI wiring"
            )
    ios_create_sheet = _extract_brace_block(
        ios_workspace_clean, r"struct\s+CoyoteDropCreateSheet\b[^{]*\{"
    )
    ios_open_sheet = _extract_brace_block(
        ios_workspace_clean, r"struct\s+CoyoteDropOpenSheet\b[^{]*\{"
    )
    if (
        not ios_create_sheet
        or "scenePhase" not in ios_create_sheet
        or "nextPhase == .background" not in ios_create_sheet
        or ".onChange(of: mode)" not in ios_create_sheet
        or ".onChange(of: ttl)" not in ios_create_sheet
        or ".onChange(of: recipientContactJson)" not in ios_create_sheet
        or ".onChange(of: senderNote)" not in ios_create_sheet
        or "createdDrop = nil" not in ios_create_sheet
    ):
        errors.append(
            "apps/coyote-ios/CoyoteVault/Views/VaultWorkspaceView.swift: `CoyoteDropCreateSheet` must scrub on `scenePhase == .background` and clear stale `createdDrop` on mode/TTL/contact/note change"
        )
    if (
        not ios_open_sheet
        or "scenePhase" not in ios_open_sheet
        or "nextPhase == .background" not in ios_open_sheet
        or "openedDrop = nil" not in ios_open_sheet
    ):
        errors.append(
            "apps/coyote-ios/CoyoteVault/Views/VaultWorkspaceView.swift: `CoyoteDropOpenSheet` must scrub `openedDrop`/inputs on `scenePhase == .background`"
        )
    ios_onboarding_clean = strip_swift_comments_and_strings(
        (root / "apps/coyote-ios/CoyoteVault/Views/OnboardingAndUnlockView.swift").read_text(
            encoding="utf-8"
        )
    )
    ios_onboarding_struct = _extract_brace_block(
        ios_onboarding_clean, r"struct\s+OnboardingAndUnlockView\b[^{]*\{"
    )
    if (
        not ios_onboarding_struct
        or "scenePhase" not in ios_onboarding_struct
        or "nextPhase == .background" not in ios_onboarding_struct
        or "showLockedCoyoteDropSheet = false" not in ios_onboarding_struct
    ):
        errors.append(
            "apps/coyote-ios/CoyoteVault/Views/OnboardingAndUnlockView.swift: must dismiss `showLockedCoyoteDropSheet` on `scenePhase == .background`"
        )

    android_portability_path = (
        root
        / "apps/coyote-android/app/src/main/java/com/coyotevault/android/ui/VaultPortabilityScreens.kt"
    )
    if not android_portability_path.is_file():
        errors.append(
            "apps/coyote-android/.../VaultPortabilityScreens.kt: extracted portability/Coyote Drop UI file is missing"
        )
    else:
        android_portability_clean = _strip_kotlin_comments_and_strings(
            android_portability_path.read_text(encoding="utf-8")
        )
        for kt_drop_call in (
            "openCoyoteDrop(",
            "createCoyoteDropWithPassphrase(",
            "createCoyoteDropForContact(",
            "saveOpenedCoyoteDrop(",
        ):
            if kt_drop_call not in android_portability_clean:
                errors.append(
                    f"apps/coyote-android/.../VaultPortabilityScreens.kt: missing `{kt_drop_call}` Coyote Drop UI wiring"
                )
        kt_create = _extract_brace_block(
            android_portability_clean, r"fun\s+CoyoteDropCreateDialog\b[^{]*\{"
        )
        kt_open = _extract_brace_block(
            android_portability_clean, r"fun\s+CoyoteDropOpenDialog\b[^{]*\{"
        )
        if (
            not kt_create
            or "Lifecycle.Event.ON_STOP" not in kt_create
            or "!viewModel.isExternalDocumentPickerActive()" not in kt_create
            or kt_create.count("clearCreatedDropOutput()") < 6
        ):
            errors.append(
                "apps/coyote-android/.../VaultPortabilityScreens.kt: `CoyoteDropCreateDialog` must scrub on `ON_STOP` and clear stale `createdDrop` on mode/TTL/contact/note changes"
            )
        if (
            not kt_open
            or "Lifecycle.Event.ON_STOP" not in kt_open
            or "!viewModel.isExternalDocumentPickerActive()" not in kt_open
            or "openedDrop = null" not in kt_open
        ):
            errors.append(
                "apps/coyote-android/.../VaultPortabilityScreens.kt: `CoyoteDropOpenDialog` must scrub `openedDrop`/inputs on `ON_STOP`"
            )

    android_main_clean = _strip_kotlin_comments_and_strings(
        (
            root
            / "apps/coyote-android/app/src/main/java/com/coyotevault/android/ui/MainActivity.kt"
        ).read_text(encoding="utf-8")
    )
    kt_onboarding_fn = _extract_brace_block(
        android_main_clean, r"fun\s+OnboardingAndUnlockScreen\b[^{]*\{"
    )
    if (
        not kt_onboarding_fn
        or "Lifecycle.Event.ON_STOP" not in kt_onboarding_fn
        or "!viewModel.isExternalDocumentPickerActive()" not in kt_onboarding_fn
        or "showLockedCoyoteDropDialog = false" not in kt_onboarding_fn
    ):
        errors.append(
            "apps/coyote-android/.../MainActivity.kt: `OnboardingAndUnlockScreen` must dismiss `showLockedCoyoteDropDialog` on non-picker `ON_STOP`"
        )

    desktop_clipboard_rs = "\n".join(
        strip_rust_non_code_lines(
            (root / "apps/coyote-desktop/src-tauri/src/clipboard.rs").read_text(
                encoding="utf-8"
            )
        )
    )
    copy_secret_fn = _extract_brace_block(
        desktop_clipboard_rs, r"async\s+fn\s+copy_secret\b[^{]*\{"
    )
    if (
        not copy_secret_fn
        or "require_unlocked_session(&state)?" not in copy_secret_fn
        or "is_authorized_locked_drop_secret(&secret)" not in copy_secret_fn
    ):
        errors.append(
            "apps/coyote-desktop/src-tauri/src/clipboard.rs: `copy_secret` must enforce `require_unlocked_session(&state)?` by default and restrict locked drop copies to `is_authorized_locked_drop_secret(&secret)`"
        )

    desktop_session_ui = (
        root / "apps/coyote-desktop/ui/modules/workspace_session_ui.js"
    ).read_text(encoding="utf-8")
    m_outage_fn = re.search(
        r"export\s+function\s+hideRevealedReadOnlySecretsForOutage\b.*?^\}",
        desktop_session_ui,
        re.S | re.M,
    )
    if (
        not m_outage_fn
        or '"coyote-drop-create-modal"' not in m_outage_fn.group(0)
        or '"coyote-drop-open-modal"' not in m_outage_fn.group(0)
        or "scrubCoyoteDropModals()" not in m_outage_fn.group(0)
    ):
        errors.append(
            "apps/coyote-desktop/ui/modules/workspace_session_ui.js: `hideRevealedReadOnlySecretsForOutage` must close or scrub active Coyote Drop modals"
        )

    desktop_folders_ui = (
        root / "apps/coyote-desktop/ui/modules/folders_sharing_ui.js"
    ).read_text(encoding="utf-8")
    m_drop_args_fn = re.search(
        r"export\s+function\s+buildAddItemArgsFromDropPayload\b.*?^\}",
        desktop_folders_ui,
        re.S | re.M,
    )
    if not m_drop_args_fn:
        errors.append(
            "apps/coyote-desktop/ui/modules/folders_sharing_ui.js: missing `buildAddItemArgsFromDropPayload`"
        )
    else:
        drop_args_body = m_drop_args_fn.group(0)
        for req_expr in (
            "card_number: rawDetails.card_number || null",
            "cvv: rawDetails.cvv || null",
            "pin: rawDetails.pin || null",
            "id_number: rawDetails.id_number || null",
            "private_key: rawDetails.private_key || null",
            "expiry_month: rawDetails.expiry_month ?? null",
            "expiry_year: rawDetails.expiry_year ?? null",
            "expires_at_unix: rawDetails.expires_at_unix ?? null",
        ):
            if req_expr not in drop_args_body:
                errors.append(
                    f"apps/coyote-desktop/ui/modules/folders_sharing_ui.js: `buildAddItemArgsFromDropPayload` must contain `{req_expr}`"
                )

    desktop_index_html = (root / "apps/coyote-desktop/ui/index.html").read_text(
        encoding="utf-8"
    )
    desktop_app_js = (root / "apps/coyote-desktop/ui/app.js").read_text(encoding="utf-8")
    if 'id="auth-open-coyote-drop"' not in desktop_index_html:
        errors.append(
            'apps/coyote-desktop/ui/index.html: `#auth-view` must expose `id="auth-open-coyote-drop"` secondary button'
        )
    if (
        'byId("auth-open-coyote-drop").addEventListener("click", openCoyoteDropOpenModal)'
        not in desktop_app_js
        or 'byId("drop-create-ttl")?.addEventListener("change", clearCoyoteDropCreateOutput)'
        not in desktop_app_js
        or "clearCoyoteDropCreateOutput();" not in desktop_app_js
    ):
        errors.append(
            "apps/coyote-desktop/ui/app.js: must bind `#auth-open-coyote-drop` to `openCoyoteDropOpenModal` and clear stale sealed drop output on `#drop-create-mode` & `#drop-create-ttl` changes"
        )

    secret_inject_path = root / "crates/vault-cli/src/secret_inject.rs"
    secret_inject_raw = secret_inject_path.read_text(encoding="utf-8")
    secret_inject_lines = secret_inject_raw.splitlines()
    secret_inject_code = strip_rust_non_code_lines(secret_inject_raw)
    secret_inject_tests = find_cfg_test_lines(secret_inject_lines, secret_inject_code)
    secret_inject_non_test = "\n".join(
        cln for idx, cln in enumerate(secret_inject_code) if idx not in secret_inject_tests
    )
    if (
        "cfg!(windows)" not in secret_inject_non_test
        or ".to_ascii_uppercase()" not in secret_inject_non_test
    ):
        errors.append(
            "crates/vault-cli/src/secret_inject.rs: `--env` duplicate detection must normalize keys with `to_ascii_uppercase()` under `cfg!(windows)`"
        )


def emit_delta_brief(root: pathlib.Path) -> None:
    diff_out = subprocess.check_output(
        ["git", "diff", "HEAD", "--unified=0"],
        cwd=root,
        text=True,
        encoding="utf-8",
    )
    if not diff_out.strip():
        diff_out = subprocess.check_output(
            ["git", "diff", "HEAD~1", "HEAD", "--unified=0"],
            cwd=root,
            text=True,
            encoding="utf-8",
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

    print("\n=== 6-DOMAIN DELTA AUDIT BRIEF (Changed Symbols & Cross-FFI Callers) ===")
    changed_symbols: list[tuple[str, str, int]] = []
    for rel, touched_lines in sorted(changed_files.items()):
        full = root / rel
        if not full.is_file() or not touched_lines:
            print(f"- {rel} (deleted or header-only)")
            continue
        full_text = full.read_text(encoding="utf-8")
        lines = full_text.splitlines()
        fns_in_file: list[str] = []
        if rel.endswith(".rs"):
            code_lines = strip_rust_non_code_lines(full_text)
            for idx, ln in enumerate(code_lines):
                fn = extract_rust_fn_name(ln)
                if not fn:
                    continue
                end = scan_rust_item_end(code_lines, idx) + 1
                if not any("{" in code_lines[k] for k in range(idx, min(end, len(code_lines)))):
                    continue
                if any((k + 1) in touched_lines for k in range(idx, end)):
                    fns_in_file.append(f"{fn} (L{idx + 1})")
                    changed_symbols.append((fn, rel, idx + 1))
        elif rel.endswith((".js", ".mjs")):
            for idx, ln in enumerate(lines):
                m = re.match(
                    r"^(?:export\s+)?(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(", ln
                )
                if m:
                    fn = m.group(1)
                    end = idx + 1
                    if not ln.rstrip().endswith("}"):
                        while end < len(lines) and lines[end].rstrip() != "}":
                            end += 1
                        end = min(len(lines), end + 1)
                    if any((k + 1) in touched_lines for k in range(idx, end)):
                        fns_in_file.append(f"{fn} (L{idx + 1})")
                        changed_symbols.append((fn, rel, idx + 1))
        elif rel.endswith((".swift", ".kt")):
            kw_pat = (
                r"^\s*(?:@[A-Za-z0-9_]+\s+)*(?:public|internal|private|fileprivate|open|static|override|final|suspend|inline|\s)*func\s+([A-Za-z0-9_]+)\s*[<(]"
                if rel.endswith(".swift")
                else r"^\s*(?:@[A-Za-z0-9_]+\s+)*(?:public|internal|private|protected|override|suspend|inline|operator|\s)*fun\s+([A-Za-z0-9_]+)\s*[<(]"
            )
            decl_indices = [
                (idx, m.group(1))
                for idx, ln in enumerate(lines)
                if (m := re.match(kw_pat, ln))
            ]
            for d_pos, (idx, fn) in enumerate(decl_indices):
                end = (
                    decl_indices[d_pos + 1][0]
                    if d_pos + 1 < len(decl_indices)
                    else len(lines)
                )
                if any((k + 1) in touched_lines for k in range(idx, end)):
                    fns_in_file.append(f"{fn} (L{idx + 1})")
                    changed_symbols.append((fn, rel, idx + 1))
        elif rel.startswith(".github/workflows/") and rel.endswith(".yml"):
            job_decls = [
                (idx, m.group(1))
                for idx, ln in enumerate(lines)
                if (m := re.match(r"^  ([A-Za-z0-9_-]+):\s*$", ln))
            ]
            for j_pos, (idx, jname) in enumerate(job_decls):
                end = (
                    job_decls[j_pos + 1][0]
                    if j_pos + 1 < len(job_decls)
                    else len(lines)
                )
                if any((k + 1) in touched_lines for k in range(idx, end)):
                    fns_in_file.append(f"job:{jname} (L{idx + 1})")
        summary = ", ".join(fns_in_file[:14]) + (
            f" (+{len(fns_in_file) - 14} more)" if len(fns_in_file) > 14 else ""
        )
        print(f"- {rel}: {summary or 'constants/types/tests'}")

    if changed_symbols:
        print("\nDirect Call-Site Sample Across All 6 Surfaces (top 24 modified symbols):")
        all_code_files = (
            rust_files_under(root / "crates")
            + rust_files_under(root / "apps/coyote-desktop/src-tauri")
            + sorted((root / "apps/coyote-desktop/ui").rglob("*.js"))
            + sorted((root / "apps/coyote-extension").rglob("*.js"))
            + [
                p
                for p in sorted((root / "apps/coyote-ios").rglob("*.swift"))
                if "Generated" not in p.parts
            ]
            + [
                p
                for p in sorted((root / "apps/coyote-android/app/src").rglob("*.kt"))
                if "uniffi" not in p.parts
            ]
        )
        cached_texts = {
            p.relative_to(root).as_posix(): p.read_text(encoding="utf-8").splitlines()
            for p in all_code_files
            if p.is_file()
        }
        seen_names: set[str] = set()
        for sym, origin_rel, origin_line in changed_symbols:
            if sym in seen_names or sym in ("new", "default", "drop", "from", "fmt"):
                continue
            seen_names.add(sym)
            if len(seen_names) > 24:
                break
            camel = _snake_to_camel(sym)
            names_to_match = {re.escape(sym), re.escape(camel)}
            pat = re.compile(rf"\b(?:{'|'.join(sorted(names_to_match))})\s*\(")
            hits: list[str] = []
            for c_rel, c_lines in cached_texts.items():
                for lno, cln in enumerate(c_lines, 1):
                    if c_rel == origin_rel and lno == origin_line:
                        continue
                    if pat.search(cln) and not cln.lstrip().startswith("//"):
                        hits.append(f"{c_rel}:{lno}")
                        if len(hits) >= 6:
                            break
                if len(hits) >= 6:
                    break
            print(
                f"  * {sym} ({origin_rel}:{origin_line}) <- {', '.join(hits) or 'entry/test-only'}"
            )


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

    if args.emit_delta_brief:
        emit_delta_brief(root)

    if errors:
        print(f"SELF-AUDIT FAILED ({len(errors)} violation(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"==> Static self-audit passed (7/7 gates green: {rust_fn_count} Rust fns, {js_fn_count} WebView JS fns)."
    )
    return 0


if __name__ == "__main__":
    os._exit(main())
