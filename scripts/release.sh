#!/usr/bin/env bash
# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0
#
# End-to-end local release automation for Coyote Vault.
#
# Usage:
#   ./scripts/release.sh <vX.Y.Z | X.Y.Z> [--skip-checks] [--prepare-only] [--tag-only] [--dry-run]
#
# Pipeline:
#   1. Validates SemVer tag, signing key, branch (`main`), clean working tree, tag/release
#      immutability, and crates.io index prerequisites (ensuring no brand-new crate is missing
#      from crates.io before OIDC Trusted Publishing runs).
#   2. Updates all 3 Cargo workspaces (root, isolated Tauri desktop, isolated UniFFI mobile),
#      tauri.conf.json, browser extension manifests, iOS/Android mobile manifests, UI smoke test,
#      architecture guardrails, CURRENT_ARCHITECTURE.md, README.md, and SECURITY.md, then refreshes
#      all three Cargo.lock files.
#   3. Runs the 10-stage `full-check.sh` gate (or fast fmt + guardrail checks with `--skip-checks`).
#   4. Stages explicit release file paths only, creates an SSH-signed commit (`git commit -S`),
#      and verifies the commit signature locally (`git verify-commit HEAD`).
#   5. Pushes `main` first and waits for GitHub Actions `CI` and `CodeQL` runs on that exact
#      commit SHA to complete 100% green (`success`).
#   6. Creates an SSH-signed annotated tag (`git tag -s vX.Y.Z`), verifies `git verify-tag`,
#      pushes `refs/tags/vX.Y.Z`, and watches the `Release` workflow to completion.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  ./scripts/release.sh <vX.Y.Z | X.Y.Z> [options]

Options:
  --skip-checks   Run fast fmt + architecture_guardrails checks instead of the full 10-stage suite
  --prepare-only  Bump versions, verify, and create the signed local commit without pushing or tagging
  --tag-only      Verify HEAD on origin/main has green CI + CodeQL, then sign/push tag and watch Release
  --dry-run       Run pre-flight & collision checks and preview target files without modifying disk/git
  -h, --help      Show this help message
EOF
}

RAW_TAG=""
SKIP_CHECKS=0
PREPARE_ONLY=0
TAG_ONLY=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-checks)
      SKIP_CHECKS=1
      shift
      ;;
    --prepare-only)
      PREPARE_ONLY=1
      shift
      ;;
    --tag-only)
      TAG_ONLY=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      printf 'Error: unknown flag: %s\n\n' "$1" >&2
      usage >&2
      exit 1
      ;;
    *)
      if [[ -n "$RAW_TAG" ]]; then
        printf 'Error: unexpected extra argument: %s\n\n' "$1" >&2
        usage >&2
        exit 1
      fi
      RAW_TAG="$1"
      shift
      ;;
  esac
done

if [[ -z "$RAW_TAG" ]]; then
  printf 'Error: missing target version/tag argument (e.g. v0.2.5).\n\n' >&2
  usage >&2
  exit 1
fi

if [[ "$PREPARE_ONLY" -eq 1 && "$TAG_ONLY" -eq 1 ]]; then
  printf 'Error: --prepare-only and --tag-only cannot be combined.\n' >&2
  exit 1
fi

VERSION="${RAW_TAG#v}"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  printf 'Error: version "%s" must match strict X.Y.Z SemVer (e.g. v0.2.5 or 0.2.5).\n' "$RAW_TAG" >&2
  exit 1
fi
TAG="v${VERSION}"

ROOT_DIR="$(git rev-parse --show-toplevel)"
cd "$ROOT_DIR"

RELEASE_FILES=(
  "Cargo.toml"
  "Cargo.lock"
  "crates/vault-integrations/Cargo.toml"
  "crates/vault-daemon/Cargo.toml"
  "crates/vault-cli/Cargo.toml"
  "crates/vault-nm-host/Cargo.toml"
  "crates/vault-uniffi/Cargo.toml"
  "crates/vault-uniffi/Cargo.lock"
  "apps/coyote-desktop/src-tauri/Cargo.toml"
  "apps/coyote-desktop/src-tauri/Cargo.lock"
  "apps/coyote-desktop/src-tauri/tauri.conf.json"
  "apps/coyote-desktop/tests/ui_smoke.test.mjs"
  "apps/coyote-extension/manifest.json"
  "apps/coyote-extension/manifest.firefox.json"
  "apps/coyote-ios/project.yml"
  "apps/coyote-android/app/build.gradle.kts"
  "crates/vault-core/tests/architecture_guardrails.rs"
  "docs/architecture/CURRENT_ARCHITECTURE.md"
  "README.md"
  "SECURITY.md"
)

is_release_file() {
  local candidate="$1"
  local rel
  for rel in "${RELEASE_FILES[@]}"; do
    if [[ "$candidate" == "$rel" ]]; then
      return 0
    fi
  done
  return 1
}

echo "==> [1/6] Pre-flight checks for ${TAG}"

CURRENT_BRANCH="$(git symbolic-ref --quiet --short HEAD || true)"
if [[ "$CURRENT_BRANCH" != "main" ]]; then
  printf 'Error: releases must be cut from branch "main" (current: "%s").\n' "${CURRENT_BRANCH:-detached}" >&2
  exit 1
fi

SIGNING_KEY="$(git config --get user.signingkey || true)"
if [[ -z "$SIGNING_KEY" ]]; then
  printf 'Error: git user.signingkey is not configured; signed commits and tags are mandatory.\n' >&2
  exit 1
fi

while IFS= read -r status_line; do
  [[ -z "$status_line" ]] && continue
  path="${status_line:3}"
  if [[ "$TAG_ONLY" -eq 1 ]]; then
    printf 'Error: working tree must be clean for --tag-only (found dirty path: %s).\n' "$path" >&2
    exit 1
  fi
  if ! is_release_file "$path"; then
    printf 'Error: working tree contains non-release changes (%s). Commit or stash them first.\n' "$path" >&2
    exit 1
  fi
done < <(git status --porcelain -uall)

if [[ -n "$(git tag -l "$TAG")" ]]; then
  printf 'Error: local tag %s already exists.\n' "$TAG" >&2
  exit 1
fi

if [[ "$PREPARE_ONLY" -eq 0 ]]; then
  command -v gh >/dev/null 2>&1 || { printf 'Error: GitHub CLI (gh) is required.\n' >&2; exit 1; }
  gh auth status >/dev/null

  if [[ -n "$(git ls-remote --tags origin "refs/tags/${TAG}")" ]]; then
    printf 'Error: remote tag refs/tags/%s already exists on origin (tags are immutable).\n' "$TAG" >&2
    exit 1
  fi

  if gh release view "$TAG" >/dev/null 2>&1; then
    printf 'Error: GitHub Release %s already exists.\n' "$TAG" >&2
    exit 1
  fi

  ESTABLISHED_CRATES=(
    "coyote-vault-core"
    "coyote-vault-integrations"
    "coyote-vault-daemon"
    "coyote-vault-cli"
  )
  BOOTSTRAP_CRATES=(
    "coyote-vault-browser-wasm"
    "coyote-vault-nm-host"
    "coyote-vault-uniffi"
  )
  for pkg in "${ESTABLISHED_CRATES[@]}"; do
    index_url="https://index.crates.io/co/yo/${pkg}"
    http_code="$(curl -s -o /dev/null -w '%{http_code}' "$index_url" || echo "000")"
    if [[ "$http_code" == "404" ]]; then
      printf 'Error: crate "%s" does not exist on crates.io yet (HTTP 404).\n' "$pkg" >&2
      printf '       crates.io OIDC Trusted Publishing cannot create a brand-new crate on its first publish.\n' >&2
      printf '       Publish its initial version manually once and configure release.yml Trusted Publishing first.\n' >&2
      exit 1
    elif [[ "$http_code" == "200" ]]; then
      if curl -fsSL "$index_url" | python3 -c 'import json, sys; v = sys.argv[1]; sys.exit(0 if any(json.loads(line).get("vers") == v for line in sys.stdin if line.strip()) else 1)' "$VERSION"; then
        printf 'Error: %s v%s is already published on crates.io (crates.io versions are immutable).\n' "$pkg" "$VERSION" >&2
        exit 1
      fi
    fi
  done
  for pkg in "${BOOTSTRAP_CRATES[@]}"; do
    index_url="https://index.crates.io/co/yo/${pkg}"
    http_code="$(curl -s -o /dev/null -w '%{http_code}' "$index_url" || echo "000")"
    if [[ "$http_code" == "404" ]]; then
      printf '    Notice: "%s" is not on crates.io yet (HTTP 404); publish it manually once after %s OIDC completes.\n' "$pkg" "$TAG"
    elif [[ "$http_code" == "200" ]]; then
      if curl -fsSL "$index_url" | python3 -c 'import json, sys; v = sys.argv[1]; sys.exit(0 if any(json.loads(line).get("vers") == v for line in sys.stdin if line.strip()) else 1)' "$VERSION"; then
        printf 'Error: %s v%s is already published on crates.io (crates.io versions are immutable).\n' "$pkg" "$VERSION" >&2
        exit 1
      fi
    fi
  done
fi

CURRENT_VERSION="$(python3 -c 'import pathlib, re; m = re.search(r"^\[workspace\.package\]\nversion = \"([0-9]+\.[0-9]+\.[0-9]+)\"", pathlib.Path("Cargo.toml").read_text(encoding="utf-8"), re.M); assert m; print(m.group(1))')"
echo "    Current workspace version: ${CURRENT_VERSION}"
echo "    Target release version:    ${VERSION} (${TAG})"
echo "    Signing key:               ${SIGNING_KEY}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "==> Dry run succeeded. Files that will be updated and staged for ${TAG}:"
  printf '    - %s\n' "${RELEASE_FILES[@]}"
  exit 0
fi

if [[ "$TAG_ONLY" -eq 0 ]]; then
  echo "==> [2/6] Updating manifests, desktop config, docs, guardrails, and lockfiles to ${VERSION}"
  python3 - "$VERSION" <<'PY'
import json
import pathlib
import re
import sys

new_ver = sys.argv[1]
semver = r"[0-9]+\.[0-9]+\.[0-9]+"
major_s, minor_s, patch_s = new_ver.split(".")
major, minor, patch = int(major_s), int(minor_s), int(patch_s)
if minor >= 100 or patch >= 100:
    raise SystemExit(
        f"Error: SemVer minor/patch in {new_ver} must be < 100 for mobile versionCode (major*10000 + minor*100 + patch)"
    )
version_code = major * 10000 + minor * 100 + patch
if version_code <= 0:
    raise SystemExit(f"Error: computed mobile versionCode ({version_code}) must be > 0")

def replace_checked(rel_path: str, patterns: list[tuple[str, str]]) -> None:
    path = pathlib.Path(rel_path)
    text = path.read_text(encoding="utf-8")
    for pattern, replacement in patterns:
        updated, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
        if count == 0:
            raise SystemExit(f"Error: expected version pattern {pattern!r} not found in {rel_path}")
        text = updated
    path.write_text(text, encoding="utf-8")

replace_checked(
    "Cargo.toml",
    [(rf'^(\[workspace\.package\]\nversion = )"{semver}"', rf'\1"{new_ver}"')],
)
replace_checked(
    "crates/vault-integrations/Cargo.toml",
    [(rf'(coyote-vault-core = \{{ path = "\.\./vault-core", version = )"{semver}"(\s*\}})', rf'\1"{new_ver}"\2')],
)
replace_checked(
    "crates/vault-daemon/Cargo.toml",
    [
        (rf'(coyote-vault-core = \{{ path = "\.\./vault-core", version = )"{semver}"(\s*\}})', rf'\1"{new_ver}"\2'),
        (rf'(coyote-vault-integrations = \{{ path = "\.\./vault-integrations", version = )"{semver}"(\s*\}})', rf'\1"{new_ver}"\2'),
    ],
)
replace_checked(
    "crates/vault-cli/Cargo.toml",
    [
        (rf'(coyote-vault-core = \{{ path = "\.\./vault-core", version = )"{semver}"(\s*\}})', rf'\1"{new_ver}"\2'),
        (rf'(coyote-vault-daemon = \{{ path = "\.\./vault-daemon", version = )"{semver}"((?:,\s*default-features = false)?\s*\}})', rf'\1"{new_ver}"\2'),
    ],
)
replace_checked(
    "crates/vault-nm-host/Cargo.toml",
    [
        (rf'(coyote-vault-core = \{{ path = "\.\./vault-core", version = )"{semver}"(\s*\}})', rf'\1"{new_ver}"\2'),
        (rf'(coyote-vault-daemon = \{{ path = "\.\./vault-daemon", version = )"{semver}"((?:,\s*default-features = false)?\s*\}})', rf'\1"{new_ver}"\2'),
    ],
)
replace_checked(
    "crates/vault-uniffi/Cargo.toml",
    [
        (rf'^(name = "coyote-vault-uniffi"\nversion = )"{semver}"', rf'\1"{new_ver}"'),
        (rf'(coyote-vault-core = \{{ path = "\.\./vault-core", version = )"{semver}"(\s*\}})', rf'\1"{new_ver}"\2'),
        (rf'(coyote-vault-integrations = \{{ path = "\.\./vault-integrations", version = )"{semver}"(\s*\}})', rf'\1"{new_ver}"\2'),
    ],
)
replace_checked(
    "apps/coyote-extension/manifest.json",
    [(rf'^(\s*"version":\s*)"{semver}"', rf'\1"{new_ver}"')],
)
replace_checked(
    "apps/coyote-extension/manifest.firefox.json",
    [(rf'^(\s*"version":\s*)"{semver}"', rf'\1"{new_ver}"')],
)
replace_checked(
    "apps/coyote-ios/project.yml",
    [
        (rf'^(\s*MARKETING_VERSION:\s*)"{semver}"', rf'\g<1>"{new_ver}"'),
        (rf'^(\s*CURRENT_PROJECT_VERSION:\s*)"?[0-9]+"?', rf'\g<1>"{version_code}"'),
    ],
)
replace_checked(
    "apps/coyote-android/app/build.gradle.kts",
    [
        (rf'^(\s*versionCode\s*=\s*)[0-9]+', rf'\g<1>{version_code}'),
        (rf'^(\s*versionName\s*=\s*)"{semver}"', rf'\g<1>"{new_ver}"'),
    ],
)
replace_checked(
    "apps/coyote-desktop/src-tauri/Cargo.toml",
    [
        (rf'^(name = "coyote-desktop"\nversion = )"{semver}"', rf'\1"{new_ver}"'),
        (rf'(coyote-vault-daemon = \{{ path = "\.\./\.\./\.\./crates/vault-daemon", version = )"{semver}"((?:,\s*default-features = false)?\s*\}})', rf'\1"{new_ver}"\2'),
    ],
)
replace_checked(
    "apps/coyote-desktop/src-tauri/tauri.conf.json",
    [(rf'^(\s*"version":\s*)"{semver}"', rf'\1"{new_ver}"')],
)
replace_checked(
    "apps/coyote-desktop/tests/ui_smoke.test.mjs",
    [(rf'(daemon_version:\s*)"{semver}"', rf'\1"{new_ver}"')],
)
replace_checked(
    "crates/vault-core/tests/architecture_guardrails.rs",
    [(rf'(assert_eq!\(workspace_version,\s*)"{semver}"(\);)', rf'\1"{new_ver}"\2')],
)
replace_checked(
    "docs/architecture/CURRENT_ARCHITECTURE.md",
    [(rf'(Coyote `v){semver}(` source)', rf'\g<1>{new_ver}\2')],
)
replace_checked(
    "README.md",
    [(rf'coyote-v{semver}-', f'coyote-v{new_ver}-')],
)
replace_checked(
    "SECURITY.md",
    [(rf'coyote-v{semver}-', f'coyote-v{new_ver}-')],
)

m_cargo = re.search(r'^\[workspace\.package\]\nversion = "([^"]+)"', pathlib.Path("Cargo.toml").read_text(encoding="utf-8"), re.M)
m_desktop = re.search(r'^name = "coyote-desktop"\nversion = "([^"]+)"', pathlib.Path("apps/coyote-desktop/src-tauri/Cargo.toml").read_text(encoding="utf-8"), re.M)
m_uniffi = re.search(r'^name = "coyote-vault-uniffi"\nversion = "([^"]+)"', pathlib.Path("crates/vault-uniffi/Cargo.toml").read_text(encoding="utf-8"), re.M)
cargo_ver = m_cargo.group(1) if m_cargo else ""
desktop_ver = m_desktop.group(1) if m_desktop else ""
uniffi_ver = m_uniffi.group(1) if m_uniffi else ""
tauri_ver = json.loads(pathlib.Path("apps/coyote-desktop/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))["version"]
chrome_ext_ver = json.loads(pathlib.Path("apps/coyote-extension/manifest.json").read_text(encoding="utf-8"))["version"]
firefox_ext_ver = json.loads(pathlib.Path("apps/coyote-extension/manifest.firefox.json").read_text(encoding="utf-8"))["version"]
ios_txt = pathlib.Path("apps/coyote-ios/project.yml").read_text(encoding="utf-8")
ios_marketing = re.findall(r'^\s*MARKETING_VERSION:\s*"([^"]+)"', ios_txt, re.M)
ios_build = re.findall(r'^\s*CURRENT_PROJECT_VERSION:\s*"?([0-9]+)"?', ios_txt, re.M)
android_txt = pathlib.Path("apps/coyote-android/app/build.gradle.kts").read_text(encoding="utf-8")
m_and_name = re.search(r'^\s*versionName\s*=\s*"([^"]+)"', android_txt, re.M)
m_and_code = re.search(r'^\s*versionCode\s*=\s*([0-9]+)', android_txt, re.M)
and_name = m_and_name.group(1) if m_and_name else ""
and_code = m_and_code.group(1) if m_and_code else ""
if not (
    cargo_ver == desktop_ver == uniffi_ver == tauri_ver == chrome_ext_ver == firefox_ext_ver == and_name == new_ver
    and and_code == str(version_code)
    and bool(ios_marketing)
    and all(v == new_ver for v in ios_marketing)
    and bool(ios_build)
    and all(v == str(version_code) for v in ios_build)
):
    raise SystemExit(
        f"Error: version parity mismatch (Cargo={cargo_ver}, DesktopCargo={desktop_ver}, UniFFI={uniffi_ver}, "
        f"Tauri={tauri_ver}, ChromeExt={chrome_ext_ver}, FirefoxExt={firefox_ext_ver}, "
        f"iOS={ios_marketing}/{ios_build}, Android={and_name}/{and_code}, Expected={new_ver}/{version_code})"
    )
PY

  cargo check --workspace --offline 2>/dev/null || cargo check --workspace
  cargo check --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --offline 2>/dev/null || \
    cargo check --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml
  cargo check --manifest-path crates/vault-uniffi/Cargo.toml --offline 2>/dev/null || \
    cargo check --manifest-path crates/vault-uniffi/Cargo.toml

  echo "==> [3/6] Running local verification checks"
  if [[ "$SKIP_CHECKS" -eq 1 ]]; then
    echo "    (--skip-checks enabled: running fmt + architecture_guardrails)"
    cargo fmt --all -- --check
    cargo fmt --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --all -- --check
    cargo fmt --manifest-path crates/vault-uniffi/Cargo.toml --all -- --check
    cargo test -p coyote-vault-core --test architecture_guardrails --locked --release
  else
    bash .agents/skills/verify-and-commit/scripts/full-check.sh
  fi

  echo "==> [4/6] Staging explicit release files and creating verified SSH-signed commit"
  git add "${RELEASE_FILES[@]}"
  if ! git diff --cached --quiet; then
    git commit -S -m "release: ${TAG}"
  else
    echo "    No staged diff (HEAD is already at ${VERSION}); verifying existing HEAD commit signature."
  fi
  git verify-commit HEAD
else
  if [[ "$CURRENT_VERSION" != "$VERSION" ]]; then
    printf 'Error: --tag-only requested for %s, but Cargo.toml is at %s.\n' "$VERSION" "$CURRENT_VERSION" >&2
    exit 1
  fi
  git verify-commit HEAD
fi

HEAD_SHA="$(git rev-parse HEAD)"
echo "    Verified signed commit: ${HEAD_SHA}"

if [[ "$PREPARE_ONLY" -eq 1 ]]; then
  echo "==> Prepared signed commit ${HEAD_SHA} locally (--prepare-only)."
  echo "    Next: ./scripts/release.sh ${TAG} --tag-only (after pushing main), or rerun without --prepare-only."
  exit 0
fi

echo "==> [5/6] Pushing main and waiting for green CI & CodeQL on ${HEAD_SHA}"
git push origin main

wait_for_workflow_on_commit() {
  local workflow_name="$1"
  local commit_sha="$2"
  local run_id=""
  local attempt
  for attempt in $(seq 1 24); do
    run_id="$(gh run list --workflow="$workflow_name" --commit "$commit_sha" --limit 1 --json databaseId --jq '.[0].databaseId // empty')"
    if [[ -n "$run_id" ]]; then
      break
    fi
    sleep 3
  done
  if [[ -z "$run_id" ]]; then
    printf 'Error: timed out waiting for %s workflow run on commit %s.\n' "$workflow_name" "$commit_sha" >&2
    exit 1
  fi
  echo "    Watching ${workflow_name} run #${run_id} (https://github.com/mashariqk/coyote/actions/runs/${run_id})"
  gh run watch "$run_id" --exit-status --compact
  local conclusion
  conclusion="$(gh run view "$run_id" --json conclusion --jq '.conclusion')"
  if [[ "$conclusion" != "success" ]]; then
    printf 'Error: %s run #%s concluded with "%s" (expected "success"). Refusing to tag %s.\n' \
      "$workflow_name" "$run_id" "$conclusion" "$TAG" >&2
    exit 1
  fi
}

wait_for_workflow_on_commit "ci.yml" "$HEAD_SHA"
wait_for_workflow_on_commit "codeql.yml" "$HEAD_SHA"

echo "==> [6/6] CI & CodeQL are 100% green on ${HEAD_SHA}; creating & pushing signed annotated tag ${TAG}"
git tag -s "$TAG" -m "Coyote ${TAG}"
git verify-tag "$TAG"
if [[ "$(git cat-file -t "refs/tags/${TAG}")" != "tag" ]]; then
  printf 'Error: refs/tags/%s is not an annotated tag.\n' "$TAG" >&2
  exit 1
fi
if [[ "$(git rev-parse "refs/tags/${TAG}^{commit}")" != "$HEAD_SHA" ]]; then
  printf 'Error: tag %s does not point to verified commit %s.\n' "$TAG" "$HEAD_SHA" >&2
  exit 1
fi

git push origin "refs/tags/${TAG}"

RELEASE_RUN_ID=""
for _ in $(seq 1 24); do
  RELEASE_RUN_ID="$(gh run list --workflow=release.yml --limit 5 --json databaseId,headBranch,event --jq ".[] | select(.headBranch == \"${TAG}\" and .event == \"push\") | .databaseId" | head -n 1)"
  if [[ -n "$RELEASE_RUN_ID" ]]; then
    break
  fi
  sleep 3
done

if [[ -z "$RELEASE_RUN_ID" ]]; then
  printf 'Error: timed out waiting for Release workflow run for tag %s.\n' "$TAG" >&2
  exit 1
fi

echo "    Watching Release run #${RELEASE_RUN_ID} (https://github.com/mashariqk/coyote/actions/runs/${RELEASE_RUN_ID})"
gh run watch "$RELEASE_RUN_ID" --exit-status --compact

RELEASE_URL="$(gh release view "$TAG" --json url --jq '.url')"
echo "==> Coyote ${TAG} released successfully: ${RELEASE_URL}"
