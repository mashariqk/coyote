#!/usr/bin/env bash
# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Packages `Coyote Vault` on Linux into a single installable Debian package
# (`coyote-<version>-<target>.deb`) bundling `coyote-desktop`, `coyoted`, `coyote`, and
# `coyote-nm-host` side-by-side under `/usr/lib/coyote-vault/` with
# `/usr/bin/{coyote-vault,coyote,coyote-nm-host}` symlinks, FreeDesktop `.desktop` launcher,
# 512x512 icon, `DEBIAN/md5sums`, and Apache-2.0 attribution files.

set -euo pipefail
umask 022

CALLER_PWD="$(pwd)"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  if [[ "${CARGO_TARGET_DIR}" != /* ]]; then
    export CARGO_TARGET_DIR="${CALLER_PWD}/${CARGO_TARGET_DIR}"
  fi
  WORKSPACE_TARGET_DIR="${CARGO_TARGET_DIR}"
  DESKTOP_TARGET_DIR="${CARGO_TARGET_DIR}"
else
  WORKSPACE_TARGET_DIR="${REPO_ROOT}/target"
  DESKTOP_TARGET_DIR="${REPO_ROOT}/apps/coyote-desktop/src-tauri/target"
fi
cd "${REPO_ROOT}"

TAURI_CONF="apps/coyote-desktop/src-tauri/tauri.conf.json"
ICON_PNG="apps/coyote-desktop/src-tauri/icons/icon.png"

APP_VERSION="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], "rb"))["version"])' "${TAURI_CONF}")"

if [[ "${1:-}" == "--build" ]]; then
  if [[ "$#" -gt 3 ]]; then
    printf 'Usage: %s --build [target-triple] [output-dir]\n   or: %s <target-triple> <version-label> <output-dir>\n' "$0" "$0" >&2
    exit 1
  fi
  HOST_TARGET="$(rustc -vV | awk '/^host: / { print $2 }')"
  TARGET="${2:-${HOST_TARGET}}"
  VERSION_LABEL="v${APP_VERSION}"
  if [[ -n "${3:-}" ]]; then
    if [[ "${3}" == /* ]]; then
      OUT_DIR="${3}"
    else
      OUT_DIR="${CALLER_PWD}/${3}"
    fi
  else
    OUT_DIR="${REPO_ROOT}/target/deb"
  fi
  printf '==> Building release binaries (coyoted, coyote, coyote-nm-host, coyote-desktop) for %s\n' "${TARGET}"
  cargo build -p coyote-vault-daemon --bin coyoted --locked --release --all-features --target "${TARGET}"
  cargo build -p coyote-vault-cli --bin coyote --locked --release --all-features --target "${TARGET}"
  cargo build -p coyote-vault-nm-host --bin coyote-nm-host --locked --release --target "${TARGET}"
  cargo build --manifest-path apps/coyote-desktop/src-tauri/Cargo.toml --bin coyote-desktop --locked --release --target "${TARGET}"
elif [[ "$#" -eq 3 ]]; then
  TARGET="$1"
  VERSION_LABEL="$2"
  if [[ "$3" == /* ]]; then
    OUT_DIR="$3"
  else
    OUT_DIR="${CALLER_PWD}/$3"
  fi
else
  printf 'Usage: %s --build [target-triple] [output-dir]\n   or: %s <target-triple> <version-label> <output-dir>\n' "$0" "$0" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

case "${TARGET}" in
  x86_64-unknown-linux-gnu)
    DEB_ARCH="amd64"
    ;;
  aarch64-unknown-linux-gnu)
    DEB_ARCH="arm64"
    ;;
  *)
    printf 'Error: unsupported Linux Debian packaging target: %s\n' "${TARGET}" >&2
    exit 1
    ;;
esac

if ! command -v dpkg-deb >/dev/null 2>&1; then
  printf 'Error: dpkg-deb is required to build .deb packages.\n' >&2
  exit 1
fi

DESKTOP_BIN="${DESKTOP_TARGET_DIR}/${TARGET}/release/coyote-desktop"
DAEMON_BIN="${WORKSPACE_TARGET_DIR}/${TARGET}/release/coyoted"
CLI_BIN="${WORKSPACE_TARGET_DIR}/${TARGET}/release/coyote"
NM_HOST_BIN="${WORKSPACE_TARGET_DIR}/${TARGET}/release/coyote-nm-host"

for required_file in "${TAURI_CONF}" "${ICON_PNG}" "${DESKTOP_BIN}" "${DAEMON_BIN}" "${CLI_BIN}" "${NM_HOST_BIN}" "LICENSE" "NOTICE" "README.md"; do
  if [[ ! -f "${required_file}" ]]; then
    printf 'Error: required packaging input missing: %s\n' "${required_file}" >&2
    exit 1
  fi
done

PRODUCT_NAME="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], "rb"))["productName"])' "${TAURI_CONF}")"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/coyote-deb.XXXXXX")"
WORK_DIR="$(cd "${WORK_DIR}" && pwd)"
cleanup() {
  if [[ -n "${WORK_DIR:-}" && -d "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}"
  fi
}
trap cleanup EXIT

STAGE_DIR="${WORK_DIR}/pkg"
LIB_DIR="${STAGE_DIR}/usr/lib/coyote-vault"
BIN_DIR="${STAGE_DIR}/usr/bin"
APPS_DIR="${STAGE_DIR}/usr/share/applications"
ICON_DIR="${STAGE_DIR}/usr/share/icons/hicolor/512x512/apps"
DOC_DIR="${STAGE_DIR}/usr/share/doc/coyote-vault"
DEBIAN_DIR="${STAGE_DIR}/DEBIAN"

mkdir -p "${LIB_DIR}" "${BIN_DIR}" "${APPS_DIR}" "${ICON_DIR}" "${DOC_DIR}" "${DEBIAN_DIR}" "${OUT_DIR}"

cp "${DESKTOP_BIN}" "${LIB_DIR}/coyote-desktop"
cp "${DAEMON_BIN}" "${LIB_DIR}/coyoted"
cp "${CLI_BIN}" "${LIB_DIR}/coyote"
cp "${NM_HOST_BIN}" "${LIB_DIR}/coyote-nm-host"
chmod 0755 "${LIB_DIR}/coyote-desktop" "${LIB_DIR}/coyoted" "${LIB_DIR}/coyote" "${LIB_DIR}/coyote-nm-host"

ln -s ../lib/coyote-vault/coyote-desktop "${BIN_DIR}/coyote-vault"
ln -s ../lib/coyote-vault/coyote "${BIN_DIR}/coyote"
ln -s ../lib/coyote-vault/coyote-nm-host "${BIN_DIR}/coyote-nm-host"

cp "${ICON_PNG}" "${ICON_DIR}/coyote-vault.png"
cp LICENSE "${DOC_DIR}/copyright"
cp NOTICE "${DOC_DIR}/NOTICE"
cp README.md "${DOC_DIR}/README.md"
chmod 0644 "${ICON_DIR}/coyote-vault.png" "${DOC_DIR}/copyright" "${DOC_DIR}/NOTICE" "${DOC_DIR}/README.md"

cat > "${APPS_DIR}/coyote-vault.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=${PRODUCT_NAME}
GenericName=Password Manager
Comment=Zero-knowledge, post-quantum password manager
Exec=/usr/bin/coyote-vault
Icon=coyote-vault
Terminal=false
Categories=Utility;Security;
StartupWMClass=coyote-desktop
Keywords=password;vault;security;totp;ssh;encryption;
EOF
chmod 0644 "${APPS_DIR}/coyote-vault.desktop"

INSTALLED_KB="$(du -sk "${STAGE_DIR}/usr" | awk '{ print $1 }')"

cat > "${DEBIAN_DIR}/control" <<EOF
Package: coyote-vault
Version: ${APP_VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Depends: libc6, libgcc-s1, libgtk-3-0t64 | libgtk-3-0, libwebkit2gtk-4.1-0, libudev1
Recommends: libayatana-appindicator3-1 | libappindicator3-1, libsecret-1-0, wl-clipboard | xclip | xsel, xdg-utils, zenity | kdialog
Maintainer: Mashariq Khan and Coyote Contributors <noreply@github.com>
Homepage: https://github.com/mashariqk/coyote
Description: Zero-knowledge, post-quantum password manager
 Coyote Vault bundles the native desktop app (coyote-desktop),
 local background daemon (coyoted), Native Messaging browser host
 (coyote-nm-host), and command-line client (coyote) in one package
 with zero binary juggling.
EOF
if command -v md5sum >/dev/null 2>&1; then
  (
    cd "${STAGE_DIR}"
    LC_ALL=C find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum > "${DEBIAN_DIR}/md5sums"
  )
else
  python3 - "${STAGE_DIR}" "${DEBIAN_DIR}/md5sums" <<'PY'
import hashlib, pathlib, sys
stage = pathlib.Path(sys.argv[1])
files = sorted(
    p for p in (stage / "usr").rglob("*") if p.is_file() and not p.is_symlink()
)
lines = [
    f"{hashlib.md5(p.read_bytes()).hexdigest()}  {p.relative_to(stage).as_posix()}\n"
    for p in files
]
pathlib.Path(sys.argv[2]).write_text("".join(lines), encoding="utf-8")
PY
fi
chmod 0755 "${DEBIAN_DIR}"
chmod 0644 "${DEBIAN_DIR}/control" "${DEBIAN_DIR}/md5sums"
find "${STAGE_DIR}" -type d -exec chmod 0755 {} +

DEB_FILENAME="coyote-${VERSION_LABEL}-${TARGET}.deb"
DEB_PATH="${OUT_DIR}/${DEB_FILENAME}"
rm -f "${DEB_PATH}"

printf '==> Building single-file Debian package %s\n' "${DEB_PATH}"
dpkg-deb --build --root-owner-group "${STAGE_DIR}" "${DEB_PATH}"
dpkg-deb --info "${DEB_PATH}" >/dev/null
printf '==> Debian package ready: %s\n' "${DEB_PATH}"
