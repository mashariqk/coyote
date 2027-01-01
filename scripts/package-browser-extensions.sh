#!/usr/bin/env bash
# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Builds `coyote_browser_wasm.wasm` and packages ready-to-load Manifest V3 browser extension
# bundles and `.zip` archives for Chrome/Chromium/Brave/Edge and Mozilla Firefox under
# `target/extensions/`.

set -euo pipefail
umask 022

CALLER_PWD="$(pwd)"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXT_SRC="${REPO_ROOT}/apps/coyote-extension"
OUT_ROOT="${1:-${REPO_ROOT}/target/extensions}"
if [[ "${OUT_ROOT}" != /* ]]; then
  OUT_ROOT="${CALLER_PWD}/${OUT_ROOT}"
fi
mkdir -p "${OUT_ROOT}"
OUT_ROOT="$(cd "${OUT_ROOT}" && pwd)"
CHROME_DIR="${OUT_ROOT}/coyote-chrome-extension"
FIREFOX_DIR="${OUT_ROOT}/coyote-firefox-extension"

bash "${REPO_ROOT}/scripts/build-browser-wasm.sh"

rm -rf "${CHROME_DIR}" "${FIREFOX_DIR}"
mkdir -p "${CHROME_DIR}/icons" "${CHROME_DIR}/wasm" "${FIREFOX_DIR}/icons" "${FIREFOX_DIR}/wasm"

COMMON_FILES=(
  "background.js"
  "content.js"
  "popup.html"
  "popup.css"
  "popup.js"
  "wasm_loader.js"
  "webauthn_page.js"
)

for file in "${COMMON_FILES[@]}"; do
  cp "${EXT_SRC}/${file}" "${CHROME_DIR}/${file}"
  cp "${EXT_SRC}/${file}" "${FIREFOX_DIR}/${file}"
done

cp "${EXT_SRC}/icons/"*.png "${CHROME_DIR}/icons/"
cp "${EXT_SRC}/icons/"*.png "${FIREFOX_DIR}/icons/"
cp "${EXT_SRC}/wasm/coyote_browser_wasm.wasm" "${CHROME_DIR}/wasm/"
cp "${EXT_SRC}/wasm/coyote_browser_wasm.wasm" "${FIREFOX_DIR}/wasm/"

cp "${EXT_SRC}/manifest.json" "${CHROME_DIR}/manifest.json"
cp "${EXT_SRC}/manifest.firefox.json" "${FIREFOX_DIR}/manifest.json"

rm -f "${OUT_ROOT}/coyote-chrome-extension.zip" "${OUT_ROOT}/coyote-firefox-extension.xpi"
(cd "${CHROME_DIR}" && zip -qrX "${OUT_ROOT}/coyote-chrome-extension.zip" . -x '*.DS_Store')
(cd "${FIREFOX_DIR}" && zip -qrX "${OUT_ROOT}/coyote-firefox-extension.xpi" . -x '*.DS_Store')

echo "Packaged Chrome MV3 extension:  ${OUT_ROOT}/coyote-chrome-extension.zip"
echo "Packaged Firefox MV3 extension: ${OUT_ROOT}/coyote-firefox-extension.xpi"
