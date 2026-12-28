#!/usr/bin/env bash
# Copyright 2026 Mashariq Khan and Coyote Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Assembles, signs (Developer ID + Hardened Runtime), packages (.dmg), notarizes, and staples
# `Coyote Vault.app` on macOS, bundling `coyote-desktop`, `coyoted`, and `coyote` inside
# `Contents/MacOS/` alongside Apache-2.0 attribution files in `Contents/Resources/`.

set -euo pipefail
umask 022

CALLER_PWD="$(pwd)"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

TAURI_CONF="apps/coyote-desktop/src-tauri/tauri.conf.json"
ENTITLEMENTS_PLIST="apps/coyote-desktop/src-tauri/entitlements.plist"
ICON_ICNS="apps/coyote-desktop/src-tauri/icons/icon.icns"
TOUCHID_HELPER_SRC="crates/vault-daemon/macos/coyote_touchid_helper.m"
TOUCHID_HELPER_PLIST="crates/vault-daemon/macos/Info.plist"
TOUCHID_HELPER_PNG="crates/vault-daemon/assets/app-icon.png"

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
    OUT_DIR="${REPO_ROOT}/target/dmg"
  fi
  printf '==> Building release binaries (coyoted, coyote, coyote-desktop) for %s\n' "${TARGET}"
  cargo build -p coyote-vault-daemon --bin coyoted --locked --release --all-features --target "${TARGET}"
  cargo build -p coyote-vault-cli --bin coyote --locked --release --all-features --target "${TARGET}"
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

DESKTOP_BIN="apps/coyote-desktop/src-tauri/target/${TARGET}/release/coyote-desktop"
DAEMON_BIN="target/${TARGET}/release/coyoted"
CLI_BIN="target/${TARGET}/release/coyote"

for required_file in "${TAURI_CONF}" "${ENTITLEMENTS_PLIST}" "${ICON_ICNS}" "${TOUCHID_HELPER_SRC}" "${TOUCHID_HELPER_PLIST}" "${TOUCHID_HELPER_PNG}" "${DESKTOP_BIN}" "${DAEMON_BIN}" "${CLI_BIN}" "LICENSE" "NOTICE" "README.md"; do
  if [[ ! -f "${required_file}" ]]; then
    printf 'Error: required packaging input missing: %s\n' "${required_file}" >&2
    exit 1
  fi
done

PRODUCT_NAME="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], "rb"))["productName"])' "${TAURI_CONF}")"
BUNDLE_ID="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], "rb"))["identifier"])' "${TAURI_CONF}")"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/coyote-dmg.XXXXXX")"
WORK_DIR="$(cd "${WORK_DIR}" && pwd)"
DMG_MNT="${WORK_DIR}/mnt"
TEMP_KEYCHAIN=""
EXISTING_KEYCHAINS=()
while IFS= read -r line; do
  kc="$(printf '%s' "${line}" | sed -E 's/^[[:space:]]*"(.*)"[[:space:]]*$/\1/')"
  if [[ -n "${kc}" ]]; then
    EXISTING_KEYCHAINS+=("${kc}")
  fi
done < <(security list-keychains -d user)

cleanup() {
  if [[ -n "${DMG_MNT:-}" && -d "${DMG_MNT}" ]]; then
    /usr/bin/hdiutil detach "${DMG_MNT}" -force >/dev/null 2>&1 || true
  fi
  if [[ -n "${TEMP_KEYCHAIN}" ]]; then
    if [[ "${#EXISTING_KEYCHAINS[@]}" -gt 0 ]]; then
      security list-keychains -d user -s "${EXISTING_KEYCHAINS[@]}" >/dev/null 2>&1 || true
    fi
    security delete-keychain "${TEMP_KEYCHAIN}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}"
  fi
}
trap cleanup EXIT

DMG_STAGE="${WORK_DIR}/dmg-root"
APP_DIR="${DMG_STAGE}/${PRODUCT_NAME}.app"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"
HELPERS_DIR="${CONTENTS_DIR}/Helpers"
HELPER_APP_DIR="${HELPERS_DIR}/Coyote Vault Auth.app"
HELPER_CONTENTS_DIR="${HELPER_APP_DIR}/Contents"
HELPER_MACOS_DIR="${HELPER_CONTENTS_DIR}/MacOS"
HELPER_RESOURCES_DIR="${HELPER_CONTENTS_DIR}/Resources"

case "${TARGET}" in
  aarch64-apple-darwin)
    CLANG_TARGET="arm64-apple-macos11.0"
    ;;
  x86_64-apple-darwin)
    CLANG_TARGET="x86_64-apple-macos11.0"
    ;;
  *)
    printf 'Error: unsupported macOS target triple for Touch ID helper compilation: %s\n' "${TARGET}" >&2
    exit 1
    ;;
esac

mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}" "${HELPER_MACOS_DIR}" "${HELPER_RESOURCES_DIR}" "${OUT_DIR}"

cp "${DESKTOP_BIN}" "${MACOS_DIR}/coyote-desktop"
cp "${DAEMON_BIN}" "${MACOS_DIR}/coyoted"
cp "${CLI_BIN}" "${MACOS_DIR}/coyote"
chmod 0755 "${MACOS_DIR}/coyote-desktop" "${MACOS_DIR}/coyoted" "${MACOS_DIR}/coyote"

(
  cd crates/vault-daemon
  /usr/bin/clang \
    -O2 \
    -fobjc-arc \
    -target "${CLANG_TARGET}" \
    -framework Foundation \
    -framework LocalAuthentication \
    "macos/coyote_touchid_helper.m" \
    -o "${WORK_DIR}/CoyoteVaultTouchId"
)
cp "${WORK_DIR}/CoyoteVaultTouchId" "${HELPER_MACOS_DIR}/Coyote Vault"
rm -f "${WORK_DIR}/CoyoteVaultTouchId"
cp "${TOUCHID_HELPER_PLIST}" "${HELPER_CONTENTS_DIR}/Info.plist"
python3 - "${TOUCHID_HELPER_PNG}" "${HELPER_RESOURCES_DIR}/AppIcon.icns" <<'PY'
import pathlib, struct, sys

icon = pathlib.Path(sys.argv[1]).read_bytes()
width = struct.unpack(">I", icon[16:20])[0]
kind = {128: b"ic07", 256: b"ic08", 512: b"ic09", 1024: b"ic10"}[width]
chunk_len = len(icon) + 8
total_len = chunk_len + 8
icns = b"icns" + struct.pack(">I", total_len) + kind + struct.pack(">I", chunk_len) + icon
pathlib.Path(sys.argv[2]).write_bytes(icns)
PY
chmod 0755 "${HELPER_MACOS_DIR}/Coyote Vault"
chmod 0644 "${HELPER_CONTENTS_DIR}/Info.plist" "${HELPER_RESOURCES_DIR}/AppIcon.icns"

cp "${ICON_ICNS}" "${RESOURCES_DIR}/icon.icns"
cp LICENSE NOTICE README.md "${RESOURCES_DIR}/"
chmod 0644 "${RESOURCES_DIR}/icon.icns" "${RESOURCES_DIR}/LICENSE" "${RESOURCES_DIR}/NOTICE" "${RESOURCES_DIR}/README.md"

printf 'APPL????' > "${CONTENTS_DIR}/PkgInfo"

cat > "${CONTENTS_DIR}/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>${PRODUCT_NAME}</string>
  <key>CFBundleExecutable</key>
  <string>coyote-desktop</string>
  <key>CFBundleIconFile</key>
  <string>icon.icns</string>
  <key>CFBundleIdentifier</key>
  <string>${BUNDLE_ID}</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>${PRODUCT_NAME}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${APP_VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${APP_VERSION}</string>
  <key>LSApplicationCategoryType</key>
  <string>public.app-category.utilities</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSSupportsAutomaticGraphicsSwitching</key>
  <true/>
  <key>NSCameraUsageDescription</key>
  <string>Coyote uses the camera locally to scan CYQ1 Recovery Kits and TOTP 2FA QR codes.</string>
</dict>
</plist>
EOF
chmod 0644 "${CONTENTS_DIR}/PkgInfo" "${CONTENTS_DIR}/Info.plist"

/usr/bin/plutil -lint "${CONTENTS_DIR}/Info.plist" >/dev/null
/usr/bin/plutil -lint "${HELPER_CONTENTS_DIR}/Info.plist" >/dev/null
/usr/bin/plutil -lint "${ENTITLEMENTS_PLIST}" >/dev/null
/usr/bin/xattr -cr "${APP_DIR}"

REQUIRE_APPLE_SIGNING="${REQUIRE_APPLE_SIGNING:-0}"
HAS_APPLE_CERT=0
if [[ -n "${APPLE_CERTIFICATE:-}" ]]; then
  HAS_APPLE_CERT=1
fi

if [[ "${REQUIRE_APPLE_SIGNING}" == "1" ]]; then
  for secret_var in APPLE_CERTIFICATE APPLE_CERTIFICATE_PASSWORD APPLE_SIGNING_IDENTITY APPLE_API_KEY APPLE_API_ISSUER APPLE_API_KEY_P8; do
    if [[ -z "${!secret_var:-}" ]]; then
      printf 'Error: REQUIRE_APPLE_SIGNING=1 but %s is unset or empty.\n' "${secret_var}" >&2
      exit 1
    fi
  done
fi

CERT_SHA1=""
LOCAL_SIGN_ID=""
if [[ "${HAS_APPLE_CERT}" == "1" ]]; then
  printf '==> Importing Apple Developer ID signing certificate into ephemeral keychain\n'
  P12_PATH="${WORK_DIR}/signing.p12"
  P12_PATH="${P12_PATH}" python3 -c '
import base64, os, pathlib
raw = "".join(os.environ["APPLE_CERTIFICATE"].split())
data = base64.b64decode(raw)
path = pathlib.Path(os.environ["P12_PATH"])
path.write_bytes(data)
os.chmod(path, 0o600)
'
  KEYCHAIN_PASS="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  TEMP_KEYCHAIN="${WORK_DIR}/coyote-signing.keychain-db"

  security create-keychain -p "${KEYCHAIN_PASS}" "${TEMP_KEYCHAIN}"
  security set-keychain-settings -lut 3600 "${TEMP_KEYCHAIN}"
  security unlock-keychain -p "${KEYCHAIN_PASS}" "${TEMP_KEYCHAIN}"
  if [[ "${#EXISTING_KEYCHAINS[@]}" -gt 0 ]]; then
    security list-keychains -d user -s "${TEMP_KEYCHAIN}" "${EXISTING_KEYCHAINS[@]}"
  else
    security list-keychains -d user -s "${TEMP_KEYCHAIN}"
  fi

  security import "${P12_PATH}" \
    -k "${TEMP_KEYCHAIN}" \
    -P "${APPLE_CERTIFICATE_PASSWORD}" \
    -T /usr/bin/codesign \
    -T /usr/bin/security \
    -f pkcs12 >/dev/null
  rm -f "${P12_PATH}"

  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "${KEYCHAIN_PASS}" "${TEMP_KEYCHAIN}" >/dev/null

  IDENTITIES_OUT="$(security find-identity -v -p codesigning "${TEMP_KEYCHAIN}")"
  CERT_SHA1="$(IDENTITIES_OUT="${IDENTITIES_OUT}" python3 -c '
import os, re, sys
out = os.environ["IDENTITIES_OUT"]
requested = os.environ.get("APPLE_SIGNING_IDENTITY", "").strip()
if len(requested) >= 2 and requested[0] == requested[-1] and requested[0] in "\"'\''":
    requested = requested[1:-1].strip()
entries = re.findall(r"\b([0-9A-F]{40})\s+\"([^\"]+)\"", out)
if not entries:
    sys.stderr.write("Error: no valid code-signing identity (certificate + private key) found in imported .p12.\n")
    sys.stderr.write(out + "\n")
    sys.exit(1)
for sha1, label in entries:
    if requested and (requested.lower() == label.lower() or requested.lower() == sha1.lower() or requested.lower() in label.lower()):
        print(sha1)
        sys.exit(0)
for sha1, label in entries:
    if "developer id application" in label.lower():
        print(sha1)
        sys.exit(0)
sys.stderr.write(f"Error: requested APPLE_SIGNING_IDENTITY ({requested!r}) did not match imported identities: {[e[1] for e in entries]}\n")
sys.exit(1)
')"

  printf '==> Signing Mach-O executables, Touch ID helper, and %s.app (Hardened Runtime + Secure Timestamp)\n' "${PRODUCT_NAME}"
  /usr/bin/codesign --force --options runtime --timestamp --keychain "${TEMP_KEYCHAIN}" --sign "${CERT_SHA1}" "${HELPER_APP_DIR}"
  /usr/bin/codesign --force --options runtime --timestamp --keychain "${TEMP_KEYCHAIN}" --sign "${CERT_SHA1}" "${MACOS_DIR}/coyoted"
  /usr/bin/codesign --force --options runtime --timestamp --keychain "${TEMP_KEYCHAIN}" --sign "${CERT_SHA1}" "${MACOS_DIR}/coyote"
  /usr/bin/codesign --force --options runtime --timestamp --entitlements "${ENTITLEMENTS_PLIST}" --keychain "${TEMP_KEYCHAIN}" --sign "${CERT_SHA1}" "${APP_DIR}"
elif [[ -n "${APPLE_SIGNING_IDENTITY:-}" && "${APPLE_SIGNING_IDENTITY}" != "-" ]]; then
  LOCAL_SIGN_ID="$(python3 -c 'import os; s = os.environ["APPLE_SIGNING_IDENTITY"].strip(); print(s[1:-1].strip() if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'\''" else s)')"
  printf '==> Signing %s.app using local Keychain identity (%s)\n' "${PRODUCT_NAME}" "${LOCAL_SIGN_ID}"
  /usr/bin/codesign --force --options runtime --timestamp --sign "${LOCAL_SIGN_ID}" "${HELPER_APP_DIR}"
  /usr/bin/codesign --force --options runtime --timestamp --sign "${LOCAL_SIGN_ID}" "${MACOS_DIR}/coyoted"
  /usr/bin/codesign --force --options runtime --timestamp --sign "${LOCAL_SIGN_ID}" "${MACOS_DIR}/coyote"
  /usr/bin/codesign --force --options runtime --timestamp --entitlements "${ENTITLEMENTS_PLIST}" --sign "${LOCAL_SIGN_ID}" "${APP_DIR}"
else
  printf '==> Ad-hoc signing %s.app (local build without Apple Developer ID credentials)\n' "${PRODUCT_NAME}"
  /usr/bin/codesign --force --sign - "${HELPER_APP_DIR}"
  /usr/bin/codesign --force --sign - "${MACOS_DIR}/coyoted"
  /usr/bin/codesign --force --sign - "${MACOS_DIR}/coyote"
  /usr/bin/codesign --force --entitlements "${ENTITLEMENTS_PLIST}" --sign - "${APP_DIR}"
fi

/usr/bin/codesign --verify --deep --strict --verbose=2 "${APP_DIR}"

DMG_FILENAME="coyote-${VERSION_LABEL}-${TARGET}.dmg"
DMG_PATH="${OUT_DIR}/${DMG_FILENAME}"
rm -f "${DMG_PATH}"

printf '==> Building compressed disk image %s (isolated temp mountpoint)\n' "${DMG_PATH}"
SPARSE_DMG="${WORK_DIR}/staging.sparseimage"
mkdir -p "${DMG_MNT}"
/usr/bin/hdiutil create \
  -size 128m \
  -fs HFS+ \
  -volname "${PRODUCT_NAME}" \
  -type SPARSE \
  "${SPARSE_DMG}" >/dev/null
/usr/bin/hdiutil attach \
  "${SPARSE_DMG}" \
  -nobrowse \
  -noverify \
  -noautoopen \
  -mountpoint "${DMG_MNT}" >/dev/null
cp -pR "${APP_DIR}" "${DMG_MNT}/"
ln -s /Applications "${DMG_MNT}/Applications"
/usr/bin/xattr -d com.apple.FinderInfo "${DMG_MNT}/${PRODUCT_NAME}.app" >/dev/null 2>&1 || true
sync
detach_ok=0
for attempt in 1 2 3; do
  if /usr/bin/hdiutil detach "${DMG_MNT}" >/dev/null; then
    detach_ok=1
    break
  fi
  sleep 2
done
if [[ "${detach_ok}" -ne 1 ]]; then
  /usr/bin/hdiutil detach "${DMG_MNT}" -force >/dev/null
fi
/usr/bin/hdiutil convert \
  "${SPARSE_DMG}" \
  -format UDZO \
  -o "${DMG_PATH}" >/dev/null
rm -f "${SPARSE_DMG}"

if [[ "${HAS_APPLE_CERT}" == "1" ]]; then
  printf '==> Signing disk image %s\n' "${DMG_PATH}"
  /usr/bin/codesign --force --timestamp --keychain "${TEMP_KEYCHAIN}" --sign "${CERT_SHA1}" "${DMG_PATH}"
  /usr/bin/codesign --verify --verbose=2 "${DMG_PATH}"

  if [[ -n "${APPLE_API_KEY:-}" && -n "${APPLE_API_ISSUER:-}" && -n "${APPLE_API_KEY_P8:-}" ]]; then
    P8_PATH="${WORK_DIR}/AuthKey.p8"
    API_KEY_ID="$(python3 -c 'import os; print(os.environ["APPLE_API_KEY"].strip())')"
    API_ISSUER_ID="$(python3 -c 'import os; print(os.environ["APPLE_API_ISSUER"].strip())')"
    P8_PATH="${P8_PATH}" python3 -c '
import base64, os, pathlib, re, sys
raw = os.environ["APPLE_API_KEY_P8"].strip()
if not raw.startswith("-----BEGIN"):
    try:
        raw = base64.b64decode("".join(raw.split())).decode("utf-8").strip()
    except Exception:
        sys.stderr.write("Error: APPLE_API_KEY_P8 is neither PEM nor valid base64-encoded PEM.\n")
        sys.exit(1)
raw = raw.replace("\r\n", "\n").replace("\r", "\n")
m = re.match(r"^(-----BEGIN [A-Z0-9 ]+-----)\s*(.*?)\s*(-----END [A-Z0-9 ]+-----)$", raw, re.DOTALL)
if not m:
    sys.stderr.write("Error: APPLE_API_KEY_P8 does not have valid PEM BEGIN/END headers.\n")
    sys.exit(1)
header, body_raw, footer = m.groups()
body_b64 = "".join(body_raw.split())
wrapped = "\n".join(body_b64[i:i+64] for i in range(0, len(body_b64), 64))
pem = f"{header}\n{wrapped}\n{footer}\n"
path = pathlib.Path(os.environ["P8_PATH"])
path.write_text(pem, encoding="utf-8")
os.chmod(path, 0o600)
'
    printf '==> Submitting %s to Apple Notary Service (waiting for notarization)\n' "${DMG_FILENAME}"
    NOTARY_JSON="${WORK_DIR}/notary-result.json"
    if ! /usr/bin/xcrun notarytool submit "${DMG_PATH}" \
      --key "${P8_PATH}" \
      --key-id "${API_KEY_ID}" \
      --issuer "${API_ISSUER_ID}" \
      --output-format json \
      --wait > "${NOTARY_JSON}"; then
      cat "${NOTARY_JSON}" >&2 || true
      SUB_ID="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("id", ""))' "${NOTARY_JSON}" 2>/dev/null || true)"
      if [[ -n "${SUB_ID}" ]]; then
        /usr/bin/xcrun notarytool log "${SUB_ID}" \
          --key "${P8_PATH}" \
          --key-id "${API_KEY_ID}" \
          --issuer "${API_ISSUER_ID}" >&2 || true
      fi
      rm -f "${P8_PATH}"
      exit 1
    fi

    NOTARY_STATUS="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("status", ""))' "${NOTARY_JSON}")"
    if [[ "${NOTARY_STATUS}" != "Accepted" ]]; then
      printf 'Error: Apple notarization status is %s (expected Accepted):\n' "${NOTARY_STATUS}" >&2
      cat "${NOTARY_JSON}" >&2
      SUB_ID="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("id", ""))' "${NOTARY_JSON}" 2>/dev/null || true)"
      if [[ -n "${SUB_ID}" ]]; then
        /usr/bin/xcrun notarytool log "${SUB_ID}" \
          --key "${P8_PATH}" \
          --key-id "${API_KEY_ID}" \
          --issuer "${API_ISSUER_ID}" >&2 || true
      fi
      rm -f "${P8_PATH}"
      exit 1
    fi
    rm -f "${P8_PATH}"

    printf '==> Stapling and validating Gatekeeper notarization ticket on %s\n' "${DMG_FILENAME}"
    /usr/bin/xcrun stapler staple "${DMG_PATH}"
    /usr/bin/xcrun stapler validate "${DMG_PATH}"
  fi
elif [[ -n "${LOCAL_SIGN_ID}" ]]; then
  printf '==> Signing disk image %s using local Keychain identity\n' "${DMG_PATH}"
  /usr/bin/codesign --force --timestamp --sign "${LOCAL_SIGN_ID}" "${DMG_PATH}"
  /usr/bin/codesign --verify --verbose=2 "${DMG_PATH}"
fi

printf '==> Successfully packaged %s\n' "${DMG_PATH}"
