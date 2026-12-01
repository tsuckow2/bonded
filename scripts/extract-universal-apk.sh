#!/usr/bin/env bash
# Extract a universal (fat) APK from a signed AAB, signed with the upload key.
# Usage:
#   ./extract-universal-apk.sh [AAB] [OUTPUT_APK]
# Defaults:
#   AAB         = ~/workspace/bonded-six-fixes/android/build/app/outputs/bundle/release/app-release.aab
#   OUTPUT_APK  = ~/workspace/bonded-six-fixes/android/build/app/outputs/flutter-apk/app-universal.apk
#
# The universal APK contains all ABIs, so the same file installs on the
# Pixel 6a (arm64) and the OnePlus One (armv7). It is signed with the
# upload key (from android/android/key.properties), so it installs in
# place over existing builds with `adb install -r`.
# Keystore passwords are read from key.properties and never printed.

set -euo pipefail

AAB="${1:-$HOME/workspace/bonded-six-fixes/android/build/app/outputs/bundle/release/app-release.aab}"
OUT_APK="${2:-$HOME/workspace/bonded-six-fixes/android/build/app/outputs/flutter-apk/app-universal.apk}"
BUNDLETOOL="$HOME/workspace/.tooling/bundletool.jar"
ANDROID_DIR="$HOME/workspace/bonded-six-fixes/android/android"
KEYSTORE="$ANDROID_DIR/app/upload-keystore.jks"
KEY_PROPS="$ANDROID_DIR/key.properties"
JAVA_HOME="${JAVA_HOME:-$HOME/workspace/.tooling/jdk17}"

if [ ! -f "$AAB" ]; then echo "AAB not found: $AAB" >&2; exit 1; fi
if [ ! -f "$BUNDLETOOL" ]; then echo "bundletool not found: $BUNDLETOOL" >&2; exit 1; fi
if [ ! -f "$KEYSTORE" ]; then echo "Keystore not found: $KEYSTORE" >&2; exit 1; fi
if [ ! -f "$KEY_PROPS" ]; then echo "key.properties not found: $KEY_PROPS" >&2; exit 1; fi
if [ ! -x "$JAVA_HOME/bin/java" ]; then echo "java not found at $JAVA_HOME/bin/java" >&2; exit 1; fi

# Read signing config from key.properties (never echo the passwords).
storePassword="$(grep -E '^storePassword=' "$KEY_PROPS" | cut -d= -f2-)"
keyPassword="$(grep -E '^keyPassword=' "$KEY_PROPS" | cut -d= -f2-)"
keyAlias="$(grep -E '^keyAlias=' "$KEY_PROPS" | cut -d= -f2-)"
if [ -z "$storePassword" ] || [ -z "$keyPassword" ] || [ -z "$keyAlias" ]; then
  echo "key.properties is missing storePassword, keyPassword, or keyAlias" >&2; exit 1
fi

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT
APKS="$TMPDIR_WORK/app.apks"

"$JAVA_HOME/bin/java" -jar "$BUNDLETOOL" build-apks \
  --bundle="$AAB" \
  --output="$APKS" \
  --mode=universal \
  --ks="$KEYSTORE" \
  --ks-pass="pass:$storePassword" \
  --ks-key-alias="$keyAlias" \
  --key-pass="pass:$keyPassword"

mkdir -p "$(dirname "$OUT_APK")"
unzip -o -q "$APKS" -d "$TMPDIR_WORK/unzipped"
# Universal mode produces a single APK named universal.apk.
UNIVERSAL_APK="$(find "$TMPDIR_WORK/unzipped" -name '*.apk' -print -quit)"
if [ -z "$UNIVERSAL_APK" ]; then echo "No APK found inside $APKS" >&2; exit 1; fi
cp -f "$UNIVERSAL_APK" "$OUT_APK"

echo "Wrote: $OUT_APK"
echo "Size: $(stat -c%s "$OUT_APK") bytes"
echo "SHA-256: $(sha256sum "$OUT_APK" | cut -d' ' -f1)"
# Verify package + versionCode without printing signing material.
AAPT=""
if command -v aapt >/dev/null 2>&1; then
  AAPT="$(command -v aapt)"
elif [ -n "${ANDROID_HOME:-}" ]; then
  AAPT="$(ls "$ANDROID_HOME"/build-tools/*/aapt 2>/dev/null | sort -V | tail -1)"
elif [ -d "$HOME/workspace/.tooling/android-sdk/build-tools" ]; then
  AAPT="$(ls "$HOME"/workspace/.tooling/android-sdk/build-tools/*/aapt 2>/dev/null | sort -V | tail -1)"
fi
if [ -n "$AAPT" ] && [ -x "$AAPT" ]; then
  "$AAPT" dump badging "$OUT_APK" | grep -E "package: name="
else
  echo "(aapt not found; verify with: aapt dump badging $OUT_APK)"
fi
