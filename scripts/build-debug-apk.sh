#!/usr/bin/env bash
# Build a debug APK from the six-fixes line and re-sign it with the upload key.
# Usage:
#   ./build-debug-apk.sh [OUTPUT_APK]
# Default:
#   OUTPUT_APK = ~/workspace/bonded-six-fixes/android/build/app/outputs/flutter-apk/app-debug-signed.apk
#
# The debug APK is a fat APK (arm64 + armv7), so the same file installs on the
# Pixel 6a and the OnePlus One. It is re-signed with the upload key (from
# android/android/key.properties), so it installs in place over existing
# builds with `adb install -r` (the repo debug keystore gives
# INSTALL_FAILED_UPDATE_INCOMPATIBLE over vc265+).
# Keystore passwords are read from key.properties and never printed.
# This script builds only; it does NOT install anything.

set -euo pipefail

FLUTTER_ROOT="$HOME/workspace/bonded-six-fixes/android"
OUT_APK="${1:-$FLUTTER_ROOT/build/app/outputs/flutter-apk/app-debug-signed.apk}"
ANDROID_DIR="$FLUTTER_ROOT/android"
KEYSTORE="$ANDROID_DIR/app/upload-keystore.jks"
KEY_PROPS="$ANDROID_DIR/key.properties"

# Build environment (same as every Flutter build in this workspace).
export PATH="$HOME/.cargo/bin:$HOME/workspace/.tooling/flutter/bin:$PATH"
export JAVA_HOME="${JAVA_HOME:-$HOME/workspace/.tooling/jdk17}"
export GRADLE_USER_HOME="${GRADLE_USER_HOME:-$HOME/workspace/.gradle-185}"
export ANDROID_HOME="${ANDROID_HOME:-$HOME/workspace/.tooling/android-sdk}"
export JAVA_TOOL_OPTIONS="-Djava.net.preferIPv4Stack=true -Djavax.net.ssl.trustStore=$HOME/workspace/.tooling/cacerts-proxy -Djavax.net.ssl.trustStorePassword=changeit"
export PATH="$JAVA_HOME/bin:$PATH"

if [ ! -d "$FLUTTER_ROOT" ]; then echo "Flutter root not found: $FLUTTER_ROOT" >&2; exit 1; fi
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

cd "$FLUTTER_ROOT"

echo "HEAD: $(git rev-list --count HEAD) $(git rev-parse --short HEAD) — $(git log -1 --format=%s)"
echo "Building debug APK (log: $FLUTTER_ROOT/build-debug.log)..."
flutter pub get >/dev/null 2>&1 || true
flutter build apk --debug > build-debug.log 2>&1
echo "flutter build exit: $?"

DEBUG_APK="$FLUTTER_ROOT/build/app/outputs/flutter-apk/app-debug.apk"
if [ ! -f "$DEBUG_APK" ]; then echo "Debug APK not produced: $DEBUG_APK" >&2; echo "Tail of build-debug.log:"; tail -20 build-debug.log; exit 1; fi

# Re-sign with the upload key. Strip the debug (v1) signature first so the
# upload-key signature is the only one; apksigner then applies v2/v3.
APKSIGNER=""
if [ -d "$ANDROID_HOME/build-tools" ]; then
  APKSIGNER="$(ls "$ANDROID_HOME"/build-tools/*/apksigner 2>/dev/null | sort -V | tail -1)"
fi
if [ -z "$APKSIGNER" ] || [ ! -x "$APKSIGNER" ]; then echo "apksigner not found under $ANDROID_HOME/build-tools" >&2; exit 1; fi

mkdir -p "$(dirname "$OUT_APK")"
cp -f "$DEBUG_APK" "$OUT_APK"
zip -q -d "$OUT_APK" 'META-INF/*' || true
"$APKSIGNER" sign \
  --ks "$KEYSTORE" \
  --ks-pass "pass:$storePassword" \
  --ks-key-alias "$keyAlias" \
  --key-pass "pass:$keyPassword" \
  "$OUT_APK"
"$APKSIGNER" verify --print-certs "$OUT_APK" | grep -E "Signer #1|Verified using"

echo "Wrote: $OUT_APK"
echo "Size: $(stat -c%s "$OUT_APK") bytes"
echo "SHA-256: $(sha256sum "$OUT_APK" | cut -d' ' -f1)"
# Verify package + versionCode without printing signing material.
AAPT=""
if command -v aapt >/dev/null 2>&1; then
  AAPT="$(command -v aapt)"
elif [ -d "$ANDROID_HOME/build-tools" ]; then
  AAPT="$(ls "$ANDROID_HOME"/build-tools/*/aapt 2>/dev/null | sort -V | tail -1)"
fi
if [ -n "$AAPT" ] && [ -x "$AAPT" ]; then
  "$AAPT" dump badging "$OUT_APK" | grep -E "package: name="
else
  echo "(aapt not found; verify with: aapt dump badging $OUT_APK)"
fi
echo "Install (does NOT run here): adb install -r $OUT_APK"
