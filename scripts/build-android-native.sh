#!/usr/bin/env bash
# Build the bonded-ffi native library for Android and copy it into jniLibs.
# Run from the workspace root.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

JNILIBS_DIR="$WORKSPACE_ROOT/android/android/app/src/main/jniLibs"

# --- Shared cargo target directory (4.139) ---
# Slice worktrees are siblings (~/workspace/bonded-*), so defaulting the
# target dir to a sibling of the worktree lets every worktree reuse the
# registry-dependency artifacts instead of recompiling them cold per
# slice (35 min fresh vs 6 min warm, v251/v252). Workspace crates are
# keyed by path in cargo's fingerprints, so different branches' bonded-*
# artifacts coexist without cross-contamination; cargo's file lock
# serializes concurrent invocations (Gradle shipping is already serial).
# Opt out with BONDED_NO_SHARED_TARGET=1, override with
# BONDED_CARGO_TARGET_DIR, or set CARGO_TARGET_DIR explicitly (wins).
# CI keeps the in-tree target/ so runner behavior is unchanged.
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  case "$CARGO_TARGET_DIR" in
    /*) ;;
    *) CARGO_TARGET_DIR="$WORKSPACE_ROOT/$CARGO_TARGET_DIR" ;;
  esac
elif [ -n "${BONDED_CARGO_TARGET_DIR:-}" ]; then
  CARGO_TARGET_DIR="$BONDED_CARGO_TARGET_DIR"
elif [ -z "${CI:-}" ] && [ -z "${BONDED_NO_SHARED_TARGET:-}" ]; then
  CARGO_TARGET_DIR="$(dirname "$WORKSPACE_ROOT")/.cargo-target-bonded"
else
  CARGO_TARGET_DIR="$WORKSPACE_ROOT/target"
fi
export CARGO_TARGET_DIR
mkdir -p "$CARGO_TARGET_DIR"
echo "Cargo target dir: $CARGO_TARGET_DIR"

# --- sccache (4.139) ---
# The shared target dir reuses registry dependencies, but workspace
# crates are keyed by worktree path in cargo fingerprints, so a fresh
# worktree still recompiles bonded-core/client/ffi for all three ABIs
# (~6 min measured). sccache was evaluated for that gap and measured
# 0 cross-worktree hits (cargo's crate metadata hash is path-keyed, so
# cache keys differ per worktree despite SCCACHE_BASEDIRS); it still
# helps same-tree rebuilds after a target prune, so it is used when
# present, but do not expect it to speed up a fresh worktree.
# Used when available (BONDED_SCCACHE, PATH, or the local
# ../.tooling/sccache convention); silently skipped otherwise, and in
# CI. Opt out with BONDED_NO_SCCACHE=1.
if [ -z "${CI:-}" ] && [ -z "${BONDED_NO_SCCACHE:-}" ] && [ -z "${RUSTC_WRAPPER:-}" ]; then
  SCCACHE_BIN="${BONDED_SCCACHE:-}"
  if [ -z "$SCCACHE_BIN" ] && command -v sccache >/dev/null 2>&1; then
    SCCACHE_BIN="$(command -v sccache)"
  fi
  if [ -z "$SCCACHE_BIN" ] && [ -x "$(dirname "$WORKSPACE_ROOT")/.tooling/sccache" ]; then
    SCCACHE_BIN="$(dirname "$WORKSPACE_ROOT")/.tooling/sccache"
  fi
  if [ -n "$SCCACHE_BIN" ] && [ -x "$SCCACHE_BIN" ]; then
    export RUSTC_WRAPPER="$SCCACHE_BIN"
    export SCCACHE_DIR="${SCCACHE_DIR:-$(dirname "$WORKSPACE_ROOT")/.sccache-bonded}"
    export SCCACHE_CACHE_SIZE="${SCCACHE_CACHE_SIZE:-10G}"
    export SCCACHE_BASEDIRS="$WORKSPACE_ROOT"
    echo "sccache: $SCCACHE_BIN (dir $SCCACHE_DIR)"
  fi
fi

# --- Android NDK toolchain, derived from the environment (never hardcoded) ---
# The NDK comes from ANDROID_NDK_HOME, or ANDROID_HOME/ndk/<version>. The
# per-target linker/CC/CXX/AR exports below replace the machine-specific
# paths that used to live in .cargo/config.toml, so this script — and the
# Gradle buildRustAndroidNative task that invokes it — works anywhere.
NDK_VERSION="28.2.13676358"
if [ -n "${ANDROID_NDK_HOME:-}" ]; then
  NDK_HOME="$ANDROID_NDK_HOME"
elif [ -n "${ANDROID_HOME:-}" ]; then
  NDK_HOME="$ANDROID_HOME/ndk/$NDK_VERSION"
else
  echo "error: set ANDROID_NDK_HOME or ANDROID_HOME so the Android NDK can be located" >&2
  exit 1
fi
if [ ! -d "$NDK_HOME" ]; then
  echo "error: Android NDK not found at $NDK_HOME" >&2
  exit 1
fi
export ANDROID_NDK_HOME="$NDK_HOME"
LLVM_BIN="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$LLVM_BIN/aarch64-linux-android21-clang"
export CC_aarch64_linux_android="$LLVM_BIN/aarch64-linux-android21-clang"
export CXX_aarch64_linux_android="$LLVM_BIN/aarch64-linux-android21-clang++"
export AR_aarch64_linux_android="$LLVM_BIN/llvm-ar"

export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$LLVM_BIN/armv7a-linux-androideabi21-clang"
export CC_armv7_linux_androideabi="$LLVM_BIN/armv7a-linux-androideabi21-clang"
export CXX_armv7_linux_androideabi="$LLVM_BIN/armv7a-linux-androideabi21-clang++"
export AR_armv7_linux_androideabi="$LLVM_BIN/llvm-ar"

export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$LLVM_BIN/x86_64-linux-android21-clang"
export CC_x86_64_linux_android="$LLVM_BIN/x86_64-linux-android21-clang"
export CXX_x86_64_linux_android="$LLVM_BIN/x86_64-linux-android21-clang++"
export AR_x86_64_linux_android="$LLVM_BIN/llvm-ar"

echo "Ensuring Android Rust targets are installed..."
installed_targets="$(rustup target list --installed)"
for t in aarch64-linux-android armv7-linux-androideabi x86_64-linux-android; do
  if ! printf '%s\n' "$installed_targets" | grep -qx "$t"; then
    rustup target add "$t"
  fi
done

echo "Building bonded-ffi for aarch64-linux-android (arm64 physical devices)..."
cargo build --target aarch64-linux-android -p bonded-ffi --release

echo "Building bonded-ffi for armv7-linux-androideabi (32-bit physical devices)..."
cargo build --target armv7-linux-androideabi -p bonded-ffi --release

echo "Building bonded-ffi for x86_64-linux-android (emulators)..."
cargo build --target x86_64-linux-android -p bonded-ffi --release

echo "Copying .so files to jniLibs..."
mkdir -p "$JNILIBS_DIR/arm64-v8a"
mkdir -p "$JNILIBS_DIR/armeabi-v7a"
mkdir -p "$JNILIBS_DIR/x86_64"

cp "$CARGO_TARGET_DIR/aarch64-linux-android/release/libbonded_ffi.so" \
   "$JNILIBS_DIR/arm64-v8a/libbonded_ffi.so"

cp "$CARGO_TARGET_DIR/armv7-linux-androideabi/release/libbonded_ffi.so" \
   "$JNILIBS_DIR/armeabi-v7a/libbonded_ffi.so"

cp "$CARGO_TARGET_DIR/x86_64-linux-android/release/libbonded_ffi.so" \
   "$JNILIBS_DIR/x86_64/libbonded_ffi.so"

echo "Done. Native libraries are ready at:"
echo "  $JNILIBS_DIR/arm64-v8a/libbonded_ffi.so ($(du -sh "$JNILIBS_DIR/arm64-v8a/libbonded_ffi.so" | cut -f1))"
echo "  $JNILIBS_DIR/armeabi-v7a/libbonded_ffi.so ($(du -sh "$JNILIBS_DIR/armeabi-v7a/libbonded_ffi.so" | cut -f1))"
echo "  $JNILIBS_DIR/x86_64/libbonded_ffi.so ($(du -sh "$JNILIBS_DIR/x86_64/libbonded_ffi.so" | cut -f1))"
