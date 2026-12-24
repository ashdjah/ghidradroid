#!/usr/bin/env bash
# Downloads and verifies the pinned llama.cpp source used by the on-device GGUF engine.
# Usage: bash android/prepare-llama.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

LLAMA_VERSION="v1.2.0"
LLAMA_TARBALL_URL="https://github.com/ggml-org/llama.cpp/archive/refs/tags/${LLAMA_VERSION}.tar.gz"
LLAMA_TARBALL_SHA256="37b7738ab4410424bc0534720c39b9cfd0157f2ee99f971b2428f512c386f895"
LLAMA_SRC_NAME="llama.cpp-1.2.0"
CACHE_DIR="${LLAMA_CPP_CACHE_DIR:-$ROOT/android/.llama-cpp}"
SRC_DIR="$CACHE_DIR/$LLAMA_SRC_NAME"
MARKER="$SRC_DIR/.smaliatlas-ready"

if [ -f "$MARKER" ] && [ -f "$SRC_DIR/CMakeLists.txt" ]; then
  exit 0
fi

mkdir -p "$CACHE_DIR"
TARBALL="$CACHE_DIR/llama-${LLAMA_VERSION}.tar.gz"

if ! printf '%s  %s\n' "$LLAMA_TARBALL_SHA256" "$TARBALL" | sha256sum -c - >/dev/null 2>&1; then
  echo "[prepare-llama] downloading llama.cpp ${LLAMA_VERSION}"
  curl -fsSL --retry 3 --retry-delay 2 -o "$TARBALL.part" "$LLAMA_TARBALL_URL"
  mv "$TARBALL.part" "$TARBALL"
fi

printf '%s  %s\n' "$LLAMA_TARBALL_SHA256" "$TARBALL" | sha256sum -c -

rm -rf "$SRC_DIR"
tar -xzf "$TARBALL" -C "$CACHE_DIR"
if [ ! -f "$SRC_DIR/CMakeLists.txt" ]; then
  echo "[prepare-llama] ERROR: extracted source is missing $SRC_DIR/CMakeLists.txt" >&2
  exit 1
fi
touch "$MARKER"
echo "[prepare-llama] llama.cpp ${LLAMA_VERSION} ready at $SRC_DIR"
