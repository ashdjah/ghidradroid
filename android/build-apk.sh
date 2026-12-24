#!/usr/bin/env bash
# Rebuild SmaliAtlas's debug APK from the latest web build in ../dist.
# Usage: ./android/build-apk.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

bash "$HERE/prepare-llama.sh"

export JAVA_HOME="${JAVA_HOME:-$HOME/tools/jdk-17}"
export ANDROID_HOME="${ANDROID_HOME:-$HOME/tools/android-sdk}"
export PATH="$JAVA_HOME/bin:$ANDROID_HOME/cmdline-tools/latest/bin:$PATH"
if [ -z "${GRADLE_FALLBACK:-}" ]; then
  if command -v gradle >/dev/null 2>&1; then
    GRADLE_FALLBACK="$(command -v gradle)"
  else
    GRADLE_FALLBACK="$HOME/tools/gradle-8.11.1/bin/gradle"
  fi
fi

ASSETS="$HERE/app/src/main/assets/www"
DIST="$ROOT/dist"

if [ -f "$DIST/index.html" ] || [ -f "$DIST/www/index.html" ]; then
  SRC="$DIST"
  [ -f "$DIST/www/index.html" ] && SRC="$DIST/www"
  rm -rf "$ASSETS"
  mkdir -p "$ASSETS"
  cp -a "$SRC/." "$ASSETS/"
  echo "[build-apk] copied web build from $SRC"
else
  echo "[build-apk] WARNING: no web build found in $DIST; keeping existing assets"
fi

if [ ! -f "$ASSETS/index.html" ]; then
  echo "[build-apk] ERROR: $ASSETS/index.html is missing. Build the web app first." >&2
  exit 1
fi

echo "sdk.dir=$ANDROID_HOME" > "$HERE/local.properties"
if [ ! -f "$HERE/local.properties" ]; then
  echo "[build-apk] ERROR: could not write local.properties" >&2
  exit 1
fi

cd "$HERE"
if [ -x "$HERE/gradlew" ] && [ -f "$HERE/gradle/wrapper/gradle-wrapper.jar" ]; then
  "$HERE/gradlew" --no-daemon assembleDebug
else
  "$GRADLE_FALLBACK" --no-daemon assembleDebug
fi

APK="$HERE/app/build/outputs/apk/debug/app-debug.apk"
if [ ! -f "$APK" ]; then
  echo "[build-apk] ERROR: Gradle did not produce $APK" >&2
  exit 1
fi

# Keep only the current version: drop any previous APK or leftover in release/.
rm -rf "$ROOT/release"
mkdir -p "$ROOT/release"
cp "$APK" "$ROOT/release/SmaliAtlas-debug.apk"
echo "[build-apk] APK ready:"
ls -lh "$ROOT/release/SmaliAtlas-debug.apk"
