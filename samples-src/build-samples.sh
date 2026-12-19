#!/usr/bin/env bash
# Rebuilds the demo samples in ../samples using the local SDK/JDK toolchain.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$(cd "$HERE/.." && pwd)/samples"
export JAVA_HOME="${JAVA_HOME:-$HOME/tools/jdk-17}"
SDK="${ANDROID_HOME:-$HOME/tools/android-sdk}"
BT="$SDK/build-tools/35.0.0"
AJAR="$SDK/platforms/android-35/android.jar"
export PATH="$JAVA_HOME/bin:$PATH"
mkdir -p "$OUT"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---------- demo.apk ----------
APP="$HERE/demo-app"
mkdir -p "$WORK/res" "$WORK/gen" "$WORK/classes" "$WORK/dex"
"$BT/aapt2" compile --dir "$APP/res" -o "$WORK/res/resources.zip"
"$BT/aapt2" link -o "$WORK/unsigned.apk" -I "$AJAR" \
  --manifest "$APP/AndroidManifest.xml" \
  -R "$WORK/res/resources.zip" --java "$WORK/gen" --auto-add-overlay
mkdir -p "$WORK/classes"
"$JAVA_HOME/bin/javac" -source 1.8 -target 1.8 -Xlint:-options \
  -classpath "$AJAR" -d "$WORK/classes" \
  $(find "$APP/src" "$WORK/gen" -name '*.java')
"$BT/d8" --min-api 24 --lib "$AJAR" --output "$WORK/dex" $(find "$WORK/classes" -name '*.class')
cp "$WORK/unsigned.apk" "$WORK/unaligned.apk"
(cd "$WORK/dex" && zip -q -j "$WORK/unaligned.apk" classes.dex)
"$BT/zipalign" -f 4 "$WORK/unaligned.apk" "$WORK/aligned.apk"
KS="$HERE/debug.keystore"
if [ ! -f "$KS" ]; then
  "$JAVA_HOME/bin/keytool" -genkeypair -keystore "$KS" -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
  --out "$OUT/demo.apk" "$WORK/aligned.apk"
"$BT/apksigner" verify "$OUT/demo.apk"
echo "[samples] demo.apk: $(stat -c%s "$OUT/demo.apk") bytes"

# ---------- libdemo.so ----------
gcc -shared -fPIC -O1 -o "$OUT/libdemo.so" "$HERE/demo.c"
echo "[samples] libdemo.so: $(stat -c%s "$OUT/libdemo.so") bytes"
