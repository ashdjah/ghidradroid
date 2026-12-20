# Verification status (WIP)

What has been checked for the current WIP development snapshot (v0.3.1-wip), and what has not.

## Checked

| Check | Result |
| --- | --- |
| `tsc --noEmit --noUnusedLocals --noUnusedParameters` | Passes |
| `npm test` (Vitest, 7 files, 15 tests) | Passes, including malformed-input limits, streaming ZIP/APK reads, a 64 MiB synthetic APK with chunk-bounded source, and the native bridge regression test (mock bridge rejects a detached `readChunk` call) |
| `npm run build` | Produces a single self-contained `dist/index.html` (5,618,447 bytes, SHA-256 `68729317…cd0b6`) with a CSP meta tag |
| Local APK build | `./android/build-apk.sh` succeeds (Kotlin shell with `ChunkedFileReader` compiles and embeds `dist/index.html`). The update keystore is not present in this workspace, so the local APK uses the default debug key (SHA-256 `9ddfbd2b…f630`) and is not byte-identical to the CI APK |
| Device report for v0.3.0-wip | On a physical Android device the APK started, opened the native file picker and began analysis, then failed with `Error invoking readChunk: Java bridge method can't be invoked on a non-injected object` and showed raw data. Cause: `platform-source.ts` copied `bridge.readChunk` to a local variable, so the WebView bridge method was called without the injected object as receiver |
| Fix in v0.3.1-wip | `bridge.readChunk(...)` is now called as a method on the injected AndroidBridge object; `nativeSource` yields to the UI (`setTimeout(0)`) after each 256 KiB chunk so progress can paint; regression test added. Verified in the CI bundle (minified `n.readChunk(i+s,e)` and the yield helper are present) |
| CI run `50670276106` (commit `35e3a235`) | `web` and `android` jobs passed; artifacts `ghidradroid-web` (zip SHA-256 `a7f74f1c…dacc`) and `ghidradroid-debug-apk` (zip SHA-256 `a12b418e…0d7f`) uploaded |
| CI APK verification | SHA-256 `b9367e80807b00eec48c7ac95679d7889accd2d8849ad3b4dd9110ab47111987`; `apksigner verify --verbose --print-certs` passes (v2); certificate SHA-256 `dcc2a148…0a24` (update test key); `aapt2 dump permissions` lists no permissions; package `com.ghidradroid.app`, versionCode `5`, versionName `0.3.1-wip`, minSdk 26, targetSdk 35; embedded `assets/www/index.html` SHA-256 `68729317…cd0b6` matches the CI web artifact and the local `dist/index.html` byte for byte |
| Browser check with a large synthetic APK (v0.3.0-wip) | A 42 MiB synthetic APK (5 entries) was opened through the chunked path in the preview browser: analysis completed in about 0.4 s with no warnings, the progress bar was observed at 81%, overview cards were correct, the Hex view loaded its first page lazily (`PK` at 0x0) and the decompiled code view opened |
| Miuix / HyperOS theme | Screenshots of the dev server landing page, overview, Hex and code views show the black background, dark grey panels, blue accent and rounded shapes; the launcher icon and native launch colours were changed to blue/black. No orange accents remain in the theme files |
| CSP in dev and production builds | Capstone WASM, fonts and the UI work; a third-party script injected by the preview proxy is blocked |
| Release `v0.3.1-wip` | Pre-release created at commit `35e3a235`; assets `ghidradroid-debug-apk.zip` (SHA-256 `a12b418e8fc6250b5cd648db4f02a577056955a9856b0d7758191fa8a13a0d7f`, 3,220,771 bytes) and `ghidradroid-web.zip` (SHA-256 `a7f74f1c45e56840f9ff10a87d7388d54937f481c8d52e31cf1fdc112689dacc`, 1,780,452 bytes) uploaded |

## Not checked yet

- **No Android device or emulator is available in this workspace.** The only real-device signal is the v0.3.0-wip error report above. v0.3.1-wip has not been installed or run on a device: the fixed native `readChunk` bridge, opening a 90+ MB APK, progress-bar repaint on device, the SAF picker, the hidden status bar, WebView navigation allowlist and rotation/back behaviour are compiled and built, but not exercised at runtime here.
- Installing v0.3.1-wip as an update over v0.3.0-wip or v0.2.1-wip on a device (same update test key and higher versionCode, but not run).
- On-device verification of the launch retry workaround on Samsung Android 16/17 devices.
- A real 90+ MB APK from a third-party toolchain; the browser test used a 42 MiB synthetic APK, and the unit test used a 64 MiB synthetic APK. Files above the documented caps are truncated with Turkish warnings.
- ARM64, ARM/Thumb, RISC-V and MIPS disassembly on real binaries; only x86-64 was exercised with the demo sample.
- Low-memory behaviour, multi-dex APKs from other toolchains, and worst-case parse times.
- Phone-width layout re-check for the Miuix theme beyond the desktop-viewport screenshots.
- Visual check of the progress bar on a real device (the browser check only observed the progress element at 81% and the completed state).
- Production release signing and store packaging (pre-release APKs use a test update signing key).
