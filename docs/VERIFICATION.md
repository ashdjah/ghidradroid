# Verification status (WIP)

What has been checked for the current WIP development snapshot (v0.3.0-wip), and what has not.

## Checked

| Check | Result |
| --- | --- |
| `tsc --noEmit --noUnusedLocals --noUnusedParameters` | Passes |
| `npm test` (Vitest, 6 files, 13 tests) | Passes, including malformed-input limits, streaming ZIP/APK reads and a 64 MiB synthetic APK test with chunk-bounded source |
| `npm run build` | Produces a single self-contained `dist/index.html` (5,618,379 bytes) with a CSP meta tag |
| Local APK build | `./android/build-apk.sh` succeeds (Kotlin shell with `ChunkedFileReader` compiles); embeds the current `dist/index.html` |
| CI run `50547175003` (commit `6b235119`) | `web` and `android` jobs passed; artifacts `ghidradroid-web` (zip SHA-256 `cc3ef918…c589`) and `ghidradroid-debug-apk` (zip SHA-256 `a5745977…e8b9`) uploaded |
| CI APK verification | SHA-256 `ec0da3b0b910c7ac509819433246b747c45d4b766486736c14b77eb52b01015d` (byte-identical to the local build); `apksigner verify` passes (v2); certificate SHA-256 `dcc2a148…0a24` (update test key); `aapt2 dump permissions` lists no permissions; package `com.ghidradroid.app`, versionCode `4`, versionName `0.3.0-wip`, targetSdk 35; embedded `assets/www/index.html` SHA-256 `c7976f61…0e524` matches the web artifact and the local `dist/index.html` |
| Browser check with a large synthetic APK | A 42 MiB synthetic APK (5 entries) was opened through the chunked path in the preview browser: analysis completed in about 0.4 s with no warnings, the progress bar was observed at 81%, overview cards were correct, the Hex view loaded its first page lazily (`PK` at 0x0) and the decompiled code view opened |
| Miuix / HyperOS theme | Screenshots of the dev server landing page, overview, Hex and code views show the black background, dark grey panels, blue accent and rounded shapes; the launcher icon and native launch colours were changed to blue/black. No orange accents remain in the theme files |
| CSP in dev and production builds | Capstone WASM, fonts and the UI work; a third-party script injected by the preview proxy is blocked |
| Release `v0.3.0-wip` | Pre-release created at commit `6b235119`; assets `ghidradroid-debug-apk.zip` (SHA-256 `a5745977d800bf2e14a69c05b155dfebeeafc8398474c0883d2a45107948e8b9`) and `ghidradroid-web.zip` (SHA-256 `cc3ef918496f841d2f2fc159638f7ad2c39def67f880caf2f69a65ddf961c589`) uploaded |

## Not checked yet

- **No Android device or emulator was available.** Installing or running the APK on a physical device, opening a 90+ MB APK through the native `ChunkedFileReader` / `readChunk` bridge, the SAF picker, the hidden status bar, WebView navigation allowlist and rotation/back behaviour are compiled and built, but not exercised at runtime.
- Installing v0.3.0-wip as an update over v0.2.1-wip on a device (same update test key and higher versionCode, but not run).
- On-device verification of the v0.2.1-wip launch retry workaround on Samsung Android 16/17 devices.
- A real 90+ MB APK from a third-party toolchain; the browser test used a 42 MiB synthetic APK, and the unit test used a 64 MiB synthetic APK. Files above the documented caps are truncated with Turkish warnings.
- ARM64, ARM/Thumb, RISC-V and MIPS disassembly on real binaries; only x86-64 was exercised with the demo sample.
- Low-memory behaviour, multi-dex APKs from other toolchains, and worst-case parse times.
- Phone-width layout re-check for the v0.3.0-wip theme beyond the desktop-viewport screenshots.
- Visual check of the progress bar on a real device (the browser check only observed the progress element at 81% and the completed state).
- Production release signing and store packaging (pre-release APKs use a test update signing key).
