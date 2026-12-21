# Verification status (WIP)

What has been checked for the current WIP development snapshot (v0.4.1-wip), and what has not.

## Checked

| Check | Result |
| --- | --- |
| `tsc --noEmit --noUnusedLocals --noUnusedParameters` | Passes |
| `npm test` (Vitest, 8 files, 19 tests) | Passes, including malformed-input limits, streaming ZIP/APK reads, a 64 MiB synthetic APK with chunk-bounded source, the native bridge regression test and heuristic scan tests (demo APK, synthetic malicious APK with permission combos, components, API refs with caller evidence and URLs, ELF indicators, clean input) |
| `npm run build` | Produces a single self-contained `dist/index.html` (5,659,034 bytes, SHA-256 `12db6a05…ba01`) with a CSP meta tag |
| Local APK build | `./android/build-apk.sh` succeeds with the new web build (3,286,105 bytes, SHA-256 `667257d6681b62a8dca253f94bbcccaf797ef7c6f6cbdc66ef4a0ca4b140e188`). The update keystore is not present in this workspace, so the local APK uses the default debug key and is not byte-identical to the CI APK |
| Component table in the preview browser | Phone widths (360px and 456px): `demo.apk` and a synthetic `geode-test.apk` render the "Bileşenler" panel as cards; long names such as `com.geode.launcher.InstallerReceiver` stay on one line, with kind badge, exported/LAUNCHER/disabled pills and "Niyetler" intent labels. 800px: table with a 265px name column; names wrap after dots (`com.ghidradroid.demo.` / `VaultActivity`). 1280px: table with a 421px name column and single-line names. Not exercised: touch interaction on a real device |
| Cross-reference limits | Synthetic 23,107-method APK (`geode-test.apk`, 3.0 MB DEX built with javac 17 + d8 35.0.0, 7 components with long names and intent filters) analysed on the dev server: no truncation warning; Overview shows 427 classes / 23,107 methods; `Gen419.m20(int)` (near the end of the method list) shows 7 outgoing calls, 1 field access and 1 string xref. The old caps stopped at 150,000 refs / 13,500 methods on a file of this size. A 600,000-entry synthetic index measured about 84 MB of V8 heap. The real `geode-launcher-v1.9.1.apk` from the user report (22,181 methods, 5.37 MB) was not available here; it fits the new caps by arithmetic, but that exact file was not run |
| CI run `50875551632` (commit `b53a866b`) | `web` and `android` jobs passed; artifacts `ghidradroid-web` (zip SHA-256 `9cf373ff…17b2`, 1,791,778 bytes) and `ghidradroid-debug-apk` (zip SHA-256 `56528bd0…d37a`, 3,235,853 bytes) uploaded. `main` has only `.github/workflows/ci.yml`; the temporary sync workflow and `.sync/` helper files were deleted |
| CI APK verification | APK SHA-256 `e8d7714620f365a5f870397681f89873d6779a56a8cfdf1832bcc023b9da49a2` (3,286,105 bytes); `apksigner verify --verbose --print-certs` passes (v2); certificate SHA-256 `dcc2a148…0a24` (update test key); `aapt2 dump permissions` lists no permissions; package `com.ghidradroid.app`, versionCode `7`, versionName `0.4.1-wip`, minSdk 26, targetSdk 35; embedded `assets/www/index.html` SHA-256 `12db6a05…ba01` matches the CI web artifact and the local `dist/index.html` byte for byte |
| CI bundle content | Contains `components-table`, `comp-intent-label`, `Niyetler`, `comp-col-kind`, the Turkish xref truncation warning, the minified constants `15e4` (150,000) / `6e5` (600,000) / `1500` chunk size, and the "Bu bir antivirüs değildir" disclaimer. No new dependency was added (`package.json` unchanged except version `0.4.1-wip`) |
| Release `v0.4.1-wip` | Pre-release created at commit `b53a866b` (release id `491700055`); assets `ghidradroid-debug-apk.zip` (SHA-256 `56528bd0acb6f15c649b96385cee7868117468a6a06de457605bfa71a292d37a`, 3,235,853 bytes) and `ghidradroid-web.zip` (SHA-256 `9cf373ff3c97c21b9bf108807248526c6471dc8ab906e8c648491199f52717b2`, 1,791,778 bytes) uploaded |

Earlier snapshots: v0.4.0-wip passed 19 tests in 8 files, CI run `50674636501`, the scan-tab preview check and release `v0.4.0-wip`; v0.3.x checks (Miuix theme screenshots, 42 MiB synthetic APK browser check, CSP check, native bridge regression) are recorded in the release notes and git history.

## Not checked yet

- **No Android device or emulator is available in this workspace.** v0.4.1-wip, v0.4.0-wip and v0.3.1-wip have not been installed or run on a device: the component cards/tables, the raised xref caps, the "Tarama" tab, the fixed native `readChunk` bridge, opening a 90+ MB APK, progress-bar repaint on device, the SAF picker, the hidden status bar, WebView navigation allowlist and rotation/back behaviour are compiled and built, but not exercised at runtime here.
- Installing v0.4.1-wip as an update over v0.4.0-wip/v0.3.1-wip on a device (same update test key and higher versionCode, but not run).
- The user's real `geode-launcher-v1.9.1.apk` (22,181 methods): the full xref scan, absence of the truncation warning and the component table were checked with a synthetic 23,107-method APK only. Real-world false-positive/false-negative behaviour of the heuristic scanner on large APKs is still untested.
- Memory and time behaviour of 600,000-entry xref indexes on a low-memory phone (desktop V8 benchmark only).
- On-device verification of the launch retry workaround on Samsung Android 16/17 devices.
- A real 90+ MB APK from a third-party toolchain; the earlier browser test used a 42 MiB synthetic APK, and the unit test uses a 64 MiB synthetic APK. Files above the documented caps are truncated with Turkish warnings.
- ARM64, ARM/Thumb, RISC-V and MIPS disassembly on real binaries; only x86-64 was exercised with the demo sample.
- Low-memory behaviour, multi-dex APKs from other toolchains, and worst-case parse times.
- Production release signing and store packaging (pre-release APKs use a test update signing key).
