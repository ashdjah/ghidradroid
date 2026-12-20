# Verification status (WIP)

What has been checked for the current WIP development snapshot (v0.4.0-wip), and what has not.

## Checked

| Check | Result |
| --- | --- |
| `tsc --noEmit --noUnusedLocals --noUnusedParameters` | Passes |
| `npm test` (Vitest, 8 files, 19 tests) | Passes, including malformed-input limits, streaming ZIP/APK reads, a 64 MiB synthetic APK with chunk-bounded source, the native bridge regression test and heuristic scan tests (demo APK, synthetic malicious APK with permission combos, components, API refs with caller evidence and URLs, ELF indicators, clean input) |
| `npm run build` | Produces a single self-contained `dist/index.html` (5,657,158 bytes, SHA-256 `79342e55…8ced`) with a CSP meta tag |
| Local APK build | `./android/build-apk.sh` succeeds with the new web build. The update keystore is not present in this workspace, so the local APK uses the default debug key and is not byte-identical to the CI APK |
| Scan UI in the preview browser (phone width) | `demo.apk` opened; the "Tarama" tab shows "Düşük risk", risk 3/100, counters (Kritik 0, Yüksek 0, Orta 0, Düşük 1, Bilgi 1), the "Bu bir antivirüs değildir" notice, finding cards with evidence and the scope/notes panel. The landing page shows the fourth feature item. Not exercised: severity filter toggles by touch, malicious-sample rendering (covered by unit tests only), desktop-width scan layout |
| CI run `50674636501` (commit `710381d3`) | `web` and `android` jobs passed; artifacts `ghidradroid-web` (zip SHA-256 `8ce47ba6…d8b6`, 1,791,288 bytes) and `ghidradroid-debug-apk` (zip SHA-256 `a751b77c…52773`, 3,235,284 bytes) uploaded. `main` has only `.github/workflows/ci.yml`; the temporary sync workflow and `.sync/` helper files were deleted |
| CI APK verification | APK SHA-256 `05b7427bde96980f03651de7d000c651860592990e6a871363e234c097804994` (3,285,485 bytes); `apksigner verify --verbose --print-certs` passes (v2); certificate SHA-256 `dcc2a148…0a24` (update test key); `aapt2 dump permissions` lists no permissions; package `com.ghidradroid.app`, versionCode `6`, versionName `0.4.0-wip`, minSdk 26, targetSdk 35; embedded `assets/www/index.html` SHA-256 `79342e55…8ced` matches the CI web artifact and the local `dist/index.html` byte for byte |
| CI bundle content | Contains the "Bu bir antivirüs değildir" disclaimer, the "Tarama" tab and the scan rule code; the only ClamAV mentions are the disclaimer/About text saying no ClamAV engine or database is included. No new dependency was added (`package.json` unchanged except version `0.4.0-wip`) |
| Release `v0.4.0-wip` | Pre-release created at commit `710381d3` (release id `490371190`); assets `ghidradroid-debug-apk.zip` (SHA-256 `a751b77cc71e53b89ace2792fdec78cc4c8b10c1f88b10240ae667b81bc52773`, 3,235,284 bytes) and `ghidradroid-web.zip` (SHA-256 `8ce47ba6d8c988b7deddc38278334a9c08e261762d9ea7c6720498c3034fd8b6`, 1,791,288 bytes) uploaded |

Earlier snapshots (v0.3.1-wip and before): 15 tests in 7 files passed; CI run `50670276106` passed; the 42 MiB synthetic APK browser check, Miuix theme screenshots and CSP checks were done on v0.3.0-wip/v0.3.1-wip.

## Not checked yet

- **No Android device or emulator is available in this workspace.** v0.4.0-wip and v0.3.1-wip have not been installed or run on a device: the new "Tarama" tab, the fixed native `readChunk` bridge, opening a 90+ MB APK, progress-bar repaint on device, the SAF picker, the hidden status bar, WebView navigation allowlist and rotation/back behaviour are compiled and built, but not exercised at runtime here.
- Installing v0.4.0-wip as an update over v0.3.1-wip/v0.3.0-wip/v0.2.1-wip on a device (same update test key and higher versionCode, but not run).
- False-positive/false-negative behaviour of the heuristic scanner on real-world APKs; only the demo APK and synthetic unit-test inputs were checked. ELF scanning on real third-party libraries and scan results for large multi-dex APKs were not checked.
- On-device verification of the launch retry workaround on Samsung Android 16/17 devices.
- A real 90+ MB APK from a third-party toolchain; the earlier browser test used a 42 MiB synthetic APK, and the unit test uses a 64 MiB synthetic APK. Files above the documented caps are truncated with Turkish warnings.
- ARM64, ARM/Thumb, RISC-V and MIPS disassembly on real binaries; only x86-64 was exercised with the demo sample.
- Low-memory behaviour, multi-dex APKs from other toolchains, and worst-case parse times.
- Production release signing and store packaging (pre-release APKs use a test update signing key).
