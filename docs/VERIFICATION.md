# Verification status (WIP)

What has been checked for the current WIP development snapshot, and what has not.

## Checked

| Check | Result |
| --- | --- |
| `tsc --noEmit --noUnusedLocals --noUnusedParameters` | Passes |
| `npm test` (Vitest, 5 files, 10 tests) | Passes, including malformed-input limits |
| `npm audit` | 0 vulnerabilities at review time |
| `npm run build` | Produces a single self-contained `dist/index.html` (about 5.6 MB) with a CSP meta tag |
| Dev server and production build in a desktop browser | Landing, demo APK, demo ELF, file upload, search palette, About dialog, decompiler, Smali listing, CFG, strings, hex view, Capstone disassembly |
| CSP in dev and production builds | Capstone WASM, fonts and the UI work; a third-party script injected by the preview proxy is blocked |
| Phone-width layout (390 px, emulated) | Landing, overview, drawer, strings, code view; no horizontal page overflow (earlier snapshot; the v0.2.0-wip header search button was not re-checked) |
| Android debug APK build | `./android/build-apk.sh` succeeds (Kotlin shell compiles); embeds the current `dist/index.html` |
| APK signature and manifest | `apksigner verify` passes (v2 scheme); `aapt2 dump permissions` lists none; label "GhidraDroid"; `allowBackup=false`; `usesCleartextTraffic=false` |
| Security review | [docs/SECURITY_REVIEW.md](SECURITY_REVIEW.md) — 4 medium and 4 low findings fixed in code; 3 new tests |
| Launch fix in v0.2.1-wip | Kotlin shell compiles locally; WebView creation retries with a short delay and falls back to a native error screen; status bar hiding runs after `setContentView` and is exception-safe. CI run `50539187580` (web + android jobs) passed; the CI APK (SHA-256 `1e3a978a…b6debc`, 3,262,413 bytes) is signed with the update key (certificate SHA-256 `dcc2a148…0a24`), versionCode 3, versionName `0.2.1-wip`, and embeds the same `index.html` as the web artifact (SHA-256 `a1cd776b…2407f`). Not yet run on a device |

## Not checked yet

- Installing or running the APK on a physical Android device or an emulator (none was available in the build environment). The native file picker bridge, the whole-file read, the hidden status bar and the WebView navigation allowlist are compiled but not exercised at runtime.
- On-device verification of the v0.2.1-wip launch fix on Samsung Android 16/17 devices (WebView creation retry and native fallback) and of installing v0.2.1-wip as an update over v0.2.0-wip.
- CI workflow ran on GitHub for v0.2.0-wip: the `web` job (tests, single-file build) and the `android` job (debug APK build, signature check) both passed; the CI APK matches the local build (SHA-256 `3c0ac122…88b0b`) and is signed with the update key (certificate SHA-256 `dcc2a148…0a24`, versionCode 2, versionName `0.2.0-wip`).
- ARM64, ARM/Thumb, RISC-V and MIPS disassembly on real binaries; only x86-64 was exercised with the demo sample.
- Very large files (no size cap), low-memory behavior, multi-dex APKs from other toolchains, and worst-case parse times.
- On-device check of the v0.2.0-wip changes: hidden status bar, header search button on a phone, update signing key (APK signed with the same key across two CI runs).
- Production release signing and store packaging (pre-release APKs use a test update signing key).
