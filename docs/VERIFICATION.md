# Verification status (WIP)

What has been checked for the current v0.1 development snapshot, and what has not.

## Checked

| Check | Result |
| --- | --- |
| `tsc --noEmit --noUnusedLocals --noUnusedParameters` | Passes |
| `npm test` (Vitest, 5 files, 10 tests) | Passes, including malformed-input limits |
| `npm audit` | 0 vulnerabilities at review time |
| `npm run build` | Produces a single self-contained `dist/index.html` (about 5.6 MB) with a CSP meta tag |
| Dev server and production build in a desktop browser | Landing, demo APK, demo ELF, file upload, search palette, About dialog, decompiler, Smali listing, CFG, strings, hex view, Capstone disassembly |
| CSP in dev and production builds | Capstone WASM, fonts and the UI work; a third-party script injected by the preview proxy is blocked |
| Phone-width layout (390 px, emulated) | Landing, overview, drawer, strings, code view; no horizontal page overflow |
| Android debug APK build | `./android/build-apk.sh` succeeds (Kotlin shell compiles); embeds the same `dist/index.html` (5,604,533 bytes, SHA-256 matches) |
| APK signature and manifest | `apksigner verify` passes (v2 scheme); `aapt2 dump permissions` lists none; label "GhidraDroid"; `allowBackup=false`; `usesCleartextTraffic=false` |
| Security review | [docs/SECURITY_REVIEW.md](SECURITY_REVIEW.md) — 4 medium and 4 low findings fixed in code; 3 new tests |
| GitHub Actions CI | `web` job (install, tests, single-file build, artifact) and `android` job (debug APK build, signature check, artifact) passed on GitHub |

## Not checked yet

- Installing or running the APK on a physical Android device or an emulator (none was available in the build environment). The native file picker bridge, the read limit and the WebView navigation allowlist are compiled but not exercised at runtime.
- ARM64, ARM/Thumb, RISC-V and MIPS disassembly on real binaries; only x86-64 was exercised with the demo sample.
- Large files close to the 64 MB limit, multi-dex APKs from other toolchains, and worst-case parse times.
- Release signing and store packaging.
