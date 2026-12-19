# Verification status (WIP)

What has been checked for the current v0.1 development snapshot, and what has not.

## Checked

| Check | Result |
| --- | --- |
| `tsc --noEmit` | Passes |
| `npm test` (Vitest, 4 files, 7 tests) | Passes |
| `npm run build` | Produces a single self-contained `dist/index.html` (about 5.6 MB) |
| Dev server / production build in a desktop browser (1024 px) | Landing, demo APK, demo ELF, file upload, search palette, About dialog, decompiler, Smali listing, CFG, strings, hex view |
| Phone-width layout (390 px, emulated) | Landing, overview, drawer, strings, code view; no horizontal page overflow |
| Capstone WebAssembly in the production single-file build | Verified on the bundled `libdemo.so` (x86-64) |
| Android debug APK build | `./android/build-apk.sh` succeeds; embeds the same `dist/index.html` |
| APK signature and manifest | `apksigner verify` passes (v2 scheme); `aapt2 dump permissions` lists none; label "GhidraDroid" |

## Not checked yet

- Installing or running the APK on a physical Android device or an emulator (none was available in the build environment).
- Native file picker bridge (`AndroidBridge.openFile` → `GhidraDroid.onFile`) on a real device; the web fallback (`<input type="file">`) and drag-and-drop were tested in the browser.
- ARM64, ARM/Thumb, RISC-V and MIPS disassembly on real binaries; only x86-64 was exercised with the demo sample.
- Large files (tens of megabytes) and multi-dex APKs built with other toolchains.
- Release signing and store packaging.
