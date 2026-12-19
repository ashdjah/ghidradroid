# Roadmap (WIP)

This file tracks what exists and what is still missing. Items are checked only when they are implemented and verified.

## v0.1 — first usable workbench

### Documentation and legal
- [x] Open the repository and mark the project as WIP
- [x] Licence and trademark audit ([docs/LICENSE_AUDIT.md](LICENSE_AUDIT.md))
- [x] Third-party notices; replace the unlicensed `capstone-wasm` package
- [x] In-app open-source licences dialog
- [x] Security review and fixes ([docs/SECURITY_REVIEW.md](SECURITY_REVIEW.md), [SECURITY.md](../SECURITY.md))
- [ ] Final decision on the "GhidraDroid" working name

### Analysis engine
- [x] DEX parser (header, strings, types, protos, fields, methods, classes, code, tries, debug lines)
- [x] Dalvik decoder for all opcode formats, including payloads
- [x] Smali listing with labels, resolved references and comments
- [x] Pseudo-Java decompiler (beta): expression lifting, control flow, switches, try/catch handler labels
- [x] APK container handling: multi-dex, binary AndroidManifest, resources.arsc label resolution, native library table
- [x] ELF parser: sections, segments, symbols, dynamic section, hardening flags
- [ ] Relocation table browser (`.rela.dyn`, `.rela.plt`)
- [x] Capstone disassembly wrapper (ARM64, ARM/Thumb, x86-64, x86, RISC-V, MIPS); verified on the x86-64 demo, other architectures not yet tested
- [x] Cross-reference index for calls, fields, strings and types
- [x] Raw binary mode with strings, entropy and hex view
- [ ] Manual architecture choice and disassembly for raw files
- [x] Engine tests (Vitest): DEX, decompiler, APK/manifest, ELF/analyzer
- [x] Malformed-input limits and tests (DEX tables, archive entries, AXML pools)

### Workbench UI
- [x] Overview with file facts, manifest, permissions, components, hardening summary and section map
- [x] Program tree (classes, methods / functions, imports) with filtering
- [ ] Field browser in the program tree
- [x] Code view: pseudo-Java decompiler, Smali listing, CFG (methods) and Capstone disassembly with annotated operands (ELF)
- [ ] CFG view and pseudo-code for native ELF functions
- [x] Strings view with usages and searchable hex view with jump-to-offset and highlight
- [x] Global search palette (`Ctrl+K` on desktop; visible header button on touch screens) and cross-reference panel
- [x] Responsive desktop and phone layouts, keyboard navigation
- [x] Demo samples bundled for trying without picking a file
- [x] In-app About and licences dialog
- [x] File upload and drag-and-drop; Android SAF bridge receiver
- [x] Strict Content-Security-Policy in the web app

### Android app
- [x] WebView shell with native file picker and offline assets
- [x] App icon and dark launch theme
- [x] WebView hardening: local-origin navigation allowlist, DOM storage and file access off, file bridge without a fixed size cap (WIP limitation)
- [x] Build the debug APK with the real UI (v2-signature verified; no permissions; cleartext off)
- [ ] Install and test the APK on a physical device or emulator
- [ ] Verify rotation, back navigation and large files on a device

### Repository
- [x] Commit the source tree (`src/`, `android/`, `samples-src/`, tests, build files) to this repository
- [x] CI workflow (tests, web build, debug APK build, signature check)
- [x] Publish the debug APK as a GitHub pre-release ([v0.1.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.1.0-wip), from CI artifacts)

## v0.2 — pre-release polish (WIP)

### Workbench UI
- [x] Visible search button in the header for touch screens (`Ctrl+K` stays as the desktop shortcut)
- [x] Text no longer tells phone users to use `Ctrl+K`
- [x] Remove the 64 MB file size limit (known WIP limitation: very large files can exhaust memory)

### Android app
- [x] Hide the status bar while the app is open
- [x] Native file bridge reads the whole picked file without a fixed cap

### Repository
- [x] Stable update signing key for pre-release APKs (keystore in GitHub Actions secrets; local builds without it use the default debug key); version 0.2.0-wip, versionCode 2
- [x] Publish the v0.2.0-wip pre-release with the stable update signing key ([v0.2.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.2.0-wip), from CI artifacts)

## v0.2.1 — launch fix (WIP)

### Android app
- [x] Retry WebView creation with a short delay when initialization fails, and show a native error screen instead of crashing (workaround for `Resources$NotFoundException: failed to redirect ResourcesImpl` on Samsung Android 16/17 devices)
- [x] Hide the status bar only after `setContentView`, with exception-safe calls
- [ ] Verify the launch fix on a Samsung Android 16/17 device
- [ ] Install v0.2.1-wip as an update over v0.2.0-wip on a device

### Repository
- [x] Bump version to 0.2.1-wip, versionCode 3 (same stable update signing key)
- [x] Publish the v0.2.1-wip pre-release from CI artifacts ([v0.2.1-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.2.1-wip))

## Later
- Rename/comment annotations saved per file
- Richer decompiler structuring and type recovery
- Export listing/decompilation as text
- Split APK support, resource table browser, certificate viewer
- Release signing, reproducible builds, CI, F-Droid / GitHub release packaging
