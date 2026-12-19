# Roadmap (WIP)

This file tracks what exists and what is still missing. Items are checked only when they are implemented and verified.

## v0.1 — first usable workbench

### Documentation and legal
- [x] Open the repository and mark the project as WIP
- [x] Licence and trademark audit ([docs/LICENSE_AUDIT.md](LICENSE_AUDIT.md))
- [x] Third-party notices; replace the unlicensed `capstone-wasm` package
- [ ] In-app open-source licences screen
- [ ] Final decision on the "GhidraDroid" working name

### Analysis engine
- [ ] DEX parser (header, strings, types, protos, fields, methods, classes, code, tries, debug lines)
- [ ] Dalvik decoder for all opcode formats, including payloads
- [ ] Smali listing with labels, resolved references and comments
- [ ] Pseudo-Java decompiler (beta): expression lifting, control flow, switches, try/catch
- [ ] APK container handling: multi-dex, binary AndroidManifest, resources.arsc labels, native libraries
- [ ] ELF parser: sections, segments, symbols, relocations, hardening flags
- [ ] Capstone disassembly for ARM64, ARM, x86-64 and x86
- [ ] Cross-reference index for methods, fields and strings
- [ ] Raw binary mode with strings, hex and manual architecture choice

### Workbench UI
- [ ] Overview with file facts, manifest and section map
- [ ] Program tree (classes, methods, fields / functions, imports, sections) with filtering
- [ ] Code view: decompiler, listing, control-flow graph
- [ ] Strings view and searchable hex view
- [ ] Global search and cross-reference panel
- [ ] Responsive desktop and phone layouts, keyboard navigation
- [ ] Bundle demo samples to try without picking a file

### Android app
- [ ] WebView shell with native file picker and offline assets
- [ ] App icon and dark launch theme
- [ ] Build the debug APK with the real UI and install it on a test device
- [ ] Verify rotation, back navigation and large files on a device

## Later
- Rename/comment annotations saved per file
- Richer decompiler structuring and type recovery
- Export listing/decompilation as text
- Split APK support, resource table browser, certificate viewer
- Release signing, reproducible builds, CI, F-Droid / GitHub release packaging
