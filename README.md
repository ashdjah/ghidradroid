# GhidraDroid

**Status: WIP (work in progress). Early development. Not release-ready.**

GhidraDroid is an independent, offline reverse engineering workbench for Android. It borrows the working style of Ghidra (program tree, listing, decompiler, cross-references) and aims it at Android targets: APK/DEX files and native ELF libraries. Everything runs on-device, with no network access.

> **Not affiliated with Ghidra.** This project is not affiliated with, endorsed by, or derived from the National Security Agency's Ghidra project. It contains no Ghidra code or assets. "Ghidra" is used only to describe the kind of tool this is, and the name is a working title. See [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md).

## Target features for v0.1

- **APK / DEX analysis**: multi-dex support, binary `AndroidManifest.xml` decoding, app label resolution from resources, permissions, components, native libraries.
- **Symbol tree**: packages, classes, methods and fields for DEX; functions, imports and sections for ELF.
- **Listing**: Smali disassembly with labels, resolved references and clickable calls; Capstone disassembly for ARM64, ARM, x86-64 and x86 native code.
- **Pseudo-Java decompiler** (beta): readable Java-like view of Dalvik methods (expressions, calls, fields, strings, branches, loops, switches, try/catch).
- **Control-flow graph**: basic blocks and edges for the selected method or function.
- **Cross-references**: callers, callees and string usages.
- **Strings and Hex views**: string extraction, searchable hex dump, jump to offset.
- **Android app**: installable APK with a native file picker; the same UI also runs in a browser.
- **Offline first**: no accounts, no telemetry, no INTERNET permission in the Android app.

## Status

| Area | State |
| --- | --- |
| Repository, licence audit, WIP docs | In progress |
| Analysis engine (DEX, APK, ELF, raw) | In progress |
| Smali listing and pseudo-Java decompiler | In progress |
| Workbench UI (desktop and mobile layout) | In progress |
| Android WebView shell and APK build | Scaffolding builds (placeholder UI) |
| Release signing, store packaging | Not started |

See [docs/ROADMAP.md](docs/ROADMAP.md) for the checklist.

## Architecture (target)

- `src/core/` — original TypeScript analysis engine: DEX parser and Dalvik decoder, Smali formatter, pseudo-Java decompiler, binary AndroidManifest and resource parser, ELF parser, ZIP/APK handling, string extraction, Capstone wrapper.
- `src/ui/` — React workbench UI. The production build is a single self-contained HTML file.
- `android/` — small Kotlin WebView shell (`WebViewAssetLoader`, system file picker, no INTERNET permission). It bundles the web build in `assets/www` and produces `release/GhidraDroid-debug.apk`.
- `samples/` — original demo files built from `samples-src/` (`demo.apk`, `libdemo.so`) for testing.
- `tests/` — engine tests (Vitest).

Native disassembly uses [Capstone.js](https://github.com/AlexAltea/capstone.js) (BSD-3-Clause, Capstone 5.0.9). The earlier candidate package `capstone-wasm` (CzBiX/disasm-web) was removed because it declares no licence; details are in the licence audit.

## Build

Requirements: Node.js 20+, JDK 17, Android SDK (platform 35, build-tools 35.0.0), Gradle 8.11+ (the wrapper is included).

```bash
npm install
npm test
npm run build      # type-check and build the single-file web app into dist/
./android/build-apk.sh   # bundle dist/ into the Android shell and build the debug APK
```

The debug APK is written to `release/GhidraDroid-debug.apk`. It is debug-signed and intended for testing only.

## Licence and notices

Project code is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)). Third-party components and their licences are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The copyright and trademark review is in [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md). This is not legal advice.

## Türkçe özet

GhidraDroid, Android cihazlarda çevrimdışı çalışan bir tersine mühendislik atölyesidir. Ghidra'nın çalışma düzeninden esinlenir: sembol ağacı, disassembly listesi, decompiler ve çapraz referanslar. APK/DEX dosyalarını ve yerel ELF kütüphanelerini inceler. Ghidra projesiyle bağlantılı değildir ve Ghidra kodunu içermez. Proje şu anda WIP (yapım aşamasında) durumundadır. Ayrıntılı lisans incelemesi için [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md) dosyasına bakın.

## Legal

- Use this tool only on software you are allowed to analyse. Reverse engineering may be restricted by law or by licence agreements.
- Ghidra is a project of the National Security Agency. This repository does not include Ghidra source code, binaries or assets.
- The project name is a working title and may change before the first stable release.
