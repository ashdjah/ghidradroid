# GhidraDroid

[![CI](https://github.com/ashdjah/ghidradroid/actions/workflows/ci.yml/badge.svg)](https://github.com/ashdjah/ghidradroid/actions/workflows/ci.yml)

**Status: WIP (work in progress). Early development. Not release-ready.**

GhidraDroid is an independent, offline reverse engineering workbench for Android. It borrows the working style of Ghidra (program tree, listing, decompiler, cross-references) and aims it at Android targets: APK/DEX files and native ELF libraries. Everything runs on-device, with no network access.

> **Not affiliated with Ghidra.** This project is not affiliated with, endorsed by, or derived from the National Security Agency's Ghidra project. It contains no Ghidra code or assets. "Ghidra" is used only to describe the kind of tool this is, and the name is a working title. See [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md).

## Target features for v0.1

- **APK / DEX analysis**: multi-dex support, binary `AndroidManifest.xml` decoding, app label resolution from resources, permissions, components, native libraries.
- **Symbol tree**: packages, classes and methods for DEX; functions, imports and sections for ELF.
- **Listing**: Smali disassembly with labels, resolved references and clickable calls; Capstone disassembly for ARM64, ARM, x86-64 and x86 native code.
- **Pseudo-Java decompiler** (beta): readable Java-like view of Dalvik methods (expressions, calls, fields, strings, branches, loops, switches, try/catch).
- **Control-flow graph**: basic blocks and edges for the selected method.
- **Cross-references**: callers, callees, field accesses and string usages.
- **Strings and Hex views**: string extraction, searchable hex dump, jump to offset.
- **Android app**: installable APK with a native file picker; the same UI also runs in a browser.
- **Offline first**: no accounts, no telemetry, no INTERNET permission in the Android app.

## Status

| Area | State |
| --- | --- |
| Repository, licence audit, WIP docs | Done |
| Source tree, tests, samples and Android shell in this repository | Published (WIP) |
| Analysis engine (DEX, APK, ELF, raw) | Implemented (WIP) |
| Smali listing and pseudo-Java decompiler | Implemented; structuring is heuristic (beta) |
| Workbench UI (desktop and mobile layout) | Implemented (WIP) |
| Android WebView shell and APK build | Debug APK builds with the real UI |
| CI (tests, web build, APK build) | Passing on GitHub (`web` and `android` jobs in `.github/workflows/ci.yml`) |
| GitHub pre-release | [v0.2.1-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.2.1-wip) — latest WIP debug snapshot from CI artifacts (fixes the launch crash on Samsung devices with Android 16/17 by retrying WebView creation with a native fallback; hides the status bar, no file size cap, header search button for touch screens, stable update signing key); older: [v0.2.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.2.0-wip), [v0.1.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.1.0-wip). Test use only |
| Update signing key | Pre-release APKs signed with a stable test key from GitHub Actions secrets; builds without the key fall back to the default debug key |
| Security review | Done; see [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) and [SECURITY.md](SECURITY.md) |
| Device testing (install, rotation, back, large files) | Not started — no Android device or emulator available yet |
| Release signing, store packaging | Not started |

See [docs/ROADMAP.md](docs/ROADMAP.md) for the checklist and [docs/VERIFICATION.md](docs/VERIFICATION.md) for what has been tested so far.

## Architecture

- `src/core/` — original TypeScript analysis engine: DEX parser and Dalvik decoder, Smali formatter, pseudo-Java decompiler, binary AndroidManifest and resource parser, ELF parser, ZIP/APK handling, string extraction, Capstone wrapper.
- `src/ui/` — React workbench UI. The production build is a single self-contained HTML file.
- `android/` — small Kotlin WebView shell (`WebViewAssetLoader`, system file picker, no INTERNET permission). It bundles the web build in `assets/www` and produces `release/GhidraDroid-debug.apk`.
- `samples/` — original demo files built from `samples-src/` (`demo.apk`, `libdemo.so`) for testing. They are stored gzipped and base64-encoded (`*.gz.b64*` chunks) and decoded into `samples/` by `npm run samples`.
- `scripts/` — small Node helper scripts (demo sample materialization).
- `tests/` — engine tests (Vitest), including malformed-input limits.
- `.github/workflows/ci.yml` — CI: tests, single-file web build, debug APK build and signature check.

Native disassembly uses [Capstone.js](https://github.com/AlexAltea/capstone.js) (BSD-3-Clause, Capstone 5.0.9). The earlier candidate package `capstone-wasm` (CzBiX/disasm-web) was removed because it declares no licence; details are in the licence audit.

## Build

Requirements: Node.js 20+, JDK 17, Android SDK (platform 35, build-tools 35.0.0), Gradle 8.11.1.

```bash
npm install
npm test                 # engine tests (Vitest)
npm run build            # type-check and build the single-file web app into dist/
./android/build-apk.sh   # bundle dist/ into the Android shell and build the debug APK
```

`npm run samples` decodes the bundled demo chunks into `samples/demo.apk` and `samples/libdemo.so` (both ignored by git). It runs automatically before `npm test`, `npm run build` and `npm run dev`.

The Gradle wrapper is not checked in. `./android/build-apk.sh` uses `android/gradlew` when a wrapper is present and otherwise `gradle` on `PATH`. To create the wrapper locally, run `gradle wrapper --gradle-version 8.11.1` inside `android/`.

The debug APK is written to `release/GhidraDroid-debug.apk`. It is test-signed and intended for testing only.

Pre-release APKs are signed with a stable test update key so that a newer pre-release can be installed as an update over an older one with the same key. CI reads the keystore from GitHub Actions secrets (`ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`) and passes the decoded file as `ANDROID_KEYSTORE_FILE`. Local builds without `ANDROID_KEYSTORE_FILE` fall back to the default debug key. This is a test key, not a production release key. v0.2.0-wip, v0.2.1-wip and later pre-releases share this key, so they install as updates over each other. The v0.1.0-wip APK was signed with an older ephemeral key, so uninstall it once before installing a newer pre-release.

The v0.2.1-wip Android shell retries WebView creation and shows a native error screen instead of crashing when WebView initialization fails. This works around a known Android 16/17 WebView bug on Samsung devices (`Resources$NotFoundException: failed to redirect ResourcesImpl`).

The production web build is one self-contained `dist/index.html` (about 5.6 MB): the UI, fonts, the demo samples and the Capstone WebAssembly binary are inlined, so it runs from local storage without any network requests. A strict `Content-Security-Policy` meta tag blocks third-party scripts and connections.

## Verification summary

- 10 engine tests pass (5 files): DEX parsing and Smali listing, pseudo-Java decompiler output, binary manifest and resource label resolution, ELF parsing with Capstone disassembly and annotations, format detection, and malformed-input limits (DEX index tables, oversized archive entries, AXML string pools).
- The single-file production build was checked in a desktop browser and at a 390 px phone width for the earlier snapshot: demo APK and ELF flows, file upload, search palette (`Ctrl+K`), decompiler, Smali listing, CFG, strings, hex view and the About dialog. The CSP is active in both dev and production builds. The v0.2.0-wip header search button and touch layout were not re-checked in a browser or on a device.
- The debug APK was built with the real web UI and verified with `apksigner` (v2 signature) and `aapt2`. It requests no Android permissions and has cleartext traffic disabled. It has **not** been installed or run on a device or emulator in this workspace. The v0.2.1-wip launch retry workaround for Samsung Android 16/17 devices is based on a known Android/WebView bug and compiled locally, but it is not yet verified on a device.

## Security

The app opens untrusted files, so the parsers are treated as a trust boundary:

- there is no file size limit in the web UI or in the native file bridge; input is processed only on-device, and very large files can exhaust memory (known WIP limitation);
- DEV/APK/AXML parsers validate table sizes and skip oversized archive entries (see `docs/SECURITY_REVIEW.md`);
- the Android WebView only navigates inside its local asset origin and exposes a single bridge call for the file picker;
- no accounts, no telemetry, no network access.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Licence and notices

Project code is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)). Third-party components and their licences are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The copyright and trademark review is in [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md). This is not legal advice.

## Türkçe özet

GhidraDroid, Android cihazlarda çevrimdışı çalışan bir tersine mühendislik atölyesidir. Ghidra'nın çalışma düzeninden esinlenir: sembol ağacı, disassembly listesi, decompiler ve çapraz referanslar. APK/DEX dosyalarını ve yerel ELF kütüphanelerini inceler. Ghidra projesiyle bağlantılı değildir ve Ghidra kodunu içermez. Proje şu anda WIP (yapım aşamasında) durumundadır. Kaynak kodu, testler, örnekler ve Android kabuğu bu depoda bulunur; APK debug imzalıdır ve henüz gerçek bir cihazda denenmemiştir. Ayrıntılı lisans incelemesi için [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md), güvenlik incelemesi için [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) dosyasına bakın.

## Legal

- Use this tool only on software you are allowed to analyse. Reverse engineering may be restricted by law or by licence agreements.
- Ghidra is a project of the National Security Agency. This repository does not include Ghidra source code, binaries or assets.
- The project name is a working title and may change before the first stable release.
