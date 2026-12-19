# GhidraDroid

[![CI](https://github.com/ashdjah/ghidradroid/actions/workflows/ci.yml/badge.svg)](https://github.com/ashdjah/ghidradroid/actions/workflows/ci.yml)

**Status: WIP (work in progress). Early development. Not release-ready.**

GhidraDroid is an independent, offline reverse engineering workbench for Android. It borrows the working style of Ghidra (program tree, listing, decompiler, cross-references) and aims it at Android targets: APK/DEX files and native ELF libraries. Everything runs on-device, with no network access.

> **Not affiliated with Ghidra.** This project is not affiliated with, endorsed by, or derived from the National Security Agency's Ghidra project. It contains no Ghidra code or assets. "Ghidra" is used only to describe the kind of tool this is, and the name is a working title. See [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md).

## Features

- **APK / DEX analysis**: multi-dex DEX parsing, binary `AndroidManifest.xml`, resource label resolution, permissions, components, native libraries, strings, cross-references.
- **Chunked reading for large APKs**: the Android bridge serves up to 512 KiB chunks; the engine reads the ZIP central directory, manifest, `resources.arsc` and DEX files lazily, with no whole-APK Base64 copy. Analysis shows a real, monotonic progress bar (0-100).
- **Code views**: Smali listing, pseudo-Java decompiler (beta), CFG, and Capstone disassembly for ARM64, ARM, x86-64, x86, RISC-V and MIPS native code.
- **Hex and strings**: searchable strings, on-demand hex pages (`project.readRange`), jump-to-offset.
- **Miuix / HyperOS dark theme**: black background, dark grey surfaces, blue accent (`#277af7`); orange and amber accents are removed.
- **Android app**: debug APK with a native file picker; the same UI runs in a browser.
- **Offline first**: no accounts, no telemetry, no INTERNET permission.

## Status

| Area | State |
| --- | --- |
| Analysis engine (DEX, APK, ELF, raw) | Implemented (WIP); chunked streaming path for APK |
| Smali, decompiler, CFG, disassembly | Implemented; decompiler structuring is heuristic (beta) |
| Workbench UI | Implemented (WIP), Miuix dark tokens, desktop and mobile layouts |
| Android WebView shell | Debug APK builds with the real UI and `ChunkedFileReader` bridge |
| CI (`web` + `android` jobs) | Passing on GitHub |
| GitHub pre-release | [v0.3.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.3.0-wip) — latest WIP debug snapshot from CI run `50547175003` (chunked APK reading, real progress bar, Miuix theme, blue icon, versionCode 4); older: [v0.2.1-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.2.1-wip), [v0.2.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.2.0-wip), [v0.1.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.1.0-wip). Test use only |
| Update signing key | Stable test key from GitHub Actions secrets; builds without it use the default debug key |
| Device testing | Not started — no Android device or emulator available yet |
| Release signing, store packaging | Not started |

See [docs/ROADMAP.md](docs/ROADMAP.md) and [docs/VERIFICATION.md](docs/VERIFICATION.md).

## Architecture

- `src/core/` — original TypeScript engine: `ByteSource` and streaming ZIP reader (`source.ts`, `zip.ts`), DEX/APK/AXML/ELF parsers, Smali, pseudo-Java decompiler, string extraction, Capstone wrapper.
- `src/ui/` — React workbench UI; production build is one self-contained HTML file.
- `android/` — Kotlin WebView shell (`WebViewAssetLoader`, system file picker, `ChunkedFileReader`, no INTERNET permission). Bundles the web build and produces `release/GhidraDroid-debug.apk`.
- `samples-src/`, `samples/` — original demo APK/ELF (`npm run samples` decodes them).
- `tests/` — Vitest engine tests, including malformed-input limits and a 64 MiB synthetic APK streaming test.

Native disassembly uses [Capstone.js](https://github.com/AlexAltea/capstone.js) (BSD-3-Clause, Capstone 5.0.9).

## Build

Requirements: Node.js 20+, JDK 17, Android SDK (platform 35, build-tools 35.0.0), Gradle 8.11.1.

```bash
npm install
npm test                 # engine tests (Vitest)
npm run build            # type-check and build the single-file web app into dist/
./android/build-apk.sh   # bundle dist/ into the Android shell and build the debug APK
```

The debug APK is written to `release/GhidraDroid-debug.apk`. It is test-signed and for testing only. Pre-release APKs use a stable test update key from GitHub Actions secrets (`ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`). v0.2.0-wip and later share that key, so they install as updates over each other; uninstall v0.1.0-wip once (older key). This is not a production release key.

The shell retries WebView creation and shows a native error screen instead of crashing when WebView initialization fails (workaround for a known Android 16/17 WebView bug on Samsung devices). In v0.3.0-wip the file picker no longer sends the whole file as Base64: `ChunkedFileReader` serves chunks of at most 512 KiB through `AndroidBridge.readChunk(offset, length)` (`""` = EOF, `!message` = error) and the JS `ByteSource` reads the APK piece by piece.

The production web build is one self-contained `dist/index.html` (about 5.6 MB) with fonts, demo samples and Capstone WASM inlined. A strict `Content-Security-Policy` blocks third-party scripts and connections.

## Verification summary

- 13 engine tests pass (6 files), including a 64 MiB synthetic APK streaming test and chunk-bounded reads.
- A 42 MiB synthetic APK was opened in the desktop preview browser: analysis completed with no warnings, the progress bar was observed at 81%, overview, lazy Hex and decompiled code views worked.
- CI run `50547175003` on commit `6b235119` passed. Its APK is byte-identical to the local build (SHA-256 `ec0da3b0…1015d`), signed with the update key (cert SHA-256 `dcc2a148…0a24`), versionCode 4, versionName `0.3.0-wip`, no permissions, and embeds the web artifact `index.html` (SHA-256 `c7976f61…0e524`).
- **Not device-tested**: the APK was not installed or run on a device or emulator. Opening a 90+ MB APK through the native chunk bridge, installing v0.3.0-wip over v0.2.1-wip and the Samsung Android 16/17 launch retry are compiled but not runtime-tested. See [docs/VERIFICATION.md](docs/VERIFICATION.md).

## Security

- APK files are read in chunks and lazily. Caps with Turkish warnings protect memory: ZIP entry 128 MiB, `resources.arsc` 64 MiB, manifest 16 MiB, total DEX 192 MiB, 20,000 entries, 400,000 unique strings; cross-reference scan 60,000 methods / 150,000 references; raw prefix 48 MiB. Very large inputs may be truncated at these limits (WIP limitation).
- Parsers validate table sizes and skip oversized archive entries (see `docs/SECURITY_REVIEW.md`).
- The WebView only navigates inside its local asset origin; the bridge exposes the file picker and chunked read only.
- No accounts, no telemetry, no network access. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Licence, notices and legal

Project code is Apache-2.0 ([LICENSE](LICENSE)). Third-party components are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); the review is in [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md). This is not legal advice. Use this tool only on software you are allowed to analyse. Ghidra is a project of the National Security Agency; this repository contains no Ghidra code, binaries or assets. The project name is a working title.

## Türkçe özet

GhidraDroid, Android cihazlarda çevrimdışı çalışan bir tersine mühendislik atölyesidir; Ghidra projesiyle bağlantılı değildir ve Ghidra kodunu içermez. v0.3.0-wip ile büyük APK'lar dosyanın tamamı kopyalanmadan parça parça okunur ve gerçek bir ilerleme çubuğu gösterilir. Arayüz Miuix / HyperOS koyu renk ve şekil değerlerini kullanır; turuncu/amber renkler kaldırılmıştır. Arayüz WebView içinde React olduğu için Miuix'in Compose kütüphanesi eklenmemiş, resmi renk ve şekil token'ları CSS'e uygulanmıştır. APK debug imzalıdır, internet izni istemez ve henüz gerçek bir cihazda denenmemiştir. Ayrıntılar: [docs/VERIFICATION.md](docs/VERIFICATION.md), [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md), [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md).
