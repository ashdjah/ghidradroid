# GhidraDroid

[![CI](https://github.com/ashdjah/ghidradroid/actions/workflows/ci.yml/badge.svg)](https://github.com/ashdjah/ghidradroid/actions/workflows/ci.yml)

**Status: WIP (work in progress). Early development. Not release-ready.**

GhidraDroid is an independent, offline reverse engineering workbench for Android. It borrows the working style of Ghidra (program tree, listing, decompiler, cross-references) and aims it at Android targets: APK/DEX files and native ELF libraries. Everything runs on-device, with no network access.

> **Not affiliated with Ghidra.** This project is not affiliated with, endorsed by, or derived from the National Security Agency's Ghidra project. It contains no Ghidra code or assets. "Ghidra" is used only to describe the kind of tool this is, and the name is a working title. See [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md).

## Features

- **APK / DEX analysis**: multi-dex DEX parsing, binary `AndroidManifest.xml`, resource label resolution, permissions, components, native libraries, strings, cross-references.
- **Chunked reading for large APKs**: the Android bridge serves up to 512 KiB chunks; the engine reads the ZIP central directory, manifest, `resources.arsc` and DEX files lazily (no whole-APK Base64 copy) with a real, monotonic 0-100 progress bar.
- **Code views**: Smali listing, pseudo-Java decompiler (beta), CFG, and Capstone disassembly for ARM64, ARM, x86-64, x86, RISC-V and MIPS native code.
- **Malware-indicator scan**: a "Tarama" tab scores heuristic indicators from permissions and risky permission combinations, manifest components/flags, DEX API references (with caller evidence), strings/URLs, packer hints and ELF imports/hardening. Original offline code; no ClamAV, no third-party engine or signature database, no new dependency. It is not an antivirus; false positives and negatives are possible.
- **Miuix / HyperOS dark theme**: black background, dark grey surfaces, blue accent (`#277af7`); orange and amber accents are removed.
- **Android app**: debug APK with a native file picker; the same UI runs in a browser.
- **Offline first**: no accounts, no telemetry, no INTERNET permission.

## Status

| Area | State |
| --- | --- |
| Analysis engine (DEX, APK, ELF, raw) | Implemented (WIP); chunked streaming path for APK |
| Smali, decompiler, CFG, disassembly | Implemented; decompiler structuring is heuristic (beta) |
| Workbench UI | Implemented (WIP), Miuix dark tokens, desktop and mobile layouts |
| Android WebView shell | Debug APK with the real UI and `ChunkedFileReader` bridge |
| CI (`web` + `android` jobs) | Passing on GitHub |
| GitHub pre-release | [v0.3.1-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.3.1-wip) — latest WIP debug snapshot (fixes the v0.3.0-wip bridge error; versionCode 5); older: [v0.3.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.3.0-wip), [v0.2.1-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.2.1-wip), [v0.2.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.2.0-wip), [v0.1.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.1.0-wip). Test use only |
| Update signing key | Stable test key from GitHub Actions secrets; builds without it use the default debug key |
| Device testing | v0.3.0-wip hit the native bridge error on a device; fixed in v0.3.1-wip, not device-tested yet |
| Release signing, store packaging | Not started |

See [docs/ROADMAP.md](docs/ROADMAP.md) and [docs/VERIFICATION.md](docs/VERIFICATION.md).

## Architecture

- `src/core/` — original TypeScript engine: `ByteSource` and streaming ZIP reader (`source.ts`, `zip.ts`), DEX/APK/AXML/ELF parsers, Smali, pseudo-Java decompiler, string extraction, heuristic malware-indicator scanner (`scan.ts`, `scan-rules.ts`), Capstone wrapper.
- `src/ui/` — React workbench UI; production build is one self-contained HTML file.
- `android/` — Kotlin WebView shell (`WebViewAssetLoader`, system file picker, `ChunkedFileReader`, no INTERNET permission). Bundles the web build and produces `release/GhidraDroid-debug.apk`.
- `samples-src/`, `samples/` — original demo APK/ELF (`npm run samples` decodes them).
- `tests/` — Vitest engine tests (limits, streaming, 64 MiB synthetic APK, Android bridge, heuristic scan).

Native disassembly uses [Capstone.js](https://github.com/AlexAltea/capstone.js) (BSD-3-Clause, Capstone 5.0.9).

## Build

Requirements: Node.js 20+, JDK 17, Android SDK (platform 35, build-tools 35.0.0), Gradle 8.11.1.

```bash
npm install
npm test                 # engine tests (Vitest)
npm run build            # type-check and build the single-file web app into dist/
./android/build-apk.sh   # bundle dist/ into the Android shell and build the debug APK
```

The debug APK (`release/GhidraDroid-debug.apk`) is test-signed, for testing only. Pre-release APKs use a stable test update key from GitHub Actions secrets (`ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`). v0.2.0-wip and later share that key, so they install as updates over each other; uninstall v0.1.0-wip once (older key). This is not a production release key.

The shell retries WebView creation and shows a native error screen instead of crashing when WebView initialization fails (Samsung Android 16/17 WebView bug workaround). Since v0.3.0-wip the file picker sends no whole-file Base64: `ChunkedFileReader` serves chunks of at most 512 KiB through `AndroidBridge.readChunk(offset, length)` (`""` = EOF, `!message` = error) and the JS `ByteSource` reads the APK piece by piece. v0.3.1-wip fixes the device error "Java bridge method can't be invoked on a non-injected object": JS now calls `bridge.readChunk(...)` as a method on the injected object (not a detached function), yields to the UI between chunks, and has a regression test.

The production web build is one self-contained `dist/index.html` (about 5.6 MB) with fonts, demo samples and Capstone WASM inlined. A strict `Content-Security-Policy` blocks third-party scripts and connections.

## Verification summary

- 15 engine tests pass (7 files), including a 64 MiB synthetic APK streaming test, chunk-bounded reads and a native bridge receiver regression test.
- A 42 MiB synthetic APK was opened in the preview browser: chunked analysis, the progress bar, overview, lazy Hex and code views worked.
- On a device, v0.3.0-wip reached the native picker but analysis failed with `Error invoking readChunk: Java bridge method can't be invoked on a non-injected object` (raw fallback). v0.3.1-wip fixes the cause; not retested on a device here.
- CI run `50670276106` (commit `35e3a235`) passed: APK signed with the update key (cert `dcc2a148…0a24`), versionCode 5, versionName `0.3.1-wip`, no permissions, embeds web `index.html` (`68729317…cd0b6`). Release assets: `ghidradroid-debug-apk.zip` (`a12b418e…0d7f`), `ghidradroid-web.zip` (`a7f74f1c…dacc`).
- **Not device-tested**: v0.3.1-wip was not installed or run on a device or emulator here. Opening a 90+ MB APK through the native bridge, progress repaint, update-over-v0.3.0-wip and the Samsung launch retry are built but not runtime-tested. See [docs/VERIFICATION.md](docs/VERIFICATION.md).

## Security

- APKs are read in chunks and lazily. Caps with Turkish warnings: ZIP entry 128 MiB, `resources.arsc` 64 MiB, manifest 16 MiB, total DEX 192 MiB, 20,000 entries, 400,000 strings; xref scan 60,000 methods / 150,000 references; raw prefix 48 MiB. Very large inputs may be truncated (WIP limit).
- Parsers validate table sizes and skip oversized archive entries (see `docs/SECURITY_REVIEW.md`).
- The WebView only navigates inside its local asset origin; the bridge exposes the file picker and chunked read only.
- No accounts, no telemetry, no network access. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Licence, notices and legal

Project code is Apache-2.0 ([LICENSE](LICENSE)). Third-party components: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); review: [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md). Not legal advice. Use this tool only on software you are allowed to analyse. Ghidra is a project of the National Security Agency; this repository contains no Ghidra code, binaries or assets. The project name is a working title.

## Türkçe özet

GhidraDroid, Android'de çevrimdışı çalışan bir tersine mühendislik atölyesidir; Ghidra projesiyle bağlantılı değildir ve Ghidra kodu içermez. v0.3.1-wip, v0.3.0-wip'teki "Java bridge method can't be invoked on a non-injected object" cihaz hatasını düzeltir: `AndroidBridge.readChunk` artık enjekte edilen nesne üzerinden çağrılır, her parçadan sonra arayüz nefes alır. Büyük APK'lar parça parça okunur, ilerleme çubuğu gösterilir. Arayüz Miuix / HyperOS koyu renk ve şekillerini kullanır; turuncu/amber yoktur (Compose kütüphanesi eklenmemiş, resmi token'lar CSS'e uygulanmıştır). APK debug imzalıdır, internet izni istemez ve bu sürüm henüz cihazda denenmemiştir. Ayrıntılar: [docs/VERIFICATION.md](docs/VERIFICATION.md), [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md), [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md).
