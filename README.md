# GhidraDroid

[![CI](https://github.com/ashdjah/ghidradroid/actions/workflows/ci.yml/badge.svg)](https://github.com/ashdjah/ghidradroid/actions/workflows/ci.yml)

**Status: WIP (work in progress). Early development. Not release-ready.**

GhidraDroid is an independent, offline-first reverse engineering workbench for Android. It borrows the working style of Ghidra (program tree, listing, decompiler, cross-references) and aims it at Android targets: APK/DEX files and native ELF libraries. File analysis runs on-device. The only network request is a launch-time update check against the public GitHub releases API; no file or device data is sent.

> **Not affiliated with Ghidra.** This project is not affiliated with, endorsed by, or derived from the National Security Agency's Ghidra project. It contains no Ghidra code or assets. "Ghidra" is used only to describe the kind of tool this is, and the name is a working title. See [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md).

## Features

- **APK / DEX analysis**: multi-dex DEX parsing, binary `AndroidManifest.xml`, resource label resolution, permissions, components, native libraries, strings, cross-references.
- **Chunked reading for large APKs**: the Android bridge serves up to 512 KiB chunks; the engine reads the ZIP central directory, manifest, `resources.arsc` and DEX files lazily (no whole-APK Base64 copy) with a real, monotonic 0-100 progress bar.
- **Code views**: Smali listing, pseudo-Java decompiler (beta), CFG, and Capstone disassembly for ARM64, ARM, x86-64, x86, RISC-V and MIPS native code.
- **Malware-indicator scan**: a "Tarama" tab scores heuristic indicators from permissions and risky permission combinations, manifest components/flags, DEX API references (with caller evidence), strings/URLs, packer hints and ELF imports/hardening. Original offline code; no ClamAV, no third-party engine or signature database, no new dependency. It is not an antivirus; false positives and negatives are possible.
- **Miuix / HyperOS dark theme**: black background, dark grey surfaces, blue accent (`#277af7`); orange and amber accents are removed.
- **Android app (the product)**: debug APK with a native file picker. The same UI also runs in a browser for development and preview.
- **Offline analysis**: no accounts, no telemetry; opened files never leave the device.
- **Update notice (no OTA)**: each app start asks the GitHub releases API once for the newest release (pre-releases included). When a newer version exists, a banner links to that release's notes page, which opens in the browser. The app never downloads or installs the APK itself; the `INTERNET` permission is used only for this check.

## Status

| Area | State |
| --- | --- |
| Analysis engine (DEX, APK, ELF, raw) | Implemented (WIP); chunked streaming path for APK |
| Smali, decompiler, CFG, disassembly | Implemented; decompiler structuring is heuristic (beta) |
| Workbench UI | Implemented (WIP), Miuix dark tokens, desktop and mobile layouts |
| Android WebView shell | Debug APK with the real UI and `ChunkedFileReader` bridge |
| CI (`web` + `android` jobs) | Passing on GitHub |
| GitHub pre-release | [v0.5.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.5.0-wip) — latest WIP debug APK, attached directly to the release as `GhidraDroid-debug.apk` (no zip; versionCode 9; update notice); older: [v0.4.2-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.4.2-wip), [v0.4.1-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.4.1-wip), [v0.4.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.4.0-wip), [v0.3.1-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.3.1-wip), [v0.3.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.3.0-wip), [v0.2.1-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.2.1-wip), [v0.2.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.2.0-wip), [v0.1.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.1.0-wip). Test use only |
| Update signing key | Stable test key from GitHub Actions secrets; builds without it use the default debug key |
| Update check | Launch-time GitHub release check (`api.github.com`); banner, release-notes link, new-tab/bridge hand-off and silent offline/rate-limit handling checked in the preview browser with a mocked newer release; not device-tested |
| Device testing | v0.3.0-wip hit the native bridge error on a device; fixed in v0.3.1-wip. v0.3.1-wip to v0.5.0-wip are not device-tested yet |
| Release signing, store packaging | Not started |

See [docs/ROADMAP.md](docs/ROADMAP.md) and [docs/VERIFICATION.md](docs/VERIFICATION.md).

## Architecture

- `src/core/` — original TypeScript engine: `ByteSource` and streaming ZIP reader (`source.ts`, `zip.ts`), DEX/APK/AXML/ELF parsers, Smali, pseudo-Java decompiler, string extraction, heuristic malware-indicator scanner (`scan.ts`, `scan-rules.ts`), update check (`update-check.ts`), Capstone wrapper.
- `src/ui/` — React workbench UI; production build is one self-contained HTML file.
- `android/` — Kotlin WebView shell (`WebViewAssetLoader`, system file picker, `ChunkedFileReader`, `openExternal` browser bridge; `INTERNET` permission only for the GitHub update check). Bundles the web build and produces `release/GhidraDroid-debug.apk`.
- `samples-src/`, `samples/` — original demo APK/ELF (`npm run samples` decodes them).
- `tests/` — Vitest engine tests (limits, streaming, 64 MiB synthetic APK, Android bridge, heuristic scan, update check).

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

The shell retries WebView creation and shows a native error screen instead of crashing when WebView initialization fails (Samsung Android 16/17 WebView bug workaround). Since v0.3.0-wip the file picker sends no whole-file Base64: `ChunkedFileReader` serves chunks of at most 512 KiB through `AndroidBridge.readChunk(offset, length)` (`""` = EOF, `!message` = error) and the JS `ByteSource` reads the APK piece by piece. v0.3.1-wip fixes the device error "Java bridge method can't be invoked on a non-injected object": JS now calls `bridge.readChunk(...)` as a method on the injected object (not a detached function), yields to the UI between chunks, and has a regression test. v0.4.0-wip adds the "Tarama" tab: an original offline heuristic scanner (no ClamAV, no third-party engine or signature database, no new dependency). ClamAV/libclamav is GPLv2-only and incompatible with this project's Apache-2.0 licence; its CVD databases are also large and need network updates. v0.4.1-wip fixes the component table (phones get cards instead of a squeezed name column; desktop keeps a fixed name column and wraps names after dots) and raises the cross-reference caps from 60,000 methods / 150,000 references to 150,000 methods / 600,000 references, so a 22,181-method APK scans fully; shared target labels use less memory. v0.4.2-wip fixes the component table columns on desktop: Tür, Dışa açık and Durum keep fixed widths and `white-space: nowrap`, the Ad column takes the remaining width, names wrap after dots with `word-break: normal`, and long intent lists in Durum show an ellipsis with the full list in the hover title (phone cards show the full list). Releases now attach `GhidraDroid-debug.apk` directly instead of zip archives, added by the `Release APK` workflow when a `v*-wip` release is published; no web zip is attached. v0.5.0-wip adds an update notice and the `INTERNET` permission. On each app start the app sends one anonymous HTTPS GET to `api.github.com/repos/ashdjah/ghidradroid/releases` (drafts ignored, pre-releases included), compares the newest tag with its own version, and shows a banner ("Güncelleme var: vX.Y.Z-wip") when a newer release exists. The banner's link opens that release's GitHub notes page in the external browser (`AndroidBridge.openExternal`, allowlisted to this repository's repo and release-tag URLs; a new tab in the browser). There is no in-app download or install (no OTA): the user downloads and installs the APK. Offline, rate-limited, timed-out or malformed responses show no notice. The CSP allows connections only to `api.github.com`; file analysis stays on-device.

The production web build is one self-contained `dist/index.html` (about 5.66 MB) with fonts, demo samples and Capstone WASM inlined. A strict `Content-Security-Policy` blocks third-party scripts and all connections except the GitHub releases API (`connect-src ... https://api.github.com`) and the dev server's WebSocket.

## Verification summary

- 29 tests pass (9 files), including a 64 MiB synthetic APK streaming test, chunk-bounded reads, a native bridge receiver regression test, heuristic scan tests (demo APK, synthetic malicious APK with combos and caller evidence, ELF indicators, clean input) and update-check tests (version parsing/comparison, pre-release ordering, release selection, URL allowlist, silent failure on 403/network error/bad JSON).
- Component table checked in the preview browser (v0.4.2-wip, synthetic `geode-test.apk`): at 800px the columns are Tür 118px / Ad 265px / Dışa açık 160px / Durum 171px; at 1280px 118px / 421px / 160px / 221px. Kind, exported and status cells compute `white-space: nowrap`; the name cells compute `word-break: normal` and names wrap after dots (`com.geode.launcher.` / `SettingsActivity`); long intent lists in Durum truncate with `text-overflow: ellipsis` and carry the full list in `title`; the table wrapper has no horizontal overflow (`scrollWidth` = `clientWidth`). At 360px the card layout shows the full intent list.
- Cross-reference limits checked with a synthetic 23,107-method APK (3.0 MB DEX, 7 components, built with javac + d8): analysis finished with no truncation warning and the last class `Gen419` method `m20(int)` shows its outgoing calls, field and string xrefs. The real `geode-launcher-v1.9.1.apk` from the user report (22,181 methods) was not available here; it fits the new caps, but that exact file was not run.
- Update notice checked in the preview browser (v0.5.0-wip) with a mocked newer release (`v0.6.0-wip` plus draft and older entries): the banner shows "Güncelleme var: v0.6.0-wip"; its `Güncelleme notları` link is an `<a>` with the release-notes URL, `target="_blank"` and `rel="noopener noreferrer"`; clicking without the bridge opened a new tab at `https://github.com/ashdjah/ghidradroid/releases/tag/v0.6.0-wip`; with a fake `AndroidBridge.openExternal` the click called the bridge with that URL and opened no tab; the close button removed the banner; at 360px the link and close targets are 48px high with no horizontal overflow. Offline (aborted request) and 403 responses showed no banner and no page errors. The real API request returned 200 and showed no banner (newest published release, v0.4.2-wip, is older than 0.5.0-wip). Not exercised: real WebView fetch or browser hand-off on a device.
- The "Tarama" tab was checked in the preview browser at phone width with `demo.apk` in v0.4.0-wip: low risk, 3/100, 2 findings (backup, internet info), the "not an antivirus" notice, finding cards and the scope/notes panel render.
- On a device, v0.3.0-wip reached the native picker but analysis failed with `Error invoking readChunk: Java bridge method can't be invoked on a non-injected object` (raw fallback). v0.3.1-wip fixes the cause; v0.3.1-wip, v0.4.0-wip and v0.4.1-wip have not been retested on a device here.
- CI run `50880901810` (commit `211b8107`) passed: APK SHA-256 `83e18be4…c0a` (3,286,185 bytes), signed with the update key (cert `dcc2a148…0a24`), versionCode 8, versionName `0.4.2-wip`, no permissions, embeds web `index.html` (`f518d31a…96d6`, 5,659,389 bytes). Artifact zip digests: `ghidradroid-debug-apk.zip` `831186b6…baa4f`, `ghidradroid-web.zip` `3c168835…e30f`.
- Release `v0.4.2-wip` (id `491730404`) has one asset, `GhidraDroid-debug.apk` (3,286,185 bytes, SHA-256 `83e18be4…c0a`), attached by the `Release APK` workflow (run `50881381685`, success, tag commit `211b8107`). The release APK is byte-identical to the CI APK. No zip or web asset is attached.
- CI run `50893223157` (commit `974c48e0`) passed: APK SHA-256 `bbb3a4ad…0f3e` (3,288,441 bytes), signed with the update key (cert `dcc2a148…0a24`), versionCode 9, versionName `0.5.0-wip`, only `android.permission.INTERNET`, `allowBackup=false`, `usesCleartextTraffic=false`, embeds web `index.html` (`3fce5b30…6d77`, 5,662,911 bytes). Artifact zip digests: `ghidradroid-debug-apk.zip` `951b3cc5…63a9`, `ghidradroid-web.zip` `6b5a5950…97aa`.
- Release `v0.5.0-wip` (id `491829746`) has one asset, `GhidraDroid-debug.apk` (asset id `917796396`, 3,288,441 bytes, SHA-256 `bbb3a4ad…0f3e`), attached by the `Release APK` workflow (run `50894302119`, success, tag commit `974c48e0`). The release APK is byte-identical to the CI APK. No zip or web asset is attached.
- **Not device-tested**: v0.5.0-wip was not installed or run on a device or emulator here. The update notice (WebView request to `api.github.com`, `AndroidBridge.openExternal` browser hand-off), the component table/cards, the xref scan of a 22k-method APK on a phone, the scan tab, opening a 90+ MB APK through the native bridge, progress repaint, installing over v0.4.2-wip and the Samsung launch retry are built but not runtime-tested on a device. See [docs/VERIFICATION.md](docs/VERIFICATION.md).

## Security

- APKs are read in chunks and lazily. Caps with Turkish warnings: ZIP entry 128 MiB, `resources.arsc` 64 MiB, manifest 16 MiB, total DEX 192 MiB, 20,000 entries, 400,000 strings; xref scan 150,000 methods / 600,000 references; raw prefix 48 MiB. Very large inputs may be truncated (WIP limit).
- Parsers validate table sizes and skip oversized archive entries (see `docs/SECURITY_REVIEW.md`).
- The heuristic scanner is bounded (200,000 strings, 8192-character URL scan, 200 unique URLs, 12 evidence rows per finding) and adds no network access or dependency; its result is an indicator list, not an antivirus verdict.
- The WebView only navigates inside its local asset origin; the bridge exposes the file picker, chunked read and `openExternal`, which accepts only HTTPS GitHub URLs for this repository's repo page and release-tag pages.
- No accounts, no telemetry. The only network request is the launch-time GitHub releases API check (HTTPS, anonymous, no file or device data); release notes open in the external browser. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Licence, notices and legal

Project code is Apache-2.0 ([LICENSE](LICENSE)). Third-party components: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); review: [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md). Not legal advice. Use this tool only on software you are allowed to analyse. Ghidra is a project of the National Security Agency; this repository contains no Ghidra code, binaries or assets. The project name is a working title.

## Türkçe özet

GhidraDroid, Android'de dosya analizini cihazda yapan bir tersine mühendislik atölyesidir; Ghidra projesiyle bağlantılı değildir ve Ghidra kodu içermez. v0.5.0-wip güncelleme bildirimi ekler: Uygulama her açılışta GitHub releases listesine bir kez bakar (en yeni sürüm, pre-release dahil); yeni sürüm varsa üstte "Güncelleme var: vX.Y.Z-wip" bildirimi ve **Güncelleme notları** bağlantısı çıkar. Bağlantıya basınca tarayıcı GitHub'daki o sürümün release sayfasını açar. Uygulama içinde indirme veya kurulum (OTA) yoktur; yeni APK'yı release'ten indirip kurarsın. Bunun için uygulama yalnızca `INTERNET` iznini ister (tek anonim HTTPS isteği, `api.github.com`; dosyaların cihazdan çıkmaz); bağlantı yalnızca bu deponun GitHub sayfalarını açabilir. Çevrimdışıysan veya GitHub isteği başarısız olursa hiçbir uyarı çıkmaz. v0.4.2-wip bileşen tablosunun sütunlarını düzeltir: Tür, Dışa açık ve Durum sütunları sabit genişlikte ve tek satırda kalır, Ad sütunu kalan genişliği alır; isimler nokta sonrasında kırılır, uzun niyet listeleri masaüstünde üç noktayla kısalır (tam liste ipucunda ve telefonda kartta görünür). Sürümler artık zip yerine doğrudan `GhidraDroid-debug.apk` olarak yayınlanır; web build yalnızca geliştirme, test ve WebView paketlemesi içindir. v0.4.1-wip bileşen tablosunu telefonda kart düzenine geçirir ve çapraz başvuru sınırlarını 150.000 metot / 600.000 başvuruya yükseltir; 22.181 metotlu APK tam taranır. v0.4.0-wip yeni **Tarama** sekmesini ekler: izinler, tehlikeli izin kombinasyonları, manifest bileşenleri, DEX API başvuruları, dizeler/URL'ler, packer ipuçları ve ELF içe aktarımları/sertleştirmesini inceleyen özgün, çevrimdışı sezgisel bir zararlı yazılım göstergesi tarayıcısı (0-100 risk puanı). ClamAV veya üçüncü taraf motor/imza veritabanı içermez: ClamAV/libclamav GPLv2-only lisanslıdır ve Apache-2.0 ile uyumsuzdur; CVD veritabanları büyüktür ve ağ güncellemesi ister. Yeni bağımlılık eklenmemiştir. Bu bir antivirüs değildir; yanlış pozitif/negatif olabilir ve arayüz bunu her zaman yazar. v0.3.1-wip'teki `AndroidBridge.readChunk` düzeltmesi ve büyük APK'ların parça parça okunması korunur; arayüz Miuix / HyperOS koyu renklerini kullanır. APK debug imzalıdır, yalnızca `INTERNET` izni ister (GitHub sürüm kontrolü) ve bu sürüm henüz cihazda denenmemiştir. Ayrıntılar: [docs/VERIFICATION.md](docs/VERIFICATION.md), [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md), [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md).
