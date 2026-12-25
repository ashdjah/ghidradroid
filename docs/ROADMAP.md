# Roadmap (Beta)

This file tracks what exists and what is still missing. Items are checked only when they are implemented and verified.

## v0.1 — first usable workbench

### Documentation and legal
- [x] Open the repository and mark the project as WIP
- [x] Licence and trademark audit ([docs/LICENSE_AUDIT.md](LICENSE_AUDIT.md))
- [x] Third-party notices; replace the unlicensed `capstone-wasm` package
- [x] In-app open-source licences dialog
- [x] Security review and fixes ([docs/SECURITY_REVIEW.md](SECURITY_REVIEW.md), [SECURITY.md](../SECURITY.md))
- [x] Final decision on the working name: renamed to **SmaliAtlas** in v0.8.0-alpha (new app id `com.smaliatlas.app`; section 7 of `docs/LICENSE_AUDIT.md`)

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
- [x] Publish the debug APK as a GitHub pre-release ([v0.1.0-wip](https://github.com/ashdjah/smaliatlas/releases/tag/v0.1.0-wip), from CI artifacts)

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
- [x] Publish the v0.2.0-wip pre-release with the stable update signing key ([v0.2.0-wip](https://github.com/ashdjah/smaliatlas/releases/tag/v0.2.0-wip), from CI artifacts)

## v0.2.1 — launch fix (WIP)

### Android app
- [x] Retry WebView creation with a short delay when initialization fails, and show a native error screen instead of crashing (workaround for `Resources$NotFoundException: failed to redirect ResourcesImpl` on Samsung Android 16/17 devices)
- [x] Hide the status bar only after `setContentView`, with exception-safe calls
- [ ] Verify the launch fix on a Samsung Android 16/17 device
- [ ] Install v0.2.1-wip as an update over v0.2.0-wip on a device

### Repository
- [x] Bump version to 0.2.1-wip, versionCode 3 (same stable update signing key)
- [x] Publish the v0.2.1-wip pre-release from CI artifacts ([v0.2.1-wip](https://github.com/ashdjah/smaliatlas/releases/tag/v0.2.1-wip))

## v0.3 — large APK streaming and Miuix theme (WIP)

### Analysis engine
- [x] `ByteSource` abstraction plus browser `File` slices and Android `readChunk` bridge sources
- [x] Streaming ZIP reader from the central directory (ZIP64, chunked reads, inflate output caps)
- [x] Streaming APK inspector and analyzer: lazy `AndroidManifest.xml`, `resources.arsc` and DEX reads; APK projects keep bytes empty and load Hex pages via `project.readRange`
- [x] Real determinate progress (throttled, monotonic 0-100, Turkish step labels)
- [x] Limits with warnings: ZIP entry 128 MiB, resources.arsc 64 MiB, manifest 16 MiB, total DEX 192 MiB, 20,000 entries, 400,000 strings; xref scan 60,000 methods / 150,000 refs (raised in v0.4.1-wip to 150,000 methods / 600,000 refs); raw prefix 48 MiB (entry cap removed and DEX/string/xref caps raised in the current unreleased snapshot, see below)
- [x] Engine tests: streaming ZIP/APK, 64 MiB synthetic APK, chunk-bounded source, cap warnings (6 files, 13 tests)

### Android app
- [x] `ChunkedFileReader` native bridge (positional reads, 512 KiB max chunk, EOF/error markers, closes old file)
- [x] File picker passes name/size to JS and reads chunks on demand; no whole-file Base64 copy
- [ ] Verify opening a 90+ MB APK on a physical device
- [ ] Install v0.3.0-wip over v0.2.1-wip on a device

### UI and theme
- [x] Miuix / HyperOS dark colour and shape tokens in CSS (`#000000` background, `#242424` / `#2d2d2d` surfaces, `#277af7` / `#5daaff` accent, `#393939` / `#404040` borders, `#f2f2f2` text); orange/amber accents and gradients removed
- [x] Blue launcher icon and blue/black native launch colours
- [x] Progress overlay (label, percent, track/fill, detail) with `role="progressbar"`
- [x] Lazy Hex loading and render caps for huge class/component/library/string lists
- [x] Note: UI is React in a WebView, so the Miuix Compose library is not linked; official colour/shape tokens are applied in CSS
- [ ] Phone-width visual check of the new theme on a device

### Repository
- [x] Bump version to 0.3.0-wip, versionCode 4 (same stable update signing key)
- [x] CI run `50547175003` passed; APK and web artifacts verified
- [x] Publish the v0.3.0-wip pre-release ([v0.3.0-wip](https://github.com/ashdjah/smaliatlas/releases/tag/v0.3.0-wip))

## v0.3.1 — native bridge fix (WIP)

### Android app
- [x] Fix the device error `Error invoking readChunk: Java bridge method can't be invoked on a non-injected object` reported with v0.3.0-wip: call `bridge.readChunk(...)` as a method on the injected AndroidBridge object instead of a detached function
- [x] Yield to the UI after each native chunk (`setTimeout(0)`) so progress updates can paint
- [x] Regression test with a mock bridge that rejects detached calls (7 test files, 15 tests)
- [ ] Verify opening a 90+ MB APK through the native bridge on a physical device
- [ ] Install v0.3.1-wip over v0.3.0-wip on a device

### Repository
- [x] Bump version to 0.3.1-wip, versionCode 5 (same stable update signing key)
- [x] CI run `50670276106` passed; APK and web artifacts verified
- [x] Publish the v0.3.1-wip pre-release ([v0.3.1-wip](https://github.com/ashdjah/smaliatlas/releases/tag/v0.3.1-wip))

## v0.4 — heuristic malware-indicator scan (WIP)

### Analysis engine
- [x] Original offline heuristic scanner (`src/core/scan.ts`, `src/core/scan-rules.ts`): permission and permission-combo rules; manifest checks (accessibility service, device admin, notification listener, boot receiver, exported components, debuggable, cleartext, backup); DEX API reference rules with caller evidence; obfuscation hint; APK packer-library and embedded-DEX hints; bounded URL and anti-analysis string markers; ELF import, RWX, NX and hardening checks; raw entropy note
- [x] No ClamAV/libclamav (GPLv2-only, incompatible with Apache-2.0), no vendor engine and no third-party signature database; CVD databases are large and need network updates. No new dependency; app stays offline
- [x] Scan report attached to every project (`Project.scan`), with a progress step for APK analysis
- [x] Engine tests: demo APK, synthetic malicious APK with combos and caller evidence, ELF indicators, clean input (8 files, 19 tests)

### Workbench UI
- [x] "Tarama" tab: heuristic verdict and 0-100 risk score, severity filter counters, finding cards with collapsible evidence, permanent "not an antivirus" notice, scope and notes panel
- [x] Landing page and About dialog mention the original heuristic scan and that it is not an antivirus
- [x] Phone-width layout for the scan view (48dp filter targets), checked in the preview browser

### Repository
- [x] Bump version to 0.4.0-wip, versionCode 6 (same stable update signing key)
- [x] CI run `50674636501` passed (commit `710381d3`); APK and web artifacts verified (APK SHA-256 `05b7427b…4994`, cert `dcc2a148…0a24`, versionCode 6, no permissions, embedded web build matches)
- [x] Publish the v0.4.0-wip pre-release ([v0.4.0-wip](https://github.com/ashdjah/smaliatlas/releases/tag/v0.4.0-wip), release id `490371190`)
- [ ] Install and test the scan tab on a physical device

## v0.4.1 — component table and xref limits (WIP)

### Workbench UI
- [x] Component table: fixed column widths on desktop (`table-layout: fixed`, 118px / 160px / 24% for kind, exported, status; name takes the rest), `<wbr>` after dots so long class names wrap at package boundaries
- [x] Component table on phones (≤720px): stacked cards instead of a four-column table (kind badge + exported/LAUNCHER/disabled pills, full class name, intent actions with a "Niyetler" label); fixes names wrapping one or two characters per line
- [x] Checked in the preview browser at 360px, 456px, 800px and 1280px widths with `demo.apk` and a synthetic 23,107-method APK (long component names, intent filters)

### Analysis engine
- [x] Cross-reference caps raised from 60,000 methods / 150,000 references to 150,000 methods / 600,000 references; the Turkish truncation warning only appears above the new caps
- [x] Target labels are cached per target (`XrefLabelCache`) so large indexes do not keep duplicate label strings
- [x] Checked with a synthetic 23,107-method / 7-component APK (3.0 MB DEX, built with javac + d8): no truncation warning, the last class `Gen419` method `m20(int)` shows its outgoing calls, field and string xrefs

### Repository
- [x] Bump version to 0.4.1-wip, versionCode 7 (same stable update signing key)
- [x] CI run `50875551632` passed (commit `b53a866b`); APK and web artifacts verified (APK SHA-256 `e8d77146…49a2`, cert `dcc2a148…0a24`, versionCode 7, no permissions, embedded web build matches)
- [x] Publish the v0.4.1-wip pre-release ([v0.4.1-wip](https://github.com/ashdjah/smaliatlas/releases/tag/v0.4.1-wip), release id `491700055`)
- [ ] Install and test on a physical device

## v0.4.2 — component table columns and direct APK releases (WIP)

### Workbench UI
- [x] Component table: Tür / Dışa açık / Durum columns keep fixed widths with `white-space: nowrap`; the Ad column takes the remaining width; long intent lists in Durum truncate with `text-overflow: ellipsis` and expose the full list in `title` (phone cards show the full list)
- [x] Component names break after dots, not mid-word (`word-break: normal` on `.components-table td.comp-cell-name`, `<wbr>` after dots)
- [x] Checked in the preview browser with the synthetic 23,107-method APK at 360px, 800px and 1280px (name column 265px / 421px; no horizontal overflow)

### Repository
- [x] `Release APK` workflow (`.github/workflows/release.yml`): on published `v*-wip` releases, builds the tag, verifies the APK signature and uploads `GhidraDroid-debug.apk` directly to the release (`contents: write`); no zip or web asset in releases. The browser build is for development, test and WebView packaging only
- [x] Decision: no in-app OTA updater; it needs the INTERNET permission and the app stays offline; users update by installing the release APK
- [x] Bump version to 0.4.2-wip, versionCode 8 (same stable update signing key)
- [x] CI run `50880901810` passed (commit `211b8107`); APK and web artifacts verified (APK SHA-256 `83e18be4…c0a`, cert `dcc2a148…0a24`, versionCode 8, no permissions, embedded web build matches)
- [x] Publish the v0.4.2-wip pre-release ([v0.4.2-wip](https://github.com/ashdjah/smaliatlas/releases/tag/v0.4.2-wip), release id `491730404`); `Release APK` run `50881381685` attached `GhidraDroid-debug.apk` (SHA-256 `83e18be4…c0a`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.5.0 — GitHub update notice (WIP)

Supersedes the v0.4.2 decision to avoid all network use: there is still no in-app OTA updater (no download or install inside the app), but the app now checks GitHub for a newer release at start.

### Android app and UI
- [x] Launch-time update check (`src/core/update-check.ts`): one anonymous HTTPS GET to the public GitHub releases API (`releases?per_page=20`), drafts ignored, pre-releases included, newest version compared numerically (with pre-release ordering) against `__APP_VERSION__` injected from `package.json`
- [x] Update banner "Güncelleme var: vX.Y.Z-wip" with an embedded link (`<a>`) "Güncelleme notları" that opens the release notes page in the external browser (Android: `AndroidBridge.openExternal`, allowlisted to this repository's repo and release-tag URLs; browser: new tab) and a close button; 48dp touch targets on phones
- [x] Offline, rate-limit (403), timeout (8 s) and malformed responses stay silent; no error UI
- [x] `INTERNET` permission added for this check only; CSP `connect-src` limited to `https://api.github.com`; WebView still blocks remote navigation; no in-app download or install at v0.5.0-wip (v0.6.0-wip adds the verified in-app download)
- [x] Landing page, About dialog and status bar text updated; the About dialog repository link also uses `openExternal`
- [x] Unit tests for the update check (9 files, 29 tests)
- [x] Checked in the preview browser with a mocked newer release: banner text, link href/target/rel, new-tab popup to the release notes page, bridge call, close button, 360px/800px layout, silent offline and 403 responses
- [ ] Verify the update notice and browser hand-off on a physical device

### Repository
- [x] Bump version to 0.5.0-wip, versionCode 9 (same stable update signing key)
- [x] CI run `50893223157` passed (commit `974c48e0`); APK and web artifacts verified (APK SHA-256 `bbb3a4ad…0f3e`, cert `dcc2a148…0a24`, versionCode 9, only `android.permission.INTERNET`, embedded web build matches)
- [x] Publish the v0.5.0-wip pre-release ([v0.5.0-wip](https://github.com/ashdjah/smaliatlas/releases/tag/v0.5.0-wip), release id `491829746`); `Release APK` run `50894302119` attached `GhidraDroid-debug.apk` (asset id `917796396`, SHA-256 `bbb3a4ad…0f3e`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.6.0 — verified in-app update download (WIP)

Adds an in-app update download on top of the v0.5.0-wip update notice. The APK is checked against the GitHub SHA-256 digest and the pinned update certificate; the result is information only.

### Android app and UI
- [x] Release asset selection in `update-check.ts`: `GhidraDroid-debug.apk` asset with `state: uploaded`, `sha256:<64 hex>` digest, size 1..64 MiB and exact release download URL; otherwise the banner keeps only the notes link
- [x] `UpdateManager.kt`: allowlisted download URL, HTTPS-only redirects to GitHub hosts, 64 MiB cap and timeouts, streaming SHA-256, pinned update certificate (`dcc2a148…0a24`), package name and version code check, non-exported `FileProvider` installer hand-off (`REQUEST_INSTALL_PACKAGES`, unknown-sources settings when needed)
- [x] Banner `İndir ve güncelle` button, progress/verification status line (information only; a mismatch never blocks `Kur`), error state with `Yeniden dene`, installer auto-opened once after download; hidden in the browser without the Android bridge
- [x] Unit tests for asset/digest validation and download state/result helpers (10 files, 40 tests)
- [x] Preview browser check with a mocked release (`v0.7.0-wip`) and mocked bridge: download progress, verification summary, auto-install call, mismatch information, error state, 360px/800px layout (48px touch targets)
- [ ] Verify download, SHA-256/signature check and system installer on a physical device

### Repository
- [x] Bump version to 0.6.0-wip, versionCode 10 (same stable update signing key)
- [x] CI run `50909243650` passed (commit `d8890d9c`); APK and web artifacts verified (APK SHA-256 `32026973…52a5`, cert `dcc2a148…0a24`, versionCode 10, permissions `INTERNET` + `REQUEST_INSTALL_PACKAGES`, embedded web build matches)
- [x] Publish the v0.6.0-wip pre-release ([v0.6.0-wip](https://github.com/ashdjah/smaliatlas/releases/tag/v0.6.0-wip), release id `491914845`); `Release APK` run `50908470164` attached `GhidraDroid-debug.apk` (asset id `918081401`, SHA-256 `32026973…52a5`, GitHub asset digest `sha256:32026973…52a5`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.7.0-alpha — hidden-value decoder, device-language UI and large-APK limits

First alpha release on top of v0.6.0-wip. Published as a full GitHub release (not marked pre-release) and signed with the test update key. Changes were preview-tested and covered by unit tests; none of the alpha features have been run on a device yet.

### Analysis engine
- [x] Hidden-value decoder (`src/core/decoder-crypto.ts`, `src/core/decoder.ts`, `src/core/decoder-scan.ts`): detects cipher, encoding and hash hints from DEX type/method tables, strings, hash shapes and key-like strings; then tries to recover hidden values from the DEX string pool and `fill-array-data` byte arrays (using method `const-string` keys as candidates)
- [x] Schemes beyond AES: Base64/Base64URL, hex, URL encoding, ROT13, ROT47, reversed text, single-byte and keyed XOR, RC4, AES-128/192/256 (ECB, CBC with zero IV or prefix IV, CTR), MD5/SHA-1/SHA-256 hash identification and dictionary matching against DEX strings
- [x] Plaintext classification (hidden URLs, command execution, root/anti-analysis, dynamic code loading, SMS, accessibility, device-id indicators) and unresolved encrypted-candidate tracking
- [x] Decoder results attached to APK/DEX projects (`Project.decode`) and merged into the scan report (`decoder-hidden-threats`, `decoder-decoded`, `decoder-unresolved`) with recomputed stats, risk score and verdict
- [x] Live `DecodeProgress` (phase, detected types, done/total, decoded, threats, unresolved) reported while decoding and attached to analysis progress
- [x] Decoder unit tests (primitives against Node crypto vectors, encodings, XOR/RC4/AES, hash matching, byte-array payloads, demo APK false-positive check, live progress)
- [ ] Verify the decoder against real-world APKs on a device (heuristic candidate limits: 200,000 strings, 240 text candidates, 200 byte-array candidates, 25 unresolved records, 120 recorded items)

### Workbench UI
- [x] Loading overlay shows a live decoder panel while hidden values are decoded: detected cipher types as chips, a highlighted threat counter, decoded/undecoded counts, candidate progress and a working indicator
- [x] New "Çözücü / Decoder" tab (DEX and APK only): detected types, summary cards, notes, filter chips (all/decoded/hash/undecoded), item cards with scheme chain, key, source, decoded value, copy button and threat reason
- [x] Copy-to-clipboard feedback (success and failure states)
- [x] Preview browser checks at 800px and 360px (desktop grid, two-column stats, no horizontal overflow) and of the live loading panel with a synthetic slow DEX
- [ ] Check the decoder tab and loading panel on a device

### Localization (Turkish / English)
- [x] Device-language detection (`src/i18n/locale.ts`): first supported tag in `navigator.languages` / `navigator.language`; `tr*` → Turkish, `en*` → English, unsupported languages fall back to English; the provider updates `<html lang>` and all number formatting follows the locale
- [x] Message catalogs (`src/i18n/messages/*.ts`) for the app shell, landing, overview, sidebar, code/hex/strings views, search, About dialog, scan view, decoder, analysis progress/warnings and core helpers, with typed matching key sets
- [x] Scan rules, scan notes, update/OTA helpers and decoder display labels are bilingual; the "Bu bir antivirüs değildir" / "This is not an antivirus" notice and the Ghidra non-affiliation notice stay in both languages
- [x] Localization unit tests (locale detection order, catalog key parity and duplicates, placeholder substitution, number formatting) and preview browser checks in both languages
- [x] Overview cards, ELF hardening summary, raw-data labels and scanner chrome localized (technical identifiers such as `SDK`, `Manifest`, `string_ids` remain as-is)
- [ ] Verify language detection and both languages on a real Android WebView (device language change, Turkish locale formatting)

### Large-APK limits

- [x] ZIP entry-count cutoff (20,000) removed: `openZip` parses the whole central directory (still capped at 64 MiB), so `AndroidManifest.xml`, `resources.arsc`, `classes*.dex` and native libraries stay available past 20,000 entries; `inspectApk` no longer truncates entries either
- [x] Total DEX cap raised 192 MiB → 512 MiB; exceeding it produces one summary warning with the skipped count and size instead of a misleading per-file "oversized entry" line; `inspectApk` selected-total cap raised to 512 MiB
- [x] Project string cap raised 400,000 → 1,000,000 and scanner string cap raised 200,000 → 1,000,000
- [x] Cross-reference scan raised from 150,000 methods / 600,000 references to 1,000,000 methods / 5,000,000 references
- [x] Search palette builds only visible hits on demand instead of copying every method, class and string when a project opens
- [x] Unit tests for the 20,012-entry APK (manifest at central-directory index 20,010 is parsed; package/version present; no truncation warning) and for 500 MiB of declared DEX being read before the 512 MiB skip (12 files, 60 tests)
- [x] Preview-browser check of the search palette on `demo.apk` (40 empty-query rows; `MainActivity`/`Vault` matches; no page errors)
- [ ] Verify `CapCut-20.5.0.apk` and memory/time use on a physical device (the real file is not available in this workspace)

### Repository
- [x] Bump version to 0.7.0-alpha, versionCode 11 (same stable update signing key)
- [x] CI run `50992635441` passed (commit `930973f2`); `ghidradroid-web` (artifact zip digest `91f208bb…7432f`, `index.html` 5,783,701 bytes, SHA-256 `d7bec9df…34186`) and `ghidradroid-debug-apk` (artifact zip digest `0636a093…1dec8`, APK 3,342,111 bytes, SHA-256 `aee0886b…1053d`, cert `dcc2a148…0a24`, versionCode 11 / `0.7.0-alpha`, embedded web build `d7bec9df…34186`) artifacts verified
- [x] Publish the v0.7.0-alpha alpha release as a full release ([v0.7.0-alpha](https://github.com/ashdjah/smaliatlas/releases/tag/v0.7.0-alpha), release id `492369481`, `prerelease: false`, marked latest); `Release APK` run `50993235393` attached `GhidraDroid-debug.apk` (asset id `920046121`, 3,342,111 bytes, SHA-256 `aee0886b…1053d`, GitHub asset digest `sha256:aee0886b…1053d`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.7.1-alpha — decoder DER key/certificate decoding fix

Patch alpha on top of v0.7.0-alpha. Published as a full GitHub release (not marked pre-release) and signed with the test update key. Fixes the "Çözülemeyen şifreli veri" false positives from real APK scans; tested offline with unit tests and one real APK, not on a device.

### Decoder
- [x] New `src/core/decoder-der.ts`: minimal ASN.1/DER reader (bounded, single-byte tags, up to 3 length bytes, no recursion; whole-buffer parse) for X.509 SPKI public keys (RSA, EC, Ed25519/Ed448, DSA), PKCS#1 RSA public/private keys, PKCS#8 RSA/EC/Ed25519/Ed448 private keys (version 0/1, RFC 8410 OCTET STRING) and X.509 certificates (subject/issuer CN/O/OU, validity, key summary, SHA-256 fingerprint)
- [x] `src/core/decoder.ts`: Base64/hex text candidates and `fill-array-data` blobs are checked for DER before cipher/hash classification; private keys get `suspicious: true`, reason `private-key`, severity high; new `private-key` threat reason
- [x] False-positive filters: fully alphabetic strings, SCREAMING_SNAKE and lower_snake identifiers, CamelCase names, hyphenated names, UUIDs and Base64 alphabet tables are not Base64 candidates; unpadded Base64URL 16/20/32/64-byte tokens (e.g. a signing-certificate SHA-256 digest) are counted as hash-shaped, not unresolved ciphertext
- [x] `src/i18n/decoder-text.ts`: TR/EN labels `rsa-public`, `ec-public`, `ed-public`, `public-key`, `rsa-private`, `ec-private`, `private-key`, `x509-cert` and the `private-key` reason
- [x] Tests (12 files, 62 tests): RSA SPKI/PKCS#1/PKCS#8, EC P-256 SPKI/PKCS#8, Ed25519 SPKI/PKCS#8, fixed self-signed X.509 certificate fixture (CN=GhidraTest, validity 2026-12-22 to 2036-12-19), DER key in a `fill-array-data` DEX blob, unpadded Base64URL digest token, identifier/UUID/alphabet/hyphen lookalikes
- [x] Real APK check (BootForge 1.1.4, `com.bytehavenstudios.bootforge`, versionCode 53, offline in Node): 25 undecoded candidates and one medium `decoder-unresolved` finding before; 4 decoded public keys (1 RSA 2048-bit, 3 EC P-256), 0 unresolved, 8 hash-shaped values, no `keys-missing` note and only the low `decoder-decoded` finding after
- [ ] Verify the Decoder tab and the DER results on a real device

### Repository
- [x] Bump version to 0.7.1-alpha, versionCode 12 (same stable update signing key; updatable over v0.7.0-alpha)
- [x] CI run `51008361914` passed (commit `fdf7a382`); `ghidradroid-web` (artifact zip digest `1391831c…3f04`, `index.html` 5,792,792 bytes, SHA-256 `adce3154…910b`) and `ghidradroid-debug-apk` (artifact zip digest `6bc1dce8…62dc`, APK 3,345,415 bytes, SHA-256 `b9fc8dc7…eb88`, cert `dcc2a148…0a24`, versionCode 12 / `0.7.1-alpha`, permissions `INTERNET` + `REQUEST_INSTALL_PACKAGES`, embedded web build `adce3154…910b`) artifacts verified
- [x] Publish the v0.7.1-alpha alpha release as a full release ([v0.7.1-alpha](https://github.com/ashdjah/smaliatlas/releases/tag/v0.7.1-alpha), release id `492465450`, `prerelease: false`, marked latest); `Release APK` run `51008944533` attached `GhidraDroid-debug.apk` (asset id `920420116`, 3,345,415 bytes, SHA-256 `b9fc8dc7…eb88`, GitHub asset digest `sha256:b9fc8dc7…eb88`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.7.7-alpha — Simge seçici (Yeni hex / Klasik)

Patch alpha on top of v0.7.6-alpha. Adds an in-app launcher icon chooser: the default is the glossy blue hex; the old blue-chevron/white-slash icon is an opt-in `Classic` option. No new permission, dependency or network use.

### Launcher icon chooser
- [x] `AndroidManifest.xml`: `MainActivity` no longer carries the MAIN/LAUNCHER filter; two exported `<activity-alias>` entries target it: `.MainActivityDefault` (enabled, `@mipmap/ic_launcher`) and `.MainActivityClassic` (disabled, `@mipmap/ic_launcher_classic`)
- [x] Classic icon resources restored from the v0.7.2-alpha artwork as opt-in files: `res/drawable/ic_launcher_classic_{foreground,monochrome}.xml`, `res/mipmap-anydpi-v26/ic_launcher_classic.xml`, `res/mipmap-anydpi-v33/ic_launcher_classic.xml`, `@color/icon_classic_bg` (`#000000`); default glossy hex resources unchanged
- [x] `IconSwitcher.kt`: `current()` reads the classic alias state; `apply(style)` accepts only `default`/`classic`, enables the wanted alias before disabling the other with `DONT_KILL_APP`, logs and returns `false` on failure; bridge methods `getIconStyle` / `setIconStyle` in `MainActivity.kt`
- [x] `src/core/icon-style.ts` (`normalizeIconStyle`), `AndroidFileBridge` types, `src/ui/Brand.tsx` (`BrandClassicMark` preview), `src/ui/IconDialog.tsx` (radiogroup dialog, previews, check marks, Escape/backdrop close), `src/App.tsx` (`…` menu `Simgeyi değiştir` item only when the bridge has both methods; toast + state), `src/i18n/messages/app.ts` (TR/EN `app.menu.icon`, `app.icon.*`), `src/styles-code.css` (icon options, 48 px close button on phones)
- [x] `tests/icon-style.test.ts`: accepts only `default`/`classic`; rejects missing, empty, case-mismatched, padded and boolean bridge values (14 files, 75 tests)
- [x] Preview browser check (preview host, version `0.7.7-alpha`, mocked `AndroidBridge` and releases API): EN and TR menu and dialog, `New hex` default, switching to `Classic` and back calls the bridge and updates the check mark and toast, a failed switch shows the error toast and keeps the selection, Escape closes, the item is hidden without the bridge, no overflow at 390/360 px (close button 48×48 px); screenshots `shots/v077-icon-{390,360}.png`
- [ ] Verify the alias switch on a device or emulator (switch to Classic and back, app stays alive, one launcher entry, upgrade from v0.7.6-alpha, home-screen shortcut, HyperOS cache behaviour)

### Repository
- [x] Bump version to 0.7.7-alpha, versionCode 18 (same stable update signing key; updatable over v0.7.6-alpha)
- [x] Local checks: `tsc --noEmit --noUnusedLocals --noUnusedParameters`, `npm test` (14 files, 75 tests), `npm run build` (`dist/index.html` 5,814,363 bytes, SHA-256 `15de99cb…4f1ad`), clean `./android/build-apk.sh` (3,365,699 bytes, SHA-256 `f27734ce…74d22`, default debug key, versionCode 18 / `0.7.7-alpha`, manifest aliases/icons and dex methods present, embedded web matches)
- [x] CI run `51133968815` passed (commit `b694c809`); `ghidradroid-web` (artifact zip digest `12028b3a…3b8a6`, `index.html` 5,814,401 bytes, SHA-256 `b5e51fa8…30406`) and `ghidradroid-debug-apk` (artifact zip digest `30c47c88…703a`, APK 3,365,711 bytes, SHA-256 `b769c988…8d3e`, cert `dcc2a148…0a24`, versionCode 18 / `0.7.7-alpha`, permissions `INTERNET` + `REQUEST_INSTALL_PACKAGES`, alias entries and classic icon resources present, dex methods present, embedded web build `b5e51fa8…30406`) artifacts verified
- [x] Publish the v0.7.7-alpha alpha release as a full release ([v0.7.7-alpha](https://github.com/ashdjah/smaliatlas/releases/tag/v0.7.7-alpha), release id `493319811`, `prerelease: false`, marked latest); `Release APK` run `51134610083` attached `GhidraDroid-debug.apk` (asset id `923206417`, 3,365,711 bytes, SHA-256 `b769c988…8d3e`, GitHub asset digest `sha256:b769c988…8d3e`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.7.6-alpha — Güncellemeyi elle denetle

Patch alpha on top of v0.7.5-alpha. Adds a `Güncellemeyi denetle` / `Check for updates` item to the top-right `…` menu that repeats the update check on demand and reports the result. No new permission, dependency or network destination.

### Top-right menu: check for updates
- [x] `src/core/update-check.ts`: `UpdateCheckResult` and `checkForUpdateResult` tell a failed request apart from "no newer release"; `checkForUpdate` delegates to it and keeps the silent launch behaviour
- [x] `src/App.tsx`: `recheckUpdate` runs one request with the existing 8 s timeout, closes the menu and shows a toast (`app.update.checkFound`, `app.update.upToDate`, `app.update.checkFailed`); a found release re-opens the update banner and resets stale OTA state; the menu item is disabled with `app.menu.checkingUpdate` while the check runs; TR/EN strings `app.menu.checkUpdate`, `app.menu.checkingUpdate`, `app.update.*`
- [x] `src/styles.css`: disabled menu-item style; menu items are 48 px high at ≤720 px
- [x] `tests/update-check.test.ts`: `checkForUpdateResult` tests (ok with no newer release, ok with a newer release, failed check on 403/offline/bad JSON); 13 files, 73 tests
- [x] Preview browser check (preview host, version `0.7.6-alpha`, mocked releases API): launch check returned `[]` with no banner; menu showed `Check for updates`; newer release → toast `Update found: v0.7.7-alpha` and banner `Update available: v0.7.7-alpha`; up to date → toast `You are on the latest version: 0.7.6-alpha`; HTTP 500 → error toast `Could not check for updates: network error`; at 390 px menu items 204×48 px, no overflow; screenshot `shots/v076-menu-390.png`
- [ ] Verify the menu item on a physical device

### Repository
- [x] Bump version to 0.7.6-alpha, versionCode 17 (same stable update signing key; updatable over v0.7.5-alpha)
- [x] Local checks: `tsc --noEmit --noUnusedLocals --noUnusedParameters`, `npm test` (13 files, 73 tests), `npm run build` (`dist/index.html` 5,808,562 bytes, SHA-256 `298d410d…16a2d`), `./android/build-apk.sh` (3,359,571 bytes, SHA-256 `392c68ea…eb5da`, default debug key, versionCode 17 / `0.7.6-alpha`, dex methods present, embedded web matches)
- [x] CI run `51101448278` passed (commit `8d3eaed3`); `ghidradroid-web` (artifact zip digest `3ba33231…252f5`, `index.html` 5,808,600 bytes, SHA-256 `a29493b2…81ffb5`) and `ghidradroid-debug-apk` (artifact zip digest `f350c4e7…e9403`, APK 3,359,603 bytes, SHA-256 `7d0d7d68…20ee2`, cert `dcc2a148…0a24`, versionCode 17 / `0.7.6-alpha`, permissions `INTERNET` + `REQUEST_INSTALL_PACKAGES`, dex methods present, embedded web build `a29493b2…81ffb5`) artifacts verified
- [x] Publish the v0.7.6-alpha alpha release as a full release ([v0.7.6-alpha](https://github.com/ashdjah/smaliatlas/releases/tag/v0.7.6-alpha), release id `493116569`, `prerelease: false`, marked latest); `Release APK` run `51102197321` attached `GhidraDroid-debug.apk` (asset id `922508404`, 3,359,603 bytes, SHA-256 `7d0d7d68…20ee2`, GitHub asset digest `sha256:7d0d7d68…20ee2`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.7.5-alpha — Kaldır ve kur düğmesi

Patch alpha on top of v0.7.4-alpha. Adds a third update-banner button that saves the verified APK to Downloads and opens the system uninstall screen, plus the running app version in the About dialog. No new permission, dependency or network use.

### Update banner: Kaldır ve kur
- [x] `UpdateManager.kt`: `uninstallAndInstall()` requires the verified download (`done`), copies the cached APK to public Downloads via `MediaStore.Downloads` on Android 10+ (display name `GhidraDroid-debug.apk`, `IS_PENDING`, actual saved name read back) and uses `ACTION_CREATE_DOCUMENT` (SAF) on Android 8–9; then opens `Intent.ACTION_DELETE` (`package:com.ghidradroid.app`) with a Toast; Android kills the app on uninstall, so the reinstall is a manual tap in Downloads (no background helper, no silent self-uninstall)
- [x] `MainActivity.kt`: bridge `uninstallAndInstall()` and `onActivityResult` routing for the save-dialog request code; no new permission (`INTERNET` + `REQUEST_INSTALL_PACKAGES` unchanged)
- [x] `src/core/update-ota.ts`: `UninstallResult` / `parseUninstallResult`; `platform-source.ts` bridge type; `App.tsx`: third banner button `Kaldır ve kur` / `Uninstall and install` (only after `done`) with saved/pick/error notes; TR/EN `app.ota.*` strings
- [x] `AboutDialog.tsx`: running app version (`about.version`, `__APP_VERSION__`) so the installed version can be told apart from the banner's update version
- [x] Styles: `.update-banner-uninstall`; mobile actions wrap and the three buttons are 48 px high
- [x] Preview browser check (preview host, version `0.7.5-alpha`, mocked newer release and mocked `AndroidBridge`): third button appears after the mocked download completes, calls `uninstallAndInstall` once, and the status line shows the saved-APK instruction; at 390 px buttons 88/150/118×48 px and at 360 px 78/140/108×48 px, no overflow; About shows `Version 0.7.5-alpha`; no page errors
- [ ] Verify `Kaldır ve kur` on a physical device (MediaStore save, Android 8–9 save dialog, uninstall screen, reinstall from Downloads)

### Repository
- [x] Bump version to 0.7.5-alpha, versionCode 16 (same stable update signing key; updatable over v0.7.4-alpha)
- [x] Local checks: `tsc --noEmit --noUnusedLocals --noUnusedParameters`, `npm test` (13 files, 70 tests), `npm run build` (`dist/index.html` 5,807,069 bytes, SHA-256 `b25abf92…247b1`), `./android/build-apk.sh` (3,359,151 bytes, SHA-256 `4d111e2d…5c7d7`, default debug key, versionCode 16 / `0.7.5-alpha`, dex methods present, embedded web matches)
- [x] CI run `51093941422` passed (commit `e5a54352`); `ghidradroid-web` (artifact zip digest `2f62a398…62e58`, `index.html` 5,807,107 bytes, SHA-256 `d6389c62…aa4ed`) and `ghidradroid-debug-apk` (artifact zip digest `01eee5e0…ce029`, APK 3,359,171 bytes, SHA-256 `6ab8797c…fee81`, cert `dcc2a148…0a24`, versionCode 16 / `0.7.5-alpha`, permissions `INTERNET` + `REQUEST_INSTALL_PACKAGES`, dex methods present, embedded web build `d6389c62…aa4ed`) artifacts verified
- [x] Publish the v0.7.5-alpha alpha release as a full release ([v0.7.5-alpha](https://github.com/ashdjah/smaliatlas/releases/tag/v0.7.5-alpha), release id `493069253`, `prerelease: false`, marked latest); `Release APK` run `51095205256` attached `GhidraDroid-debug.apk` (asset id `922362022`, 3,359,171 bytes, SHA-256 `6ab8797c…fee81`, GitHub asset digest `sha256:6ab8797c…fee81`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.7.4-alpha — Launcher icon latest fix

Patch alpha on top of v0.7.3-alpha. Published as a full GitHub release (not marked pre-release) and signed with the test update key. Splits the adaptive launcher icon into the standard API layout and bumps the version so launchers refresh the icon. No functional, permission or dependency changes.

### Launcher icon
- [x] Split the adaptive icon: `res/mipmap-anydpi-v26/ic_launcher.xml` keeps background + foreground (Android 8–12); new `res/mipmap-anydpi-v33/ic_launcher.xml` adds the monochrome layer (Android 13+ themed icons); manifest stays `@mipmap/ic_launcher` / `roundIcon`
- [x] Emulator check (Android 15, API 35, google_apis x86_64, Pixel Launcher): v0.7.2-alpha release APK showed the old blue chevrons + white slash icon; installing the v0.7.3-alpha release APK over it changed the launcher icon to the glossy blue hex and white chevron without a reboot (versionCode 14). An old icon after an update is a launcher cache effect; restart the phone or clear the launcher cache
- [x] Local build check of the v0.7.4-alpha APK (3,355,139 bytes, SHA-256 `65f2c289…28f5f`, default debug key): resource table has `mipmap-anydpi-v26/ic_launcher.xml` (background + foreground) and `mipmap-anydpi-v33/ic_launcher.xml` (background + foreground + monochrome); embedded web `index.html` SHA-256 `319e1bcb…86b44`
- [ ] Verify the launcher icon masks and themed monochrome icon on a physical device

### Repository
- [x] Bump version to 0.7.4-alpha, versionCode 15 (same stable update signing key; updatable over v0.7.3-alpha)
- [x] CI run `51063389070` passed (commit `3f2de459`); `ghidradroid-web` (artifact zip digest `052c26d8…06bb9`, `index.html` 5,804,601 bytes, SHA-256 `50893b43…1f345`) and `ghidradroid-debug-apk` (artifact zip digest `3df84299…d65fe`, APK 3,355,159 bytes, SHA-256 `2592062d…85398`, cert `dcc2a148…0a24`, versionCode 15 / `0.7.4-alpha`, permissions `INTERNET` + `REQUEST_INSTALL_PACKAGES`, embedded web build `50893b43…1f345`, `mipmap-anydpi-v26` + `mipmap-anydpi-v33` icon resources present) artifacts verified
- [x] Publish the v0.7.4-alpha release as a full release ([v0.7.4-alpha](https://github.com/ashdjah/smaliatlas/releases/tag/v0.7.4-alpha), release id `492852322`, `prerelease: false`, marked latest); `Release APK` run `51064181909` attached `GhidraDroid-debug.apk` (asset id `921666475`, 3,355,159 bytes, SHA-256 `2592062d…85398`, GitHub asset digest `sha256:2592062d…85398`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.7.3-alpha — Yeni logo

Patch alpha on top of v0.7.2-alpha. Published as a full GitHub release (not marked pre-release) and signed with the test update key. Replaces the app artwork with a glossy blue hex and white chevron; checked in the preview browser and with mask previews of the same geometry, not on a device. No functional, permission or dependency changes.

### Logo and icon
- [x] New `src/ui/Brand.tsx`: glossy hex mark (blue gradient hex, white chevron, gloss highlights, drop shadow) with per-instance gradient ids via `useId`, used in the top bar, landing page and About dialog
- [x] New SVG favicon in `index.html` and Android adaptive icon resources: `res/drawable/ic_launcher_background.xml` (dark gloss tile), `ic_launcher_foreground.xml` (512-grid hex scaled into the 66 dp safe zone), `ic_launcher_monochrome.xml` (hex outline + chevron for themed icons), `res/mipmap-anydpi-v26/ic_launcher.xml` wiring background/foreground/monochrome
- [x] Removed the unused `icon_bg` color; no new permissions, dependencies or network use
- [x] Preview browser check: landing (44 px), top bar (26 px) and About dialog (26 px) marks render the new logo; two marks open at once use distinct gradient ids (`gdr0-*`, `gdr2-*`); favicon link is the new SVG data URI; circle and rounded-square mask previews of the adaptive artwork and 26/44 px brand strips rendered from the same geometry (local PNGs, gitignored)
- [ ] Verify the launcher icon masks and themed monochrome icon on a real device

### Repository
- [x] Bump version to 0.7.3-alpha, versionCode 14 (same stable update signing key; updatable over v0.7.2-alpha)
- [x] CI run `51047396151` passed (commit `e0d6a4b5`); `ghidradroid-web` (artifact zip digest `21b1647e…a1b`, `index.html` 5,804,601 bytes, SHA-256 `f95ebfa4…5ef6`) and `ghidradroid-debug-apk` (artifact zip digest `107139be…6257`, APK 3,354,640 bytes, SHA-256 `4c4b10e6…ae678`, cert `dcc2a148…0a24`, versionCode 14 / `0.7.3-alpha`, permissions `INTERNET` + `REQUEST_INSTALL_PACKAGES`, embedded web build `f95ebfa4…5ef6`, icon resources present) artifacts verified
- [x] Publish the v0.7.3-alpha alpha release as a full release ([v0.7.3-alpha](https://github.com/ashdjah/smaliatlas/releases/tag/v0.7.3-alpha), release id `492724718`, `prerelease: false`, marked latest); `Release APK` run `51047993954` attached `GhidraDroid-debug.apk` (asset id `921292988`, 3,354,640 bytes, SHA-256 `4c4b10e6…ae678`, GitHub asset digest `sha256:4c4b10e6…ae678`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.7.2-alpha — VirusTotal shortcuts

Patch alpha on top of v0.7.1-alpha. Published as a full GitHub release (not marked pre-release) and signed with the test update key. Adds two plain VirusTotal shortcut links to the Overview and Scan tabs; checked with unit tests and in the preview browser, not on a device. No VirusTotal logo, API key, API call, automatic request or file upload is added.

### VirusTotal shortcuts
- [x] New `src/core/virustotal.ts`: streaming SHA-256 (`Sha256Hasher`, `sha256SourceHex`, 256 KiB chunks, throws when the source ends before its declared size), `virustotalFileUrl` and `isAllowedVirusTotalUrl` allowlist (only `https://www.virustotal.com/gui/home/upload` and `https://www.virustotal.com/gui/file/<64 lowercase hex>`)
- [x] New `src/ui/VirusTotalLinks.tsx`: two plain buttons and a third-party notice; the hash button computes SHA-256 on first click with percent progress, opens the report through `AndroidBridge.openExternal` on Android or a new tab opened during the click in the browser; the upload button is a direct `<a target="_blank" rel="noopener noreferrer">` to VirusTotal's upload page
- [x] `src/App.tsx`: VirusTotal state (`vtHash`, `vtHashing`, `vtProgress`, `vtError`), `beginVirusTotalHash` (ignores progress from cancelled runs, resets on project close/new load) passed to Overview and ScanView
- [x] `MainActivity.kt`: `ALLOWED_VIRUSTOTAL_PATH` regex and host-based `isAllowedExternalUrl` keeping the GitHub allowlist; WebView navigation allowlist and CSP unchanged
- [x] TR/EN `app.vt.*` messages, About privacy text updated (the browser sends a file only if the user uploads it there), `.vt-box` / `.vt-actions` styles (48 px full-width buttons on mobile)
- [x] Tests (13 files, 69 tests): SHA-256 against Node crypto (empty input, `abc`, block boundaries, multi-chunk short reads, incomplete source, arbitrary splits), URL allowlist, parity with the Kotlin regex
- [x] Preview browser check on `demo.apk`: hash button computed `cac422be…3c66` (identical to `sha256sum`); with a mocked `AndroidBridge.openExternal` the click called the bridge with the report URL; both links had allowlisted `href`, `target="_blank"` and `rel="noopener noreferrer"`; box present on the Scan tab; at 456 px buttons were 386×48 px with no horizontal overflow; Turkish texts checked
- [ ] Verify the buttons, system-browser hand-off and streaming SHA-256 speed on a real device

### Repository
- [x] Bump version to 0.7.2-alpha, versionCode 13 (same stable update signing key; updatable over v0.7.1-alpha)
- [x] CI run `51026068197` passed (commit `a3f32b15`); `ghidradroid-web` (artifact zip digest `726d817c…2c81`, `index.html` 5,800,174 bytes, SHA-256 `66268261…afff`) and `ghidradroid-debug-apk` (artifact zip digest `7d2ee8b2…fc90`, APK 3,349,559 bytes, SHA-256 `72e28ac9…50c1`, cert `dcc2a148…0a24`, versionCode 13 / `0.7.2-alpha`, permissions `INTERNET` + `REQUEST_INSTALL_PACKAGES`, embedded web build `66268261…afff`) artifacts verified
- [x] Publish the v0.7.2-alpha alpha release as a full release ([v0.7.2-alpha](https://github.com/ashdjah/smaliatlas/releases/tag/v0.7.2-alpha), release id `492579022`, `prerelease: false`, marked latest); `Release APK` run `51026703819` attached `GhidraDroid-debug.apk` (asset id `920815840`, 3,349,559 bytes, SHA-256 `72e28ac9…50c1`, GitHub asset digest `sha256:72e28ac9…50c1`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.8.0-alpha — SmaliAtlas adı, launcher trampoline ve yeni analiz panelleri

### Rename and application identity
- [x] Project renamed from the working name GhidraDroid to **SmaliAtlas** (label, package/applicationId `com.smaliatlas.app`, Kotlin path `com/smaliatlas/app/`, demo package `com.smaliatlas.demo`, Gradle namespace/rootProject, bridge global `window.SmaliAtlas`, update-check URLs `ashdjah/smaliatlas`, workflow artifact names `smaliatlas-web` / `smaliatlas-debug-apk`, release asset `SmaliAtlas-debug.apk`)
- [x] Independence notice kept ("SmaliAtlas is not affiliated with NSA Ghidra"); historical references to the former name kept in old release notes and audit sections; update signing certificate subject `CN=GhidraDroid Update Key` unchanged
- [x] Version 0.8.0-alpha, versionCode 19; no new dependency, permission or network destination

### Launcher icon trampoline (icon chooser fix)
- [x] New non-exported `.LauncherActivity` (`Theme.NoDisplay`, `noHistory`, `excludeFromRecents`, own `taskAffinity`) starts `MainActivity` (`singleTop`) with `NEW_TASK | RESET_TASK_IF_NEEDED` and finishes
- [x] `activity-alias` entries renamed to `.LauncherDefault` / `.LauncherClassic` and pointed at `.LauncherActivity`; `IconSwitcher.kt` updated; `MainActivity` has no LAUNCHER filter and is never disabled
- [x] Icon dialog hint updated (app stays open; restart the phone or clear launcher cache if the icon lags); manifest/alias/trampoline invariants covered by `tests/icon-style.test.ts`
- [ ] Verify the alias switch and upgrade on a device with HyperOS/POCO Launcher

### Analysis and workbench
- [x] APK signing certificates (`certificate.ts`: v1 PKCS#7 and v2/v3/v3.1) shown in the Overview (`SigningPanel`)
- [x] `resources.arsc` resource table browser (`resource-table.ts` + `ResourcesPanel` with search, kind filters and paging)
- [x] ELF relocations (`relocs.ts` + `ElfRelocationsPanel`) and ELF CFG / heuristic pseudo-code tabs (`elf-cfg.ts` + `CodeView`)
- [x] Class field browser in the sidebar (static/instance/type, search-aware)
- [x] Per-file display name and notes (`annotations.ts`; `filesDir/annotations.json` on Android, `localStorage` in the browser; `loadAnnotations`/`saveAnnotations` bridge)
- [x] Text export from DEX/ELF code views (`export-text.ts`; Android SAF `exportText` bridge, browser download)
- [x] Raw-data disassembly view with architecture, hex offset and length controls (`RawDisasm.tsx`)
- [x] Unit tests for the new modules and bridge helpers (110 tests in 20 files); `tsc`, `npm run build`, `./android/build-apk.sh` pass locally
- [x] Desktop-width preview-browser smoke on the dev server: demo APK/ELF Overview panels, notes save (`localStorage`), method `Export` browser download, ELF CFG/pseudo-code tabs and raw-data disassembly rendered without app errors
- [ ] Device check of the new panels, SAF export dialog, `filesDir` notes persistence, mobile layouts and the trampoline alias switch

### Repository
- [x] Pushed through the GitHub integration; CI run `51322196950` (commit `9330e425`) passed `web` (110 tests in 20 files) and `android`; downloaded and verified the `smaliatlas-web` (`index.html` 5,880,030 bytes, SHA-256 `f20ca6ca…78c`) and `smaliatlas-debug-apk` (3,389,291 bytes, SHA-256 `06d268c3…1158`) artifacts
- [x] Renamed repository `ghidradroid` → `smaliatlas`; published `v0.8.0-alpha` as a full release (release id `494487931`, marked latest); `Release APK` run `51323048108` attached `SmaliAtlas-debug.apk` (asset id `927684369`, 3,389,291 bytes, SHA-256 `06d268c3…1158`, GitHub asset digest `sha256:06d268c3…1158`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device (new package id is a separate install from GhidraDroid)

## v0.8.1-alpha — Miuix Sink basma geri bildirimi, cam morph ve damla sesi

### Motion and touch feedback
- [x] Miuix Sink press feedback (`src/ui/motion.ts`, `src/styles-motion.css`): primary-pointer presses add `.sinkable`/`.sink-pressed`, `--sink-scale` (0.94 compact, less on large surfaces), `--press-x/--press-y`; `::after` overlay gives 6% flat + 13% radial white light at the pointer with a 200 ms release hold and 300 ms fade; old `.btn:active` translate rule removed
- [x] Glass morph (`morphIn`, Web Animations API with `.glass-pop-in` fallback): `…` menu grows from its trigger rect, About/icon dialogs scale+blur from centre, search palette grows from the Search button, glass surfaces (`backdrop-filter`) inside `@supports`, blurred modal backdrop
- [x] View switch fade + 6 px slide (`view-in`), update banner expand/collapse (160 ms closing grace via `dismissUpdate`), glass toast pop; `prefers-reduced-motion` disables animations
- [x] Original synthesized drop touch sound (`scripts/make-touch-sound.py` → `res/raw/touch_drop.wav`, 0.18 s mono 16-bit 44.1 kHz, 15,920 bytes); no Samsung/TouchWiz or third-party audio asset
- [x] `AndroidBridge.touchFeedback()`: `SoundPool` (`USAGE_ASSISTANCE_SONIFICATION`, volume 0.45) + `HapticFeedbackConstants.VIRTUAL_KEY`, follows `SOUND_EFFECTS_ENABLED` and `HAPTIC_FEEDBACK_ENABLED`, pool released in `onDestroy`; WebAudio drop fallback in the browser; 45 ms throttle
- [x] Version 0.8.1-alpha, versionCode 20; no new dependency, permission or network destination
- [x] Unit tests (`tests/motion-feedback.test.ts`, 5 tests → 115 tests in 21 files); `tsc`, `npm run build`, `./android/build-apk.sh` pass locally (`dist/index.html` 5,887,726 bytes, SHA-256 `ba2bddb0…e00e`; local APK 3,410,391 bytes, SHA-256 `db63e365…662f`)
- [x] Preview-browser smoke on the dev server (desktop 1280×900, demo APK): press scale/hold/overlay, menu/dialog/palette morph animations, glass blur, tab animation, banner/toast keyframes, WebAudio fallback (3 oscillators/click), mocked bridge routing, reduced-motion
- [ ] Verify touch sound, haptic, system sound/haptic switches, WebView glass blur and animation feel on a physical device

### Repository
- [x] Pushed through the GitHub integration (commit `f27e8a66`); CI run `51334968691` passed (`web`: 115 tests in 21 files + build; `android`: APK build + `apksigner verify`). Artifacts: `smaliatlas-web` (`index.html` 5,887,765 bytes, SHA-256 `650ddb5f…9085`, zip 1,857,102 bytes) and `smaliatlas-debug-apk` (APK 3,410,411 bytes, SHA-256 `50f079db…dd3e`, zip 3,356,587 bytes); CI APK verified: versionCode 20 / `0.8.1-alpha`, signer `dcc2a148…0a24`, embedded `index.html` matches the web artifact, `touch_drop.wav` 15,920 bytes (`cb3a36b9…105a`), `touchFeedback` in `classes3.dex`
- [x] Published `v0.8.1-alpha` as a full release (release id `494574747`, `prerelease: false`, marked latest); `Release APK` run `51335946829` attached `SmaliAtlas-debug.apk` (asset id `928008572`, 3,410,411 bytes, SHA-256 `50f079db…dd3e`, GitHub asset digest `sha256:50f079db…dd3e`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.9.0-alpha — Dekompiler, split APK, rapor, ayarlar ve karşılaştırma

### Analysis engine
- [x] Decompiler post-passes (`src/core/decompiler-post.ts`): straight-line `StringBuilder` chain folding (loops/branches keep `new StringBuilder()`), single-use local temp inlining, `true`/`false` recovery for `Z` methods; link markers preserved; `tests/decompiler.test.ts`
- [x] Split APK / APKS (`src/core/split-apk.ts`, `src/core/analyze.ts`, `src/core/apk.ts`): `.apks`, `.xapk`, `.apkm` containers; base APK chosen by name/`split` attribute/first valid APK; DEX, entries and native libraries merged (`inner!/path`, unique DEX indices and names); signing/resources loaded from the base APK; 128 MiB per inner APK and 512 MiB total limits with warnings; `ApkInfo.splits`, `splitBaseName`; `formatLabel` `Split APK · N`
- [x] Analysis report export (`src/core/report.ts`): Markdown, JSON and HTML reports with cap limits (findings 200, decoder 100, components 500, libraries 400, warnings 100); HTML single file, inline styles, no scripts, escaped dynamic text; `reportFileName`; `tests/report.test.ts`
- [x] Export text (`src/core/export-text.ts`): `.txt/.md/.json/.html` names preserved, MIME type passed to Blob; existing tests kept, new extension/MIME tests
- [x] File comparison engine (`src/core/diff.ts`): metadata, permissions, components, classes and changed classes, methods, strings, native libraries; sorted set diffs, caps and `truncated` flags; `totalChanges`; `tests/diff.test.ts`

### Workbench UI
- [x] Decompiler improvements shown in Code view: `describe()` folds to one concatenation, `parseAmount()` temp inlined, `isStrong()` shows `true`/`false`
- [x] In-app settings (`src/core/settings.ts`, `src/ui/settings-context.tsx`, `src/ui/SettingsDialog.tsx`): touch sound, haptics, animations, accent colour (blue/teal/violet/green), language (device/TR/EN); `applyAppearance` sets `data-motion` and `--accent*`; `html[data-motion="off"]` CSS; `tests/settings.test.ts`
- [x] Report dialog (`src/ui/ReportDialog.tsx`, `src/i18n/messages/report.ts`, `src/styles-report.css`): format radio group, export button, status toast, Escape/backdrop close
- [x] Compare tab (`src/ui/CompareView.tsx`, `src/i18n/messages/compare.ts`, `src/styles-compare.css`): second file picker in the `…` menu (`fileSource` + `analyzeSource`), A/B swap, collapsible sections, truncated notes, identical state, responsive at 360 px
- [x] Split APK overview panel (`SplitsPanel` in `src/ui/ApkExtras.tsx`): role, size, DEX and native library counts, warnings, base file note; horizontally scrollable table on narrow screens
- [x] Motion/touch helpers respect settings: `setMotionEnabled`, `setTouchFeedbackOptions`, `touchFeedback(sound, haptic)`; `tests/motion-feedback.test.ts` updated

### Android app
- [x] `MainActivity.Bridge.touchFeedback(sound, haptic)` runs haptic and/or sound only when requested and allowed by the system switches
- [x] `MainActivity.Bridge.loadSettings()` / `saveSettings(json)` persist `filesDir/settings.json` (16 KiB cap, tmp+rename with `.bak` restore)
- [x] `startTextExport` keeps `.txt/.md/.json/.html` and selects `text/plain`, `text/markdown`, `application/json` or `text/html`
- [ ] Verify settings persistence, sound/haptic switches, SAF report export, split APK and compare flows on a physical device

### Repository
- [x] Version `0.9.0-alpha`, versionCode 21; no new dependency, permission or network destination
- [x] Unit tests (25 files, 161 tests), `tsc`, `npm run build`, clean `./android/build-apk.sh`; preview-browser smoke (settings, report download, compare identical/diff, split panel, decompiler output)
- [x] Pushed through the GitHub integration (synced main `b962af4c`); CI run `51358352698` (commit `3cd2e766`, same tree) passed `web` (161 tests in 25 files, build) and `android` (APK build, `apksigner verify`). Artifacts: `smaliatlas-web` zip 1,878,446 bytes, digest `sha256:5780d7da…3bd0` (`index.html` 5,981,360 bytes, SHA-256 `4275036c…47f2`) and `smaliatlas-debug-apk` zip 3,385,633 bytes, digest `sha256:684378da…5cbd` (APK 3,439,939 bytes, SHA-256 `0223525d…0261`, embedded web matches, versionCode 21 / `0.9.0-alpha`, signer `dcc2a148…0a24`, `loadSettings`/`saveSettings`/`startTextExport`/`touchFeedback` in `classes3.dex`)
- [x] Published `v0.9.0-alpha` as a full release (release id `494736924`, `prerelease: false`, marked latest); `Release APK` run `51359339664` attached `SmaliAtlas-debug.apk` (asset id `928583667`, 3,439,939 bytes, SHA-256 `0223525d…0261`, GitHub asset digest `sha256:0223525d…0261`, byte-identical to the CI APK) and no other asset
- [ ] Install and test on a physical device

## v0.9.5-alpha — Manifest satır analizi, tembel split okuma ve çentik uyumu

### Analysis
- [x] Manifest line audit (`src/core/manifest-audit.ts`, `src/core/axml.ts`, `src/ui/Overview.tsx`, `src/i18n/messages/overview.ts`, `src/styles-views.css`): decoded manifest XML with line numbers; serious lines marked in place with line number, severity and localized explanation — high-risk permission rules (`PERMISSION_RULES` critical/high), `android:debuggable="true"`, `android:sharedUserId`, exported component without component-level permission (explicit `android:exported="true"` or implicit intent-filter; launcher and disabled components excluded), AccessibilityService, DeviceAdminReceiver and NotificationListenerService declarations; comments ignored and single-line tags handled; `ManifestInfo.lineFindings`; `tests/manifest-audit.test.ts` (5 tests)
- [x] Lazy split APK reading (`src/core/zip.ts` `ZipArchive.entrySource`, `src/core/split-apk.ts`): stored splits map ranges directly to the outer source, deflated splits inflate in 16 KiB pushes with a 4 MiB rolling cache and declared-size checks; removed the 128 MiB per-inner / 512 MiB total skip limits and `Skipped oversized split` warnings; manifest/resources/signing read from nested sources; manifest `splitName` used for base selection; `tests/split-apk.test.ts` 5 MiB stored/deflated lazy split test

### Android shell
- [x] Display-cutout safe insets (`MainActivity.applyContentInsets`): root view pads every side by the maximum of system bars, IME and `displayCutout` insets (API 30+ typed insets; API 28–29 `safeInset*`), keeping content out of notches and rounded/cutout areas with the status bar hidden; `tests/motion-feedback.test.ts` assertions

### Repository
- [x] Version `0.9.5-alpha`, versionCode 22; no new dependency, permission or network destination
- [x] Unit tests (26 files, 167 tests), `tsc`, `npm run build`, clean `./android/build-apk.sh`; local `dist/index.html` 5,991,259 bytes (SHA-256 `fabc5fab…47de`), local APK 3,443,967 bytes (SHA-256 `2db3e40a…e9c7`, default debug key, versionCode 22 / `0.9.5-alpha`, embedded web matches); split test also reads the large inner asset through nested `entrySource` at the end, start and middle
- [ ] Preview-browser smoke for the manifest warning UI (not run: preview browser blocked by administrator)
- [x] Pushed through the GitHub integration: Docs sync run `51376013284` applied the sync payload (main `c2626891`, applied tree compared identical to local); CI run `51376223775` (head `c55e45c6`) passed web + android; artifacts verified (web `index.html` 5,991,298 bytes, SHA-256 `84d549a5…8fa0`; APK 3,444,019 bytes, SHA-256 `d2ee72a0…f650`, update cert `dcc2a148…0a24`)
- [x] Published `v0.9.5-alpha` as a full release ([v0.9.5-alpha](https://github.com/ashdjah/smaliatlas/releases/tag/v0.9.5-alpha), release id `494854292`, tag commit `c55e45c6`, marked latest); `Release APK` run `51376997329` attached `SmaliAtlas-debug.apk` (asset id `929005604`, 3,444,019 bytes, SHA-256 `d2ee72a0…f650`), byte-identical to the CI APK; no other asset
- [ ] Install and test on a physical device

## v0.26.0-beta — Trojan dropper imza algılayıcısı

### Core
- [x] `src/core/dropper-signatures.ts`: kamuya açık 11 teknik rapordan derlenmiş 211 kesin gösterge / 11 aile / 11 kaynak (55 paket adı, 63 sunucu, 25 adres, 68 SHA-256); `DROPPER_SOURCES`, `DROPPER_FAMILIES`, roller, `normalizeDropperUrl`, `matchDropperSignatures`; yalnız birebir eşleşme (alt dize/bulanık/sezgisel yok)
- [x] `src/core/scan.ts` + `src/core/scan-rules.ts`: `ScanCategory` `'signature'`; `ScanInput.fileSha256`, `ScanManifest.packageName`; aile başına tek `critical` bulgu (`dropper-signature-<slug>`, rol + tam değer + kaynak kanıt, en fazla 12 kanıt satırı); `ScanReport.signatureScan` özeti (`indicators`, `families`, `matches`, `matchedFamilies`, `hashChecked`, `sha256`); TR/EN açıklama ve "antivirüs değildir" notu güncel
- [x] `src/core/analyze.ts`: APK tüm dosya SHA-256'sı ayrı akışlı geçişte (`sha256SourceHex`, ilerleme 10–12, `analyze.hashTitle`); DEX/ELF ve tam okunan ham dosya `Sha256Hasher`; split APK, kesik ham önek ve fallback'te özet yok
- [x] `docs/DROPPER_SIGNATURES.md`: yöntem, eşleşme kuralları, 11 kaynak URL'si, veri kümesi sayıları, bakım kuralları ve sınırlar

### UI / i18n
- [x] `src/ui/ScanView.tsx` + `src/styles-views.css` + `src/i18n/messages/scanui.ts` + `report.ts` + `strings.ts`: Tarama sekmesinde `Fingerprint` simgeli imza paneli (eşleşme/gösterge sayısı, eşleşen aileler, kesin eşleşme açıklaması, SHA-256 durumu/notu); `scan.cat.signature`, `scan.sig.*`, güncel alt başlık/kicker/formül notu/boş durum/Hakkında metni

### Tests
- [x] `tests/dropper-signatures.test.ts` (15 test): veri kümesi doğrulaması (aileler, kaynaklar, hash/paket/sunucu/adres biçimleri, tekrar yok), URL normalizasyonu, birebir eşleşme ve negatif durumlar (benzer sunucu, uzun yol, alt dize, hash/paket öneki), `scanFile` entegrasyonu ve `analyzeBytes` SHA-256 bağlantısı
- [x] `tests/ai-device.test.ts` sürüm/versionCode güncellendi; toplam 45 dosya / 398 test

### Repository
- [x] Sürüm `0.26.0-beta`, versionCode 36 (`package.json`, `android/app/build.gradle.kts`, `tests/ai-device.test.ts`, `AGENTS.md`)
- [x] `tsc --noEmit --noUnusedLocals --noUnusedParameters` 0 hata; `npm test` 45 dosya / 398 test; `npm run build` (`dist/index.html` 6.484.352 bayt, SHA-256 `16c90039e15e4534300f696768da14f946782562bbb5d6c9f929d35ad7e0721f`)
- [x] GitHub'a gönderim: 14 parça (patch SHA-256 `ec1ee2c9ee7636bd03cd7cd013a93e0350563ab6133cde88701f457f5f3d4995`); geçici `Sync docs payload` çalışması `51777396910` yamayı bot commit'i `56c948e09471c52765047f5c9dbb3ef1184a99b1` ile uyguladı, `.sync` kaldırıldı, uzak ağaç yerelle karşılaştırıldı (21 dosya aynı, fark yok); geçici iş akışı `7c3c62fbf6216631a9a5e6cc74812227496bf1ec` commit'iyle kaldırıldı; CI sonuçları `4b4f28a24df52175d6f45d57698a648f7f197a46` commit'iyle dokümanlara işlendi (patch SHA-256 `f9b2b1efbd02dfd56e634e24dd32cdb3a70ceb563865f95007b7b250f68e17cc`, çalışma `51778445951`) ve geçici iş akışı `15c7e9e6ec868902bf3e034ed0ccddfe5adb9b6f` commit'iyle kaldırıldı (o turdaki HEAD)
- [x] CI çalışması `51777455936` (`ci.yml`, commit `7c3c62fb`, push): `web` (45 dosyada 398 test, derleme) ve `android` (NDK 27.2.12479018 / CMake 3.22.1, llama.cpp + APK, `apksigner verify`, `Verify update signing certificate`) başarılı; çıktılar indirilip doğrulandı: `smaliatlas-web` `index.html` 6.481.894 bayt SHA-256 `9a8f6999e6ea5659a97a51038834e5bb952f3b0a6069b5c5c221a64c605e587a` (`0.26.0-beta` 3 kez, `Trojan dropper imzası` dizesi içeriyor); `smaliatlas-debug-apk` 45.589.933 bayt SHA-256 `61b8aa99a57eefdbffcee38c38b0920eda603371b5ed3af06bdd584478be22b6`, versionCode 36 / `0.26.0-beta`, izinler `INTERNET` + `REQUEST_INSTALL_PACKAGES`, gömülü web CI web girdisiyle aynı; yerel APK derlemesi bu turda çalıştırılmadı (CI APK'sı doğrulandı). GitHub release `v0.26.0-beta` (id `497271198`, tam sürüm, latest, etiket commit `9187fa3f1687955384c394c8fd010913d7febd24`, yayın `2026-12-25T11:50:02Z`) tek varlıkla yayımlandı: `SmaliAtlas-debug.apk` (asset id `940363467`, 45.589.933 bayt, SHA-256 `393b3b0a40a549e911e08086bbb827adb543488119b43412ab72e5e4acee17a1`, GitHub asset digest `sha256:393b3b0a40a549e911e08086bbb827adb543488119b43412ab72e5e4acee17a1`); `Release APK` çalışması `51780472603` (event `release`, head `9187fa3f`) başarılı. İndirilen varlık doğrulandı: versionCode 36 / `0.26.0-beta`, izinler yalnız `INTERNET` + `REQUEST_INSTALL_PACKAGES`, gömülü `assets/www/index.html` CI web `index.html` ile aynı (SHA-256 `9a8f6999…e587a`); iş akışı `apksigner verify` ve sabit güncelleme sertifikası denetimini geçti. Varlık CI APK'sıyla aynı boyutta (45.589.933 bayt) ancak farklı SHA-256 taşır (`393b3b0a…e17a1` / `61b8aa99…22b6`).
- [ ] Preview-browser smoke (çalıştırılmadı: preview tarayıcı yönetici tarafından engelli)
- [ ] Fiziksel cihaz/emülatörde deneme (cihaz yok); gerçek zararlı dropper örneğiyle canlı tespit denenmedi

## v0.25.0-beta — Düzeltmeler ve sağlamlaştırma

### Core
- [x] `src/core/analyze.ts`: ham dosya boyut kartı `translate(locale, 'analyze.card.size')` ile bulunuyor; TR `Boyut` kartı fallback ve kesik önek yollarında güncelleniyor (sabit `'Size'` araması kaldırıldı); test `tests/streaming.test.ts`
- [x] `src/core/zip.ts`: `readEntry` stored ve deflate girdilerde boyut ve CRC32 doğruluyor (`ZIP CRC mismatch` / `ZIP size mismatch`); `entrySource` akış yolu kapsam dışı; test `tests/archive-browser.test.ts` (bozuk stored veri ve yanlış merkezi dizin CRC'si)
- [x] `src/core/archive-browser.ts`: `decodeTextPreview` yarım kalan UTF-8 son dizisini (yalnız geçerli lead baytları `C2–DF`/`E0–EF`/`F0–F4`) kırpıp `fatal: true` çözüyor; ortada bozuk bayt/`U+FFFD`/NUL hex'e düşürür; test `tests/archive-browser.test.ts`

### AI
- [x] `src/core/ai-client.ts` + `src/core/ai-agent.ts`: `finish_reason` okunuyor (`finishReason`, `truncated`), `"length"` yanıtı `AiAgentResult.truncated: true` olur; `AiChatMessage.truncated` yalnız görüntüleme meta verisi; cihaz sağlayıcısı şimdilik `false`
- [x] `src/ui/ChatView.tsx` + `src/ui/CodeAiInsight.tsx` + `src/i18n/messages/ai.ts`: kesilen yanıtlarda `ai.truncatedNotice` notu; `CodeAiInsightController.answerTruncated`; testler `tests/ai.test.ts`, `tests/ai-tools.test.ts`
- [x] `src/core/ai-tools.ts`: `findClasses` descriptor'ı yalnız büyük `L` ile (`Lpkg/Name;`); küçük `l.../` paket yolu; test `tests/ai-tools.test.ts`

### UI
- [x] `src/App.tsx`: Ctrl+K input/textarea/select/contenteditable veya açık dialog içinde aramayı açmıyor
- [x] `src/App.tsx`, `src/ui/Landing.tsx`, `src/ui/AboutDialog.tsx`: rozet `ALPHA` → `BETA` (sürüm `0.25.0-beta`)

### Android / CI
- [x] `android/app/src/main/cpp/smali_llama_jni.cpp`: `json_escape` 0x80 üstü UTF-8 baytlarını olduğu gibi geçiriyor; yalnız kontrol karakterleri ve 0x7f kaçırılıyor
- [x] `.github/workflows/ci.yml` + `release.yml`: `Verify update signing certificate` adımı `apksigner verify --print-certs` çıktısında sabit güncelleme sertifikası SHA-256'sını (`dcc2a148…0a24`) arıyor; yoksa iş başarısız; `package-lock.json` izlenmediği için `npm install` korunuyor

### Repository
- [x] Sürüm `0.25.0-beta`, versionCode 35 (`package.json`, `package-lock.json` yerel, `android/app/build.gradle.kts`, `tests/ai-device.test.ts`)
- [x] Alt ajan incelemesi: engelleyici bulgu yok; `trimIncompleteUtf8Tail` geçersiz lead baytları için sıkılaştırıldı ve test eklendi
- [x] `tsc --noEmit --noUnusedLocals --noUnusedParameters` 0 hata; 44 dosya / 383 test; `npm run build` (`dist/index.html` 6,458,996 bayt, SHA-256 `4f9e89fffb7cb8ad67f5156c78b94178a35a7d8d7521c4ee5591654c43fd6ee4`); yerel `./android/build-apk.sh` (yerel APK 45,577,345 bayt, SHA-256 `b6eb291689605cc3e38542c92898fffe3307fefc87d5504028b8971ff19fbf57`, versionCode 35 / `0.25.0-beta`, 3 ABI, izinler değişmedi, gömülü web aynı, varsayılan debug anahtarı)
- [x] GitHub'a gönderim: 8 parça (patch SHA-256 `d2416ee13f9f4c306bcbe4253420ccdd9b3a34a9ac40fee2f7c58f48057fbf66`); ilk geçici `Sync docs payload` çalışması `51760542359` yamayı uyguladı ama GITHUB_TOKEN iş akışı dosyalarını itemediği için push reddedildi; `.github/workflows/ci.yml`, `release.yml` ve senkron iş akışı entegrasyonla yazıldı; ikinci senkron bot commit'i `40828c9f7a194e72e0b92e6a87c5905994968ff4` (`.sync` kaldırıldı; uzak ağaç yerelle karşılaştırıldı: fark yok); geçici iş akışı `4735c414d9302d8597aa2c08420d3589c76d6758` commit'iyle kaldırıldı (main HEAD)
- [x] CI çalışması `51760979127` (`ci.yml`, commit `4735c414`, push): `web` (44 dosyada 383 test, derleme) ve `android` (NDK 27.2.12479018 / CMake 3.22.1, llama.cpp + APK, `apksigner verify`, `Verify update signing certificate`) başarılı; çıktılar indirilip doğrulandı: `smaliatlas-web` `index.html` 6,456,983 bayt SHA-256 `ab44a31cef9dca2df8ad1892bc63e3254b22b364431f68924ba15225d2b6c853`; `smaliatlas-debug-apk` 45,576,653 bayt SHA-256 `2082ce87918e7091b00635da70f7ca2f726cdabf5a2b6d8616213fdab5b41616`, versionCode 35 / `0.25.0-beta`, 3 ABI, güncelleme sertifikası `dcc2a148…0a24`, izinler değişmedi, gömülü web CI web girdisiyle aynı; CI dosyaları yerel derlemeden biraz küçük (izlenmeyen `package-lock.json` nedeniyle CI `npm install` daha yeni geçişli bağımlılık çözer, önceki sürümlerdeki gibi); yayınlanan CI çıktısı
- [x] `v0.25.0-beta` sürümü (id `497148009`, tag commit `4735c414`, tam sürüm, latest) tek asset `SmaliAtlas-debug.apk` (asset id `939711754`, 45,576,653 bayt, SHA-256 `2082ce87…41616`); indirilen asset CI APK'sıyla bayt bayt aynı; `Release APK` çalışması `51761838397` (attempt 1) başarılı
- [ ] Preview-browser smoke (çalıştırılmadı: preview tarayıcı yönetici tarafından engelli)
- [ ] Fiziksel cihaz/emülatörde deneme (cihaz yok); cihaz sağlayıcısında kesilme bildirimi ve gerçek AI isteği denenmedi
- [ ] Sonraki adımlar: DEX başlık checksum/SHA-1 imza doğrulaması; APK imza sertifikası doğrulaması; `entrySource` akış yolunda CRC/boyut doğrulaması; cihaz sağlayıcısında üretilen belirteç sınırına göre `truncated`

## v0.24.0-beta — Bütün uygulama analizi

### AI
- [x] `src/ui/ChatView.tsx` + `src/i18n/messages/ai.ts` + `src/styles-ai.css`: Yapay Zekâ sekmesinde her zaman görünen `Bütün uygulama analizi` paneli ve `Bütün uygulamayı, kodları ve dosyaları analiz et` / `Analyze the whole app, code and files` düğmesi; istek sürerken devre dışı; cihazdaki GGUF sağlayıcısında neden belirtilerek devre dışı (`ai.full.deviceNote`); `ai.full.working` durum metni; tam analiz yanıtlarında `Raporu kaydet (.md)` düğmesi (`exportTextFile`, `.md` MIME); gizlilik notları manifest XML, kaynak tablosu, imza bilgisi ve arşiv dosya içeriğini kapsayacak şekilde güncellendi
- [x] `src/core/ai-client.ts` + `src/core/ai-agent.ts` + `src/core/ai-context.ts`: `=== FULL APP ANALYSIS MODE ===` sistem istemi bloğu (rapor bölümleri, kanıt ve okunamayan kısımları belirtme kuralı); `runAiAgent({ fullAnalysis })` ile 14 tur / 40 araç çağrısı / 96.000 karakter toplam araç çıktısı ve `max_tokens` 4096; normal mod 6 / 16 / 32.000 ve 2400 kalır; `AI_FULL_ANALYSIS_CONTEXT_CHARS = 40_000`; araç adları tek kaynaktan (`AI_TOOL_NAMES`); `AiChatMessage.full` yalnız görüntüleme meta verisi (API'ye ve geçmişe gitmez)
- [x] `src/core/ai-tools.ts`: salt-okunur `list_files`, `read_file` (arşiv metni ilk 2 MiB önekle sınırlı, karakter offset/limit ile sayfalı; ikili hex 16–2048 bayt; `AndroidManifest.xml` çözülmüş XML; `path` yoksa ham baytlar; kısa önekte `nextOffset` döngüsü yok), `read_manifest` (satır numaralı, sayfalı), `get_resources` (tembel `loadResources` + WeakMap), `get_signing` (tembel `loadSigning` + WeakMap), `list_elf_functions` (sayfalı); `search_strings` query olmadan tüm dizeleri sayfalar; split APK'da girdiler yalnız listelenir; yeni izin, ağ hedefi, bağımlılık veya dosya yazma yok
- [x] Testler: `tests/ai-tools.test.ts` (27), `tests/ai-skills.test.ts` (11), `tests/ai.test.ts` (23), `tests/ai-device.test.ts` (15), toplam 44 dosya / 378 test; sürüm `0.24.0-beta`, versionCode 34
- [x] Alt ajan incelemesi ve düzeltmeler: full modda `max_tokens` 4096; kısa önekli ham dosyada `nextOffset` döngüsü düzeltildi; full mod bağlamı 40.000 karaktere indirildi; araç listesi `AI_TOOL_NAMES` üzerinden; `Raporu kaydet (.md)` eklendi; kopya yardımcı `sliceWindow` ile birleştirildi; testler eklendi
- [x] `tsc`, 44 dosya / 378 Vitest testi, `npm run build` (`dist/index.html` 6,457,824 bayt, SHA-256 `42a2d9d5bec76b6c1c545dd4c8769f0ee80c45797055ed01fa31868ee3ff9472`) ve temiz `./android/build-apk.sh` (yerel APK 45,576,933 bayt, SHA-256 `b3249396d4fa553990d275f6a46562b0f359c64948a108807cae9c449440ce73`, versionCode 34 / `0.24.0-beta`, 3 ABI, izinler değişmedi, gömülü web aynı)
- [x] GitHub integration ile gönderim (6 parça, patch SHA-256 `a77f0279…9d8c`; geçici `Sync docs payload` çalışması `51697452196` bot commit'i `5458928f049996f89424237222bd530be0889224` ile uyguladı, `.sync` ve workflow aynı commit'te silindi, uzak ağaç yerelle aynı), CI run `51697521022` (`web`: 44 dosya / 378 test + build; `android`: NDK/CMake + llama.cpp + APK + `apksigner verify`) başarılı; artifact'lar indirilip doğrulandı (CI web `index.html` 6,455,359 bayt, SHA-256 `27f0bc63…6cd57`; CI APK 45,576,101 bayt, SHA-256 `5d6c4175…9aeb`, versionCode 34 / `0.24.0-beta`, update sertifikası `dcc2a148…0a24`, izinler `INTERNET` + `REQUEST_INSTALL_PACKAGES`, 3 ABI, gömülü web CI web `index.html` ile aynı)
- [x] GitHub release `v0.24.0-beta` (id `496782145`, tag commit `5458928f`, full release, latest; tek asset `SmaliAtlas-debug.apk`, asset id `937700355`, 45,576,101 bayt, SHA-256 `5d6c4175…9aeb`, CI APK'sıyla bayt bayt aynı; `Release APK` run `51698198846` başarılı)
- [ ] Preview-browser smoke (not run: preview browser blocked)
- [ ] Fiziksel cihaz/emülatörde bütün uygulama analizi düğmesi, rapor kaydetme ve gerçek AI isteği (cihaz yok; gerçek OpenRouter/yerel/GGUF isteği denenmedi)

## v0.23.0-beta — AI skill'leri

### AI skills
- [x] `src/core/ai-skills.ts`: beş hazır skill (`security-review`, `explain-smali`, `decode-secrets`, `report-writing`, `apk-compare`; ad/açıklama TR/EN, talimat İngilizce) ve özel skill normalizasyonu (`MAX_CUSTOM_AI_SKILLS=5`, ad 40, açıklama 60, talimat 360 karakter, `custom-N` kimlikleri); `buildSkillPromptSection` seçili skill'i `=== ACTIVE SKILL ===` bloğu olarak ekler, çekirdek kuralları değiştiremeyeceğini söyler ve özel metindeki `=== ... ===` satırları ile `SMALIATLAS ANALYSIS CONTEXT` ifadesini etkisizleştirir
- [x] `ai-client.ts`, `ai-device.ts`, `ai-agent.ts`: `buildAiSystemPrompt` / `buildOpenRouterMessages` / `buildDeviceMessages` / `runAiAgent` isteğe bağlı skill parametresi alır; skill bloğu OpenRouter, yerel ve cihaz sağlayıcısında analiz bağlamından önce sistem istemine girer; skill adı sohbet geçmişine/API'ye geri gönderilmez
- [x] `settings.ts` + `settings-context.tsx`: `customAiSkills` ayarı; `parseSettings`/`serializeSettings` normalize eder, `resetAppearanceSettings` (Görünümü sıfırla) AI alanlarıyla birlikte korur; `saveSettings` 16 KiB sınırını UTF-8 bayt olarak denetler; en kötü durumda 5 özel skill + azami alanlar 16 KiB altında kalır
- [x] `AiSkillPicker.tsx`, `AiSkillSettings.tsx`, `ChatView.tsx`, `CodeAiInsight.tsx`, `SettingsDialog.tsx`, `i18n/messages/ai.ts`, `styles-ai.css`: sohbet araç çubuğu ve Kod görüşü başlığında skill seçici (istek sürerken devre dışı), seçili skill açıklaması, yanıtlarda skill rozeti, Ayarlar > Yapay zekâ bölümünde özel skill ekleme/düzenleme/silme (iki adımlı silme onayı), TR/EN metinler, mobilde 48px hedefler; gizlilik notları seçili skill talimatlarının gönderildiğini belirtir; `apk-compare` skill'i ikinci APK verisi yoksa fark uydurmaz, eksik veriyi ister/Karşılaştır sekmesini işaret eder; yeni izin, ağ hedefi, bağımlılık veya köprü metodu yok
- [x] Testler: yeni `tests/ai-skills.test.ts` (10), `tests/ai-tools.test.ts` (23), `tests/settings.test.ts` (27), `tests/ai-device.test.ts` (15); toplam 44 dosya / 373 test; sürüm `0.23.0-beta`, versionCode 33
- [x] Alt ajan incelemesi: APK karşılaştırma skill'inin kapsamı ve açıklaması netleştirildi; gizlilik notlarına skill talimatları eklendi; özel skill silme iki adımlı onay aldı; bekleyen yanıt rozeti istek anındaki skill adını kullanır; özel talimatlarda ayırıcı satırlar etkisizleştirildi; 16 KiB testi geçerli cihaz alanlarıyla düzeltildi; `resetAppearanceSettings`, cihaz ajanı skill aktarımı, Chat view rozeti ve ayırıcı testleri eklendi
- [x] GitHub integration ile gönderim (uzak `main` HEAD `0572311aaddb0fe588d96e695cc42a96d08cdf54`; geçici sync workflow'u aynı commit'te silindi), CI run `51683798621` (`web`: 44 dosya / 373 test + build; `android`: NDK/CMake + llama.cpp + APK + `apksigner verify`) başarılı; artifact'lar indirilip doğrulandı (CI web `index.html` 6,437,557 bayt, SHA-256 `7a05f422…b788b`; CI APK 45,570,873 bayt, SHA-256 `87a7b0fb…08b2f`, versionCode 33 / `0.23.0-beta`, update sertifikası `dcc2a148…0a24`, izinler `INTERNET` + `REQUEST_INSTALL_PACKAGES`, 3 ABI, gömülü web CI `index.html` ile aynı)
- [x] GitHub release `v0.23.0-beta` (id `496707708`, tag commit `0572311a`, full release, latest; tek asset `SmaliAtlas-debug.apk`, asset id `937286066`, 45,570,873 bayt, SHA-256 `87a7b0fb…08b2f`, CI APK'sıyla bayt bayt aynı; `Release APK` run `51684558982` başarılı)
- [x] `tsc`, 44 dosya / 373 Vitest testi, `npm run build` (`dist/index.html` 6,439,975 bayt, SHA-256 `359bbda4d6679dda364a227ebb2332467c32d7a609f09c1f477759835f876bc8`) ve temiz `./android/build-apk.sh` (yerel APK 45,571,869 bayt, SHA-256 `880855844703fc8b0eba9a4e211f2cb455a367b26af119ada8d27d352866d1a8`, versionCode 33 / `0.23.0-beta`, 3 ABI, izinler değişmedi, gömülü web aynı)
- [ ] Preview-browser smoke (not run: preview browser blocked)
- [ ] Fiziksel cihaz/emülatörde skill seçimi, özel skill ekleme/düzenleme/silme ve sohbet/Kod görüşü isteği (cihaz yok; gerçek OpenRouter/yerel/GGUF isteği denenmedi)

## v0.22.0-beta — AI düşünme metni ve süre gösterimi

### AI thinking and timing
- [x] `src/core/ai-thinking.ts`: `splitThinkBlocks` (açık `think` blokları, chat şablonunun önceden açtığı blok, kapanmamış blok), `formatDuration` (TR/EN), `estimateTokenEta`
- [x] `ai-client.ts`: OpenRouter gövdesine yalnız OpenRouter için `reasoning: { enabled: true }`; `reasoning` / `reasoning_content` / `reasoning_details` (text/summary; şifreli bloklar yok sayılır) ve cevaptaki `think` etiketleri ayrıştırılır; `reasoning_details` parçaları düz `reasoning` ile çoğaltılmadan birleştirilir; OpenRouter tool-call asistan mesajında `reasoning` / `reasoning_details` korunur; yerel sunucu gövdesine yeni alan eklenmez; geçmiş yalnız rol/içerik gönderir; yalnız düşünme metni dönen yanıtlar boş yanıt hatası vermez
- [x] `ai-device.ts` + `ai-agent.ts`: cihaz cevabı düşünme/yanıt olarak ayrılır, düşünme süresi ölçülür (`thinkingEstimated: false`), yükleme kopyalama ilerlemesi (`copied`/`total`) ve üretim ilerlemesi (`producedTokens`/`maxTokens`/`etaMs`) canlı aktarılır; OpenRouter/yerel yanıtlarda `thinkingMs` istek süresinden tahmin edilir (`thinkingEstimated: true`); sonuç `reasoning`, `thinkingMs`, `thinkingEstimated`, `durationMs` döndürür
- [x] `src/ui/AiThinking.tsx`, `ChatView.tsx`, `CodeAiInsight.tsx`, `src/styles-ai.css`, `src/i18n/messages/ai.ts`: bekleyen durumda geçen süre, tahmini kalan süre, kopyalama yüzdesi, canlı düşünce ve canlı yanıt; akışsız sağlayıcılarda kısa not; tamamlanan cevapta açılır/kapanır düz metin düşünme bloğu, düşünme süresi (cihazda ölçülen, akışsız sağlayıcıda tahmini) ve toplam süre; yalnız düşünme metni kaldıysa yarım yanıt notu; sohbet listesi kullanıcı en altta değilse otomatik kaymaz; zamanlayıcı/canlı metin ekran okuyucuya sürekli duyurulmaz; TR/EN metinler
- [x] `LocalAiEngine.kt` + `smali_llama_jni.cpp`: `Generation` üretilen parça sayısı, ilk belirteç zamanı ve `maxTokens` tutar; `poll` JSON'una `produced`, `maxTokens`, `genElapsedMs`; yükleme durumuna `copied`, `total` ekler; JNI `prompt_ends_inside_think`, chat şablonunun önceden açtığı `think` bloğunu algılayıp sentetik açılış etiketi gönderir (belirteç bütçesi biten yarım düşünce yanıt sanılmaz); yeni köprü metodu, izin, bağımlılık veya ağ hedefi yok
- [x] Testler: yeni `tests/ai-thinking.test.ts` (4), `tests/ai.test.ts` (23), `tests/ai-device.test.ts` (15), `tests/ai-tools.test.ts` (21); toplam 43 dosya / 359 test; sürüm `0.22.0-beta`, versionCode 32
- [x] Alt ajan incelemesi: yarım/yalnız düşünme yanıtı, `reasoning_details` çoğaltma, otomatik kaydırma, ekran okuyucu canlı bölgesi, akışsız sağlayıcı notu ve Code insight düşünme bloğu anahtarı düzeltildi; JNI sentetik açılış etiketi ve yeni testler eklendi
- [x] `tsc`, 43 dosya / 359 Vitest testi, `npm run build` (`dist/index.html` 6,418,029 bayt, SHA-256 `3b356e624389503a8aa6bcd52816c262bd86a313b7a44e0d5456b9659206cb02`) ve temiz `./android/build-apk.sh` (yerel APK 45,566,057 bayt, SHA-256 `58a03582ecdb15f73c821fb8ec56677de4da3d73deeec3e151f2de708051777a`, versionCode 32 / `0.22.0-beta`, 3 ABI, izinler değişmedi, gömülü web aynı)
- [x] GitHub integration ile geçici sync workflow üzerinden gönderildi: payload commit'leri `ae57d580`, `96f956f9`, `a689d2f8`, `4d608d64`, `6dc6635b`, `50b162fb`, `d1573b4c`, `0e1ddd77`, `441d49b5`, `c57be27e`, `948a58e1`, `b8a4de29`, `7a490e80`, `84972f85`, `8ed7189d`, `1b7a4c14` (parça 00–15; 16 uzak parça yerelle bayt bayt aynı, yeniden kurulan yama SHA-256 `0898524ff69e0298b92a10f061676179e6d96c7a0878d699621b192234cca535`), geçici workflow commit `5cd97790`; `Sync docs` run `51668093496` başarılı, bot commit `28d753a5` ("Release v0.22.0-beta: AI thinking and timing display") 23 dosyayı uyguladı ve `.sync` ile geçici workflow'u kaldırdı; uzak ağaç 23 dosyada yerelle aynı
- [x] CI run `51668171489` (head `28d753a5`, run 488, attempt 1) `web` (43 dosya / 359 test + derleme) ve `android` (NDK/CMake, llama.cpp + APK, `apksigner verify`) işlerini geçti. Artefaktlar indirilip doğrulandı: `smaliatlas-web` (id `17802405339`) zip 2,001,893 bayt (digest `sha256:84f92b62…5b0b3`), `index.html` 6,415,628 bayt SHA-256 `58232ee4…6ea667f`, CSP korunmuş, `0.22.0-beta` (6 kez), `Tahmini kalan`, `Yanıt akışsız gelir`, `Model yanıtı tamamlayamadı`, `Düşünme (tahmini)` mevcut; `smaliatlas-debug-apk` (id `17802150840`) zip 15,893,676 bayt (digest `sha256:686d4b75…1b31f6`), APK 45,564,221 bayt SHA-256 `62fe473d…55a6f`, versionCode 32 / `0.22.0-beta`, izinler `INTERNET` + `REQUEST_INSTALL_PACKAGES`, güncelleme sertifikası `CN=GhidraDroid Update Key` SHA-256 `dcc2a148…0a24`, v2 imza geçerli, 3 ABI (15,881,192 / 9,936,716 / 16,110,624 bayt), DEX dizeleri `produced`/`maxTokens`/`genElapsedMs`/`copied`/`total`/`LocalAiEngine`/`deleteDeviceModelCopy`, gömülü web SHA-256 `58232ee4…6ea667f` web artefaktıyla aynı. CI derlemesi yerelden biraz küçük (gitignore'lu `package-lock.json` nedeniyle CI'da daha yeni geçişli `lucide-react`; önceki sürümler gibi); yayınlanan CI artefaktı
- [x] Release `v0.22.0-beta` oluşturuldu (id `496622320`, tag commit `28d753a5`, full release, latest); `Release APK` run `51669289085` (run 25, attempt 1) `SmaliAtlas-debug.apk` asset'ini ekledi (asset id `936845817`, 45,564,221 bayt, SHA-256 `62fe473d…55a6f`, GitHub digest `sha256:62fe473da6dfea8bb0ebea0b39df4b703bfc7b02ff0912484383b47f97b55a6f`); indirilen asset CI APK'sıyla bayt bayt aynı
- [ ] Preview-browser smoke (not run: preview browser blocked)
- [ ] Fiziksel cihaz/emülatörde gerçek GGUF düşünme etiketi, canlı akış ve ETA (cihaz yok; gerçek OpenRouter/yerel akıl yürütme yanıtı da denenmedi)

## v0.21.1-beta — Cihazdaki GGUF modelini uygulamaya kopyalama

### Android / cihaz GGUF
- [x] `LocalAiEngine` seçilen `.gguf` belgesini `filesDir/models/model.gguf` dosyasına 1 MiB tamponla akışlı kopyalar (`model.gguf.tmp` + atomik yeniden adlandırma, `model.source` URI kaydı, `GGUF` başlık denetimi, `StatFs` boş alan denetimi); llama.cpp gerçek dosya yolundan `LLAMA_LOAD_MODE_MMAP` ile yükler; `/proc/self/fd` yolu kaldırıldı
- [x] Aynı URI için kopya yeniden kullanılır; başka model seçme veya kaldırmada `deleteDeviceModelCopy` eski kopyayı siler; yükleme öncesi eski model boşaltılır; yükleme zaman aşımı 600 sn
- [x] Yeni hata kodları `storage` ve `copy` (TR/EN metinler, `ai.error.deviceStorage` / `ai.error.deviceCopy`); ayar açıklamaları ve yükleme metni kopyalamayı anlatır; yeni izin/ağ hedefi/bağımlılık yok
- [x] `tests/ai-device.test.ts` kopya silme köprüsü, `storage`/`copy` hata eşlemesi ve Android bağlantı kontrolleriyle güncellendi; sürüm `0.21.1-beta`, versionCode 31
- [x] `tsc`, 42 dosya / 345 Vitest testi, `npm run build` (`dist/index.html` 6,407,152 bayt, SHA-256 `4db6a52e…7965`) ve `./android/build-apk.sh` (yerel APK 45,615,630 bayt, SHA-256 `c0e45554…696c`, versionCode 31 / `0.21.1-beta`, 3 ABI, izinler değişmedi, gömülü web aynı)
- [ ] Fiziksel cihaz/emülatörde gerçek GGUF kopyalama, yükleme ve çıkarım (cihaz yok; önizleme tarayıcısı engelli)

### Repository
- [x] GitHub entegrasyonuyla push: 12 sync parçası (`07d9481a`…`9d1cd248`) yüklendi ve SHA-256 doğrulandı; `Sync docs` run `51657246759` bot commit `eea2fe7f` ile 17 dosyayı uyguladı, `.sync` ve geçici workflow silindi; uzak ağaç 17 dosyada yerelle aynı
- [x] CI run `51657313055` (head `eea2fe7f`, run 466) `web` (42 dosya / 345 test) + `android` yeşil; artifact'lar doğrulandı (web `index.html` 6,404,770 bayt `9dc16dcb…1d42`; APK 45,560,609 bayt `0176a05a…12c9`, update sertifikası `dcc2a148…0a24`)
- [x] `v0.21.1-beta` tam sürüm olarak yayınlandı (release id `496559574`, tag commit `eea2fe7f`, latest); `Release APK` run `51658115574` (run 24) `SmaliAtlas-debug.apk` asset'ini ekledi (45,560,609 bayt, `0176a05a…12c9`), CI APK'sıyla bayt bayt aynı; başka asset yok
- [ ] Preview-browser smoke (not run: preview browser blocked)
- [ ] Install and test on a physical device

## v0.21.0-beta — Cihazdaki GGUF modeli (llama.cpp + JNI)

### On-device AI
- [x] Third AI provider `device` (`Cihazdaki model (.gguf)` / `On-device model (.gguf)`) in `src/core/settings.ts` (`deviceModelUri`, `deviceModelName`, `deviceModelSize`; `content://` + `.gguf` validation, old settings default to OpenRouter, appearance reset keeps the fields)
- [x] `src/core/ai-device.ts`: WebView bridge wrapper (`requestDeviceModelPicker`, `isDeviceAiAvailable`, `requestDeviceTurn`, `unloadDeviceModel`, `parseDeviceModelState`, `buildDeviceMessages`, `normalizeDeviceSelection`); load → state polling → chat → result polling (80 ms), cancel, 300 s load/chat timeouts; events `smaliatlas:gguf-picked` / `smaliatlas:gguf-pick-error`
- [x] `ChatView.tsx`, `CodeAiInsight.tsx`, `ai-errors.ts`, `SettingsDialog.tsx`, `App.tsx`, `src/i18n/messages/ai.ts`, `src/styles-ai.css`: device provider choice and `.gguf` picker/replace/remove with size and validation errors, on-device chip, setup card without a model, offline privacy note, loading/generating/cancel states, localized `device-unsupported`/`device-config`/`device-load`/`device-busy`/`device-context`/`device-runtime` errors; device chat is tool-free, 3,000-character context, last 4 messages, 768 output tokens, temperature 0.2, top_p 0.95
- [x] Android `MainActivity.kt`: SAF `ACTION_OPEN_DOCUMENT` picker (`REQ_PICK_GGUF = 1004`), `takePersistableUriPermission`, `pickDeviceModel`/`loadDeviceModel`/`getDeviceModelState`/`startDeviceChat`/`pollDeviceChat`/`cancelDeviceChat`/`unloadDeviceModel`, `onGgufPicked`/`onGgufPickError` callbacks, unload on provider change, model removal/replacement and `onDestroy`
- [x] `LocalAiEngine.kt`: single-thread executor, `System.loadLibrary("smali_llama")`, PFD opened with `openFileDescriptor` and passed as `/proc/self/fd/<fd>` (mmap, no copy), PFD closed after load, JSON state/chat protocol, UTF-8-safe `TokenSink`, `unsupported` when the native library is missing
- [x] `cpp/smali_llama_jni.cpp`: llama.cpp v1.2.0 (`llama_model_default_params` with `n_gpu_layers = 0`, `split_mode = LLAMA_SPLIT_MODE_NONE`, `load_mode = LLAMA_LOAD_MODE_MMAP`, `lazy_mode = LLAMA_LAZY_MODE_OFF`), chat template or `chatml` fallback, `llama_batch_ext_*` + `llama_process(LLAMA_PROCESS_TYPE_DECODE)`, `llama_sampler_chain` (`top_k 40`, `top_p`, `temp`, `dist`), context 1,024..8,192 capped at the training context (default 4,096), `LLAMA_LOAD_MODE_MMAP`, UTF-8 boundary flush, atomic `g_cancel` + `llama_set_abort_callback`
- [x] `cpp/CMakeLists.txt`: static llama.cpp (`BUILD_SHARED_LIBS=OFF`, tools/server/OpenSSL/OpenMP off), links only `llama` + `log` into `libsmali_llama.so`
- [x] Build: `android/prepare-llama.sh` (pinned llama.cpp v1.2.0 tarball, SHA-256 `37b7738a…f895`, `android/.llama-cpp` cache), `android/app/build.gradle.kts` (versionCode 30, `0.21.0-beta`, NDK 27.2.12479018, CMake 3.22.1, ABI filters `arm64-v8a`/`armeabi-v7a`/`x86_64`), `build-apk.sh`, CI and `Release APK` workflows install NDK + CMake with `sdkmanager`
- [x] No new Android permission, network destination or JavaScript dependency; the device provider calls no `fetch`; `INTERNET` and `REQUEST_INSTALL_PACKAGES` only

### Tests and checks
- [x] `tests/ai-device.test.ts` (11 tests), updated `tests/settings.test.ts`, `tests/ai.test.ts`, `tests/ai-tools.test.ts`; `tests/batch.test.ts` version updated; `npx tsc --noEmit --noUnusedLocals --noUnusedParameters` passes; 42 files / 345 tests pass
- [ ] Host inference run against a real GGUF (not run in this workspace; JNI library compiled only)
- [ ] Device/emulator verification: real GGUF load, memory-mapped inference, RAM use, speed, output quality, SAF persisted permission, WebView bridge calls, loading/cancel/unload flows and phone-width UI (no device/emulator; preview browser blocked)

### Repository
- [x] Version `0.21.0-beta`, versionCode 30; llama.cpp v1.2.0 (MIT) recorded in `THIRD_PARTY_NOTICES.md`, `docs/LICENSE_AUDIT.md` and `licenses/llama.cpp-LICENSE`
- [x] Local build, CI, release and final docs sync: `Sync docs` run `51647812805` applied the code patch in bot commit `23c9dc7b` (workflow files updated separately in `4b18ad6e` / `2f48af2f`), CI run `51647928483` (run 435) passed `web` (345 tests, build) and `android` (llama.cpp + APK build, `apksigner verify`); release `v0.21.0-beta` (id `496506167`, tag commit `23c9dc7b`, marked latest) asset `SmaliAtlas-debug.apk` (asset id `936273041`, 45,543,845 bytes, SHA-256 `3af0f92c…2e33`) is byte-identical to the CI APK and `Release APK` run `51649111877` succeeded; final docs synced separately with a temporary workflow

## v0.20.0-beta — Yerel yapay zekâ sağlayıcısı ve uygulama içi güncelleme notları

### Local AI provider
- [x] `src/core/settings.ts` + `SettingsDialog.tsx` + `settings-context.tsx`: `aiProvider` (`openrouter` default | `local`), `localAiUrl`, `localAiModel`, optional `localAiApiKey`; old settings default to OpenRouter; reset keeps all AI fields; strict localhost/`.local`/private-network URL allowlist, `/v1/chat/completions` path normalization and inline validation errors; CORS note (`OLLAMA_ORIGINS=*`)
- [x] `src/core/ai-client.ts` + `ai-agent.ts`: local requests to the validated OpenAI-compatible URL (`Content-Type: application/json`, optional bearer key only, no `X-Title`/OpenRouter headers, 180 s timeout), `local-config` error before network, `redirect: 'error'` on every AI fetch; OpenRouter behavior unchanged
- [x] `src/ui/ai-errors.ts`, `ChatView.tsx`, `CodeAiInsight.tsx`: provider-aware readiness, provider/model chips, no-config cards, privacy notes, localized local error messages and answer/error provider tracking
- [x] `index.html` CSP `http: https:` + Android `usesCleartextTraffic="true"` + WebView `MIXED_CONTENT_ALWAYS_ALLOW`; permissions remain `INTERNET` + `REQUEST_INSTALL_PACKAGES` only; `openExternal` and WebView navigation unchanged

### In-app release notes
- [x] `src/core/update-check.ts`: `UpdateInfo.body` (20,000-char cap), `fetchReleaseNotes(tag)`, `parseReleaseNotes(body, locale)` → Added/Removed/Upgraded (`Eklenenler/Kaldırılanlar/Yükseltilenler`), explicit headings first then keyword hints, `## Türkçe özet` selection for TR, verification/meta skipping, dedupe/clip
- [x] `src/ui/UpdateNotesDialog.tsx` + `App.tsx` + `Markdown.tsx` (`AiInlineMarkdown`): banner button opens the in-app dialog (no GitHub redirect), cached notes shown immediately, refresh from the GitHub API, loading/error/retry/empty states, safe inline Markdown without links, 48 px mobile targets, TR/EN copy
- [x] No browser redirect, dependency or new Android permission

### Tests and checks
- [x] `tests/update-notes.test.ts` (5 SSR tests), extended `tests/settings.test.ts`, `tests/update-check.test.ts`, `tests/ai.test.ts`, `tests/ai-tools.test.ts`; `tsc --noEmit --noUnusedLocals --noUnusedParameters` passes; 41 files / 333 tests pass; `tests/batch.test.ts` version updated
- [x] Local `npm run build` (`dist/index.html` 6,388,158 bytes, SHA-256 `e2aa4f60…f69c8`) and `./android/build-apk.sh` (`release/SmaliAtlas-debug.apk` 3,579,423 bytes, SHA-256 `d55d5018…a4ac`, versionCode 29, versionName `0.20.0-beta`, permissions `INTERNET` + `REQUEST_INSTALL_PACKAGES`) verified locally
- [ ] Preview-browser smoke for the local AI settings/chat/Code insight states and the release-notes dialog (not run: preview browser blocked by administrator)
- [ ] Install and test on a physical device, including a live OpenRouter request and a live local LLM server over HTTP (no device/emulator, no real key and no local server available)

### Repository
- [x] Version `0.20.0-beta`, versionCode 29
- [x] Pushed through the GitHub integration (temporary sync workflow run `51626478090`, bot commit `8fd15998`) and verified by CI run `51626805032` (head `405d6ec1`, web 333 tests + build, Android APK + `apksigner verify`)
- [x] Release [v0.20.0-beta](https://github.com/ashdjah/smaliatlas/releases/tag/v0.20.0-beta) (id `496369761`, tag commit `405d6ec1`, full release, latest) and `Release APK` asset verification (run `51627428907`; asset id `935621846`, 3,578,451 bytes, SHA-256 `dea11c1b…2486`, byte-identical to the CI APK)
- [x] Release docs updated with CI and release facts

## v0.16.3-beta — Kod sekmesi yapay zekâ görüşü

### Code tab
- [x] `src/ui/CodeAiInsight.tsx` (`useCodeAiInsight`, `CodeAiInsightPanel`): "Yapay zekâ görüşü" card for the selected DEX method or ELF function, shown in the `Çözümlenmiş Kod` and `Disassembly` tabs (ELF: `extras` next to the ELF summary); state kept in `MethodCode`/`ElfCode` across tab switches and reset with a React key when the method changes
- [x] User-triggered only: nothing is sent until "Kodu analiz et" / "Analyze code"; uses the BYOK OpenRouter key, `runAiAgent` with read-only tools and a 96,000-character context (`AI_CODE_INSIGHT_MAX_CHARS`); analyze/reanalyze/stop, status line, shared localized error messages (`src/ui/ai-errors.ts`), open-settings button without a key; safe Markdown answer via `AiMarkdown`; TR/EN strings `ai.code.*`
- [x] Larger selected-code context in `src/core/ai-context.ts`: DEX pseudo-Java 20,000 / Smali 10,000 characters, ELF disassembly 12,000 / pseudo-code 6,000 characters; AI chat budget stays 64,000; system prompt in `src/core/ai-client.ts` now points to `Selected method (Code tab)` / `Selected ELF function (Code tab)` and says the model must not claim it cannot see the code
- [x] `src/ui/CodeView.tsx` gets `onOpenSettings`, `src/App.tsx` passes it; `src/styles-ai.css` `.code-ai*` styles with 48 px mobile targets; `src/ui/ChatView.tsx` uses the shared `aiErrorKey`

### Tests and checks
- [x] `tests/ai-tools.test.ts` grows from 14 to 15 tests with the `Code tab AI insight` SSR test (empty, loading, error, Markdown answer, no-key TR/EN); `tests/batch.test.ts` version
- [x] Unit tests (40 files, 308 tests), `tsc`, `npm run build`, local `./android/build-apk.sh`; local `dist/index.html` 6,362,148 bytes (SHA-256 `5f007948…883c`), local APK 3,570,711 bytes (SHA-256 `f1b1d8a4…36d2`, versionCode 28, `0.16.3-beta`, embedded web hash matches, permissions `INTERNET` + `REQUEST_INSTALL_PACKAGES` only; local debug APK size differs slightly from the CI APK, which is the released artifact)
- [x] No new Android permission, Kotlin bridge method, dependency or network destination; CSP `connect-src` remains `https://api.github.com` + `https://openrouter.ai`
- [ ] Preview-browser smoke for the code-tab insight card, loading/error/Markdown/no-key states and phone-width layout (not run: preview browser blocked by administrator)
- [ ] Install and test on a physical device, including a live OpenRouter request from the card (no device/emulator and no real user key available)

### Repository
- [x] Version `0.16.3-beta`, versionCode 28
- [x] Pushed through the GitHub integration: payload commits `ade08b24`, `32b5cdf2`, `142d8652`, `605940ce`; "Sync code insight" workflow run `51612722248` applied the patch in bot commit `991eee7d`; cleanup commit `3aa35e4e`; remote tree compared identical to local for all 216 tracked files; temporary sync files removed
- [x] CI run `51612857311` (head `3aa35e4e`) passed `web` (308 tests, build) + `android`; artifacts verified (web `index.html` 6,359,815 bytes, SHA-256 `5b6e20c6…5952`; APK 3,570,555 bytes, SHA-256 `a7468754…ca1d`, update cert `dcc2a148…0a24`, embedded web hash matches the web artifact)
- [x] Released `v0.16.3-beta` as a full release ([v0.16.3-beta](https://github.com/ashdjah/smaliatlas/releases/tag/v0.16.3-beta), release id `496280121`, tag commit `3aa35e4e`, marked latest); `Release APK` run `51613591038` attached `SmaliAtlas-debug.apk` (asset id `935253052`, 3,570,555 bytes, SHA-256 `a7468754…ca1d`, GitHub asset digest `sha256:a7468754…ca1d`), byte-identical to the CI APK; the first attempt failed in "Build debug APK" and the failed job was re-run successfully (attempt 2); no other asset
- [x] Release docs updated with CI and release facts

## v0.16.2-beta — AI chat code inspection, larger context and Markdown answers

### AI chat
- [x] Read-only local tool loop (`src/core/ai-tools.ts`, `src/core/ai-agent.ts`, `src/core/ai-client.ts`): 9 tools — `search_code`, `list_classes`, `list_class_methods`, `read_method`, `read_elf_function`, `search_strings`, `get_findings`, `get_decoder_items`, `get_components`; validated arguments, limits of 6 rounds / 16 calls per question, 14,000 chars per tool result and 32,000 chars total tool output; long results return `nextOffset` pagination; on first-round provider rejection (400/404/422) retries once without tools
- [x] Larger AI context (`src/core/ai-context.ts`): budget 32,000 → 64,000 chars; findings up to 300 (detail 1,600 chars, 12 evidence entries × 260 chars), decoder items up to 200 (value 1,200 chars); expanded selected method/ELF/manifest/APK/relocation/signing/resource/class/string caps
- [x] Safe Markdown renderer (`src/ui/Markdown.tsx`) for assistant messages: headings, lists, emphasis, inline code and fenced code blocks; no HTML injection and model links are not clickable; user messages stay plain text; status line while inspecting/writing (`ai.inspecting`, `ai.writing`, TR/EN in `src/i18n/messages/ai.ts`); Markdown styles in `src/styles-ai.css`
- [x] Final review fixes: every requested tool call gets a matching tool response when the call limit is reached; class lookup no longer strips a leading `L` from normal class names; tool exceptions return an error message to the model instead of aborting the chat

### Tests and checks
- [x] `tests/ai-tools.test.ts` (14 tests: tools, argument validation, pagination, caps, leading-`L` lookup, tool errors, agent loop/fallback, tool-call limit matching, Markdown); `tests/ai.test.ts` (14 tests); `tests/batch.test.ts` version
- [x] Unit tests (40 files, 307 tests), `tsc`, `npm run build`, local `./android/build-apk.sh`; local `dist/index.html` 6,355,285 bytes (SHA-256 `f5579b0d…1413`), local APK 5,826,568 bytes (SHA-256 `aa0af80d…4657`, default debug key `0c014f10…1ec6`, versionCode 27, `0.16.2-beta`, embedded web hash matches, permissions `INTERNET` + `REQUEST_INSTALL_PACKAGES` only; local debug APK size differs from the CI APK, which is the released artifact)
- [x] No new Android permission, Kotlin bridge method, dependency or network destination; CSP `connect-src` remains `https://api.github.com` + `https://openrouter.ai`
- [ ] Preview-browser smoke for chat status lines, Markdown answers, tool activity and phone-width layout (not run: preview browser blocked by administrator)
- [ ] Install and test on a physical device, including a live OpenRouter request with tool calling, pagination and the tools fallback (no device/emulator and no real user key available)

### Repository
- [x] Version `0.16.2-beta`, versionCode 27
- [x] Pushed through the GitHub integration: apply commit `2ae7b851` ("Fix AI tool-call limit handling, class name lookup and tool errors"), cleanup commit `5bc171e8`; remote tree compared identical to local for all 214 tracked files; temporary sync files removed
- [x] CI run `51596163490` (head `5bc171e8`) passed `web` (307 tests, build) + `android`; artifacts verified (web `index.html` 6,352,957 bytes, SHA-256 `a241f2bc…c2fb1e`; APK 3,568,463 bytes, SHA-256 `f684206f…f5a9`, update cert `dcc2a148…0a24`, embedded web hash matches the web artifact); earlier pre-fix CI run `51595004518` (head `2324360f`) had also passed
- [x] Released `v0.16.2-beta` as a full release ([v0.16.2-beta](https://github.com/ashdjah/smaliatlas/releases/tag/v0.16.2-beta), release id `496167049`, tag commit `5bc171e8`, marked latest); `Release APK` run `51597091322` attached `SmaliAtlas-debug.apk` (asset id `934750943`, 3,568,463 bytes, SHA-256 `f684206f…f5a9`, GitHub asset digest `sha256:f684206f…f5a9`), byte-identical to the CI APK; no other asset
- [x] Release docs updated with CI and release facts

## v0.16.1-beta — BYOK OpenRouter AI chat

### AI chat
- [x] `src/core/ai-context.ts`: titled, fairly truncated context (32,000 chars) with file facts, notes/warnings, manifest/components, permission evidence, heuristic scan, decoder, APK contents with archive entry sample, ELF info, ELF relocations, signing certificates, resource table, class names, string samples, selected DEX method (summary + pseudo-Java + Smali) or selected ELF function (summary + disassembly + pseudo-code); every section header stays when the budget is tight and a `[Context truncated: ...]` note is added
- [x] `src/core/ai-client.ts`: fixed `https://openrouter.ai/api/v1/chat/completions` endpoint, bearer key, 90 s timeout and cancel kept active through `response.json()`; status/network/timeout/empty/bad-payload mapping without key leaks; last-12-message history limit
- [x] Settings: masked `openRouterApiKey` and `aiModel` (`openrouter/free` default) in existing `settings.json`; `Reset appearance` / `Görünümü sıfırla` keeps key and model; key survives in-place updates but is deleted by uninstall/“Uninstall and install” (warning shown)
- [x] `src/ui/ChatView.tsx`: `Yapay Zekâ` / `AI` tab next to Scan, suggestion prompts, send/stop/clear, TR/EN errors, setup card without a key, lazy cached signing/resource/relocation/ELF-code extras, double-send guard, stale-request guard and abort on project change/unmount; kept mounted across tabs so draft/in-flight/error state survives
- [x] `src/ui/SettingsDialog.tsx` + `src/i18n/messages/ai.ts`: accessible labels (`htmlFor`/`id`/`aria-describedby`), show/hide button outside the label, privacy copy naming the sent outputs, 401/403 invalid-key copy; uninstall data-loss warning in the update banner and OTA notes
- [x] `src/styles-ai.css`: hidden chat main style, mobile (≤720 px) 48 px touch targets for chips, toolbar/composer buttons, key field and show/hide button

### Tests and checks
- [x] `tests/ai.test.ts` (13 tests): context sections/extras, truncation keeping all headers, fixed request, response-body stall timeout/abort, status/error mapping; `tests/settings.test.ts` (22), `tests/i18n.test.ts` (6)
- [x] Unit tests (39 files, 292 tests), `tsc`, `npm run build`, local `./android/build-apk.sh`; local `dist/index.html` 6,324,492 bytes (SHA-256 `48215bf9…4d35`), local APK 3,556,991 bytes (SHA-256 `d6fa1970…b87`, default debug key, versionCode 26, `0.16.1-beta`, embedded web hash matches, permissions `INTERNET` + `REQUEST_INSTALL_PACKAGES` only)
- [x] No new Android permission, Kotlin bridge method, dependency or network destination; CSP `connect-src` adds only `https://openrouter.ai`
- [ ] Preview-browser smoke for the chat tab, AI settings, mobile layout and uninstall warning (not run: preview browser blocked by administrator)
- [ ] Install and test on a physical device, including key persistence across an in-place update and a live OpenRouter request (no device/emulator and no real user key available)

### Repository
- [x] Version `0.16.1-beta`, versionCode 26
- [x] Pushed through the GitHub integration: sync workflow run `51586110014` applied the release payload (apply commit `b013893f`; cleanup commit `c5c79186`; remote tree compared identical to local for all 210 non-ignored files; temporary sync files removed)
- [x] CI run `51586215919` (head `c5c79186`) passed `web` + `android`; artifacts verified (web `index.html` 6,322,206 bytes, SHA-256 `b4a033b2…894b`; APK 3,557,547 bytes, SHA-256 `0ebd5ccf…4cd67`, update cert `dcc2a148…0a24`, embedded web hash matches the web artifact)
- [x] Released `v0.16.1-beta` as a full release ([v0.16.1-beta](https://github.com/ashdjah/smaliatlas/releases/tag/v0.16.1-beta), release id `496097989`, tag commit `c5c79186`, marked latest); `Release APK` run `51586885876` attached `SmaliAtlas-debug.apk` (asset id `934452262`, 3,557,547 bytes, SHA-256 `0ebd5ccf…4cd67`, GitHub asset digest `sha256:0ebd5ccf…4cd67`), byte-identical to the CI APK; no other asset
- [x] Release docs updated with CI and release facts

## v0.15.0-beta — Çalışma tezgâhı özellikleri (18 özellik)

### Analysis
- [x] 107 bilingual heuristic rules in `method-summary-rules.ts`; behavior chains (`buildBehaviorChains`) in `method-summary.ts`
- [x] Scan score model and explanation (`scan.ts`: raw, cap, capped, breakdown, thresholds)
- [x] Method-body diff (`diff.ts`), stronger pseudo-Java post-passes (`decompiler-post.ts`)
- [x] Call graph (`call-graph.ts`), ELF heuristic summary (`elf-summary.ts`), JNI mapping (`jni-map.ts`), decrypt-flow trace (`decrypt-flow.ts`)
- [x] Decoder expansion (`decoder-crypto.ts`, `decoder.ts`: AES-GCM, ChaCha20, multi-byte XOR, custom Base64)
- [x] Permission–code evidence (`permission-evidence.ts`)
- [x] Structured report summary and batch scan (`report.ts`, `batch.ts`)
- [x] Archive tree/preview (`archive-browser.ts`, regular APKs only via `project.archive`)
- [x] Theme preference (`settings.ts`: dark/light/system) and rule dictionary (`rule-dictionary.ts`)

### UI
- [x] Code view: behavior chains, clickable evidence→code jump, call graph tab, decrypt-flow card, JNI card, ELF summary card, reference-panel summary
- [x] Overview: permission evidence with clickable callers; archive browser tab; batch scan dialog; rule dictionary dialog; theme control
- [x] Compare: method-body diff section; Scan: collapsible score explanation; Report: summary card
- [ ] Preview-browser smoke (not run: preview browser blocked by administrator)
- [ ] Install and test on a physical device (real malicious `inject` APK unavailable)

### Repository
- [x] Version `0.15.0-beta`, versionCode 25; no new dependency, permission or network destination
- [x] Unit tests (38 files, 276 tests), `tsc`, `npm run build`, clean `./android/build-apk.sh`; local `dist/index.html` 6,281,175 bytes (SHA-256 `cf4d49e4…17a`), local APK 3,541,307 bytes (SHA-256 `7c5dd725…0973`, default debug key, versionCode 25, `0.15.0-beta`, embedded web hash matches)
- [x] Synced code and docs to main (sync workflow run `51572009073`, 74 changed files; temporary sync files removed in `c13eb22d`)
- [x] CI run `51572233237` (head `c13eb22d`) passed `web` (276 tests, build) and `android` (APK build, `apksigner verify`); artifacts verified: `smaliatlas-web` zip 1,964,178 bytes (digest `sha256:815297c8…445c`), `index.html` 6,278,940 bytes, SHA-256 `ad767e68…5fb6`; `smaliatlas-debug-apk` zip 3,490,920 bytes (digest `sha256:d74955cc…0017`), APK 3,544,091 bytes, SHA-256 `005683eb…f0e9`, versionCode 25, `0.15.0-beta`, update cert `dcc2a148…0a24`, embedded web matches
- [x] Published `v0.15.0-beta` as a full release ([v0.15.0-beta](https://github.com/ashdjah/smaliatlas/releases/tag/v0.15.0-beta), release id `496004091`, tag commit `c13eb22d`, marked latest); `Release APK` run `51572793576` attached `SmaliAtlas-debug.apk` (asset id `934050875`, 3,544,091 bytes, SHA-256 `005683eb…f0e9`), byte-identical to the CI APK; no other asset
- [x] Final docs sync (README, `docs/VERIFICATION.md`, `docs/ROADMAP.md`, `docs/SECURITY_REVIEW.md`) and cleanup

## v0.10.1-beta — Metot davranış dağarcığı ("Ne yapar?")

### Analysis
- [x] Original bilingual heuristic knowledge base (`src/core/method-summary-rules.ts`, 58 rules, severity high/suspicious/caution) evaluated over a `BehaviorContext` built from DEX calls, field facts, string-pool references, decompiled literals, encoded strings, control-flow counts and bytecode mnemonics: code loading/injection (`DexClassLoader`, `InMemoryDexClassLoader`, `DexFile`, loader surgery, asset unpack, cross-package code), reflection/dynamic proxies, hidden-API bypass, hooking (Frida/Xposed/Substrate), accessibility/keylogging/gesture injection, overlay/WebView phishing, screen capture, SMS/notification/device admin/install, ransomware, VPN/NFC/camera/microphone/location, identifiers/apps/clipboard/contacts/call log/accounts/storage/file delete, anti-debug/root/emulator, hidden components, persistence, C2 (Telegram/Tor/DoH/MQTT/direct IP), exfiltration chains, string decryption, encoded literals and suspicious names; rules carry `covers` so generic action categories already explained are hidden from the "Also" line
- [x] Research sources and rule families documented in `docs/METHOD_SUMMARY_KNOWLEDGE.md` (Quark-Engine rules, MobSF, APKiD, capa, MITRE ATT&CK Mobile, OWASP MASTG, Android docs, Wikipedia Mobile malware, vendor research); no third-party rule text, engine or signature database used
- [x] `findEncodedStrings` flags only Base64 (≥16 chars) or hex (≥24 chars) literals that decode to mostly printable text (ratio ≥0.8); hashes and identifiers ignored; the `encoded-strings` evidence shows a decoded text preview next to the literal
- [x] Precision guards: hash + file write/delete is not ransomware (requires a real cipher operation and a destructive/list file operation); install rule only matches `PackageInstaller`/`PackageManager.getPackageArchiveInfo`/install strings (optional `FileProvider` evidence); `AccessibilityManager` calls excluded from the accessibility service rule; exfiltration sensitive-data set restricted to identifier/cell/SMS/account/location/clipboard/contacts/call-log/installed-apps APIs and `Settings.Secure.getString` only with an `android_id` string; dynamic reflection requires a decode/loop/string-build combination; suspicious-name matching splits identifiers on camelCase/word boundaries (`WebhookClient` does not match `hook`); generic rules suppressed when a specific rule already explains the same behavior (`frida-load` → `native-load`, `phishing-overlay` → `overlay`, `dynamic-reflection`/`proxy-hook`/`hidden-api` → `reflection-api`, `clipboard-hijack` → `clipboard`); `covers` completed for covered API categories

### UI
- [x] `MethodSummaryCard` (`src/ui/CodeView.tsx`, styles in `src/styles-code.css`, TR/EN strings in `src/i18n/messages/code.ts`): risk badge in the header, priority lead from the highest severity group, signal cards with severity badge/title/detail/evidence, "Ayrıca / Also" line for non-covered API categories, existing return/flow/API/field/parameter/literal facts kept, "Sezgisel / Heuristic" label and note kept
- [x] `tests/method-summary.test.ts` (19 tests: call classification, demo summaries, parameter-register use, benign no-signal checks, 58-rule meta checks, rule detection groups, encoded literal detection with decoded preview, 13 benign false-positive probes, synthetic `inject` integration, TR/EN signal card render)

### Repository
- [x] Version `0.10.1-beta`, versionCode 24; no new dependency, permission or network destination
- [x] Unit tests (27 files, 186 tests), `tsc`, `npm run build`, clean `./android/build-apk.sh`; local `dist/index.html` 6,067,506 bytes (SHA-256 `af5b53e6…1a03`), local APK 3,471,751 bytes (SHA-256 `da3b54d9…5700`, default debug key, versionCode 24 / `0.10.1-beta`, embedded web matches)
- [x] Pushed through the GitHub integration: sync workflow run `51441434863` applied the payload (main `89c26449`; cleanup commit `1bbbebcb`; applied tree compared identical to local for all 14 changed files); CI run `51441540932` (head `1bbbebcb`) passed web (186 tests, build) + android; artifacts verified (web `index.html` 6,067,545 bytes, SHA-256 `f251a310…9f65`; APK 3,471,775 bytes, SHA-256 `a8459648…c042`, update cert `dcc2a148…0a24`)
- [x] Published `v0.10.1-beta` as a full release ([v0.10.1-beta](https://github.com/ashdjah/smaliatlas/releases/tag/v0.10.1-beta), release id `495255085`, tag commit `1bbbebcb`, marked latest); `Release APK` run `51442024878` attached `SmaliAtlas-debug.apk` (asset id `930555873`, 3,471,775 bytes, SHA-256 `a8459648…c042`), byte-identical to the CI APK; no other asset
- [ ] Preview-browser smoke for the richer summary card (not run: preview browser blocked by administrator)
- [ ] Install and test on a physical device

## v0.10.0-beta — Metot davranış özeti ("Ne yapar?")

### Analysis
- [x] Method behavior summary (`src/core/method-summary.ts`): `classifyCall` maps API references to 22 coarse behavior categories; `summarizeMethod` derives category ranking, API/project calls, field accesses, return type/points/values, flow counts (branches, loops, switches, throws, handlers), string literals and used/unused parameter registers from bytecode xrefs, `defUse` register reads and decompiled code shape

### UI
- [x] `MethodSummaryCard` (`src/ui/CodeView.tsx`, styles in `src/styles-code.css`, TR/EN strings in `src/i18n/messages/code.ts`): collapsible, open-by-default "Ne yapar? / What it does" card above the decompiled code on the decompiler tab for DEX methods with code; "Sezgisel / Heuristic" tag and note; return, flow, API/call, field, unused-parameter and literal rows; hidden for ELF functions and methods without code
- [x] `tests/method-summary.test.ts` (7 tests: call classification, demo method summaries, parameter-register use, TR/EN card render, constructor lead)

### Repository
- [x] Version `0.10.0-beta`, versionCode 23; no new dependency, permission or network destination
- [x] Unit tests (27 files, 174 tests), `tsc`, `npm run build`, clean `./android/build-apk.sh`; local `dist/index.html` 6,010,410 bytes (SHA-256 `379e3bcd…eb82`), local APK 3,451,275 bytes (SHA-256 `6b5f6471…e8f`, default debug key, versionCode 23 / `0.10.0-beta`, embedded web matches)
- [ ] Preview-browser smoke for the summary card (not run: preview browser blocked by administrator)
- [x] Pushed through the GitHub integration: Docs sync run `51418884540` applied the sync payload (main `c3c8742b`, applied tree compared identical to local); CI run `51419021034` (head `19a3b7f2`) passed web + android; artifacts verified (web `index.html` 6,010,449 bytes, SHA-256 `64f502aa…cda3`; APK 3,451,303 bytes, SHA-256 `4499b659…5e60`, update cert `dcc2a148…0a24`)
- [x] Published `v0.10.0-beta` as a full release ([v0.10.0-beta](https://github.com/ashdjah/smaliatlas/releases/tag/v0.10.0-beta), release id `495122483`, tag commit `19a3b7f2`, marked latest); `Release APK` run `51419754314` attached `SmaliAtlas-debug.apk` (asset id `930021424`, 3,451,303 bytes, SHA-256 `4499b659…5e60`), byte-identical to the CI APK; no other asset
- [ ] Install and test on a physical device

## Later
- Richer decompiler structuring and type recovery
- More split metadata (feature delivery modules, density/language filters, split selection)
- Release signing, reproducible builds, F-Droid / GitHub release packaging
