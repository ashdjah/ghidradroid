# Documentation patches for v0.4.0-wip (executed by apply.py with `replace`).

# ---- AGENTS.md ----
replace('AGENTS.md', r'''  - Sürüm: `versionCode 5`, `versionName 0.3.1-wip` (`package.json` sürümü de `0.3.1-wip`).''', r'''  - Sürüm: `versionCode 6`, `versionName 0.4.0-wip` (`package.json` sürümü de `0.4.0-wip`).''')

replace('AGENTS.md', r'''`platform-source.ts` (tarayıcı `File` dilimleri ve Android `readChunk` köprüsü).''', r'''`platform-source.ts` (tarayıcı `File` dilimleri ve Android `readChunk` köprüsü). Zararlı yazılım göstergesi taraması: `scan.ts` (motor, `Project.scan`) ve `scan-rules.ts` (özgün kural tabloları).''')

replace('AGENTS.md', r'''npm test                         # Vitest (7 dosya, 15 test)''', r'''npm test                         # Vitest (8 dosya, 19 test)''')

replace('AGENTS.md', r'''- Hata susturmak için `@ts-ignore`, `any`, boş `catch` veya lint kapatma kullanma. Kök nedeni düzelt.''', r'''- Hata susturmak için `@ts-ignore`, `any`, boş `catch` veya lint kapatma kullanma. Kök nedeni düzelt.
- Taramaya ClamAV/libclamav (GPLv2-only, Apache-2.0 ile uyumsuz), üçüncü taraf motor veya imza veritabanı ekleme. Tarama özgün sezgisel kurallarla kalır (`src/core/scan.ts`, `src/core/scan-rules.ts`). Sezgisel sonucu kesin "zararlı" veya "temiz" diye sunma; "Bu bir antivirüs değildir" uyarısını koru.''')

# ---- README.md ----
replace('README.md', r'''- **Hex and strings**: searchable strings, on-demand hex pages (`project.readRange`), jump-to-offset.''', r'''- **Malware-indicator scan**: a "Tarama" tab scores heuristic indicators from permissions and risky permission combinations, manifest components/flags, DEX API references (with caller evidence), strings/URLs, packer hints and ELF imports/hardening. Original offline code; no ClamAV, no third-party engine or signature database, no new dependency. It is not an antivirus; false positives and negatives are possible.''')

replace('README.md', r'''- `src/core/` — original TypeScript engine: `ByteSource` and streaming ZIP reader (`source.ts`, `zip.ts`), DEX/APK/AXML/ELF parsers, Smali, pseudo-Java decompiler, string extraction, Capstone wrapper.''', r'''- `src/core/` — original TypeScript engine: `ByteSource` and streaming ZIP reader (`source.ts`, `zip.ts`), DEX/APK/AXML/ELF parsers, Smali, pseudo-Java decompiler, string extraction, heuristic malware-indicator scanner (`scan.ts`, `scan-rules.ts`), Capstone wrapper.''')

replace('README.md', r'''- `tests/` — Vitest engine tests (limits, streaming, 64 MiB synthetic APK, Android bridge).''', r'''- `tests/` — Vitest engine tests (limits, streaming, 64 MiB synthetic APK, Android bridge, heuristic scan).''')

# ---- THIRD_PARTY_NOTICES.md ----
replace('THIRD_PARTY_NOTICES.md', r'''## Capstone.js / Capstone BSD 3-Clause licence''', r'''## Malware-indicator scanner (original)

The heuristic scan feature (`src/core/scan.ts`, `src/core/scan-rules.ts`) is original code written for this project under Apache-2.0. It uses only public Android permission/API names and a short list of publicly documented packer library file names. No third-party scanning engine, rule set or signature database (for example ClamAV/libclamav, YARA rules or vendor definitions) is included or downloaded. ClamAV is GPLv2-only and is not compatible with this project's Apache-2.0 licence; its signature databases are also large and need network updates. See [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md).

## Capstone.js / Capstone BSD 3-Clause licence''')

# ---- docs/LICENSE_AUDIT.md ----
replace('docs/LICENSE_AUDIT.md', r'''Date: 2026-12-19
Status: WIP review.''', r'''Date: 2026-12-20
Status: WIP review.''')

replace('docs/LICENSE_AUDIT.md', r'''### Obligations for distribution''', r'''### Not added: ClamAV / libclamav and third-party signature databases

- ClamAV and libclamav are licensed **GPLv2-only**. ClamAV's own documentation states that all software using libclamav must be GPL compliant; that is incompatible with this project's Apache-2.0 licence.
- The official ClamAV signature databases are large (`main.cvd` about 80 MB, `daily.cvd` about 20 MB) and `freshclam` needs network access to update them. GhidraDroid is offline and requests no `INTERNET` permission.
- Action taken: no ClamAV, YARA or vendor engine, rule set or signature database is bundled, linked or downloaded. The scan feature is original heuristic code (`src/core/scan.ts`, `src/core/scan-rules.ts`): risky Android permission/API identifiers (public platform names), manifest flags, ELF imports and hardening flags, URL and anti-analysis string markers (bounded), and generic obfuscation/packer hints. No third-party rule text or code was copied.
- The scanner is labelled in the UI as "not an antivirus"; results are indicators and can have false positives and false negatives.

### Obligations for distribution''')

replace('docs/LICENSE_AUDIT.md', r'''The DEX parser, Dalvik decoder, Smali formatter, pseudo-Java decompiler, AXML/ARSC parsers, ELF parser, UI and the Android shell were written for this project.''', r'''The DEX parser, Dalvik decoder, Smali formatter, pseudo-Java decompiler, AXML/ARSC parsers, ELF parser, heuristic scanner, UI and the Android shell were written for this project.''')

# ---- docs/SECURITY_REVIEW.md ----
replace('docs/SECURITY_REVIEW.md', r'''- **Entry points / trust boundaries:** user-picked files and demo samples → web app (`loadBytes` in `src/App.tsx`, no size limit since v0.2.0-wip) → parsers (`src/core/dex.ts`, `axml.ts`, `apk.ts`, `elf.ts`, `dalvik.ts`, `decompiler.ts`). On Android: system file picker → `MainActivity.deliverFile` → base64 → `window.GhidraDroid.onFile`; `AndroidBridge.openFile()` JS bridge; WebView loading local assets from `WebViewAssetLoader`.''', r'''- **Entry points / trust boundaries:** user-picked files and demo samples → web app (`analyzeSource` in `src/core/analyze.ts`, no size limit since v0.2.0-wip) → parsers (`src/core/dex.ts`, `axml.ts`, `apk.ts`, `elf.ts`, `dalvik.ts`, `decompiler.ts`, `scan.ts`). On Android: system file picker → `MainActivity` → `ChunkedFileReader` → `AndroidBridge.readChunk(offset, length)` → `platform-source.ts`; legacy base64 bridge paths remain for the `<input type="file">` callback; WebView loads local assets from `WebViewAssetLoader`.''')

replace('docs/SECURITY_REVIEW.md', r'''## Checked and clean''', r'''## v0.4.0-wip — heuristic malware-indicator scanner

Where: `src/core/scan.ts`, `src/core/scan-rules.ts`, `src/ui/ScanView.tsx`, `Project.scan` in `src/core/analyze.ts`.

- Runs in-process on data already parsed for the project (manifest, DEX, ELF, strings). No network calls, no `eval`, no `new Function`, no `innerHTML`, no new dependency, no signature downloads.
- Bounds: at most 200,000 strings, URL extraction only from strings up to 8192 characters, at most 200 unique URLs kept, at most 40 marker keys, 12 evidence rows shown per finding (with a total count). All file-derived text (URLs, markers, component names, API labels) is rendered by React as text.
- ELF rules read only names of imported symbols and parsed segment/security flags; the scanner does not execute or follow anything from the file.
- Output is a heuristic indicator list with a 0–100 risk score, not a malware verdict. The view always shows the "not an antivirus" disclaimer; reports and docs must not describe a clean result as proof of safety.
- Test: `tests/scan.test.ts` covers the demo APK, a synthetic malicious APK (permissions, combos, components, API refs with caller evidence, URLs, ELF indicators) and a clean input.

## Checked and clean''')

# ---- docs/ROADMAP.md ----
replace('docs/ROADMAP.md', r'''## Later
- Rename/comment annotations saved per file''', r'''## v0.4 — heuristic malware-indicator scan (WIP)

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
- [ ] CI run and artifact verification
- [ ] Publish the v0.4.0-wip pre-release

## Later
- Rename/comment annotations saved per file''')
