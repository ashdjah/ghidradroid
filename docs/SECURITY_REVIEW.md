# Security review (WIP)

Date: 2026-12-19. Scope: the web workbench (`src/`), the Android shell (`android/`), build scripts and the repository.

**Verdict:** 0 critical, 0 high, 4 medium, 4 low. All fixed in code or repository setup; residual risks are listed below.

| ID | Title | Severity | Confidence | Where | Status |
| --- | --- | --- | --- | --- | --- |
| S1 | Unbounded DEX counts from malformed headers | Medium | Confirmed | `src/core/dex.ts` | Fixed + test |
| S2 | Unbounded AXML/ARSC counts and lengths | Medium | Confirmed | `src/core/axml.ts` | Fixed + test |
| S3 | Oversized archive entries inflated without a cap | Medium | Confirmed | `src/core/apk.ts` | Fixed + test |
| S4 | Native file bridge reads a picked file without a limit | Medium | Confirmed by code | `android/.../MainActivity.kt` | Fixed; compiled, not device-tested |
| S5 | WebView had no navigation allowlist and extra features on | Low | Confirmed | `android/.../MainActivity.kt`, `AndroidManifest.xml` | Fixed; compiled, not device-tested |
| S6 | No Content-Security-Policy in the web app | Low | Confirmed | `index.html` | Fixed; checked in browser |
| S7 | Repository missing source, CI, SECURITY.md | Low | Confirmed | repository | Fixed |
| S8 | Unpinned Gradle distribution checksum | Low | Confirmed | `android/gradle/wrapper/` | Mitigated (wrapper not checked in; checksum documented) |

## Attack surface and attacker models

- **Entry points / trust boundaries:** user-picked files and demo samples → web app (`loadBytes` in `src/App.tsx`, 64 MB limit) → parsers (`src/core/dex.ts`, `axml.ts`, `apk.ts`, `elf.ts`, `dalvik.ts`, `decompiler.ts`). On Android: system file picker → `MainActivity.deliverFile` → base64 → `window.GhidraDroid.onFile`; `AndroidBridge.openFile()` JS bridge; WebView loading local assets from `WebViewAssetLoader`.
- **Assets:** user files opened for analysis. The app has no accounts, tokens, network access or stored data.
- **Attacker models:** malicious file opened by the user (main model); remote web content (only relevant if the WebView can be navigated away — blocked by no `INTERNET` permission and the navigation allowlist); malicious local app (can launch the exported launcher activity; no data exposure); compromised dependency or CI action.

## Findings

### S1 — Unbounded DEX counts from malformed headers (medium, confirmed)
Where: `src/core/dex.ts` (header parsing, proto params, interface lists, class data, try handlers, debug info).
Precondition: user opens a crafted DEX or APK.
Impact: a tiny file with huge header counts (for example `string_ids_size = 0x7fffffff`) made the parser loop or allocate for a very long time; the UI freezes and the WebView/process can be killed.
Evidence: `new Array(header.stringIdsSize)` and unbounded `for` loops driven by header fields before this fix; the regression test throws `DEX header: string_ids table is out of range` before any allocation.
Fix: every index table must start after the 112-byte header and fit in the file; proto parameter lists, interface lists and resource tables are clamped to the remaining bytes; class-data field/method loops and try-handler pair counts stop at end of input; debug-info parameter loop is bounded by remaining bytes.
Test: `tests/security.test.ts` — "rejects DEX index tables that point outside the file".
Residual risk: files within the 64 MB limit can still need seconds to parse.

### S2 — Unbounded AXML/ARSC counts and lengths (medium, confirmed)
Where: `src/core/axml.ts` (`parseStringPool`, `decodeUtf16String`, `parseAxml`, `parsePackage`).
Precondition: user opens an APK with a crafted binary manifest or `resources.arsc`.
Impact: string pool counts, UTF-16 lengths, resource-map chunk sizes and ARSC entry counts came straight from the file, so a small file could trigger very long loops or huge strings.
Fix: string pool count and ARSC entry counts are clamped to the bytes present in the file; UTF-16 strings are clamped to the remaining bytes; resource-map entries are clamped to the chunk and file size.
Test: `tests/security.test.ts` — "clamps AXML string pools to the bytes that exist".
Residual risk: none known beyond S1's general parse-time note.

### S3 — Oversized archive entries inflated without a cap (medium, confirmed)
Where: `src/core/apk.ts` (`inspectApk`).
Precondition: user opens a crafted APK/ZIP.
Impact: `fflate` refuses deflate ratios above 1032:1, but an entry with about 130 KB of compressed data can still declare more than 128 MiB, and several entries add up; inflating them could exhaust memory.
Fix: at most 20,000 entries are listed; `AndroidManifest.xml`, `resources.arsc` and `classes*.dex` entries are skipped with a warning when a single entry exceeds 128 MiB or the selected total exceeds 192 MiB. The limits apply before decompression.
Test: `tests/security.test.ts` — "skips a deflate entry whose declared size exceeds the cap".
Residual risk: an archive that stays under the caps can still use up to about 192 MiB during inspection.

### S4 — Native file bridge reads a picked file without a limit (medium, confirmed by code)
Where: `android/app/src/main/java/com/ghidradroid/app/MainActivity.kt` (`deliverFile`).
Precondition: user picks a very large file on Android.
Impact: `readBytes()` loaded the whole file and base64-encoded it (about 4/3 of its size) before the JavaScript 64 MB check ran; a multi-GB file could crash the app with an out-of-memory error.
Fix: `readFileCapped` reads in 64 KB blocks and stops at 64 MiB; larger files produce a user-visible error instead.
Test: none on device (no emulator in the build environment); the Kotlin shell compiles and the APK was rebuilt. Layered with the existing 64 MB check in `src/App.tsx`.
Residual risk: a file just below 64 MB still creates a base64 copy and a JavaScript string, so peak memory stays high on low-RAM devices.

### S5 — WebView navigation and settings hardening (low, confirmed)
Where: `android/app/src/main/java/com/ghidradroid/app/MainActivity.kt`, `android/app/src/main/AndroidManifest.xml`.
Precondition: the WebView would have to be navigated to non-local content. The app requests no `INTERNET` permission, so remote loads already fail; this is defence in depth.
Impact without the fix: any navigated page would keep the `AndroidBridge` JavaScript interface.
Fix: `shouldOverrideUrlLoading` only allows `https://appassets.androidplatform.net`; `domStorageEnabled` and `databaseEnabled` are off (the UI uses neither); the unused media-playback and console-logging overrides are removed; `android:usesCleartextTraffic="false"` is explicit; file and content access stay off.
Residual risk: the JavaScript interface still exists for the local asset origin; it only opens the system picker.

### S6 — No Content-Security-Policy (low, confirmed)
Where: `index.html`.
Fix: a CSP meta tag restricts content to the app's own origin: `default-src 'none'`, scripts only from self plus inline script and `'wasm-unsafe-eval'` (Capstone WebAssembly), fonts and images from self/data, `connect-src 'self' ws: wss:` for the dev server's hot reload, no objects, frames or form targets.
Test: checked in the browser against the dev server and the production single-file build: Capstone disassembly, fonts and the UI work. The preview proxy's injected Cloudflare script is blocked by the policy, which shows the policy is active. A CSP violation in the Android app would be recorded as an error; none expected because the app uses no third-party scripts.
Residual risk: `'unsafe-inline'` is required for the single-file inline bundle, so CSP does not stop an injected inline script by itself. React escapes all rendered file data and the code has no HTML sinks.

### S7 — Repository completeness (low, confirmed)
Where: repository root.
Gap: the repository held only documentation; there was no source, no CI, no security policy, and the development workspace had no copy of the Apache-2.0 licence file (the repository already had one).
Fix: source, tests, samples, Android shell and build files are committed; `LICENSE` matches the repository copy; `SECURITY.md` explains private reporting; `.github/workflows/ci.yml` runs tests, the web build, the debug APK build and the signature check with `permissions: contents: read`, `npm install --no-audit --no-fund` and GitHub actions pinned to commit SHAs.

### S8 — Gradle distribution checksum (low, confirmed)
Where: `android/gradle/wrapper/gradle-wrapper.properties`.
Gap: the wrapper properties did not pin `distributionSha256Sum`. The wrapper JAR is not checked into the repository; `build-apk.sh` uses `./android/gradlew` when present and otherwise `gradle` from `PATH` (CI installs Gradle 8.11.1 with `gradle/actions/setup-gradle`).
Fix/mitigation: for local wrappers, use `gradle-8.11.1-bin.zip` with SHA-256 `f397b287023acdba1e9f6fc5ea72d22dd63669d59ed4a289a29b1a76eee151c6` and add it as `distributionSha256Sum` in the generated wrapper properties.
Residual risk: the Android Gradle plugin (8.7.3), Kotlin (2.0.21) and `androidx.webkit:webkit:1.12.1` are pinned by version but without Gradle dependency verification.

## Checked and clean

- No `innerHTML`, `dangerouslySetInnerHTML`, `eval`, `new Function` or `document.write` in `src/`; React renders all file names, strings and disassembly as text.
- No `fetch`, `XMLHttpRequest`, `WebSocket`, `localStorage` or `sessionStorage` in app code; no telemetry.
- No secrets, tokens or signing keys in repository files (`samples-src/debug.keystore`, `local.properties`, `node_modules`, `dist`, `release` are ignored; the debug keystore is public test material and not published).
- Android manifest: no `uses-permission` entries (including no `INTERNET`), `allowBackup=false`.
- Debug APK signature verified with `apksigner`; embedded `index.html` matches the built file byte for byte.
- `npm audit`: 0 vulnerabilities at review time; `package-lock.json` is not committed; CI uses `npm install --no-audit --no-fund`.
- ELF function code is capped at 128 KiB and Capstone at 4000 instructions per function; ELF counts are bounded by the file-size checks in `parseElf`.
- CI workflow: `pull_request` (not `pull_request_target`), read-only token, no secrets, actions pinned by commit SHA.

## Not checked

- Runtime behaviour on a real Android device or emulator: S4 and S5 are verified by compilation and code review only.
- Capstone (WebAssembly) itself; it is third-party code running in the WebView.
- Worst-case parse time for files just under 64 MB (no benchmark yet).
- GitHub Actions first run (the workflow is new), and GitHub private vulnerability reporting settings on the repository.
- Decompiler output text in the browser: only the HTML sinks above were searched; no dynamic DOM HTML was found.
