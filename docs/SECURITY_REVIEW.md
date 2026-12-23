# Security review (WIP)

Date: 2026-12-19 (updated 2026-12-23 for v0.8.1-alpha). Scope: the web workbench (`src/`), the Android shell (`android/`), build scripts and the repository.

**Verdict:** 0 critical, 0 high, 4 medium, 4 low. All fixed in code or repository setup at review time; residual risks are listed below. In v0.2.0-wip the file size cap from S4 was removed by product decision, so that residual risk is now accepted (see S4). v0.5.0-wip adds one anonymous network request (GitHub releases API) and the `INTERNET` permission; see the v0.5.0-wip section. v0.6.0-wip adds the in-app update download with SHA-256 and signature checks and the `REQUEST_INSTALL_PACKAGES` permission; see the v0.6.0-wip section. v0.8.0-alpha renames the app to SmaliAtlas with application id `com.smaliatlas.app`; sections written before v0.8.0-alpha keep the old package name and paths as history. See the v0.8.0-alpha section below. v0.8.1-alpha adds motion/touch feedback with an original synthesized sound and a no-argument `touchFeedback()` bridge; no new permission, dependency or network destination; see the v0.8.1-alpha section below.

| ID | Title | Severity | Confidence | Where | Status |
| --- | --- | --- | --- | --- | --- |
| S1 | Unbounded DEX counts from malformed headers | Medium | Confirmed | `src/core/dex.ts` | Fixed + test |
| S2 | Unbounded AXML/ARSC counts and lengths | Medium | Confirmed | `src/core/axml.ts` | Fixed + test |
| S3 | Oversized archive entries inflated without a cap | Medium | Confirmed | `src/core/apk.ts` | Fixed + test |
| S4 | Native file bridge reads a picked file without a limit | Medium | Confirmed by code | `android/.../MainActivity.kt` | Cap removed in v0.2.0-wip; residual risk accepted (see S4) |
| S5 | WebView had no navigation allowlist and extra features on | Low | Confirmed | `android/.../MainActivity.kt`, `AndroidManifest.xml` | Fixed; compiled, not device-tested |
| S6 | No Content-Security-Policy in the web app | Low | Confirmed | `index.html` | Fixed; checked in browser |
| S7 | Repository missing source, CI, SECURITY.md | Low | Confirmed | repository | Fixed |
| S8 | Unpinned Gradle distribution checksum | Low | Confirmed | `android/gradle/wrapper/` | Mitigated (wrapper not checked in; checksum documented) |

## Attack surface and attacker models

- **Entry points / trust boundaries:** user-picked files and demo samples → web app (`analyzeSource` in `src/core/analyze.ts`, no size limit since v0.2.0-wip) → parsers (`src/core/dex.ts`, `axml.ts`, `apk.ts`, `elf.ts`, `dalvik.ts`, `decompiler.ts`, `scan.ts`). On Android: system file picker → `MainActivity` → `ChunkedFileReader` → `AndroidBridge.readChunk(offset, length)` → `platform-source.ts`; legacy base64 bridge paths remain for the `<input type="file">` callback; WebView loads local assets from `WebViewAssetLoader`.
- **Assets:** user files opened for analysis. The app has no accounts, tokens or stored data. Since v0.5.0-wip the app makes one anonymous HTTPS request to the public GitHub releases API at start (no file contents or device identifiers).
- **Attacker models:** malicious file opened by the user (main model); remote web content (blocked by the WebView navigation allowlist; remote pages never load inside the WebView with the bridge, and an update-check response only yields a notice linking to allowlisted GitHub release-tag pages); malicious local app (can launch the exported launcher activity; no data exposure); compromised dependency or CI action.

## Findings

### S1 — Unbounded DEX counts from malformed headers (medium, confirmed)
Where: `src/core/dex.ts` (header parsing, proto params, interface lists, class data, try handlers, debug info).
Precondition: user opens a crafted DEX or APK.
Impact: a tiny file with huge header counts (for example `string_ids_size = 0x7fffffff`) made the parser loop or allocate for a very long time; the UI freezes and the WebView/process can be killed.
Evidence: `new Array(header.stringIdsSize)` and unbounded `for` loops driven by header fields before this fix; the regression test throws `DEX header: string_ids table is out of range` before any allocation.
Fix: every index table must start after the 112-byte header and fit in the file; proto parameter lists, interface lists and resource tables are clamped to the remaining bytes; class-data field/method loops and try-handler pair counts stop at end of input; debug-info parameter loop is bounded by remaining bytes.
Test: `tests/security.test.ts` — "rejects DEX index tables that point outside the file".
Residual risk: large files can still take a long time to parse; since v0.2.0-wip there is no size cap.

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
Fix: the whole central directory is parsed (entry count is not capped; the directory itself is capped at 64 MiB) so key entries cannot be hidden behind a cutoff; `AndroidManifest.xml`, `resources.arsc` and `classes*.dex` entries are skipped with a warning when a single entry exceeds 128 MiB, the selected total exceeds 512 MiB (`inspectApk`) or the cumulative declared DEX size exceeds 512 MiB (streaming path, one summary warning). The limits apply before decompression.
Test: `tests/security.test.ts` — "skips a deflate entry whose declared size exceeds the cap"; `tests/streaming.test.ts` — 20,012-entry APK and the 512 MiB cumulative DEX cap.
Residual risk: an archive that stays under the caps can still use up to about 512 MiB of DEX (plus the parsed index, strings and references) during inspection; on low-RAM devices a very large real APK can still exhaust the WebView heap.

### S4 — Native file bridge reads a picked file without a limit (medium, confirmed by code)
Where: `android/app/src/main/java/com/ghidradroid/app/MainActivity.kt` (`deliverFile`).
Precondition: user picks a very large file on Android.
Impact: `readBytes()` loaded the whole file and base64-encoded it (about 4/3 of its size) before the JavaScript check ran; a multi-GB file could crash the app with an out-of-memory error.
Fix (v0.1.0-wip): `readFileCapped` read in 64 KB blocks and stopped at 64 MiB; larger files produced a user-visible error instead. Layered with the 64 MB check in `src/App.tsx`.
Change (v0.2.0-wip): the 64 MiB cap and the web UI 64 MB check were removed by product decision. The bridge reads the whole picked file and hands it to the web UI in base64.
Test: none on device (no emulator in the build environment); the Kotlin shell compiles and the APK is rebuilt.
Residual risk: a very large file is read fully into memory and copied several times (Kotlin byte array, base64 string, JavaScript string, decoded byte array), so large files can crash the app with an out-of-memory error on low-RAM devices. This is a known WIP limitation; the parser bounds from S1–S3 still apply to the parsed content.

### S5 — WebView navigation and settings hardening (low, confirmed)
Where: `android/app/src/main/java/com/ghidradroid/app/MainActivity.kt`, `android/app/src/main/AndroidManifest.xml`.
Precondition: the WebView would have to be navigated to non-local content. At review time (v0.1.0-wip) the app requested no `INTERNET` permission, so remote loads already failed; this is defence in depth. Since v0.5.0-wip the app holds `INTERNET` for the update check only, so the navigation allowlist is what keeps remote content out of the WebView.
Impact without the fix: any navigated page would keep the `AndroidBridge` JavaScript interface.
Fix: `shouldOverrideUrlLoading` only allows `https://appassets.androidplatform.net`; `domStorageEnabled` and `databaseEnabled` are off (the UI uses neither); the unused media-playback and console-logging overrides are removed; `android:usesCleartextTraffic="false"` is explicit; file and content access stay off.
Residual risk: the JavaScript interface still exists for the local asset origin; it opens the system picker, the chunked reader and `openExternal` with strict allowlists (GitHub repo and release-tag URLs since v0.5.0-wip; since v0.7.2-alpha only the VirusTotal upload page and SHA-256 file report URLs). Since v0.5.0-wip the app has the `INTERNET` permission, but remote pages still never load in the WebView.

### S6 — No Content-Security-Policy (low, confirmed)
Where: `index.html`.
Fix: a CSP meta tag restricts content to the app's own origin: `default-src 'none'`, scripts only from self plus inline script and `'wasm-unsafe-eval'` (Capstone WebAssembly), fonts and images from self/data, `connect-src 'self' ws: wss: https://api.github.com` (from v0.5.0-wip the only remote connection target is the GitHub releases API; `ws:`/`wss:` serve the dev hot reload), no objects, frames or form targets.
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

## v0.4.0-wip — heuristic malware-indicator scanner

Where: `src/core/scan.ts`, `src/core/scan-rules.ts`, `src/ui/ScanView.tsx`, `Project.scan` in `src/core/analyze.ts`.

- Runs in-process on data already parsed for the project (manifest, DEX, ELF, strings). No network calls, no `eval`, no `new Function`, no `innerHTML`, no new dependency, no signature downloads.
- Bounds: at most 200,000 strings, URL extraction only from strings up to 8192 characters, at most 200 unique URLs kept, at most 40 marker keys, 12 evidence rows shown per finding (with a total count). All file-derived text (URLs, markers, component names, API labels) is rendered by React as text.
- ELF rules read only names of imported symbols and parsed segment/security flags; the scanner does not execute or follow anything from the file.
- Output is a heuristic indicator list with a 0–100 risk score, not a malware verdict. The view always shows the "not an antivirus" disclaimer; reports and docs must not describe a clean result as proof of safety.
- Test: `tests/scan.test.ts` covers the demo APK, a synthetic malicious APK (permissions, combos, components, API refs with caller evidence, URLs, ELF indicators) and a clean input.

## v0.4.1-wip — component table and xref limits

Where: `src/ui/Overview.tsx`, `src/styles-views.css`, `src/core/analyze.ts`.

- UI-only table change: React renders component names as text with `<wbr>` elements after dots; no HTML injection, no new dependency, no new data source. The phone card layout uses the same parsed manifest values.
- Cross-reference caps are raised from 60,000 methods / 150,000 entries to 150,000 methods / 600,000 entries. The scan stays chunked (1,500 methods per chunk with a yield to the event loop), releases decoded method code after each chunk, and still stops with the Turkish warning above the cap. A 600,000-entry index was measured at roughly 84 MB of V8 heap in a synthetic benchmark when target labels are shared; a 23,107-method test APK scanned fully with no warning in the preview browser.
- Target labels (`XrefLabelCache`) are computed once per target and reused, so file-controlled strings are not duplicated per reference.

## v0.4.2-wip — component table columns and release APK workflow

Where: `src/ui/Overview.tsx`, `src/styles-views.css`, `.github/workflows/release.yml`.

- UI-only table change: the status cell adds a `title` attribute built from the parsed intent action names (plain React text, no HTML), and CSS sets `white-space: nowrap` / `text-overflow: ellipsis` on non-name cells and `word-break: normal` on name cells. No new data source, dependency, network call or storage.
- New `Release APK` workflow (`.github/workflows/release.yml`): triggered only by `release: [published]` for tags that start with `v` and contain `-wip`. It has its own `contents: write` permission (the CI workflow keeps `contents: read`), checks out the release tag, uses the same pinned actions, builds the APK with the same update signing secrets, verifies the signature with `apksigner`, and uploads only `release/GhidraDroid-debug.apk` with the job token. Workflow expressions are passed through environment variables (`TAG`, `GH_REPO`) instead of being interpolated into the shell command; `pull_request` runs do not trigger this workflow and never receive the signing secrets.
- Releases attach the raw APK only; no zip or web asset. As of v0.4.2-wip the app had no `INTERNET` permission and no in-app OTA updater (v0.5.0-wip adds `INTERNET` for the launch-time update check only; still no OTA).

## v0.5.0-wip — GitHub update notice and INTERNET permission

Where: `src/core/update-check.ts`, `tests/update-check.test.ts`, `src/App.tsx`, `src/ui/Landing.tsx`, `src/ui/AboutDialog.tsx`, `src/styles.css`, `index.html`, `android/app/src/main/AndroidManifest.xml`, `android/app/src/main/java/com/ghidradroid/app/MainActivity.kt`.

- New `INTERNET` permission (the only permission at v0.5.0-wip). One anonymous HTTPS GET per app launch to `https://api.github.com/repos/ashdjah/smaliatlas/releases?per_page=20` with `Accept: application/vnd.github+json`, an 8-second abort timer and `cache: 'no-store'`. No file contents, filenames, identifiers or tokens are sent; WebView DOM storage and cookies stay off. The user's IP address is visible to GitHub, as with any network request.
- Response handling: the body is parsed as JSON and filtered. Drafts are skipped; tags must match `v?X.Y.Z(-suffix)?`; `html_url` must start with `https://github.com/ashdjah/smaliatlas/releases/tag/` followed by a single allowed tag segment. The newest version is compared numerically against `__APP_VERSION__` (injected from `package.json` at build time); the same numbers count as newer only when the running app is a pre-release and the candidate is final. Offline, non-2xx (including the 60/hour unauthenticated rate limit), timeout, abort or bad JSON return null and show no notice. No HTML sinks: the banner renders React text and an anchor whose href comes only from the validated allowlist.
- External browser hand-off: the banner link and the About dialog repo link call `AndroidBridge.openExternal(url)` when present; otherwise they are normal `<a target="_blank" rel="noopener noreferrer">` links. Kotlin validates the URL before `Intent.ACTION_VIEW`: scheme `https`, host `github.com`, no user-info, port, query or fragment, and path matching `^/ashdjah/ghidradroid(/releases/tag/[0-9A-Za-z][0-9A-Za-z._-]{0,79})?$`; anything else is logged and dropped. The WebView's `shouldOverrideUrlLoading` allowlist is unchanged, so remote pages never load inside the WebView and the JS bridge is never exposed to remote content. At v0.5.0-wip the app does not download or install anything (no OTA); v0.6.0-wip adds the verified in-app update download.
- CSP: `connect-src` adds only `https://api.github.com`; script, style, image and font sources are unchanged. At v0.5.0-wip the manifest adds only `android.permission.INTERNET`; `usesCleartextTraffic="false"` stays, so the request must be HTTPS.
- Tests: `tests/update-check.test.ts` covers version parsing/comparison, pre-release ordering, release selection (drafts, foreign URLs, invalid tags), the URL allowlist, and silent failure on 403, network errors and bad JSON.
- Residual risk: a compromised GitHub account or API response could display a fake "update available" notice, but the link is restricted to GitHub release-tag pages of this repository and nothing is downloaded or installed in-app; the user still decides what to install. The check happens at app start only (no background polling).

## v0.6.0-wip — verified in-app update download

Where: `src/core/update-check.ts`, `src/core/update-ota.ts`, `src/App.tsx`, `src/styles.css`, `src/ui/AboutDialog.tsx`, `android/app/src/main/java/com/ghidradroid/app/UpdateManager.kt`, `android/app/src/main/java/com/ghidradroid/app/MainActivity.kt`, `android/app/src/main/AndroidManifest.xml`, `android/app/src/main/res/xml/update_paths.xml`.

- New `REQUEST_INSTALL_PACKAGES` permission (second permission) lets the app open the system installer for a downloaded APK; the system installer still asks the user. `INTERNET` already exists.
- Asset selection: only a release asset named `GhidraDroid-debug.apk` with `state: uploaded`, integer `size` 1..64 MiB, `digest: sha256:<64 hex>` and `browser_download_url` exactly `https://github.com/ashdjah/smaliatlas/releases/download/<tag>/GhidraDroid-debug.apk` is accepted; otherwise the banner keeps only the notes link.
- Kotlin re-validates the URL with `ALLOWED_DOWNLOAD_URL`, the digest format with `SHA256_HEX` and the size cap. Downloads use `HttpURLConnection` with `instanceFollowRedirects = false`; up to 4 redirects (5 requests) are followed only to HTTPS `github.com` or `*.githubusercontent.com` without user-info. Connect/read timeouts 15/30 s; more than 64 MiB aborts the download.
- Verification: SHA-256 is computed while streaming and compared with the GitHub asset digest; `PackageManager.getPackageArchiveInfo` checks the signer certificate SHA-256 against the pinned update key `dcc2a148…0a24` (all signers must match), the package name `com.ghidradroid.app`, and that the APK version code is higher than the installed app. Results are shown as information only (`SHA-256`, `İmza`, `Paket`, `Sürüm` marks); a mismatch does not block the installer (product decision: information only). Android itself rejects an update signed with a different key than the installed app, so a failed signature check cannot replace an existing install.
- The downloaded APK lives only in the app cache (`cacheDir/updates/`); a non-exported `FileProvider` (`com.ghidradroid.app.updates`, `grantUriPermissions="true"`, cache-path `updates/`) exposes just that file to the system installer with a read grant. `installUpdate()` returns `permission` when `canRequestPackageInstalls()` is false and opens `ACTION_MANAGE_UNKNOWN_APP_SOURCES` for this package; no other files are exposed.
- The WebView bridge adds `startUpdateDownload(url, sha256, size)`, `getUpdateState()` and `installUpdate()`; the page polls state JSON every 200 ms while downloading/verifying. No HTML sinks; status text is React-rendered. Offline or failing downloads show a Turkish error and a retry button only after the user starts the download.
- Residual risk: a compromised GitHub account could publish an APK signed with a different key; the signature check marks it `İmza ✗` but the installer still opens (information-only policy). Android refuses to install it over an existing install with the update key, but a user who uninstalls first could install it; the mismatch is shown next to the `Kur` button. The pinned certificate is the update test key; before production signing, update `PINNED_CERT_SHA256`.

## v0.7.0-alpha — hidden-value decoder, TR/EN UI and large-APK limits

Where: `src/core/decoder-crypto.ts`, `src/core/decoder.ts`, `src/core/decoder-scan.ts`, `src/i18n/`, `src/core/zip.ts`, `src/core/apk.ts`, `src/core/analyze.ts`, `src/core/scan.ts`, `src/core/scan-rules.ts`, `src/ui/SearchOverlay.tsx`, `.github/workflows/release.yml`.

- No new dependency, no new permission and no new network access: the decoder is pure TypeScript (AES/RC4/XOR/hash/Base64/hex), and localization uses local message catalogs only. File contents still never leave the device.
- Decoder work is bounded: 200,000 DEX strings, 240 text candidates, 200 byte-array candidates, 25 unresolved records and 120 recorded items. Decoded values are rendered as React text like all other file content; the copy button uses the browser clipboard API.
- Large-APK limits raised without removing parsers' bounds: the ZIP entry list is uncapped while the central directory stays capped at 64 MiB; total DEX 512 MiB, project strings 1,000,000, scanner strings 1,000,000, xref scan 1,000,000 methods / 5,000,000 references, raw prefix 48 MiB. Oversized inputs are still skipped or truncated with warnings.
- Search palette builds hits on demand from the in-memory project instead of copying every method, class and string at load time.
- The `Release APK` workflow condition was widened from `v*-wip` tags to any `v*` release tag so alpha releases get the APK attached. It still runs only on `release: published`, builds the tagged commit, verifies the update-key signature and uploads only `GhidraDroid-debug.apk`; creating releases and tags requires write access to the repository.
- Residual risk: none new beyond the heuristic nature of the decoder and scanner (decoded items can be false positives or incomplete) and the existing test update signing key; the alpha is still test-signed and not for production use.

## v0.7.1-alpha — ASN.1/DER key and certificate decoding

Where: `src/core/decoder-der.ts`, `src/core/decoder.ts`, `src/i18n/decoder-text.ts`, `tests/decoder.test.ts`.

- No new dependency, permission or network access: `decoder-der.ts` is a small pure-TypeScript ASN.1/DER reader over candidates that are already in memory (DEX strings capped at 4096 characters and `fill-array-data` byte payloads capped at 4096 bytes by the candidate limits).
- The reader is bounded: single-byte tags only, definite lengths of at most 3 bytes, length checks against the buffer before every slice, fixed child counts per structure (no recursion over attacker-chosen depth), and a whole-buffer parse that rejects trailing bytes. Malformed, truncated or oversized structures are rejected silently and fall through to the existing decoder paths; no allocation is driven by an unchecked length.
- Decoding never treats file content as code or HTML; parsed fields (key size, OIDs mapped to fixed labels, certificate subject/issuer strings, validity dates, SHA-256 fingerprints) are rendered as React text like other decoder values.
- Public keys and certificates are informational; private keys (PKCS#1, PKCS#8, EC, Ed25519/Ed448) are marked `suspicious: true` with threat reason `private-key` at high severity (`Gömülü özel anahtar` / `Embedded private key`).
- Candidate filters reduce false positives: identifier-like strings (fully alphabetic, SCREAMING_SNAKE, lower_snake, CamelCase, hyphenated names), UUIDs and Base64 alphabet tables are excluded from Base64 candidates; unpadded Base64URL 16/20/32/64-byte tokens are classified as hash-shaped (the scanner still shows MD5/SHA-1/SHA-256 detections where applicable).
- Residual risk: the DER reader is heuristic recognition, not a full X.509 validator (no certificate chain or signature verification, no name constraints); OIDs outside the supported set are shown generically or skipped, and unusual encodings (multi-byte tags, BER indefinite length, encrypted PKCS#8 with a non-empty algorithm) are not decoded. Counting unpadded Base64URL 32-byte tokens as hash-shaped can hide an unencoded 32-byte random blob from the undecoded list; padded or non-32-byte blob candidates still surface as unresolved. The underlying heuristic limits (25 unresolved records, 120 recorded items) are unchanged.

## v0.7.7-alpha — Simge seçici (activity-alias)

Where: `android/app/src/main/AndroidManifest.xml`, `android/app/src/main/java/com/ghidradroid/app/IconSwitcher.kt`, `MainActivity.kt`, `android/app/src/main/res/{drawable/ic_launcher_classic_foreground.xml,drawable/ic_launcher_classic_monochrome.xml,mipmap-anydpi-v26/ic_launcher_classic.xml,mipmap-anydpi-v33/ic_launcher_classic.xml,values/colors.xml}`, `src/core/icon-style.ts`, `src/core/platform-source.ts`, `src/ui/IconDialog.tsx`, `src/ui/Brand.tsx`, `src/App.tsx`, `src/i18n/messages/app.ts`, `src/styles-code.css`, `tests/icon-style.test.ts`.

- No new permission, dependency or network use: manifest permissions stay `INTERNET` and `REQUEST_INSTALL_PACKAGES`; the classic icon is static VectorDrawable XML; no new bridge capability beyond icon style selection.
- Launcher entries: `MainActivity` no longer has a MAIN/LAUNCHER intent-filter; two `<activity-alias>` entries (`.MainActivityDefault` with `android:enabled="true"`, `.MainActivityClassic` with `android:enabled="false"`) each declare `exported="true"`, MAIN/LAUNCHER and `targetActivity=".MainActivity"`. The exported surface is the same single launcher entry as before (one enabled alias at a time), now with two possible component names instead of one.
- `IconSwitcher.apply(style)` accepts only the literal strings `default` and `classic` from a fixed map of two component names inside the app's own package (no caller-supplied component or package name); unknown input returns `false` without touching PackageManager. JS validates the bridge result with `normalizeIconStyle`. The wanted alias is enabled before the other is disabled, with `PackageManager.DONT_KILL_APP`, so the app does not lose its launcher entry mid-switch; failures are logged and reported as `false`.
- The bridge methods `getIconStyle()` / `setIconStyle(style)` are exposed through the same local-origin WebView bridge as the existing update/file methods; `IconDialog` builds its option list from a fixed constant array and renders text via React/i18n. A failed switch shows the error toast and leaves the selection unchanged.
- Residual risk: the switch relies on the Android launcher refreshing its icon when component enabled state changes; some OEM launchers (MIUI/HyperOS) may cache icons or delay the change, and moving the launcher entry from `.MainActivity` to `.MainActivityDefault` on upgrade can move or remove an existing home-screen shortcut. The native alias switch was not exercised on a device or emulator; only the manifest/resource table, the APK and the chooser dialog (mocked bridge) were verified.

## v0.7.6-alpha — Güncellemeyi elle denetle (manual update re-check)

Where: `src/core/update-check.ts`, `src/App.tsx`, `src/i18n/messages/app.ts`, `src/styles.css`, `tests/update-check.test.ts`.

- The top-right `…` menu gets a `Check for updates` / `Güncellemeyi denetle` item that repeats the existing release check on demand: one anonymous HTTPS GET to the same `https://api.github.com/repos/ashdjah/smaliatlas/releases?per_page=20` endpoint, same headers, same 8 s timeout, same `connect-src https://api.github.com` CSP. No new network destination, permission or dependency.
- The response is parsed by the same `pickNewestRelease` and URL allowlists as the launch check. The item only changes UI state: a newer release re-opens the update banner (the user still has to tap `Download and update`; nothing is downloaded or installed automatically) and shows a toast; no newer release or a failed request shows a plain-text toast.
- The launch check keeps its silent failure behaviour; the manual check reports a failure only because the user asked for it. Toast and banner text are React-rendered plain text; the release tag comes from the parsed release list.
- Residual risk: none new. The user can trigger the anonymous GitHub API request more often; GitHub rate limits still apply and excess requests simply fail with the network-error toast.

## v0.7.5-alpha — Kaldır ve kur (uninstall and install)

Where: `android/app/src/main/java/com/ghidradroid/app/UpdateManager.kt`, `MainActivity.kt`, `src/core/update-ota.ts`, `src/core/platform-source.ts`, `src/App.tsx`, `src/ui/AboutDialog.tsx`, `src/i18n/messages/{app,strings}.ts`, `src/styles.css`, `src/styles-code.css`.

- No new permission, dependency or network use; manifest permissions stay `INTERNET` and `REQUEST_INSTALL_PACKAGES`. The new bridge method `uninstallAndInstall()` is exposed only to the local asset origin like the existing update methods, and it only reads the cached update APK after the existing download and verification state is `done`.
- Android 10+: the cached APK is copied into public Downloads through `MediaStore.Downloads` (`RELATIVE_PATH` = Downloads, MIME `application/vnd.android.package-archive`, `DISPLAY_NAME` `GhidraDroid-debug.apk`, `IS_PENDING` 1 → 0). No storage permission is requested. Android 8–9: `ACTION_CREATE_DOCUMENT` (SAF) lets the user choose the target URI and the app copies the cached APK there; no arbitrary path is written and the chosen URI is used once.
- The app then starts `Intent.ACTION_DELETE` with `package:com.ghidradroid.app`, which shows the system uninstall confirmation; the user can cancel. On confirmation Android removes the package and kills its process: no service, alarm, receiver or helper process survives, and the app cannot open the install screen afterwards. The JS bridge receives only a JSON status (`started`, `saving` or `error`) before the dialog closes; `started` means the uninstall screen was opened, not that the app was removed. Reinstalling is a manual tap on the saved APK in Downloads through the system installer.
- Status text is React-rendered plain text; the saved display name comes from the MediaStore query and is shown as text (no HTML sink). The About dialog shows `__APP_VERSION__` as text only.
- Residual risk: a copy of the downloaded, verified test-signed APK stays in public Downloads after the user uninstalls the app (or cancels the uninstall); other apps with storage access and the user can read it, and anyone can install it later through the system installer. It is the same APK the updater would otherwise install from the app cache. No new network, permission or background work is added.

## v0.7.4-alpha — Launcher icon latest fix

- Icon resource split only: `res/mipmap-anydpi-v26/ic_launcher.xml` (background + foreground, Android 8–12) and `res/mipmap-anydpi-v33/ic_launcher.xml` (adds monochrome for Android 13+ themed icons) point to the same static VectorDrawable XML (`res/drawable/ic_launcher_{background,foreground,monochrome}.xml`); manifest icon references, permissions (`INTERNET`, `REQUEST_INSTALL_PACKAGES`) and network use are unchanged.
- The launcher icon was checked on an Android 15 emulator (Pixel Launcher): installing the v0.7.3-alpha release APK over v0.7.2-alpha changed the icon from the old blue chevrons and white slash to the glossy hex without a reboot. A phone that shows the old icon after an update has a cached launcher icon (restart the phone or clear the launcher cache); this is a launcher behaviour, not an app permission or security issue.
- Residual risk: none new; the v0.7.4-alpha APK with the split resources was not viewed on a physical device or emulator (resource table check only).

## v0.7.3-alpha — Yeni logo

- Artwork only: `src/ui/Brand.tsx` draws the glossy hex mark as inline SVG with React elements; no `innerHTML`, no new network request, no new permission or dependency.
- The favicon in `index.html` is an inline `data:image/svg+xml` URL, allowed by the existing `img-src 'self' data:` CSP. It contains no script and no external reference.
- The Android launcher icon is static VectorDrawable XML (`res/drawable/ic_launcher_{background,foreground,monochrome}.xml`, wired by `res/mipmap-anydpi-v26/ic_launcher.xml`); the unused `icon_bg` color was removed. Manifest permissions are unchanged (`INTERNET`, `REQUEST_INSTALL_PACKAGES`).
- Residual risk: none new; the launcher icon and themed monochrome layer were not viewed on a device (mask previews only).

## v0.7.2-alpha — VirusTotal shortcuts

Where: `src/core/virustotal.ts`, `src/ui/VirusTotalLinks.tsx`, `src/App.tsx`, `src/ui/Overview.tsx`, `src/ui/ScanView.tsx`, `src/i18n/messages/app.ts`, `src/i18n/messages/strings.ts`, `android/app/src/main/java/com/ghidradroid/app/MainActivity.kt`, `tests/virustotal.test.ts`.

- Two plain-text shortcuts on the Overview and Scan tabs: "VirusTotal'de hash ara" / "Search hash on VirusTotal" and "VirusTotal'de dosyayı incelet" / "Scan file on VirusTotal". No new dependency, permission, logo, VirusTotal API call or API key. The app still never uploads a file and sends no file or device data.
- The hash link is `https://www.virustotal.com/gui/file/<lowercase 64-hex SHA-256>`; the upload link is exactly `https://www.virustotal.com/gui/home/upload`. JS (`virustotalFileUrl`, `isAllowedVirusTotalUrl`) and Kotlin (`ALLOWED_VIRUSTOTAL_PATH`) enforce scheme `https`, host `www.virustotal.com`, no user-info, port, query or fragment, and only those exact paths. `openExternal` keeps the existing GitHub allowlist and adds only this VirusTotal allowlist; unknown hosts and paths are logged and dropped. The WebView navigation allowlist and CSP are unchanged (no remote page loads in the WebView, no new `connect-src`).
- Hashing is on demand and streaming: `Sha256Hasher` processes 256 KiB chunks from the existing `ByteSource` (native `readChunk` bridge or browser `File` slices), so the whole file is never buffered in memory. If the source ends before its declared size, `sha256SourceHex` throws; a partial hash is never searched. The UI shows percent progress, ignores progress from cancelled runs, closes a pending web tab on error and resets state when the project closes or a new file loads. On Android the finished URL goes to `AndroidBridge.openExternal`; in the browser a tab is opened during the click and then pointed at the VirusTotal URL.
- Uploading is left to the user on VirusTotal's own upload page in the system browser (VirusTotal's account and terms apply there). The card states in both languages that VirusTotal is a third-party service not affiliated with GhidraDroid, that the app does not upload the file, and that the file must be chosen again on the VirusTotal page. The About dialog privacy text now says the browser sends the file only if the user uploads it there.
- Tests: `tests/virustotal.test.ts` covers SHA-256 against Node crypto for empty input, the `abc` vector, block-boundary lengths, multi-chunk data with short reads, an incomplete source, arbitrary incremental splits, the URL allowlist (scheme, host, exact path, query, uppercase hash, extra path segments) and parity with the Kotlin allowlist in `MainActivity.kt`.
- Residual risk: when the user opens the hash link, the file's SHA-256 value becomes part of the URL sent to VirusTotal and may stay in browser history; no file bytes are sent by the app. If the user uploads the file on VirusTotal's page, the file leaves the device through the browser under VirusTotal's terms and privacy policy; the app cannot prevent a user from uploading sensitive files. A 315 MB file (for example CapCut 20.5.0) is still supported by the streaming hash but SHA-256 speed on a phone was not measured; VirusTotal itself advises uploading inner files for bundles above 200 MB.

## Checked and clean

- No `innerHTML`, `dangerouslySetInnerHTML`, `eval`, `new Function` or `document.write` in `src/`; React renders all file names, strings and disassembly as text.
- The only `fetch` in app code is `checkForUpdate` in `src/core/update-check.ts` (GitHub releases API); no `XMLHttpRequest`, `WebSocket`, `localStorage` or `sessionStorage`; no telemetry. External links (GitHub release notes, repository, VirusTotal) are handed to the system browser or opened as normal new-tab anchors, never fetched by app code.
- No secrets, tokens or signing keys in repository files (`samples-src/debug.keystore`, `local.properties`, `node_modules`, `dist`, `release` are ignored; the debug keystore is public test material and not published). The stable update signing keystore is stored only in GitHub Actions secrets, not in the repository.
- Android manifest: `android.permission.INTERNET` (update check, notes, APK download) and `android.permission.REQUEST_INSTALL_PACKAGES` (system installer hand-off since v0.6.0-wip), no other permissions; `allowBackup=false`, `usesCleartextTraffic=false`; non-exported `FileProvider` limited to `cacheDir/updates/`.
- Debug APK signature verified with `apksigner`; embedded `index.html` matches the built file byte for byte.
- `npm audit`: 0 vulnerabilities at review time; `package-lock.json` is not committed; CI uses `npm install --no-audit --no-fund`.
- ELF function code is capped at 128 KiB and Capstone at 4000 instructions per function; ELF counts are bounded by the file-size checks in `parseElf`.
- CI workflow: `pull_request` (not `pull_request_target`), read-only token (`contents: read`), actions pinned by commit SHA. The only secrets are the update signing key values used by the `android` job; fork pull requests do not receive them and fall back to the default debug key. The `Release APK` workflow is limited to published `v*` releases (v0.7.0-alpha onward; previously `v*-wip`), passes expressions through env variables, has `contents: write` only for that job, verifies the APK signature and uploads only `GhidraDroid-debug.apk`; it ran successfully on `v0.4.2-wip` (run `50881381685`), `v0.5.0-wip` (run `50894302119`), `v0.6.0-wip` (run `50908470164`), `v0.7.0-alpha` (run `50993235393`), `v0.7.1-alpha` (run `51008944533`), `v0.7.2-alpha` (run `51026703819`), `v0.7.3-alpha` (run `51047993954`) and `v0.7.4-alpha` (run `51064181909`).

## v0.8.0-alpha — SmaliAtlas rename, launcher trampoline, new read-only analyzers, text export and notes

Where: `src/core/certificate.ts`, `src/core/resource-table.ts`, `src/core/relocs.ts`, `src/core/elf-cfg.ts`, `src/core/annotations.ts`, `src/core/export-text.ts`, `src/core/analyze.ts`, `src/core/platform-source.ts`, `src/ui/ApkExtras.tsx`, `src/ui/ElfRelocationsPanel.tsx`, `src/ui/RawDisasm.tsx`, `src/ui/CodeView.tsx`, `src/ui/Sidebar.tsx`, `src/App.tsx`, `android/app/src/main/AndroidManifest.xml`, `android/app/src/main/java/com/smaliatlas/app/LauncherActivity.kt`, `MainActivity.kt`, `IconSwitcher.kt`, `tests/{certificate,resource-table,relocs,elf-cfg,annotations,export-text,icon-style}.test.ts`.

- **Rename and new application id:** `com.smaliatlas.app` (namespace, applicationId, FileProvider authority `${applicationId}.updates`, update download/cache file names, update-check GitHub URLs `ashdjah/smaliatlas`). The old `com.ghidradroid.app` install keeps its own package, data directory and update path; it does not update over the air to SmaliAtlas. No new permission, dependency or network destination; `INTERNET` and `REQUEST_INSTALL_PACKAGES` remain the only permissions, and the update download still only accepts `https://github.com/ashdjah/smaliatlas/releases/download/<tag>/SmaliAtlas-debug.apk` and only the pinned update certificate / package / version rules (the certificate subject keeps the historical `CN=GhidraDroid Update Key` value so the pinned key still matches).
- **Launcher trampoline:** the two launcher aliases `.LauncherDefault` / `.LauncherClassic` now target a new non-exported `.LauncherActivity` (`Theme.NoDisplay`, `noHistory`, `excludeFromRecents`, own `taskAffinity`, `exported=false`); it starts `MainActivity` with `Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED` and finishes. `MainActivity` is `singleTop` and has no LAUNCHER filter. `IconSwitcher.kt` still enables the wanted alias first and disables the other with `DONT_KILL_APP`; no new component is exported (the aliases stay `exported=true` with only MAIN/LAUNCHER, as before; the trampoline itself is not exported and ignores any intent data, forwarding only a plain launch to the app's own `MainActivity` class). Malicious apps cannot start the non-exported trampoline.
- **New parsers (untrusted input):** `certificate.ts` reads the APK signing block (v1 PKCS#7 and v2/v3/v3.1) with bounded DER parsing and never throws; `resource-table.ts` parses `resources.arsc` with `maxEntries=50000`, bounded package/type/key/string reads and a `truncated` flag; `relocs.ts` parses ELF `.rela`/`.rel` tables with `maxEntries=100000`; `elf-cfg.ts` builds at most 2000 basic blocks per function and never executes code; `certificate`, `resource-table` and `relocs` data is only rendered as text (React escapes it). `analyze.ts` loads `resources.arsc` (64 MiB cap) and the signing block lazily through the existing `ByteSource`/`readRange` path; no file bytes leave the device and nothing is uploaded.
- **Notes storage:** `loadAnnotations` / `saveAnnotations` in `MainActivity.kt` read and write `filesDir/annotations.json` (app-private storage, at most 1 MiB, written to a temp file and renamed; error returns `false`). The JS side validates the JSON defensively (`parseAnnotationMap`: drops non-object/non-string values, caps 500 entries, 120-character names, 8000-character notes) and falls back to `localStorage` in the browser build. No file content is read or modified; a user-entered display name changes only the local UI label and window title.
- **Text export:** `AndroidBridge.exportText(fileName, text)` (JS `exportTextFile`) opens the Storage Access Framework `ACTION_CREATE_DOCUMENT` chooser with a sanitised `.txt` name (`safeExportFileName`: ASCII letters/digits/`._-` only, max 80 characters plus `.txt`) and writes the text to the user-chosen URI in `onActivityResult` (`REQ_EXPORT_TEXT=1003`); no storage permission, no arbitrary path, max 8 MiB / `MAX_EXPORT_CHARS`. In the browser build it downloads a `Blob` `.txt` file. The text is the listing/CFG/pseudo-code already shown for the opened file (or the raw disassembly rows); no new data is sent anywhere.
- **Raw-data disassembly:** `src/ui/RawDisasm.tsx` disassembles the already loaded raw prefix only, capped at 4096 bytes / 400 instructions per request through Capstone; offset/length inputs are validated as hex/number and clamped to the loaded range; no new architecture or dependency is added.
- **UI panels:** signing summary, resource table (search + kind filters, 150-row paging), ELF relocations (200-row paging), notes form and code export button. All certificate/resource/reloc/pseudo-code strings are rendered as React text nodes; no raw HTML injection.
- **Tests:** 110 tests in 20 files cover the parser edge cases (never-throw, truncation, malformed input), annotations normalisation/caps, export fallbacks and the manifest/alias/trampoline structure. The manifest test guards the trampoline invariants (alias targets, `MainActivity` has no LAUNCHER filter, `singleTop`, trampoline `exported=false`) so a future edit cannot silently revert to the failing alias-to-`MainActivity` scheme.
- **Not checked:** runtime behaviour of the trampoline and alias switch (especially HyperOS/POCO Launcher), SAF save dialog write, notes file persistence in `filesDir`, the new panels and export on a real device; the new parsers on hostile/fuzzed inputs beyond the unit fixtures; the UI was preview-tested in a desktop-width browser only (demo APK Overview panels, notes `localStorage` save, browser-download export, ELF CFG/pseudo-code tabs, raw-data disassembly); the Android bridge paths (SAF export dialog, `filesDir/annotations.json`) and the trampoline alias switch were not run.

## v0.8.1-alpha — Miuix Sink press feedback, glass morph transitions, synthesized touch sound and haptic

Where: `src/ui/motion.ts`, `src/styles-motion.css`, `src/App.tsx`, `src/ui/{AboutDialog,IconDialog,SearchOverlay}.tsx`, `src/main.tsx`, `src/core/platform-source.ts`, `android/app/src/main/java/com/smaliatlas/app/MainActivity.kt`, `android/app/src/main/res/raw/touch_drop.wav`, `scripts/make-touch-sound.py`, `tests/motion-feedback.test.ts`.

- **Touch feedback bridge:** `AndroidBridge.touchFeedback()` takes no arguments and returns nothing; it only triggers a light haptic (`performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)` on the UI thread) and plays the bundled `res/raw/touch_drop.wav` through a `SoundPool` (`USAGE_ASSISTANCE_SONIFICATION`, volume 0.45, max 2 streams). It exposes no data, reads no file or WebView content, performs no network access and cannot open URLs or files. The system switches `Settings.System.SOUND_EFFECTS_ENABLED` and `Settings.System.HAPTIC_FEEDBACK_ENABLED` are read (default on; read failures fall back to on) so the feedback follows device settings. The pool is released in `onDestroy`.
- **Original sound asset:** `res/raw/touch_drop.wav` (15,920 bytes, 0.18 s, mono 16-bit 44.1 kHz) is generated by the project's own `scripts/make-touch-sound.py` (rising bubble sine, octave partial, short impact tick). It is not sampled or derived from Samsung TouchWiz/S2 or any other third-party sound pack; no new third-party licence or notice is needed.
- **Browser fallback:** without the bridge, clicks synthesize the same drop with WebAudio oscillators (gain envelope peak about 0.17, 3 oscillators); a 45 ms throttle limits calls. No audio data is recorded, stored or sent.
- **Press feedback and transitions:** `installPressFeedback` / `installTouchFeedback` attach document-level pointer/click listeners, match only `button:not(:disabled), a.btn, a.repo-link` and write CSS custom properties/classes; no `innerHTML`, `eval` or dynamic HTML. `morphIn` uses the Web Animations API on existing elements; the fallback adds a CSS class. Glass `backdrop-filter` applies only inside `@supports`; `prefers-reduced-motion` disables animations. CSP is unchanged (the existing `style-src 'self' 'unsafe-inline'` stays; no new script origin or connection).
- **Permissions, dependencies and network:** unchanged — `INTERNET` and `REQUEST_INSTALL_PACKAGES` only; no new npm or Gradle dependency; no new network destination.
- **Tests:** `tests/motion-feedback.test.ts` checks the WAV header/duration/size, the bridge method and system-switch strings, pool release, and that the manifest permission list stays exactly `INTERNET` + `REQUEST_INSTALL_PACKAGES`; plus the sink scale curve.
- **Not checked:** touch sound, haptic and system switches on a real device; WebView `backdrop-filter`/Web Animations API performance on phones or older WebViews; the real update-banner flow (keyframes only in the preview probe); the UI was preview-tested in a desktop-width browser using the WebAudio fallback and a mocked bridge.

## Not checked

- Runtime behaviour on a real Android device or emulator: S4 and S5 are verified by compilation and code review only.
- On-device touch feedback (v0.8.1-alpha): `SoundPool` playback of `res/raw/touch_drop.wav`, the `VIRTUAL_KEY` haptic, the `SOUND_EFFECTS_ENABLED` / `HAPTIC_FEEDBACK_ENABLED` switches, WebView glass blur and animation smoothness were not exercised on a device or emulator.
- On-device update check and in-app update: the launch-time request from the Android WebView to `api.github.com`, the `INTERNET` and `REQUEST_INSTALL_PACKAGES` permission behaviour, the real release APK download and redirects, streaming SHA-256, `PackageManager` archive/signature/version checks, the `FileProvider` hand-off, the system installer screen and `AndroidBridge.openExternal` opening the system browser are verified by compilation, unit tests and the preview-browser mock only; no device or emulator is available here.
- On-device VirusTotal shortcuts: the Kotlin `openExternal` allowlist compiles and mirrors the unit-tested JS allowlist, and the button flow was checked in the preview browser with a mocked `AndroidBridge.openExternal`; real system-browser hand-off, VirusTotal page behaviour, account/login state and streaming SHA-256 speed on a phone (including a 300+ MB APK) were not exercised on a device.
- Capstone (WebAssembly) itself; it is third-party code running in the WebView.
- Worst-case parse time and peak memory for very large files (no size cap; no benchmark yet).
- GitHub private vulnerability reporting settings on the repository (CI has run and passes on GitHub).
- Decompiler output text in the browser: only the HTML sinks above were searched; no dynamic DOM HTML was found.
