# Licence, copyright and trademark audit

Date: 2026-12-20 (updated 2026-12-23 for v0.8.0-alpha)
Status: Engineering check, not legal advice. The naming item was resolved in v0.8.0-alpha (see section 7).

## 1. Summary

- The project is original code. It does not copy code, assets, icons or documentation from Ghidra or from any other reverse engineering tool.
- Project licence: Apache License 2.0.
- One dependency problem was found and fixed before coding started: `capstone-wasm` (npm, published from CzBiX/disasm-web) has **no licence**. It was removed. Native disassembly now uses [`@alexaltea/capstone-js`](https://www.npmjs.com/package/@alexaltea/capstone-js) 5.0.9, which is BSD-3-Clause and bundles Capstone 5.0.9.
- **Naming (resolved in v0.8.0-alpha):** the original working name "GhidraDroid" contained "Ghidra"; the Apache-2.0 licence of Ghidra does not grant trademark rights (section 6). The project was renamed to **SmaliAtlas** in v0.8.0-alpha. The new name contains no "Ghidra", "Droid" or "Android" and the project stays clearly marked as independent and unaffiliated with NSA Ghidra. See section 7 for the rename record.

## 2. Ghidra itself

| Item | Finding |
| --- | --- |
| Repository | NationalSecurityAgency/ghidra |
| Code licence | Apache-2.0 (NOTICE: parts written by US federal employees are public domain in the US; the rest is Apache-2.0) |
| Trademark | Apache-2.0 section 6 does not grant rights to the Ghidra name or marks |
| Code used in this project | None |
| Assets used | None |
| References | Only conceptual inspiration (program tree, listing, decompiler pane, cross-references) |

Obligations taken on by this project:

- State clearly in the README, NOTICE and app About screen that the project is independent and not affiliated with or endorsed by NSA or the Ghidra project.
- Do not use Ghidra logos, screenshots or icons.
- The working name "GhidraDroid" was replaced by the neutral name **SmaliAtlas** in v0.8.0-alpha (section 7); do not reuse the old name in new branding, UI text or package ids.

## 3. Dependency licences

| Component | Version | Licence | Copyright / notes |
| --- | --- | --- | --- |
| react, react-dom | 19.3.1 | MIT | Meta Platforms, Inc. and affiliates |
| fflate | 0.8.4 | MIT | Arjun Barrett |
| @alexaltea/capstone-js | 5.0.9 | BSD-3-Clause | Alexandro Sanchez Bach; includes Capstone 5.0.9, Copyright (c) 2013 COSEINC |
| lucide-react | 1.94.0 | ISC | Lucide Icons and Contributors |
| @fontsource-variable/inter | 5.3.2 | SIL OFL 1.1 | Inter Project Authors |
| @fontsource-variable/jetbrains-mono | 5.3.1 | SIL OFL 1.1 | JetBrains Mono Project Authors |
| androidx.webkit:webkit | 1.12.1 | Apache-2.0 | The Android Open Source Project |
| androidx.core:core (transitive via webkit; used for FileProvider) | 1.1.0 | Apache-2.0 | The Android Open Source Project |
| Kotlin standard library / kotlinx | 2.0.21 | Apache-2.0 | JetBrains |
| Vite, @vitejs/plugin-react, vite-plugin-singlefile, Vitest | build-time | MIT | Development only, not shipped except bundled build output |
| TypeScript | 7.1.2 | Apache-2.0 | Development only |
| Gradle, Android Gradle Plugin | 8.11.1 / 8.7.3 | Apache-2.0 | Build tools only |

### Removed: capstone-wasm (CzBiX/disasm-web)

- `capstone-wasm@1.0.3` has no `license` field in its `package.json`.
- The upstream repository `CzBiX/disasm-web` has no `LICENSE` file and the GitHub API reports `"license": null`.
- The wrapper bundles the Capstone engine (BSD-3-Clause), but the wrapper code itself is unlicensed, so it must not be redistributed as part of this project.
- Action taken: uninstalled and replaced with `@alexaltea/capstone-js` (BSD-3-Clause, includes its LICENSE file and ships its own `capstone.wasm`). This replacement is recorded in `package.json` and `THIRD_PARTY_NOTICES.md`.

### Not added: ClamAV / libclamav and third-party signature databases

- ClamAV and libclamav are licensed **GPLv2-only**. ClamAV's own documentation states that all software using libclamav must be GPL compliant; that is incompatible with this project's Apache-2.0 licence.
- The official ClamAV signature databases are large (`main.cvd` about 80 MB, `daily.cvd` about 20 MB) and `freshclam` needs network access to update them. The scan feature stays offline and never downloads signatures; since v0.5.0-wip the app holds the `INTERNET` permission only for the launch-time GitHub update check (no file or device data is sent), and since v0.6.0-wip for downloading its own release APK for the in-app update.
- Action taken: no ClamAV, YARA or vendor engine, rule set or signature database is bundled, linked or downloaded. The scan feature is original heuristic code (`src/core/scan.ts`, `src/core/scan-rules.ts`): risky Android permission/API identifiers (public platform names), manifest flags, ELF imports and hardening flags, URL and anti-analysis string markers (bounded), and generic obfuscation/packer hints. No third-party rule text or code was copied.
- The scanner is labelled in the UI as "not an antivirus"; results are indicators and can have false positives and false negatives.

### Obligations for distribution

- BSD-3-Clause (Capstone.js / Capstone): reproduce the copyright notice, the list of conditions and the disclaimer in binary distributions (documentation and the app's licences screen). Do not use the names of the authors to endorse the product.
- MIT / ISC (React, fflate, Lucide, build tools): include copyright notice and permission notice.
- SIL OFL 1.1 (Inter, JetBrains Mono): embed the licence text and copyright notices with the fonts; the fonts may not be sold by themselves; reserved font names may not be used for modified versions.
- Apache-2.0 (AndroidX, Kotlin, project code): include the licence and NOTICE information.
- Before any public binary release, add an in-app licences / open-source notices screen and make sure the APK includes the third-party licence texts.
- Keep the "SmaliAtlas is not affiliated with NSA Ghidra" notice in the app About screen, README and NOTICE.

## 4. Prior art (referenced, not copied)

| Project | Licence | How it is used here |
| --- | --- | --- |
| Ghidra | Apache-2.0 | Inspiration for workflow and terminology only |
| smali / baksmali | BSD-3-Clause | Reference for Dalvik/Smali conventions; no code or tables copied |
| jadx | Apache-2.0 | Reference for Android decompilation concepts; no code copied |
| Capstone | BSD-3-Clause | Used as a compiled library through Capstone.js |
| Android Open Source Project | Apache-2.0 | Public format documentation (DEX, binary XML, resources.arsc, ELF) |

The DEX parser, Dalvik decoder, Smali formatter, pseudo-Java decompiler, AXML/ARSC parsers, ELF parser, heuristic scanner, UI and the Android shell were written for this project.

## 5. Sample files and keys

- `samples/demo.apk` and `samples/libdemo.so` are built from original sources in `samples-src/`. No third-party APKs, libraries or binaries are redistributed.
- `samples-src/debug.keystore` is a throwaway test signing key that only protects the demo sample. It must never be used for a release or for anything important.
- The Android debug APK is signed with the default debug key; it is for testing only.

## 6. Checks to repeat before release

1. Run `npm ls` and the Android dependency report; confirm every shipped component has a permissive licence (MIT, BSD, ISC, Apache-2.0, OFL) and no GPL/LGPL or unlicensed package is bundled.
2. Re-read `node_modules/@alexaltea/capstone-js/LICENSE` and `LICENSE` of the Capstone engine that it embeds; keep both texts in the notices screen.
3. [x] Name/trademark position: renamed from the working name GhidraDroid to **SmaliAtlas** in v0.8.0-alpha (section 7); re-check before a stable public release that no new branding reintroduces "Ghidra", "Droid" or "Android".
4. Confirm the About screen shows the independence disclaimer.

## 7. Name change (v0.8.0-alpha)

- **Decision:** the project was renamed from the working name GhidraDroid to **SmaliAtlas** in v0.8.0-alpha (versionCode 19). The name combines "Smali" (the Dalvik assembly notation the workbench formats) with "Atlas" (a map of an app); it contains none of "Ghidra", "Droid" or "Android".
- **Scope of the rename:** app label, package/applicationId (`com.ghidradroid.app` → `com.smaliatlas.app`), Gradle namespace/root project, Kotlin source path (`com/smaliatlas/app/`), demo sample package (`com.smaliatlas.demo`), bridge global (`window.SmaliAtlas`), repository and release asset names (`SmaliAtlas-debug.apk`; CI artifacts `smaliatlas-web`, `smaliatlas-debug-apk`), update-check URLs, documentation and tests.
- **Keep:** the independence notice ("SmaliAtlas is not affiliated with NSA Ghidra") in the app, README, NOTICE and licence texts; historical references to the former name in old release notes, verification tables and security review sections; the update signing certificate subject `CN=GhidraDroid Update Key`, which is the historical identity of the pinned update key and is not user-facing branding.
- **New application identity:** `com.smaliatlas.app` is a separate Android application from the old `com.ghidradroid.app` install. The old app does not update over the air to SmaliAtlas (the old package expects its old package name and asset name); SmaliAtlas installs alongside it or after uninstalling it.
- **No new third-party code, assets, dependencies, permissions or network destinations** were added by the rename or by the v0.8.0-alpha analysis features.
