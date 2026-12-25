# Trojan dropper signature detector (v0.26.0-beta)

`src/core/dropper-signatures.ts` holds a small, curated list of exact indicators for known Android Trojan droppers. It is not heuristic and it is not an antivirus database. Every indicator is a value published in a public technical report about real dropper samples, and every match is a one-to-one comparison.

The scanner is offline and uses no ClamAV, third-party engine, signature database, new dependency, permission or network destination. The "not an antivirus" notice stays in the Scan tab, exported reports, batch scan and About dialog.

## What is matched

There are four indicator kinds:

| Kind | Example | Matching rule |
| --- | --- | --- |
| `sha256` | dropper APK or second-stage payload hash | Whole-file SHA-256 (lower-case hex) equals the 64-hex indicator. |
| `package` | `com.qr.code.generate` | Manifest package name (trimmed, lower-cased) equals the indicator. |
| `host` | `befukiv.com`, `193.106.191.121:3435` | A string is the host (with optional port and optional trailing `/path`, `?query` or `#fragment`) starting at its first character, or the host part of a URL authority. Host and port comparison is lower-cased; default HTTP/HTTPS ports are ignored. |
| `url` | `https://menusand.com/pdffile` | An `http(s)` token inside a string normalizes to the indicator: scheme and host lower-cased, default port removed, userinfo dropped, fragment ignored, trailing slashes removed from the path; path case and query values are kept. The host of the same token is also checked against `host` indicators. |

No substring, fuzzy, wildcard, entropy or heuristic scoring is used. A string that only contains a longer or lookalike value does not match (for example `befukiv.com.evil.example`, `http://195.201.70.88/api/update/extra` or `com.qr.code.generate.extra`).

Limits: the scanner uses the strings already extracted for the scan (at most 1,000,000). Bare-host checks apply to strings up to 512 characters; URL checks apply to strings up to 8,192 characters. A match is recorded once per family/kind/value. Each matched family becomes one `critical` finding (`id: dropper-signature-<slug>`, `category: 'signature'`) with role labels and source names in the evidence (capped at 12 lines, `evidenceTotal` when more) and one deduplicated match per indicator.

## Where the hash comes from

Sample-hash comparison needs the whole-file SHA-256 and runs on device:

- **APK:** a separate streaming pass with `sha256SourceHex` (progress step 10–12 before ZIP inspection). The digest is passed to `scanFile` as `input.fileSha256`.
- **DEX / ELF:** `Sha256Hasher` over the full buffer.
- **Raw:** hashed only when the whole file fits the 48 MiB raw prefix. Truncated prefixes and fallback raw projects are not hashed.
- **Split APK containers (`.apks/.xapk/.apkm`):** not hashed as one container; the summary shows that the hash check was skipped.

`ScanReport.signatureScan` records `indicators`, `families`, `matches`, `matchedFamilies`, `hashChecked` and, when computed, `sha256`. The Scan tab shows this in the signature panel.

## Dataset (211 indicators, 11 families, 11 sources)

| Family | Indicators | Source(s) |
| --- | --- | --- |
| Anatsa (TeaBot) | 46 | ThreatFabric 2021, Cleafy 2021/2022/2024, Trend Micro 2022, Zscaler 2024/2025 |
| Brunhilda | 14 | ThreatFabric 2021, Trend Micro 2022 |
| Gymdrop | 6 | ThreatFabric 2021, Trend Micro 2022 |
| DawDropper | 65 | Trend Micro 2022 |
| DawDropper / Octo | 22 | Trend Micro 2022 |
| DawDropper / Ermac | 3 | Trend Micro 2022 |
| DawDropper / Hydra | 5 | Trend Micro 2022 |
| SharkBot | 14 | NCC Group 2022, Trend Micro 2022 |
| Joker | 21 | Check Point Research 2020 |
| TsarBot | 14 | Cyble 2025 |
| Necro | 1 | Kaspersky Securelist 2024 |

By kind: 55 package names, 63 hosts (`host` / `host:port`), 25 URLs and 68 SHA-256 hashes (dropper APK and some second-stage payload hashes from the same reports). Roles separate sample hashes, payload hashes, dropper packages, C2 hosts/URLs, dropper servers, payload hosts and payload download URLs.

## Sources

1. ThreatFabric, "Deceive the Heavens to Cross the sea" (Nov 2021) — <https://www.threatfabric.com/blogs/google-play-droppers> (Anatsa/TeaBot, Brunhilda, Gymdrop dropper packages, C2 hosts/URLs and sample hashes)
2. Trend Micro, "Examining New DawDropper Banking Dropper and DaaS on the Dark Web" (Jul 2022) — <https://www.trendmicro.com/en/research/22/g/examining-new-dawdropper-banking-dropper-and-daas-on-the-dark-we.html> (DawDropper rows with package, dropper hash, Firebase C2 host and payload URLs; Octo C2 domains and payload hashes; Ermac host:port and payload hashes; Hydra payload hashes; Anatsa/Brunhilda/Gymdrop/SharkBot additions)
3. NCC Group, "SharkBot: a new generation Android banking Trojan being distributed on Google Play Store" (Mar 2022) — <https://www.nccgroup.com/research/sharkbot-a-new-generation-android-banking-trojan-being-distributed-on-google-play-store/> (SharkBot dropper hashes, packages, dropper server and C2 hosts/IP)
4. Check Point Research, "New Joker variant hits Google Play with an old trick" (Jul 2020) — <https://research.checkpoint.com/2020/new-joker-variant-hits-google-play-with-an-old-trick> (Joker package/hash pairs)
5. Cleafy Labs, "TeaBot, a new Android malware targeting banks in Europe" (May 2021) — <https://www.cleafy.com/cleafy-labs/teabot> (TeaBot C2 hosts/IPs)
6. Cleafy Labs, "TeaBot is now spreading across the globe" (Mar 2022) — <https://www.cleafy.com/cleafy-labs/teabot-is-now-spreading-across-the-globe> (dropper package)
7. Cleafy Labs, "A stealthy threat uncovered: TeaBot on Google Play Store" (Feb 2024) — <https://www.cleafy.com/cleafy-labs/a-stealthy-threat-uncovered-teabot-on-google-play-store> (dropper package, dropper server, C2 IP)
8. Zscaler ThreatLabz, "Anatsa Campaign Technical Analysis" (May 2024) — <https://www.zscaler.com/blogs/security-research/technical-analysis-anatsa-campaigns-android-banking-malware-active-google> (Anatsa packages, C2 hosts and URLs)
9. Zscaler ThreatLabz, "Android document readers and deception: tracking the latest updates of Anatsa" (Aug 2025) — <https://www.zscaler.com/blogs/security-research/android-document-readers-and-deception-tracking-latest-updates-anatsa> (Anatsa packages and C2 hosts/IPs)
10. Kaspersky Securelist, "Necro Trojan infiltrates Google Play and Spotify and WhatsApp mods" (Sep 2024) — <https://securelist.com/necro-trojan-is-back-on-google-play/113881/> (Necro loader C2 host)
11. Cyble, "TsarBot Trojan Hits 750+ Banking & Crypto Apps" (Mar 2025) — <https://cyble.com/blog/tsarbot-using-overlay-attacks-targeting-bfsi-sector> (TsarBot sample/payload hashes, C2 hosts, payload hosts and URLs)

The NCC Group SharkBot post lists one dropper hash with 63 hex characters (`e5b96e80…d29dd`); the same sample appears with 64 characters (`e5b96e80…d29ddaa`) in Check Point Research's SharkBot follow-up hash list, so the complete value is used and checked by tests.

## Maintenance rules

- Add an indicator only when a public technical report names it for a real sample, and record the report as the source. No guessed or inferred indicators.
- Copy the exact value: remove defanging brackets (`[.]`, `hxxp`), lower-case hashes/packages/hosts, and normalize URLs (no trailing slash on the path, default port removed).
- Use `kind` / `role` accurately: a package name is not a hash; a payload URL is not a C2 URL.
- Never add wildcards, partial domains, IP ranges, byte patterns, regexes or substring fragments. The list stays exact.
- Keep `docs/DROPPER_SIGNATURES.md` and the sources in `DROPPER_SOURCES` in sync with the data.
- `tests/dropper-signatures.test.ts` guards family names, value formats, unique `family/kind/value` keys, normalization and matching behavior. Run it after every data change.

## Limits

- The dataset is small and covers only documented indicators. New droppers, repackaged samples, rotated C2 domains, or samples that share infrastructure without the listed values are not detected.
- A match is a strong indicator, not proof that a file is malware; a shared hosting IP/domain, a reused artifact or a deliberately planted string could cause a false positive. Verify the file source.
- The list contains indicators, not malware code or a third-party detection engine. It is not a substitute for an antivirus product.
- No real live dropper sample is used in the tests; tests place the published indicator values into synthetic inputs and verify the exact-match behavior.
