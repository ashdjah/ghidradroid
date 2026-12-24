# Contributing (WIP)

SmaliAtlas is in early development. Small, focused changes are welcome.

- Licence: by contributing you agree that your contribution is licensed under Apache-2.0.
- Only analyse software you are allowed to analyse. Do not add demo files or test fixtures that you cannot redistribute.
- Do not copy code from Ghidra, GPL/LGPL projects, or any source that is not compatible with Apache-2.0. Referencing an algorithm or a file-format specification is fine.
- New dependencies must have a clear permissive licence (MIT, BSD, ISC, Apache-2.0, OFL). Add them to `THIRD_PARTY_NOTICES.md` and `docs/LICENSE_AUDIT.md` in the same change.
- Do not add network use beyond: the GitHub releases API check at launch and on demand, including the in-app release-notes refresh from the same API (no browser redirect for notes); opening allowlisted VirusTotal shortcut pages and other allowlisted external links in the system browser; downloading this repository's release APK asset for the in-app update; the optional BYOK OpenRouter chat request when the OpenRouter provider is selected, the user has entered their own key and the user sends a question or taps Analyze code (`https://openrouter.ai/api/v1/chat/completions`); and the optional local AI provider request sent only to the user-configured OpenAI-compatible URL on localhost, `.local` or a private network (loopback/RFC 1918/link-local/CGNAT/ULA) when the local provider is selected. AI requests carry only the bounded analysis summary, recent chat messages and requested read-only tool results, never the file; no browser redirects are followed for AI requests. File analysis works offline; do not add telemetry, uploads or other downloads.
- Run `npm test` and `npm run build` before opening a pull request.

## Development commands

```bash
npm install
npm run dev        # local workbench in the browser
npm test           # engine tests
npm run build      # type-check + single-file build into dist/
./android/build-apk.sh   # rebuild the debug APK
```
