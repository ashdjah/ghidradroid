# Contributing (WIP)

SmaliAtlas is in early development. Small, focused changes are welcome.

- Licence: by contributing you agree that your contribution is licensed under Apache-2.0.
- Only analyse software you are allowed to analyse. Do not add demo files or test fixtures that you cannot redistribute.
- Do not copy code from Ghidra, GPL/LGPL projects, or any source that is not compatible with Apache-2.0. Referencing an algorithm or a file-format specification is fine.
- New dependencies must have a clear permissive licence (MIT, BSD, ISC, Apache-2.0, OFL). Add them to `THIRD_PARTY_NOTICES.md` and `docs/LICENSE_AUDIT.md` in the same change.
- Do not add network use beyond the launch-time GitHub update check, opening this repository's release notes (and allowlisted VirusTotal shortcut pages) in the browser, downloading this repository's release APK asset for the in-app update, and the optional BYOK OpenRouter chat request that happens only after the user enters their own key and sends a question (`https://openrouter.ai/api/v1/chat/completions`; bounded analysis summary and recent chat messages only, never the file). File analysis works offline; do not add telemetry, uploads or other downloads.
- Run `npm test` and `npm run build` before opening a pull request.

## Development commands

```bash
npm install
npm run dev        # local workbench in the browser
npm test           # engine tests
npm run build      # type-check + single-file build into dist/
./android/build-apk.sh   # rebuild the debug APK
```
