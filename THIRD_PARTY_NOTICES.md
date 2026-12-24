# Third-party notices

SmaliAtlas is licensed under Apache-2.0 (see [LICENSE](LICENSE)). It is not affiliated with, endorsed by, or derived from the National Security Agency's Ghidra project.

This file lists the third-party components that are shipped with, or used to build, SmaliAtlas. Full licence texts are kept in [licenses/](licenses/) and must be included in binary distributions.

## Shipped in the Android app / web build

| Component | Version | Licence | Copyright |
| --- | --- | --- | --- |
| @alexaltea/capstone-js (includes Capstone 5.0.9) | 5.0.9 | BSD-3-Clause | Copyright (c) 2017-2022 Alexandro Sanchez Bach; Capstone: Copyright (c) 2013 COSEINC |
| react, react-dom | 19.3.1 | MIT | Copyright (c) Meta Platforms, Inc. and affiliates |
| fflate | 0.8.4 | MIT | Copyright (c) Arjun Barrett |
| lucide-react | 1.94.0 | ISC | Copyright (c) Lucide Icons and Contributors |
| @fontsource-variable/inter | 5.3.2 | SIL OFL 1.1 | Copyright 2016 The Inter Project Authors |
| @fontsource-variable/jetbrains-mono | 5.3.1 | SIL OFL 1.1 | Copyright 2020 The JetBrains Mono Project Authors |
| androidx.webkit:webkit | 1.12.1 | Apache-2.0 | The Android Open Source Project |
| androidx.core:core (transitive via webkit; FileProvider for the update APK hand-off) | 1.1.0 | Apache-2.0 | The Android Open Source Project |
| Kotlin standard library | 2.0.21 | Apache-2.0 | JetBrains s.r.o. and contributors |
| llama.cpp (`llama` + `ggml`, static in `libsmali_llama.so` for arm64-v8a, armeabi-v7a and x86_64) | v1.2.0 | MIT | Copyright (c) 2023-2026 The ggml authors |

## Build and test tools (not shipped as separate components)

| Component | Version | Licence |
| --- | --- | --- |
| Vite | 8.4.4 | MIT |
| @vitejs/plugin-react | 6.3.1 | MIT |
| vite-plugin-singlefile | 2.3.4 | MIT |
| Vitest | 5.1.2 | MIT |
| TypeScript | 7.1.2 | Apache-2.0 |
| Gradle | 8.11.1 | Apache-2.0 |
| Android Gradle Plugin | 8.7.3 | Apache-2.0 |
| Android SDK build-tools / platform | 35.0.0 / android-35 | Apache-2.0 (Android SDK terms apply to SDK use) |
| Android NDK | 27.2.12479018 | Apache-2.0 (Android SDK terms apply to SDK use) |
| CMake | 3.22.1 | BSD-3-Clause |

## Removed dependency: capstone-wasm

`capstone-wasm@1.0.3` (published from github.com/CzBiX/disasm-web) declares no licence and its repository has no `LICENSE` file. It was removed from this project and replaced by `@alexaltea/capstone-js`. Do not add it back without written permission from its author or a licence. See [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md).

## Malware-indicator scanner (original)

The heuristic scan feature (`src/core/scan.ts`, `src/core/scan-rules.ts`) is original code written for this project under Apache-2.0. It uses only public Android permission/API names and a short list of publicly documented packer library file names. No third-party scanning engine, rule set or signature database (for example ClamAV/libclamav, YARA rules or vendor definitions) is included or downloaded. ClamAV is GPLv2-only and is not compatible with this project's Apache-2.0 licence; its signature databases are also large and need network updates. See [docs/LICENSE_AUDIT.md](docs/LICENSE_AUDIT.md).

## Capstone.js / Capstone BSD 3-Clause licence

The following notice applies to `@alexaltea/capstone-js` (Copyright (c) 2017-2022 Alexandro Sanchez Bach) and the Capstone disassembly framework it embeds (Copyright (c) 2013 COSEINC, designed and implemented by Nguyen Anh Quynh):

```text
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## llama.cpp MIT licence

The on-device GGUF engine compiles [llama.cpp](https://github.com/ggml-org/llama.cpp) v1.2.0 (fetched at build time by `android/prepare-llama.sh` after SHA-256 verification) into `libsmali_llama.so`. GGUF model files are not included; the user selects and supplies them. The following notice applies to llama.cpp and ggml:

```text
MIT License

Copyright (c) 2023-2026 The ggml authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Other licence texts

- The full MIT, ISC, SIL OFL 1.1 and Apache-2.0 texts are stored in [licenses/](licenses/). The llama.cpp MIT text is also in `licenses/llama.cpp-LICENSE`. The Apache-2.0 text is also the project [LICENSE](LICENSE).
- Fonts: Inter and JetBrains Mono are licensed under the SIL Open Font License 1.1. They are embedded in the web build so the UI works offline.
