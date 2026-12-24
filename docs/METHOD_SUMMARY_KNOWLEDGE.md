# Method summary knowledge base

`src/core/method-summary-rules.ts` holds 107 original, bilingual (TR/EN) heuristic behavior rules shown in the "Ne yapar? / What it does" card, and `src/core/method-summary.ts` builds up to five behavior chains (`summary.chains`) from them: ordered source → decode → network/file/execute/persistence/exfiltration steps with severity, evidence and a short bilingual label. Evidence entries are clickable in the code view and jump to the first matching decompiled or disassembly line when found. The rules were written for SmaliAtlas from public Android API names, Android developer documentation and publicly documented analysis research. No third-party rule text, code or signature database is copied, and no network request is made at runtime.

The card is heuristic. A signal means "the code contains this pattern", not "this app is malware". The `Sezgisel / Heuristic` label and the note stay visible for that reason.

## Signal levels

| Level | Meaning |
| --- | --- |
| `high` | Strong capability pattern such as dynamic DEX loading, overlay phishing, accessibility keylogging, SMS reading/sending, notification listening, device admin or ransomware encryption/delete chains |
| `suspicious` | Evasion or dual-use pattern such as reflection combined with hidden/encrypted calls, class loader surgery, hidden API bypass, shell commands, install-APK, anti-debug, C2 channels, exfiltration, string decryption |
| `caution` | Common capability worth noting such as reflection, native library loading, camera, microphone, location, contacts, clipboard, persisting work, encoded literals |

Rules are evaluated per method from API call references, field references, string literals (bytecode xrefs plus decompiled text), long Base64/hex literals that decode to readable text, loop/branch counts and Dalvik mnemonics (`aget`/`aput`/`xor-*` for XOR decode loops). Covered coarse categories (for example `reflection` when `dynamic-code` matched) are removed from the "Also" line so the card does not repeat itself.

## Evaluation notes

- **Decoded evidence:** Base64 (≥16 chars) or hex (≥24 chars) literals are reported only when they decode to mostly printable text (ratio ≥0.8); hashes and identifiers are ignored. The `encoded-strings` evidence shows a short decoded preview next to the literal (for example `"c2VjcmV0IHBheWxvYWQ=" → "secret payload"`).
- **Coverage:** each rule lists the generic API categories it already explains in `covers`, so the card's "Ayrıca / Also" line only lists remaining categories.
- **Suppression:** when a specific rule fires, the generic rule it already covers is hidden: `frida-load` hides `native-load`, `phishing-overlay` hides `overlay`, `dynamic-reflection`/`proxy-hook`/`hidden-api` hide `reflection-api`, and `clipboard-hijack` hides `clipboard`.
- **Precision guards:** ransomware requires a real `javax.crypto.Cipher`/Cipher stream operation plus a destructive or listing file operation (a hash + `openFileOutput` does not match); APK install requires `PackageInstaller`, `PackageManager.getPackageArchiveInfo` or install strings (optional `FileProvider` evidence); `AccessibilityManager` listener calls are not treated as an accessibility service; exfiltration counts generic telephony only for identifier/cell/SMS APIs and `Settings.Secure.getString` only with an `android_id` string; dynamic reflection needs a decode/loop/string-build combination; suspicious names are matched per camelCase/word token (`WebhookClient` does not match `hook`).

## Rule families

- **Code loading and injection:** `DexClassLoader`, `PathClassLoader`, `BaseDexClassLoader`, `DelegateLastClassLoader`, `InMemoryDexClassLoader`, `DexFile.loadDex/openDexFile/loadClass`, `pathList`/`dexElements`/`DexPathList` loader surgery, assets/resource read followed by decode/write/load, `createPackageContext` plus `loadClass`, reflection (`Class.forName`, `getDeclaredMethod`, `Method.invoke`, `setAccessible`), dynamic proxies (`Proxy.newProxyInstance`, `InvocationHandler`), hidden API bypass (`VMRuntime`, `Unsafe`, `ActivityThread`, `LoadedApk`, `ServiceManager`, `HiddenApiBypass`), native library loading and Frida/Xposed/Substrate/ART hook frameworks.
- **Accessibility and UI abuse:** `AccessibilityService` window/node access, `AccessibilityNodeInfo.getText/isPassword`, gesture dispatch (`performGlobalAction`, `dispatchGesture`, `performAction`), `WindowManager.addView` with overlay `LayoutParams`/flags, WebView overlays, WebView JavaScript bridges and permissive WebView settings, `MediaProjection` screen capture.
- **Messaging and interception:** `SmsManager` sends, `SmsMessage.createFromPdu` and `content://sms` queries, SMS receivers and `abortBroadcast`, `NotificationListenerService` read/cancel, call log and phone state, contacts.
- **Device control and finance:** `DevicePolicyManager` lock/wipe/password methods, `PackageInstaller`/session and APK install intents, crypto plus file listing/deletion (ransomware pattern), VPN service, NFC.
- **Collection and surveillance:** camera, microphone, location providers, device identifiers (IMEI/subscriber ID/Android ID/Wi-Fi/Advertising ID), installed apps/usage stats, clipboard read/write (clipper pattern), accounts, shared storage, file deletion.
- **Evasion and persistence:** debugger and tracing checks (`Debug.isDebuggerConnected`, `TracerPid`, `/proc/self/*`), root/Magisk/Superuser checks, emulator markers, component enable/disable (hidden icon), boot broadcasts, `AlarmManager`/`JobScheduler`/`WorkManager`/foreground service.
- **Network and obfuscation:** Telegram Bot API, Tor `.onion`, DNS-over-HTTPS, MQTT, literal-IP URLs, sensitive-data API plus network calls in one method, Base64/Cipher/XOR string decoders, Base64/hex text literals, suspicious identifiers (`inject`, `payload`, `dropper`, `stealer`, `hook`, ...).

## Public references consulted

- Android developers: `DexClassLoader`, `InMemoryDexClassLoader`, `PathClassLoader`, `BaseDexClassLoader`, `DexFile`, `AccessibilityService`, `AccessibilityNodeInfo`, `WindowManager.LayoutParams`, `SmsManager`, `Telephony`, `NotificationListenerService`, `DevicePolicyManager`, `MediaProjectionManager`, `PackageInstaller`, `VpnService`, `Debug`. https://developer.android.com/reference
- Android security guidance: dynamic code loading, tapjacking, non-SDK interface restrictions. https://developer.android.com/privacy-and-security/risks/dynamic-code-loading , https://developer.android.com/topic/security/risks/tapjacking , https://developer.android.com/guide/app-compatibility/restrictions-non-sdk-interfaces
- OWASP MASTG knowledge base: emulator, root, debugger and RE-tool detection, notification listener privacy. https://mas.owasp.org/MASTG/
- MITRE ATT&CK Mobile: T1407 (Download New Code at Runtime), T1414 (Clipboard Data), T1417 (Input Capture), T1418 (Software Discovery), T1437 (Application Layer Protocol), T1453 (Abuse Accessibility Features), T1471 (Data Encrypted for Impact), T1513 (Screen Capture), T1541 (Foreground Persistence), T1582 (SMS Control), T1626/T1629 (device admin abuse). https://attack.mitre.org/techniques/mobile/
- Quark-Engine and quark-rules behavior categories (crime/API pairs, labels such as reflection, dexClassLoader, packer, sms, accessibility service, record, camera, screen, admin). https://github.com/ev-flow/quark-engine , https://github.com/ev-flow/quark-rules
- MobSF behavior and API rule categories (reflection, dex loading, native code, WebView, telephony, location, SMS). https://github.com/MobSF/Mobile-Security-Framework-MobSF
- APKiD packer/anti-debug/anti-VM rule categories; capa rule namespace taxonomy (load-code, collection, communication, anti-analysis, persistence). https://github.com/rednaga/APKiD , https://github.com/mandiant/capa-rules
- Wikipedia: Mobile malware (dropper, spyware, ransomware, botnet categories). https://en.wikipedia.org/wiki/Mobile_malware
- Security research on Android banking Trojans and stealers (overlay/accessibility abuse, dynamic DEX loading, screen capture, SMS/OTP interception, C2 channels): Cleafy, ThreatFabric, Zimperium, Intel 471, Microsoft, ESET, Unit 42, Cyble, NCC Group and OWASP MASTG notes linked from the rule descriptions in this repository's history. Public examples include Anatsa/TeaBot, TrickMo, BianLian, SOVA, MiningDropper, Octo2, ClayRat, Vultur, BlankBot, FvncBot, Joker, Alien, Tria Stealer, SpyNote, SecuriDropper, FluBot, SharkBot and GodFather.
