import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"

EDITS = [
    (
        """GhidraDroid is an independent, offline reverse engineering workbench for Android. It borrows the working style of Ghidra (program tree, listing, decompiler, cross-references) and aims it at Android targets: APK/DEX files and native ELF libraries. Everything runs on-device, with no network access.""",
        """GhidraDroid is an independent, offline-first reverse engineering workbench for Android. It borrows the working style of Ghidra (program tree, listing, decompiler, cross-references) and aims it at Android targets: APK/DEX files and native ELF libraries. File analysis runs on-device. The only network request is a launch-time update check against the public GitHub releases API; no file or device data is sent.""",
    ),
    (
        """- **Offline first**: no accounts, no telemetry, no INTERNET permission.""",
        """- **Offline analysis**: no accounts, no telemetry; opened files never leave the device.
- **Update notice (no OTA)**: each app start asks the GitHub releases API once for the newest release (pre-releases included). When a newer version exists, a banner links to that release's notes page, which opens in the browser. The app never downloads or installs the APK itself; the `INTERNET` permission is used only for this check.""",
    ),
    (
        """| GitHub pre-release | [v0.4.2-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.4.2-wip) — latest WIP debug APK, attached directly to the release as `GhidraDroid-debug.apk` (no zip; versionCode 8; column-stable component table); older: [v0.4.1-wip]""",
        """| GitHub pre-release | [v0.5.0-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.5.0-wip) — latest WIP debug APK, attached directly to the release as `GhidraDroid-debug.apk` (no zip; versionCode 9; update notice); older: [v0.4.2-wip](https://github.com/ashdjah/ghidradroid/releases/tag/v0.4.2-wip), [v0.4.1-wip]""",
    ),
    (
        """| Update signing key | Stable test key from GitHub Actions secrets; builds without it use the default debug key |
| Device testing | v0.3.0-wip hit the native bridge error on a device; fixed in v0.3.1-wip. v0.3.1-wip to v0.4.2-wip are not device-tested yet |""",
        """| Update signing key | Stable test key from GitHub Actions secrets; builds without it use the default debug key |
| Update check | Launch-time GitHub release check (`api.github.com`); banner, release-notes link, new-tab/bridge hand-off and silent offline/rate-limit handling checked in the preview browser with a mocked newer release; not device-tested |
| Device testing | v0.3.0-wip hit the native bridge error on a device; fixed in v0.3.1-wip. v0.3.1-wip to v0.5.0-wip are not device-tested yet |""",
    ),
    (
        """heuristic malware-indicator scanner (`scan.ts`, `scan-rules.ts`), Capstone wrapper.""",
        """heuristic malware-indicator scanner (`scan.ts`, `scan-rules.ts`), update check (`update-check.ts`), Capstone wrapper.""",
    ),
    (
        """- `android/` — Kotlin WebView shell (`WebViewAssetLoader`, system file picker, `ChunkedFileReader`, no INTERNET permission). Bundles the web build and produces `release/GhidraDroid-debug.apk`.""",
        """- `android/` — Kotlin WebView shell (`WebViewAssetLoader`, system file picker, `ChunkedFileReader`, `openExternal` browser bridge; `INTERNET` permission only for the GitHub update check). Bundles the web build and produces `release/GhidraDroid-debug.apk`.""",
    ),
    (
        """- `tests/` — Vitest engine tests (limits, streaming, 64 MiB synthetic APK, Android bridge, heuristic scan).""",
        """- `tests/` — Vitest engine tests (limits, streaming, 64 MiB synthetic APK, Android bridge, heuristic scan, update check).""",
    ),
    (
        """Releases now attach `GhidraDroid-debug.apk` directly instead of zip archives, added by the `Release APK` workflow when a `v*-wip` release is published; no web zip is attached. There is no in-app OTA updater: it would need the INTERNET permission, and the app stays offline.

The production web build is one self-contained `dist/index.html` (about 5.66 MB) with fonts, demo samples and Capstone WASM inlined. A strict `Content-Security-Policy` blocks third-party scripts and connections.""",
        """Releases now attach `GhidraDroid-debug.apk` directly instead of zip archives, added by the `Release APK` workflow when a `v*-wip` release is published; no web zip is attached. v0.5.0-wip adds an update notice and the `INTERNET` permission. On each app start the app sends one anonymous HTTPS GET to `api.github.com/repos/ashdjah/ghidradroid/releases` (drafts ignored, pre-releases included), compares the newest tag with its own version, and shows a banner ("Güncelleme var: vX.Y.Z-wip") when a newer release exists. The banner's link opens that release's GitHub notes page in the external browser (`AndroidBridge.openExternal`, allowlisted to this repository's repo and release-tag URLs; a new tab in the browser). There is no in-app download or install (no OTA): the user downloads and installs the APK. Offline, rate-limited, timed-out or malformed responses show no notice. The CSP allows connections only to `api.github.com`; file analysis stays on-device.

The production web build is one self-contained `dist/index.html` (about 5.66 MB) with fonts, demo samples and Capstone WASM inlined. A strict `Content-Security-Policy` blocks third-party scripts and all connections except the GitHub releases API (`connect-src ... https://api.github.com`) and the dev server's WebSocket.""",
    ),
    (
        """- 19 engine tests pass (8 files), including a 64 MiB synthetic APK streaming test, chunk-bounded reads, a native bridge receiver regression test and heuristic scan tests (demo APK, synthetic malicious APK with combos and caller evidence, ELF indicators, clean input).""",
        """- 29 tests pass (9 files), including a 64 MiB synthetic APK streaming test, chunk-bounded reads, a native bridge receiver regression test, heuristic scan tests (demo APK, synthetic malicious APK with combos and caller evidence, ELF indicators, clean input) and update-check tests (version parsing/comparison, pre-release ordering, release selection, URL allowlist, silent failure on 403/network error/bad JSON).""",
    ),
    (
        """- The "Tarama" tab was checked in the preview browser at phone width with `demo.apk` in v0.4.0-wip:""",
        """- Update notice checked in the preview browser (v0.5.0-wip) with a mocked newer release (`v0.6.0-wip` plus draft and older entries): the banner shows "Güncelleme var: v0.6.0-wip"; its `Güncelleme notları` link is an `<a>` with the release-notes URL, `target="_blank"` and `rel="noopener noreferrer"`; clicking without the bridge opened a new tab at `https://github.com/ashdjah/ghidradroid/releases/tag/v0.6.0-wip`; with a fake `AndroidBridge.openExternal` the click called the bridge with that URL and opened no tab; the close button removed the banner; at 360px the link and close targets are 48px high with no horizontal overflow. Offline (aborted request) and 403 responses showed no banner and no page errors. The real API request returned 200 and showed no banner (newest published release, v0.4.2-wip, is older than 0.5.0-wip). Not exercised: real WebView fetch or browser hand-off on a device.
- The "Tarama" tab was checked in the preview browser at phone width with `demo.apk` in v0.4.0-wip:""",
    ),
    (
        """- **Not device-tested**: v0.4.2-wip was not installed or run on a device or emulator here. The component table/cards, the xref scan of a 22k-method APK on a phone, the scan tab, opening a 90+ MB APK through the native bridge, progress repaint, installing over v0.4.1-wip and the Samsung launch retry are built but not runtime-tested on a device. See [docs/VERIFICATION.md](docs/VERIFICATION.md).""",
        """- **Not device-tested**: v0.5.0-wip was not installed or run on a device or emulator here. The update notice (WebView request to `api.github.com`, `AndroidBridge.openExternal` browser hand-off), the component table/cards, the xref scan of a 22k-method APK on a phone, the scan tab, opening a 90+ MB APK through the native bridge, progress repaint, installing over v0.4.2-wip and the Samsung launch retry are built but not runtime-tested on a device. See [docs/VERIFICATION.md](docs/VERIFICATION.md).""",
    ),
    (
        """- The WebView only navigates inside its local asset origin; the bridge exposes the file picker and chunked read only.
- No accounts, no telemetry, no network access. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).""",
        """- The WebView only navigates inside its local asset origin; the bridge exposes the file picker, chunked read and `openExternal`, which accepts only HTTPS GitHub URLs for this repository's repo page and release-tag pages.
- No accounts, no telemetry. The only network request is the launch-time GitHub releases API check (HTTPS, anonymous, no file or device data); release notes open in the external browser. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).""",
    ),
    (
        """GhidraDroid, Android'de çevrimdışı çalışan bir tersine mühendislik atölyesidir; Ghidra projesiyle bağlantılı değildir ve Ghidra kodu içermez. v0.4.2-wip bileşen tablosunun sütunlarını düzeltir: Tür, Dışa açık ve Durum sütunları sabit genişlikte ve tek satırda kalır, Ad sütunu kalan genişliği alır; isimler nokta sonrasında kırılır, uzun niyet listeleri masaüstünde üç noktayla kısalır (tam liste ipucunda ve telefonda kartta görünür). Sürümler artık zip yerine doğrudan `GhidraDroid-debug.apk` olarak yayınlanır; web build yalnızca geliştirme, test ve WebView paketlemesi içindir. Uygulama internet izni istemediği için otomatik güncelleme (OTA) yoktur; yeni sürümü release'teki APK'yı indirip kurarak güncelleyebilirsin.""",
        """GhidraDroid, Android'de dosya analizini cihazda yapan bir tersine mühendislik atölyesidir; Ghidra projesiyle bağlantılı değildir ve Ghidra kodu içermez. v0.5.0-wip güncelleme bildirimi ekler: Uygulama her açılışta GitHub releases listesine bir kez bakar (en yeni sürüm, pre-release dahil); yeni sürüm varsa üstte "Güncelleme var: vX.Y.Z-wip" bildirimi ve **Güncelleme notları** bağlantısı çıkar. Bağlantıya basınca tarayıcı GitHub'daki o sürümün release sayfasını açar. Uygulama içinde indirme veya kurulum (OTA) yoktur; yeni APK'yı release'ten indirip kurarsın. Bunun için uygulama yalnızca `INTERNET` iznini ister (tek anonim HTTPS isteği, `api.github.com`; dosyaların cihazdan çıkmaz); bağlantı yalnızca bu deponun GitHub sayfalarını açabilir. Çevrimdışıysan veya GitHub isteği başarısız olursa hiçbir uyarı çıkmaz. v0.4.2-wip bileşen tablosunun sütunlarını düzeltir: Tür, Dışa açık ve Durum sütunları sabit genişlikte ve tek satırda kalır, Ad sütunu kalan genişliği alır; isimler nokta sonrasında kırılır, uzun niyet listeleri masaüstünde üç noktayla kısalır (tam liste ipucunda ve telefonda kartta görünür). Sürümler artık zip yerine doğrudan `GhidraDroid-debug.apk` olarak yayınlanır; web build yalnızca geliştirme, test ve WebView paketlemesi içindir.""",
    ),
    (
        """APK debug imzalıdır, internet izni istemez ve bu sürüm henüz cihazda denenmemiştir.""",
        """APK debug imzalıdır, yalnızca `INTERNET` izni ister (GitHub sürüm kontrolü) ve bu sürüm henüz cihazda denenmemiştir.""",
    ),
]


def git(*args):
    subprocess.run(["git", *args], cwd=ROOT, check=True)


text = README.read_text(encoding="utf-8")
for index, (old, new) in enumerate(EDITS, 1):
    if old not in text:
        sys.exit(f"README edit {index}: anchor not found")
    text = text.replace(old, new, 1)
README.write_text(text, encoding="utf-8")
git("config", "user.name", "github-actions[bot]")
git("config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
git("add", "README.md")
git("commit", "-m", "Document v0.5.0-wip update notice in README")
git("push", "origin", "HEAD:main")
