# AGENTS.md — GhidraDroid çalışma notları

Bu dosya projede çalışan ajanlar için kısa bir rehberdir. Kod ve dokümanlar İngilizce, kullanıcıya cevap kullanıcının dilinde (Türkçe) verilir.

## Stack ve sürümler

- Web arayüzü: React 19 + TypeScript 7 + Vite 8 (`vite-plugin-singlefile`), testler Vitest 5.
- Analiz motoru: saf TypeScript (`src/core/`), native disassembly için `@alexaltea/capstone-js` 5 (Capstone 5.0.9, WASM).
- Android kabuğu: native Kotlin, tek `Activity` + `WebView` (androidx.webkit `WebViewAssetLoader` 1.12.1).
  - `compileSdk = 35`, `targetSdk = 35`, `minSdk = 26`, JDK 17, Gradle 8.11.1, build-tools 35.0.0.
  - Sürüm: `versionCode 9`, `versionName 0.5.0-wip` (`package.json` sürümü de `0.5.0-wip`).
- Paket adı: `com.ghidradroid.app`. Uygulama `INTERNET` iznini yalnızca açılışta GitHub sürüm kontrolü ve release notlarını tarayıcıda açmak için kullanır; dosya analizi çevrimdışıdır.

## Klasör yapısı

- `src/core/` — DEX/APK/AXML/ELF ayrıştırıcıları, Smali, pseudo-Java decompiler, Capstone sarmalayıcı. Parçalı okuma: `source.ts` (`ByteSource`, ilerleme), `zip.ts` (merkezi dizinden parçalı ZIP okuyucu), `platform-source.ts` (tarayıcı `File` dilimleri ve Android `readChunk` köprüsü). Zararlı yazılım göstergesi taraması: `scan.ts` (motor, `Project.scan`) ve `scan-rules.ts` (özgün kural tabloları). Sürüm kontrolü: `update-check.ts` (GitHub releases API, sürüm karşılaştırma, release URL doğrulaması).
- `src/ui/` — React arayüzü; üretim çıktısı tek dosya `dist/index.html`.
- `src/styles.css`, `src/styles-code.css`, `src/styles-views.css` — tema değişkenleri ve stiller.
- `android/` — Kotlin kabuk (`MainActivity.kt` + `ChunkedFileReader.kt`), `build-apk.sh`.
- `tests/` — Vitest motor testleri. `samples-src/` — demo APK/ELF kaynakları; `samples/` üretilir (git dışı).
- `scripts/` — örnek dosyaları çözen yardımcı script.
- `docs/` — `VERIFICATION.md`, `ROADMAP.md`, `SECURITY_REVIEW.md`, `LICENSE_AUDIT.md`.
- `.github/workflows/ci.yml` — `web` (test + build) ve `android` (APK + imza kontrolü) işleri. `.github/workflows/release.yml` — yayınlanan `v*-wip` release'ine `GhidraDroid-debug.apk` dosyasını doğrudan ekler.

## Komutlar

```bash
npm install
npm test                         # Vitest (9 dosya, 29 test)
npm run build                    # tsc --noEmit + tek dosya dist/index.html
npx tsc --noEmit --noUnusedLocals --noUnusedParameters
./android/build-apk.sh           # release/GhidraDroid-debug.apk üretir
npm run dev                      # http://localhost:3000
```

APK'yı güncelleme anahtarıyla imzalamak için (yerelde anahtar yoksa varsayılan debug anahtarına düşer):

```bash
export ANDROID_KEYSTORE_FILE=/yol/update.p12
export ANDROID_KEYSTORE_PASSWORD=...
export ANDROID_KEY_ALIAS=ghidradroid-update
export ANDROID_KEY_PASSWORD=...
./android/build-apk.sh
```

## Yapma listesi

- Ağ kullanımını yalnızca açılışta GitHub release kontrolü (`https://api.github.com/repos/ashdjah/ghidradroid/releases`, tek anonim istek, dosya/cihaz verisi yok) ve release notları sayfasını tarayıcıda açmakla sınırla; `INTERNET` izni bu kontrol içindir. WebView'a dış sayfa yükleme (`shouldOverrideUrlLoading` allowlist), telemetri, reklam, dosya içeriği yükleme veya uygulama içi indirme/kurulum (OTA) ekleme. Kullanıcı yeni APK'yı release'ten kendisi indirip kurar.
- Release'e zip veya web build asset'i ekleme. Ürün Android uygulamasıdır; release'de yalnızca doğrudan `GhidraDroid-debug.apk` olur. Web build (`dist/index.html`) geliştirme, test ve WebView paketlemesi içindir.
- Keystore, şifre, API anahtarı vb. gizli bilgileri repoya, koda veya sohbete koyma. Sırlar GitHub Actions secrets'ta durur (`ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`).
- `dist/`, `release/`, `node_modules/`, `android/app/src/main/assets/www/`, `samples/demo.apk`, `samples/libdemo.so` dosyalarını commit etme (hepsi `.gitignore`'da).
- Ghidra, GPL/LGPL kodunu kopyalama. Yeni bağımlılık eklerken lisansı uyumlu olmalı ve `THIRD_PARTY_NOTICES.md` + `docs/LICENSE_AUDIT.md` güncellenmeli.
- Lisans/izin metinlerini "GhidraDroid, NSA Ghidra ile bağlantılı değildir" uyarısını koru.
- Derlenmemiş veya cihazda denenmemiş şeyi "çalışıyor" diye bildirme. Cihaz testi bu ortamda yapılamıyorsa `docs/VERIFICATION.md` ve son mesajda açıkça yaz.
- Hata susturmak için `@ts-ignore`, `any`, boş `catch` veya lint kapatma kullanma. Kök nedeni düzelt.
- Taramaya ClamAV/libclamav (GPLv2-only, Apache-2.0 ile uyumsuz), üçüncü taraf motor veya imza veritabanı ekleme. Tarama özgün sezgisel kurallarla kalır (`src/core/scan.ts`, `src/core/scan-rules.ts`). Sezgisel sonucu kesin "zararlı" veya "temiz" diye sunma; "Bu bir antivirüs değildir" uyarısını koru.

## Bilinen tuzaklar

- **Samsung + Android 16/17 WebView çökmesi:** İlk `WebView(this)` oluşturması `Resources$NotFoundException: failed to redirect ResourcesImpl` fırlatabilir. `MainActivity` bunu yakalayıp 4 kez 150 ms arayla dener; olmazsa native "Yeniden dene / Retry" ekranı gösterir. Bu davranışı kaldırma.
- **İmza / güncelleme:** v0.1.0-wip eski geçici anahtarla imzalandı; üstüne güncelleme kurulamaz (bir kez kaldırılmalı). v0.2.0-wip ve sonrası aynı güncelleme anahtarını kullanır (sertifika SHA-256 `dcc2a148ce69faec15dd5b44b2e6ece54d77b56b251884bb903d9dad9fc10a24`). Yeni sürümde `versionCode` artırılmalı.
- **Durum çubuğu:** `window.insetsController` `setContentView` öncesinde `null` döner; gizleme `setContentView` sonrasında çağrılır ve `try/catch` ile korunur.
- **Bildirim çubuğu/klavye:** `targetSdk 35` ile edge-to-edge zorunlu; içerik `OnApplyWindowInsetsListener` ile nav bar ve klavye için padlenir.
- **Android köprüsünde `this`:** `@JavascriptInterface` metotları yalnızca köprü nesnesi üzerinden (`bridge.readChunk(...)`, `window.AndroidBridge.openFile()`) çağrılmalı. `const fn = bridge.readChunk; fn(...)` gibi kopuk çağrı WebView'da "Java bridge method can't be invoked on a non-injected object" hatası verir; v0.3.0-wip'teki cihaz hatası buydu. `tests/platform-source.test.ts` bunu korur. Native okuma senkron olduğundan `nativeSource` her parçadan sonra `setTimeout(0)` ile UI'ya nefes verir; bu bekleme kaldırılmamalı.
- **Büyük APK / parçalı okuma:** Native köprü artık tüm dosyayı Base64 göndermez. `AndroidBridge.readChunk(offset, length)` 512 KiB'a kadar parça döndürür (`""` = EOF, `!mesaj` = hata); JS `ByteSource` 256 KiB'lık parçalarla ZIP merkezi dizinini, manifesti, `resources.arsc`'yi ve DEX'leri sırayla okur. APK projelerinde `project.bytes` boştur; Hex görünümü `project.readRange` ile sayfa yükler. Bunu geri alma.
- **Büyük dosya sınırları:** ZIP girişi 128 MiB, `resources.arsc` 64 MiB, manifest 16 MiB, toplam DEX 192 MiB, 20.000 giriş; 400.000 benzersiz dize, xref taraması 150.000 metot / 600.000 başvuru ile sınırlanır ve aşılırsa Türkçe uyarı eklenir. 22.000 metotlu APK'lar (ör. `geode-launcher-v1.9.1.apk`) tümüyle taranır; hedef etiketleri önbellekle paylaşılır (`XrefLabelCache`). Ham dosya 48 MiB önek okunur.
- **Güncelleme bildirimi:** Açılışta bir kez `https://api.github.com/repos/ashdjah/ghidradroid/releases?per_page=20` çekilir; taslaklar yok sayılır, pre-release dahil en yüksek sürüm `__APP_VERSION__` (Vite `define`, `package.json` sürümünden) ile karşılaştırılır. Yeni sürüm varsa üstte `Güncelleme var: vX.Y.Z-wip` şeridi çıkar; bağlantı bir `<a>` etiketidir ve release notları sayfasını açar (tarayıcıda yeni sekme, Android'de `AndroidBridge.openExternal(url)`). `openExternal` yalnızca `https://github.com/ashdjah/ghidradroid` ve `/releases/tag/<etiket>` yollarına izin verir (JS: `isAllowedReleaseUrl`; Kotlin: `ALLOWED_EXTERNAL_PATH`); WebView içi gezinme allowlist'i değişmez. Çevrimdışı, 403/rate limit, 8 sn zaman aşımı veya bozuk JSON sessizce yok sayılır (hata gösterilmez). CSP `connect-src` yalnızca `api.github.com`'a açıktır (`ws:`/`wss:` geliştirme sunucusu içindir). Yeni sürümde `package.json`, `build.gradle.kts`, `AGENTS.md` sürümü ve release etiketi aynı olmalı; `INTERNET` iznini başka bir iş için kullanma.
- **Bileşen tablosu:** `.components-table` masaüstünde `table-layout: fixed` kullanır; Tür 118px, Dışa açık 160px, Durum %24 sabit ve `white-space: nowrap` (Durum taşarsa `text-overflow: ellipsis`, tam liste `title` içinde). AD sütunu kalan genişliği alır. İsimler `.` sonrasında `<wbr>` ile kırılır; isim hücresinde `word-break: normal` gerekir ve `.data-table td.wrap` kuralını ezmek için seçici `.components-table td.comp-cell-name` olmalıdır. ≤720px'te kart düzenine geçer (isim, tür, dışa açık rozetleri, niyetler; Durum tam görünür). Sütun genişliklerini veya nowrap kurallarını kaldırma; yoksa isim sütunu sıkışır.
- **Dosya seçici:** `startActivityForResult` + `filePathCallback`; `<input type="file">` callback yolu ve `AndroidBridge.openFile()` → `onFilePicked(name, size)` yolu ayrıdır. Seçilen dosya `ChunkedFileReader` tarafından kapanana kadar açık tutulur; proje kapanınca `closeFile()` çağrılır.

## Arayüz yönü

- Ton: koyu, teknik, sakin bir tersine mühendislik masası; "yapay zeka ürünü" gibi parlak gradientler, cam efektleri, emoji başlıklar yok.
- Tema Miuix / Xiaomi HyperOS tasarım dili (`https://compose-miuix-ui.github.io/miuix/guide/colors`): koyu zemin `#000000`, kart/yüzeyler `#242424` / `#2d2d2d`, mavi vurgu `#277af7` (`#5daaff` açık ton), kenarlıklar `#393939` / `#404040`, metin `#f2f2f2`. Turuncu/amber yok. Arayüz WebView içindeki React sayfası olduğu için Miuix'in Compose kütüphanesi değil, resmi renk/şekil token'ları CSS'e uygulanır. Yeni ekranlarda bu değişkenleri kullan.
- Tipografi: en fazla 2 aile — `Inter Variable` (arayüz) ve `JetBrains Mono Variable` (kod, hex, adresler). Hiyerarşi ve boyutlar mevcut stillerden devam etmeli.
- Boşluklar 4/8/16/24 katları; dokunma hedefleri telefonda en az 48dp. Mobilde `Ctrl+K` metni kullanıcıya gösterilmez; üstteki "Ara" düğmesi ve klavye kısayolu masaüstünde kalır.
- Yeni ekran/durum eklerken yükleniyor, boş, hata durumlarını ekle; renkleri tek tema dosyasından al.

## İş akışı ve yayın

- Değişiklikten sonra en az bir derleme/analiz çalıştır (`npx tsc --noEmit`, `npm test`, `npm run build`, `./android/build-apk.sh`). Kotlin değişikliğinde APK derlemesi şart.
- **Yeni sürüm çıkarırken subagent kullan** (kullanıcı kuralı). Subagent'ların GitHub yazma aracı yoktur; push/release işlerini ana ajan GitHub entegrasyonu ile yapar.
- GitHub'a yazma yalnızca GitHub entegrasyonuyla (`account: "github_shirt-geode"`, `owner: "ashdjah"`, `repo: "ghidradroid"`, `branch: "main"`) yapılır; `git push` / force-push kullanılmaz.
- Sürüm akışı: kod + dokümanları push et → CI yeşilini bekle → `ghidradroid-debug-apk` ve `ghidradroid-web` artifact'larını indir, imza/sertifika/sha256 doğrula → `vX.Y.Z-wip` pre-release oluştur (asset eklemeden) → `Release APK` workflow'u (`release: published`) APK'yı `GhidraDroid-debug.apk` adıyla doğrudan release'e ekler; web zip eklenmez → release asset'ini indirip doğrula → `README.md`, `docs/VERIFICATION.md`, `docs/ROADMAP.md`, `docs/SECURITY_REVIEW.md` güncelle.
- Sürüm dokümanları: `docs/VERIFICATION.md` yalnızca gerçekten doğrulananları listeler; cihazda test edilemeyenler "Not checked yet" altında kalır.
