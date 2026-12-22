# AGENTS.md — GhidraDroid çalışma notları

Bu dosya projede çalışan ajanlar için kısa bir rehberdir. Kod ve dokümanlar İngilizce, kullanıcıya cevap kullanıcının dilinde (Türkçe) verilir.

## Stack ve sürümler

- Web arayüzü: React 19 + TypeScript 7 + Vite 8 (`vite-plugin-singlefile`), testler Vitest 5.
- Analiz motoru: saf TypeScript (`src/core/`), native disassembly için `@alexaltea/capstone-js` 5 (Capstone 5.0.9, WASM).
- Android kabuğu: native Kotlin, tek `Activity` + `WebView` (androidx.webkit `WebViewAssetLoader` 1.12.1).
  - `compileSdk = 35`, `targetSdk = 35`, `minSdk = 26`, JDK 17, Gradle 8.11.1, build-tools 35.0.0.
  - Sürüm: `versionCode 15`, `versionName 0.7.4-alpha` (`package.json` sürümü de `0.7.4-alpha`).
- Paket adı: `com.ghidradroid.app`. Uygulama `INTERNET` iznini açılışta GitHub sürüm kontrolü, release notlarını tarayıcıda açma ve yeni sürüm APK'sını indirme için; `REQUEST_INSTALL_PACKAGES` iznini indirilen APK'yı sistem kurulum ekranına vermek için kullanır; dosya analizi çevrimdışıdır.

## Klasör yapısı

- `src/core/` — DEX/APK/AXML/ELF ayrıştırıcıları, Smali, pseudo-Java decompiler, Capstone sarmalayıcı. Parçalı okuma: `source.ts` (`ByteSource`, ilerleme), `zip.ts` (merkezi dizinden parçalı ZIP okuyucu), `platform-source.ts` (tarayıcı `File` dilimleri ve Android `readChunk` köprüsü). Zararlı yazılım göstergesi taraması: `scan.ts` (motor, `Project.scan`) ve `scan-rules.ts` (özgün kural tabloları). Gizli değer çözücü: `decoder-crypto.ts` (saf TS AES/RC4/XOR/hash/Base64/hex), `decoder-der.ts` (ASN.1/DER okuyucu: X.509 açık anahtarı, PKCS#1/PKCS#8 özel anahtar, X.509 sertifikası tanıma), `decoder.ts` (tür algılama + DEX dizesi ve `fill-array-data` bayt dizisi çözme, `Project.decode`, canlı `DecodeProgress`), `decoder-scan.ts` (çözücü bulgularını tarama raporuna ekler). VirusTotal kısayolları: `virustotal.ts` (akışlı SHA-256, izinli virustotal.com adresleri), `ui/VirusTotalLinks.tsx`. Sürüm kontrolü: `update-check.ts` (GitHub releases API, sürüm karşılaştırma, release URL doğrulaması, release APK asset `digest`/boyut doğrulaması), indirme durumu yardımcıları: `update-ota.ts`.
- `src/i18n/` — cihaz dili algılama ve TR/EN sözlükler: `locale.ts` (`detectLocale`, `translate`, `formatNumber`), `index.tsx` (`I18nProvider`, `useI18n`), `messages/*.ts` (alan alan `tr` + `en`), `decoder-text.ts` (çözücü etiketleri). Varsayılan aktif dil sağlayıcı çalışana kadar `tr`; `navigator.languages` içinde ilk desteklenen dil `tr*` → Türkçe, `en*` → İngilizce, diğerleri İngilizceye düşer.
- `src/ui/` — React arayüzü; üretim çıktısı tek dosya `dist/index.html`.
- `src/styles.css`, `src/styles-code.css`, `src/styles-views.css` — tema değişkenleri ve stiller.
- `android/` — Kotlin kabuk (`MainActivity.kt` + `ChunkedFileReader.kt` + `UpdateManager.kt`: güncelleme APK indirme, SHA-256 ve imza doğrulama, `FileProvider` ile sistem kurulum ekranı), `res/xml/update_paths.xml`, `build-apk.sh`. Uygulama simgesi: `res/drawable/ic_launcher_{background,foreground,monochrome}.xml` + `res/mipmap-anydpi-v26/ic_launcher.xml` (background + foreground; Android 8–12) ve `res/mipmap-anydpi-v33/ic_launcher.xml` (background + foreground + monochrome; Android 13+ temalı simgeler); koyu parlak zemin üzerinde mavi parlak hex ve beyaz `>`; aynı çizim `src/ui/Brand.tsx` ve `index.html` favicon'unda kullanılır.
- `tests/` — Vitest motor testleri. `samples-src/` — demo APK/ELF kaynakları; `samples/` üretilir (git dışı).
- `scripts/` — örnek dosyaları çözen yardımcı script.
- `docs/` — `VERIFICATION.md`, `ROADMAP.md`, `SECURITY_REVIEW.md`, `LICENSE_AUDIT.md`.
- `.github/workflows/ci.yml` — `web` (test + build) ve `android` (APK + imza kontrolü) işleri. `.github/workflows/release.yml` — yayınlanan `v*` release'ine (alfa, wip veya kararlı) `GhidraDroid-debug.apk` dosyasını doğrudan ekler.

## Komutlar

```bash
npm install
npm test                         # Vitest (13 dosya, 69 test)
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

- Ağ kullanımını yalnızca açılışta GitHub release kontrolü (`https://api.github.com/repos/ashdjah/ghidradroid/releases`, tek anonim istek, dosya/cihaz verisi yok), release notları sayfasını tarayıcıda açmak ve yeni sürüm APK'sını indirmekle ve kullanıcının açtığı VirusTotal bağlantılarını (yalnız sistem tarayıcısında; `www.virustotal.com/gui/file/<sha256>` ve `/gui/home/upload`) açmakla sınırla. Uygulama VirusTotal'e dosya yüklemez, VT API'si çağırmaz, API anahtarı tutmaz. İndirme yalnızca bu deponun release APK asset URL'sinden (`https://github.com/ashdjah/ghidradroid/releases/download/<etiket>/GhidraDroid-debug.apk`) yapılır; yönlendirmeler yalnız HTTPS `github.com` / `*.githubusercontent.com` olabilir. `INTERNET` izni bu işler içindir; `REQUEST_INSTALL_PACKAGES` yalnız sistem kurulum ekranını açmak içindir. WebView'a dış sayfa yükleme (`shouldOverrideUrlLoading` allowlist), telemetri, reklam veya dosya içeriği yükleme ekleme. İndirilen APK'nın SHA-256'sı GitHub asset `digest` değeriyle ve imzası gömülü güncelleme sertifikasıyla (`dcc2a148…0a24`) karşılaştırılır; sonuç bilgi olarak gösterilir, kurulum her zaman kullanıcı onaylı sistem kurulum ekranından geçer. Doğrulama başarısız olsa bile uygulama kurulumu engellemez (kullanıcı kararı, v0.6.0-wip); Android farklı anahtarla imzalı APK'nın mevcut uygulamanın üstüne kurulmasına zaten izin vermez.
- Release'e zip veya web build asset'i ekleme. Ürün Android uygulamasıdır; release'de yalnızca doğrudan `GhidraDroid-debug.apk` olur. Web build (`dist/index.html`) geliştirme, test ve WebView paketlemesi içindir.
- Keystore, şifre, API anahtarı vb. gizli bilgileri repoya, koda veya sohbete koyma. Sırlar GitHub Actions secrets'ta durur (`ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`).
- `dist/`, `release/`, `node_modules/`, `android/app/src/main/assets/www/`, `samples/demo.apk`, `samples/libdemo.so` dosyalarını commit etme (hepsi `.gitignore`'da).
- Ghidra, GPL/LGPL kodunu kopyalama. Yeni bağımlılık eklerken lisansı uyumlu olmalı ve `THIRD_PARTY_NOTICES.md` + `docs/LICENSE_AUDIT.md` güncellenmeli.
- Lisans/izin metinlerini "GhidraDroid, NSA Ghidra ile bağlantılı değildir" uyarısını koru.
- Derlenmemiş veya cihazda denenmemiş şeyi "çalışıyor" diye bildirme. Cihaz testi bu ortamda yapılamıyorsa `docs/VERIFICATION.md` ve son mesajda açıkça yaz.
- Hata susturmak için `@ts-ignore`, `any`, boş `catch` veya lint kapatma kullanma. Kök nedeni düzelt.
- Taramaya ClamAV/libclamav (GPLv2-only, Apache-2.0 ile uyumsuz), üçüncü taraf motor veya imza veritabanı ekleme. Tarama özgün sezgisel kurallarla kalır (`src/core/scan.ts`, `src/core/scan-rules.ts`). Sezgisel sonucu kesin "zararlı" veya "temiz" diye sunma; "Bu bir antivirüs değildir" uyarısını koru.

## Bilinen tuzaklar

- **Launcher ikonu önbelleği:** Simge değiştikten sonra bazı launcher'lar (ör. MIUI/HyperOS) eski ikonu önbellekte tutar; telefonda eski ikon görünürse telefonu yeniden başlat veya launcher uygulamasının önbelleğini temizle. Adaptive icon kaynakları: `res/mipmap-anydpi-v26/ic_launcher.xml` (background + foreground) ve `res/mipmap-anydpi-v33/ic_launcher.xml` (monochrome ekler); `<monochrome>` yalnız v33 dosyasında kalmalı.
- **Samsung + Android 16/17 WebView çökmesi:** İlk `WebView(this)` oluşturması `Resources$NotFoundException: failed to redirect ResourcesImpl` fırlatabilir. `MainActivity` bunu yakalayıp 4 kez 150 ms arayla dener; olmazsa native "Yeniden dene / Retry" ekranı gösterir. Bu davranışı kaldırma.
- **İmza / güncelleme:** v0.1.0-wip eski geçici anahtarla imzalandı; üstüne güncelleme kurulamaz (bir kez kaldırılmalı). v0.2.0-wip ve sonrası aynı güncelleme anahtarını kullanır (sertifika SHA-256 `dcc2a148ce69faec15dd5b44b2e6ece54d77b56b251884bb903d9dad9fc10a24`). Yeni sürümde `versionCode` artırılmalı.
- **Durum çubuğu:** `window.insetsController` `setContentView` öncesinde `null` döner; gizleme `setContentView` sonrasında çağrılır ve `try/catch` ile korunur.
- **Bildirim çubuğu/klavye:** `targetSdk 35` ile edge-to-edge zorunlu; içerik `OnApplyWindowInsetsListener` ile nav bar ve klavye için padlenir.
- **Android köprüsünde `this`:** `@JavascriptInterface` metotları yalnızca köprü nesnesi üzerinden (`bridge.readChunk(...)`, `window.AndroidBridge.openFile()`) çağrılmalı. `const fn = bridge.readChunk; fn(...)` gibi kopuk çağrı WebView'da "Java bridge method can't be invoked on a non-injected object" hatası verir; v0.3.0-wip'teki cihaz hatası buydu. `tests/platform-source.test.ts` bunu korur. Native okuma senkron olduğundan `nativeSource` her parçadan sonra `setTimeout(0)` ile UI'ya nefes verir; bu bekleme kaldırılmamalı.
- **Büyük APK / parçalı okuma:** Native köprü artık tüm dosyayı Base64 göndermez. `AndroidBridge.readChunk(offset, length)` 512 KiB'a kadar parça döndürür (`""` = EOF, `!mesaj` = hata); JS `ByteSource` 256 KiB'lık parçalarla ZIP merkezi dizinini, manifesti, `resources.arsc`'yi ve DEX'leri sırayla okur. APK projelerinde `project.bytes` boştur; Hex görünümü `project.readRange` ile sayfa yükler. Bunu geri alma.
- **Büyük dosya sınırları:** ZIP giriş sayısı sınırlanmaz; merkezi dizin tamamen okunur (dizin boyutu 64 MiB ile korunur) ve `AndroidManifest.xml`, `resources.arsc` ile tüm `classes*.dex` girişleri 20.000 girişten sonra da bulunur. ZIP girişi 128 MiB, `resources.arsc` 64 MiB, manifest 16 MiB, toplam DEX 512 MiB; 1.000.000 benzersiz dize, dize taraması 1.000.000 dize, xref taraması 1.000.000 metot / 5.000.000 başvuru ile sınırlanır ve aşılırsa uyarı eklenir. Bu sınırların altındaki büyük APK'lar (20.000+ ZIP girişi, 192 MiB üstü toplam DEX, 400.000 üstü dize, 600.000 üstü başvuru) kesilmeden taranır; 20.000 giriş kesmesini geri getirme. 22.000 metotlu APK'lar (ör. `geode-launcher-v1.9.1.apk`) tümüyle taranır; hedef etiketleri önbellekle paylaşılır (`XrefLabelCache`). Ham dosya 48 MiB önek okunur. Çözücü aday sınırları ayrıdır (200.000 dize, 240 metin adayı, 200 bayt dizisi adayı, 25 çözülemeyen, 120 kayıt). Base64/hex ile kodlanmış DER açık anahtarı/sertifika/özel anahtar `decoder-der.ts` ile çözülür (özel anahtar `private-key` gerekçesiyle yüksek önemde); tanımlayıcı görünümlü dizeler (SCREAMING_SNAKE, camelCase, tireli adlar), UUID'ler ve Base64 alfabe tabloları Base64 adayı sayılmaz; dolgusuz Base64URL 16/20/32/64 baytlık özetler hash biçimli sayılır (çözülemeyen şifreli veri değil). Bu filtreleri kaldırma.
- **Güncelleme bildirimi:** Açılışta bir kez `https://api.github.com/repos/ashdjah/ghidradroid/releases?per_page=20` çekilir; taslaklar yok sayılır, pre-release dahil en yüksek sürüm `__APP_VERSION__` (Vite `define`, `package.json` sürümünden) ile karşılaştırılır. Yeni sürüm varsa üstte `Güncelleme var: vX.Y.Z-…` şeridi çıkar; `Güncelleme notları` bağlantısı bir `<a>` etiketidir ve release notları sayfasını açar (tarayıcıda yeni sekme, Android'de `AndroidBridge.openExternal(url)`). `openExternal` yalnızca `https://github.com/ashdjah/ghidradroid` ve `/releases/tag/<etiket>` yollarına (JS: `isAllowedReleaseUrl`; Kotlin: `ALLOWED_GITHUB_PATH`) ve VirusTotal kısayollarına (JS: `isAllowedVirusTotalUrl`; Kotlin: `ALLOWED_VIRUSTOTAL_PATH`; `/gui/file/<64 küçük hex>` veya `/gui/home/upload`) izin verir; WebView içi gezinme allowlist'i değişmez. Çevrimdışı, 403/rate limit, 8 sn zaman aşımı veya bozuk JSON sessizce yok sayılır (hata gösterilmez). CSP `connect-src` yalnızca `api.github.com`'a açıktır (`ws:`/`wss:` geliştirme sunucusu içindir). Yeni sürümde `package.json`, `build.gradle.kts`, `AGENTS.md` sürümü ve release etiketi aynı olmalı; `INTERNET` iznini başka bir iş için kullanma.
- **VirusTotal kısayolları:** Genel Bakış ve Tarama sekmelerinde iki bağlantı vardır: "VirusTotal'de hash ara" (`https://www.virustotal.com/gui/file/<sha256>`) ve "VirusTotal'de dosyayı incelet" (`https://www.virustotal.com/gui/home/upload`). Hash, düğmeye ilk basıldığında `sha256SourceHex` ile akışlı hesaplanır; Android'de `AndroidBridge.openExternal`, web'de yeni sekme açılır. Dosya yükleme sayfasında kullanıcı dosyayı yeniden seçer; uygulama dosya göndermez. VT logosu, VT API çağrısı, gömülü API anahtarı veya otomatik istek ekleme; üçüncü taraf/bağlantısızlık uyarısını koru. `openExternal` allowlist'ini virustotal.com dışına genişletme.
- **Güncelleme indirme ve doğrulama (OTA):** Release'te `GhidraDroid-debug.apk` asset'i `state: uploaded`, `digest: sha256:<64 hex>`, 1..64 MiB `size` ve tam release asset URL'siyle varsa şeritte `İndir ve güncelle` düğmesi çıkar (Android köprüsü yoksa, ör. tarayıcıda, düğme gizlenir). `UpdateManager.kt` APK'yı `cacheDir/updates/GhidraDroid-debug.apk` dosyasına indirir (HTTPS, en fazla 4 yönlendirme / 5 istek, yalnız `github.com` / `*.githubusercontent.com`, 15/30 sn zaman aşımı, 64 MiB sınırı), akış sırasında SHA-256 hesaplar, GitHub asset `digest` değeriyle karşılaştırır; `PackageManager.getPackageArchiveInfo` ile imza sertifikasını sabit güncelleme sertifikasına (`PINNED_CERT_SHA256 = dcc2a148…0a24`, tüm imzalayanlar eşleşmeli), paket adını ve sürüm kodunun kurulu sürümden büyük olmasını denetler. Durum `AndroidBridge.getUpdateState()` JSON'undan 200 ms'de bir okunur (`update-ota.ts`: `parseUpdateState`, `formatVerifySummary`, `formatDownloadProgress`). `installUpdate()` APK'yı dışa kapalı `FileProvider` (`com.ghidradroid.app.updates`, `res/xml/update_paths.xml`) üzerinden sistem kurulum ekranına verir; `canRequestPackageInstalls()` yoksa `ACTION_MANAGE_UNKNOWN_APP_SOURCES` ayar ekranı açılır ve düğme `Kur` olur. Doğrulama sonucu yalnız bilgidir (kullanıcı kararı, v0.6.0-wip): `SHA-256 ✗` / `İmza ✗` olsa bile kurulum engellenmez; indirme bitince şerit kapatılmadıysa kurulum ekranı bir kez otomatik açılır. Hatalı indirmede `Yeniden dene` çıkar. URL allowlist'ini, sabit sertifikayı, boyut sınırını ve `FileProvider` `exported=false` ayarını kaldırma.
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
- Sürüm akışı: kod + dokümanları push et → CI yeşilini bekle → `ghidradroid-debug-apk` ve `ghidradroid-web` artifact'larını indir, imza/sertifika/sha256 doğrula → sürüm etiketine karar ver (`vX.Y.Z-wip`, `vX.Y.Z-alpha` veya kararlı `vX.Y.Z`; kullanıcı pre-release istemediyse `prerelease: false`) ve GitHub release'ini oluştur (asset eklemeden) → `Release APK` workflow'u (`release: published`, `v*` etiketleri) APK'yı `GhidraDroid-debug.apk` adıyla doğrudan release'e ekler; web zip eklenmez → release asset'ini indirip doğrula → `README.md`, `docs/VERIFICATION.md`, `docs/ROADMAP.md`, `docs/SECURITY_REVIEW.md` güncelle.
- Sürüm dokümanları: `docs/VERIFICATION.md` yalnızca gerçekten doğrulananları listeler; cihazda test edilemeyenler "Not checked yet" altında kalır.
