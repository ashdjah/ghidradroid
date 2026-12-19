# AGENTS.md — GhidraDroid çalışma notları

Bu dosya projede çalışan ajanlar için kısa bir rehberdir. Kod ve dokümanlar İngilizce, kullanıcıya cevap kullanıcının dilinde (Türkçe) verilir.

## Stack ve sürümler

- Web arayüzü: React 19 + TypeScript 7 + Vite 8 (`vite-plugin-singlefile`), testler Vitest 5.
- Analiz motoru: saf TypeScript (`src/core/`), native disassembly için `@alexaltea/capstone-js` 5 (Capstone 5.0.9, WASM).
- Android kabuğu: native Kotlin, tek `Activity` + `WebView` (androidx.webkit `WebViewAssetLoader` 1.12.1).
  - `compileSdk = 35`, `targetSdk = 35`, `minSdk = 26`, JDK 17, Gradle 8.11.1, build-tools 35.0.0.
  - Sürüm: `versionCode 3`, `versionName 0.2.1-wip` (`package.json` sürümü de `0.2.1-wip`).
- Paket adı: `com.ghidradroid.app`. Uygulama **internet izni istemez**, tamamen çevrimdışıdır.

## Klasör yapısı

- `src/core/` — DEX/APK/AXML/ELF ayrıştırıcıları, Smali, pseudo-Java decompiler, Capstone sarmalayıcı.
- `src/ui/` — React arayüzü; üretim çıktısı tek dosya `dist/index.html`.
- `src/styles.css`, `src/styles-code.css`, `src/styles-views.css` — tema değişkenleri ve stiller.
- `android/` — Kotlin kabuk (`android/app/src/main/java/com/ghidradroid/app/MainActivity.kt`), `build-apk.sh`.
- `tests/` — Vitest motor testleri. `samples-src/` — demo APK/ELF kaynakları; `samples/` üretilir (git dışı).
- `scripts/` — örnek dosyaları çözen yardımcı script.
- `docs/` — `VERIFICATION.md`, `ROADMAP.md`, `SECURITY_REVIEW.md`, `LICENSE_AUDIT.md`.
- `.github/workflows/ci.yml` — `web` (test + build) ve `android` (APK + imza kontrolü) işleri.

## Komutlar

```bash
npm install
npm test                         # Vitest (5 dosya, 10 test)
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

- `MainActivity` / manifest'e `INTERNET` izni veya ağ çağrısı ekleme; dış URL'lere gezinmeye izin verme.
- Keystore, şifre, API anahtarı vb. gizli bilgileri repoya, koda veya sohbete koyma. Sırlar GitHub Actions secrets'ta durur (`ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`).
- `dist/`, `release/`, `node_modules/`, `android/app/src/main/assets/www/`, `samples/demo.apk`, `samples/libdemo.so` dosyalarını commit etme (hepsi `.gitignore`'da).
- Ghidra, GPL/LGPL kodunu kopyalama. Yeni bağımlılık eklerken lisansı uyumlu olmalı ve `THIRD_PARTY_NOTICES.md` + `docs/LICENSE_AUDIT.md` güncellenmeli.
- Lisans/izin metinlerini "GhidraDroid, NSA Ghidra ile bağlantılı değildir" uyarısını koru.
- Derlenmemiş veya cihazda denenmemiş şeyi "çalışıyor" diye bildirme. Cihaz testi bu ortamda yapılamıyorsa `docs/VERIFICATION.md` ve son mesajda açıkça yaz.
- Hata susturmak için `@ts-ignore`, `any`, boş `catch` veya lint kapatma kullanma. Kök nedeni düzelt.

## Bilinen tuzaklar

- **Samsung + Android 16/17 WebView çökmesi:** İlk `WebView(this)` oluşturması `Resources$NotFoundException: failed to redirect ResourcesImpl` fırlatabilir. `MainActivity` bunu yakalayıp 4 kez 150 ms arayla dener; olmazsa native "Yeniden dene / Retry" ekranı gösterir. Bu davranışı kaldırma.
- **İmza / güncelleme:** v0.1.0-wip eski geçici anahtarla imzalandı; üstüne güncelleme kurulamaz (bir kez kaldırılmalı). v0.2.0-wip ve sonrası aynı güncelleme anahtarını kullanır (sertifika SHA-256 `dcc2a148ce69faec15dd5b44b2e6ece54d77b56b251884bb903d9dad9fc10a24`). Yeni sürümde `versionCode` artırılmalı.
- **Durum çubuğu:** `window.insetsController` `setContentView` öncesinde `null` döner; gizleme `setContentView` sonrasında çağrılır ve `try/catch` ile korunur.
- **Bildirim çubuğu/klavye:** `targetSdk 35` ile edge-to-edge zorunlu; içerik `OnApplyWindowInsetsListener` ile nav bar ve klavye için padlenir.
- **Dosya boyutu sınırı yok:** Native köprü tüm dosyayı `readBytes()` + Base64 ile okur; çok büyük dosyalar belleği tüketebilir (bilinen WIP sınırı).
- **Dosya seçici:** `startActivityForResult` + `filePathCallback`; `<input type="file">` ve `AndroidBridge.openFile()` yolları aynı callback'i kullanır.

## Arayüz yönü

- Ton: koyu, teknik, sakin bir tersine mühendislik masası; "yapay zeka ürünü" gibi parlak gradientler, cam efektleri, emoji başlıklar yok.
- Tema `src/styles.css` `:root` içinde: koyu zemin (`#0b0d11`), amber vurgu (`#f5a524`), nötr mavi-gri metinler; semantik renkler cyan/green/violet/red/yellow.
- Tipografi: en fazla 2 aile — `Inter Variable` (arayüz) ve `JetBrains Mono Variable` (kod, hex, adresler). Hiyerarşi ve boyutlar mevcut stillerden devam etmeli.
- Boşluklar 4/8/16/24 katları; dokunma hedefleri telefonda en az 48dp. Mobilde `Ctrl+K` metni kullanıcıya gösterilmez; üstteki "Ara" düğmesi ve klavye kısayolu masaüstünde kalır.
- Yeni ekran/durum eklerken yükleniyor, boş, hata durumlarını ekle; renkleri tek tema dosyasından al.

## İş akışı ve yayın

- Değişiklikten sonra en az bir derleme/analiz çalıştır (`npx tsc --noEmit`, `npm test`, `npm run build`, `./android/build-apk.sh`). Kotlin değişikliğinde APK derlemesi şart.
- **Yeni sürüm çıkarırken subagent kullan** (kullanıcı kuralı). Subagent'ların GitHub yazma aracı yoktur; push/release işlerini ana ajan GitHub entegrasyonu ile yapar.
- GitHub'a yazma yalnızca GitHub entegrasyonuyla (`account: "github_shirt-geode"`, `owner: "ashdjah"`, `repo: "ghidradroid"`, `branch: "main"`) yapılır; `git push` / force-push kullanılmaz.
- Sürüm akışı: kod + dokümanları push et → CI yeşilini bekle → `ghidradroid-debug-apk` ve `ghidradroid-web` artifact'larını indir, imza/sertifika/sha256 doğrula → `vX.Y.Z-wip` pre-release oluştur, iki zip'i ekle → `README.md`, `docs/VERIFICATION.md`, `docs/ROADMAP.md` güncelle.
- Sürüm dokümanları: `docs/VERIFICATION.md` yalnızca gerçekten doğrulananları listeler; cihazda test edilemeyenler "Not checked yet" altında kalır.
