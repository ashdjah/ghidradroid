/**
 * Rules for the original, offline malware-indicator scanner.
 * No third-party scanning engine, code or signature database is used.
 * Android permission/API names are public identifiers; the packer library list
 * is a short list of publicly documented file names (not a signature database).
 *
 * Human-readable rule text is bilingual; `scanFile` picks the active locale.
 */

import type { Locale } from '../i18n/locale';

export type ScanSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type ScanCategory =
  | 'permissions' | 'components' | 'manifest' | 'code' | 'native'
  | 'strings' | 'network' | 'obfuscation' | 'hardening' | 'signature';
export type ScanVerdict = 'clean' | 'low' | 'suspicious' | 'dangerous';

export interface LocalizedText {
  tr: string;
  en: string;
}

/** Picks the localized variant of a rule string. */
export function pickText(text: LocalizedText, locale: Locale): string {
  return text[locale];
}

export const SEVERITY_LABELS: Record<ScanSeverity, string> = {
  critical: 'Kritik', high: 'Yüksek', medium: 'Orta', low: 'Düşük', info: 'Bilgi',
};

export const VERDICT_LABELS: Record<ScanVerdict, string> = {
  clean: 'Belirgin risk yok', low: 'Düşük risk', suspicious: 'Şüpheli', dangerous: 'Yüksek risk',
};

export interface PermissionRule {
  severity: ScanSeverity;
  title: LocalizedText;
  detail: LocalizedText;
}

/** Risky Android permissions. Full names are public Android SDK identifiers. */
export const PERMISSION_RULES: Record<string, PermissionRule> = {
  'android.permission.SEND_SMS': {
    severity: 'high',
    title: { tr: 'SMS gönderme izni', en: 'Send SMS permission' },
    detail: {
      tr: 'Uygulama SMS gönderebilir. Onay kodu ele geçirme, ücretli SMS dolandırıcılığı ve truva atı yayılımında kullanılır.',
      en: 'The app can send SMS messages. Used for OTP interception, premium-rate SMS fraud and Trojan propagation.',
    },
  },
  'android.permission.RECEIVE_SMS': {
    severity: 'high',
    title: { tr: 'SMS alma izni', en: 'Receive SMS permission' },
    detail: {
      tr: 'Gelen SMS ve onay kodları okunabilir. Bankacılık truva atlarının sık istediği izinlerden biridir.',
      en: 'Incoming SMS messages and verification codes can be read. One of the permissions most frequently requested by banking Trojans.',
    },
  },
  'android.permission.READ_SMS': {
    severity: 'high',
    title: { tr: 'SMS okuma izni', en: 'Read SMS permission' },
    detail: {
      tr: 'Kayıtlı SMS ve onay kodları okunabilir.',
      en: 'Stored SMS messages and verification codes can be read.',
    },
  },
  'android.permission.RECEIVE_MMS': {
    severity: 'high',
    title: { tr: 'MMS alma izni', en: 'Receive MMS permission' },
    detail: {
      tr: 'Gelen MMS iletileri okunabilir.',
      en: 'Incoming MMS messages can be read.',
    },
  },
  'android.permission.RECEIVE_WAP_PUSH': {
    severity: 'high',
    title: { tr: 'WAP push alma izni', en: 'Receive WAP push permission' },
    detail: {
      tr: 'WAP push iletileri alınabilir; eski zararlı yazılımlar yapılandırma iletileri için kullanır.',
      en: 'WAP push messages can be received; older malware uses them for configuration messages.',
    },
  },
  'android.permission.REQUEST_INSTALL_PACKAGES': {
    severity: 'high',
    title: { tr: 'APK yükleme izni', en: 'Install APK permission' },
    detail: {
      tr: 'Uygulama başka APK dosyaları kurabilir. İndirilen yükleyiciler ve truva atları bu yolu kullanır.',
      en: 'The app can install other APK files. Downloaders and Trojans use this path.',
    },
  },
  'android.permission.SYSTEM_ALERT_WINDOW': {
    severity: 'high',
    title: { tr: 'Ekran üstü pencere izni', en: 'Overlay window permission' },
    detail: {
      tr: 'Diğer uygulamaların üzerine pencere çizebilir. Sahte giriş ekranı (overlay) ve tıklama hilelerinde kullanılır.',
      en: 'Can draw windows over other apps. Used for fake login screens (overlays) and click tricks.',
    },
  },
  'android.permission.WRITE_SECURE_SETTINGS': {
    severity: 'high',
    title: { tr: 'Güvenli ayar yazma izni', en: 'Write secure settings permission' },
    detail: {
      tr: 'Sistem ayarlarını değiştirebilir. Normal uygulamalara nadiren verilir.',
      en: 'Can change system settings. Rarely granted to normal apps.',
    },
  },
  'android.permission.BIND_ACCESSIBILITY_SERVICE': {
    severity: 'high',
    title: { tr: 'Erişilebilirlik hizmeti izni', en: 'Accessibility service permission' },
    detail: {
      tr: 'Erişilebilirlik hizmeti bağlama izni. Ekranı okuma ve kullanıcı adına eylem yetkisi verir.',
      en: 'Permission to bind an accessibility service. Grants the ability to read the screen and act on behalf of the user.',
    },
  },
  'android.permission.BIND_DEVICE_ADMIN': {
    severity: 'high',
    title: { tr: 'Cihaz yöneticisi izni', en: 'Device administrator permission' },
    detail: {
      tr: 'Cihaz yöneticisi bağlama izni. Kilit ekranı, silme ve politika değiştirme yetkisi verir.',
      en: 'Permission to bind a device administrator. Grants lock screen, wipe and policy change abilities.',
    },
  },
  'android.permission.BIND_NOTIFICATION_LISTENER_SERVICE': {
    severity: 'high',
    title: { tr: 'Bildirim dinleme izni', en: 'Notification listener permission' },
    detail: {
      tr: 'Tüm bildirimleri (banka ve doğrulama kodları dahil) okuyabilir.',
      en: 'Can read all notifications (including bank and verification codes).',
    },
  },
  'android.permission.CALL_PHONE': {
    severity: 'medium',
    title: { tr: 'Telefon arama izni', en: 'Phone call permission' },
    detail: {
      tr: 'Kullanıcı onayı olmadan arama başlatabilir; ücretli numara dolandırıcılığında kullanılır.',
      en: 'Can start calls without user confirmation; used in premium-rate number fraud.',
    },
  },
  'android.permission.READ_CALL_LOG': {
    severity: 'medium',
    title: { tr: 'Arama kaydı okuma izni', en: 'Read call log permission' },
    detail: {
      tr: 'Arama geçmişi okunabilir.',
      en: 'Call history can be read.',
    },
  },
  'android.permission.WRITE_CALL_LOG': {
    severity: 'medium',
    title: { tr: 'Arama kaydı yazma izni', en: 'Write call log permission' },
    detail: {
      tr: 'Arama geçmişi değiştirilebilir.',
      en: 'Call history can be modified.',
    },
  },
  'android.permission.PROCESS_OUTGOING_CALLS': {
    severity: 'medium',
    title: { tr: 'Giden aramaları izleme izni', en: 'Monitor outgoing calls permission' },
    detail: {
      tr: 'Giden aramalar izlenebilir ve değiştirilebilir.',
      en: 'Outgoing calls can be monitored and modified.',
    },
  },
  'android.permission.READ_CONTACTS': {
    severity: 'medium',
    title: { tr: 'Kişileri okuma izni', en: 'Read contacts permission' },
    detail: {
      tr: 'Rehber verileri okunabilir; veri toplama ve yayılım için kullanılır.',
      en: 'Contact data can be read; used for data collection and propagation.',
    },
  },
  'android.permission.WRITE_CONTACTS': {
    severity: 'medium',
    title: { tr: 'Kişileri yazma izni', en: 'Write contacts permission' },
    detail: {
      tr: 'Rehber verileri değiştirilebilir.',
      en: 'Contact data can be modified.',
    },
  },
  'android.permission.RECORD_AUDIO': {
    severity: 'medium',
    title: { tr: 'Mikrofon izni', en: 'Microphone permission' },
    detail: {
      tr: 'Ses kaydı alınabilir; gizli dinleme riski taşır.',
      en: 'Audio can be recorded; carries a risk of covert eavesdropping.',
    },
  },
  'android.permission.CAMERA': {
    severity: 'medium',
    title: { tr: 'Kamera izni', en: 'Camera permission' },
    detail: {
      tr: 'Kamera ve ekran görüntüsü alınabilir.',
      en: 'Camera and screenshots can be captured.',
    },
  },
  'android.permission.ACCESS_FINE_LOCATION': {
    severity: 'medium',
    title: { tr: 'Kesin konum izni', en: 'Precise location permission' },
    detail: {
      tr: 'Konum izlenebilir; casus yazılımlarda kullanılır.',
      en: 'Location can be tracked; used in spyware.',
    },
  },
  'android.permission.ACCESS_COARSE_LOCATION': {
    severity: 'medium',
    title: { tr: 'Yaklaşık konum izni', en: 'Approximate location permission' },
    detail: {
      tr: 'Bölgesel konum öğrenilebilir.',
      en: 'Regional location can be determined.',
    },
  },
  'android.permission.READ_PHONE_STATE': {
    severity: 'medium',
    title: { tr: 'Telefon durumu izni', en: 'Read phone state permission' },
    detail: {
      tr: 'Cihaz ve SIM kimlikleri okunabilir.',
      en: 'Device and SIM identifiers can be read.',
    },
  },
  'android.permission.READ_PHONE_NUMBERS': {
    severity: 'medium',
    title: { tr: 'Telefon numarası okuma izni', en: 'Read phone numbers permission' },
    detail: {
      tr: 'Cihazdaki telefon numaraları okunabilir.',
      en: 'Phone numbers on the device can be read.',
    },
  },
  'android.permission.PACKAGE_USAGE_STATS': {
    severity: 'medium',
    title: { tr: 'Uygulama kullanımı izni', en: 'App usage stats permission' },
    detail: {
      tr: 'Hangi uygulamanın ne zaman açıldığı izlenebilir.',
      en: 'Which app was opened and when can be monitored.',
    },
  },
  'android.permission.QUERY_ALL_PACKAGES': {
    severity: 'medium',
    title: { tr: 'Tüm paketleri sorgulama izni', en: 'Query all packages permission' },
    detail: {
      tr: 'Cihazdaki tüm uygulamalar listelenebilir; hedefleme için kullanılır.',
      en: 'All apps on the device can be listed; used for targeting.',
    },
  },
  'android.permission.GET_TASKS': {
    severity: 'medium',
    title: { tr: 'Çalışan görevleri görme izni', en: 'View running tasks permission' },
    detail: {
      tr: 'Açık uygulamalar izlenebilir.',
      en: 'Open apps can be monitored.',
    },
  },
  'android.permission.REQUEST_DELETE_PACKAGES': {
    severity: 'medium',
    title: { tr: 'Paket silme izni', en: 'Request package deletion permission' },
    detail: {
      tr: 'Uygulama kaldırma isteği başlatabilir.',
      en: 'The app can start app uninstall requests.',
    },
  },
  'android.permission.WRITE_SETTINGS': {
    severity: 'medium',
    title: { tr: 'Sistem ayarı yazma izni', en: 'Write system settings permission' },
    detail: {
      tr: 'Bazı sistem ayarları değiştirilebilir.',
      en: 'Some system settings can be changed.',
    },
  },
  'android.permission.READ_EXTERNAL_STORAGE': {
    severity: 'medium',
    title: { tr: 'Depolama okuma izni', en: 'Read storage permission' },
    detail: {
      tr: 'Paylaşılan depolama dosyaları okunabilir.',
      en: 'Shared storage files can be read.',
    },
  },
  'android.permission.WRITE_EXTERNAL_STORAGE': {
    severity: 'medium',
    title: { tr: 'Depolama yazma izni', en: 'Write storage permission' },
    detail: {
      tr: 'Paylaşılan depolamaya dosya yazılabilir.',
      en: 'Files can be written to shared storage.',
    },
  },
  'android.permission.MANAGE_EXTERNAL_STORAGE': {
    severity: 'medium',
    title: { tr: 'Tüm dosyalara erişim izni', en: 'All files access permission' },
    detail: {
      tr: 'Tüm paylaşılan depolama dosyaları okunabilir ve değiştirilebilir.',
      en: 'All shared storage files can be read and modified.',
    },
  },
  'android.permission.RECEIVE_BOOT_COMPLETED': {
    severity: 'low',
    title: { tr: 'Önyüklemede başlama izni', en: 'Start at boot permission' },
    detail: {
      tr: 'Cihaz açıldığında uygulama kendini başlatabilir; kalıcılık için kullanılır.',
      en: 'The app can start itself when the device powers on; used for persistence.',
    },
  },
  'android.permission.READ_MEDIA_IMAGES': {
    severity: 'low',
    title: { tr: 'Görsel okuma izni', en: 'Read images permission' },
    detail: {
      tr: 'Galerideki görseller okunabilir.',
      en: 'Images in the gallery can be read.',
    },
  },
  'android.permission.READ_MEDIA_VIDEO': {
    severity: 'low',
    title: { tr: 'Video okuma izni', en: 'Read video permission' },
    detail: {
      tr: 'Galerideki videolar okunabilir.',
      en: 'Videos in the gallery can be read.',
    },
  },
  'android.permission.READ_MEDIA_AUDIO': {
    severity: 'low',
    title: { tr: 'Ses dosyası okuma izni', en: 'Read audio files permission' },
    detail: {
      tr: 'Cihazdaki ses dosyaları okunabilir.',
      en: 'Audio files on the device can be read.',
    },
  },
};

/** Permissions that are not risky by themselves but worth showing as information. */
export const INFO_PERMISSIONS: Record<string, LocalizedText> = {
  'android.permission.INTERNET': { tr: 'internet erişimi (veri gönderebilir)', en: 'internet access (can send data)' },
  'android.permission.ACCESS_NETWORK_STATE': { tr: 'ağ durumu', en: 'network state' },
  'android.permission.ACCESS_WIFI_STATE': { tr: 'Wi-Fi durumu', en: 'Wi-Fi state' },
  'android.permission.CHANGE_WIFI_STATE': { tr: 'Wi-Fi değiştirme', en: 'change Wi-Fi state' },
  'android.permission.FOREGROUND_SERVICE': { tr: 'ön plan hizmeti', en: 'foreground service' },
  'android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS': { tr: 'pil optimizasyonundan muaf olma', en: 'exemption from battery optimization' },
  'android.permission.SCHEDULE_EXACT_ALARM': { tr: 'tam zamanlı alarm', en: 'exact alarms' },
  'android.permission.USE_FULL_SCREEN_INTENT': { tr: 'tam ekran bildirim', en: 'full-screen notifications' },
  'android.permission.POST_NOTIFICATIONS': { tr: 'bildirim gösterme', en: 'show notifications' },
};

export interface ApiMatcher {
  id: string;
  severity: ScanSeverity;
  title: LocalizedText;
  detail: LocalizedText;
  /** class descriptor -> method names (all public Android/Java identifiers). */
  methods: Record<string, string[]>;
  /** class descriptors that are enough to signal use. */
  types: string[];
}

export const API_MATCHERS: ApiMatcher[] = [
  {
    id: 'api-dynamic-loading', severity: 'high',
    title: { tr: 'Dinamik kod yükleme API\'si', en: 'Dynamic code loading API' },
    detail: {
      tr: 'DexClassLoader, InMemoryDexClassLoader veya DexFile.loadDex kullanılıyor. Uygulama çalışma zamanında DEX yükleyebilir; zararlı kod gizlemede ve eklenti sistemlerinde görülür.',
      en: 'DexClassLoader, InMemoryDexClassLoader or DexFile.loadDex is used. The app can load DEX at runtime; seen in malware code hiding and plugin systems.',
    },
    methods: {
      'Ldalvik/system/DexClassLoader;': ['<init>'],
      'Ldalvik/system/InMemoryDexClassLoader;': ['<init>'],
      'Ldalvik/system/DexFile;': ['loadDex', 'loadClass'],
    },
    types: ['Ldalvik/system/DexClassLoader;', 'Ldalvik/system/InMemoryDexClassLoader;'],
  },
  {
    id: 'api-command-exec', severity: 'high',
    title: { tr: 'Komut çalıştırma API\'si', en: 'Command execution API' },
    detail: {
      tr: 'Runtime.exec veya ProcessBuilder.start ile işletim sistemi komutu çalıştırılıyor. Normal uygulamalarda nadirdir; root araçları ve zararlı yazılımlar kullanır.',
      en: 'An operating system command is executed through Runtime.exec or ProcessBuilder.start. Rare in normal apps; used by root tools and malware.',
    },
    methods: { 'Ljava/lang/Runtime;': ['exec'], 'Ljava/lang/ProcessBuilder;': ['start'] },
    types: [],
  },
  {
    id: 'api-sms-send', severity: 'high',
    title: { tr: 'SMS gönderme API\'si', en: 'SMS sending API' },
    detail: {
      tr: 'SmsManager ile SMS gönderen kod var. Manifest izniyle birlikte onay kodu ele geçirme veya ücretli SMS dolandırıcılığında kullanılabilir.',
      en: 'Code sends SMS through SmsManager. Combined with the manifest permission, it can be used for OTP interception or premium-rate SMS fraud.',
    },
    methods: {
      'Landroid/telephony/SmsManager;': ['sendTextMessage', 'sendMultipartTextMessage', 'sendDataMessage'],
      'Landroid/telephony/gsm/SmsManager;': ['sendTextMessage', 'sendMultipartTextMessage', 'sendDataMessage'],
    },
    types: [],
  },
  {
    id: 'api-telephony-ids', severity: 'medium',
    title: { tr: 'Telefon/kimlik bilgisi API\'leri', en: 'Telephony/identity API usage' },
    detail: {
      tr: 'TelephonyManager cihaz kimliği veya SIM bilgisi okuyor. Cihaz parmak izi ve hedefleme için kullanılır; meşru uygulamalar da kullanır.',
      en: 'TelephonyManager reads device identifiers or SIM information. Used for device fingerprinting and targeting; legitimate apps also use it.',
    },
    methods: {
      'Landroid/telephony/TelephonyManager;': ['getDeviceId', 'getImei', 'getMeid', 'getSubscriberId', 'getSimSerialNumber', 'getLine1Number', 'getIccSerialNumber'],
    },
    types: [],
  },
  {
    id: 'api-media-capture', severity: 'medium',
    title: { tr: 'Kamera/mikrofon API\'leri', en: 'Camera/microphone APIs' },
    detail: {
      tr: 'Kamera veya mikrofon kaydı için API kullanılıyor. İzinlerle birlikte gizli kayıt riski oluşturur; meşru uygulamalar da kullanır.',
      en: 'APIs for camera or microphone recording are used. With permissions, this creates a risk of covert recording; legitimate apps also use them.',
    },
    methods: {
      'Landroid/media/MediaRecorder;': ['start'],
      'Landroid/media/AudioRecord;': ['startRecording'],
      'Landroid/hardware/Camera;': ['open', 'takePicture'],
      'Landroid/hardware/camera2/CameraManager;': ['openCamera'],
    },
    types: ['Landroid/media/MediaRecorder;', 'Landroid/media/AudioRecord;', 'Landroid/hardware/Camera;', 'Landroid/hardware/camera2/CameraManager;'],
  },
  {
    id: 'api-accessibility', severity: 'medium',
    title: { tr: 'Erişilebilirlik API\'leri', en: 'Accessibility APIs' },
    detail: {
      tr: 'AccessibilityService veya AccessibilityNodeInfo ile ekran içeriğini okuma/eylem API\'leri kullanılıyor. Bankacılık truva atlarının sık kullandığı bir yetkidir.',
      en: 'APIs that read screen content or perform actions through AccessibilityService or AccessibilityNodeInfo are used. A permission frequently used by banking Trojans.',
    },
    methods: { 'Landroid/view/accessibility/AccessibilityNodeInfo;': ['performAction', 'getText', 'getChild'] },
    types: ['Landroid/accessibilityservice/AccessibilityService;'],
  },
  {
    id: 'api-reflection', severity: 'low',
    title: { tr: 'Yansıma (reflection) kullanımı', en: 'Reflection usage' },
    detail: {
      tr: 'Class.forName, Method.invoke veya ClassLoader.loadClass gibi yansıma API\'leri var. Çerçeveler ve kitaplıklar sık kullanır; gizleme veya atlatma amacıyla da kullanılabilir.',
      en: 'Reflection APIs such as Class.forName, Method.invoke or ClassLoader.loadClass are present. Frameworks and libraries use them often; they can also be used for hiding or evasion.',
    },
    methods: {
      'Ljava/lang/Class;': ['forName', 'getDeclaredMethod', 'getMethod', 'getDeclaredField', 'getField'],
      'Ljava/lang/reflect/Method;': ['invoke'],
      'Ljava/lang/reflect/Constructor;': ['newInstance'],
      'Ljava/lang/ClassLoader;': ['loadClass'],
    },
    types: [],
  },
  {
    id: 'api-crypto', severity: 'low',
    title: { tr: 'Şifreleme API\'si', en: 'Cryptography API' },
    detail: {
      tr: 'Cipher.doFinal ile şifreleme kullanılıyor. Meşru uygulamalar veri korumak için kullanır; fidye yazılımları da dosyaları şifrelemek için kullanır.',
      en: 'Encryption is used through Cipher.doFinal. Legitimate apps use it to protect data; ransomware also uses it to encrypt files.',
    },
    methods: { 'Ljavax/crypto/Cipher;': ['doFinal'] },
    types: [],
  },
  {
    id: 'api-debugger-check', severity: 'low',
    title: { tr: 'Hata ayıklayıcı/analiz kontrolü', en: 'Debugger/analysis check' },
    detail: {
      tr: 'Debug.isDebuggerConnected veya Debug.waitForDebugger çağrılıyor. Anti-analiz davranışı olabilir; bazı uygulamalar güvenlik veya günlük amaçlı kullanır.',
      en: 'Debug.isDebuggerConnected or Debug.waitForDebugger is called. This may be anti-analysis behavior; some apps use it for security or logging.',
    },
    methods: { 'Landroid/os/Debug;': ['isDebuggerConnected', 'waitForDebugger'] },
    types: [],
  },
];

/** Lower-case substrings that hint at root, instrumentation or anti-analysis. */
export const SUSPICIOUS_STRINGS: { needle: string; label: LocalizedText }[] = [
  { needle: '/system/bin/su', label: { tr: 'root shell yolu', en: 'root shell path' } },
  { needle: '/system/xbin/su', label: { tr: 'root shell yolu', en: 'root shell path' } },
  { needle: 'frida-server', label: { tr: 'Frida sunucusu', en: 'Frida server' } },
  { needle: 'frida-agent', label: { tr: 'Frida ajanı', en: 'Frida agent' } },
  { needle: 'magisk', label: { tr: 'Magisk', en: 'Magisk' } },
  { needle: 'xposedbridge', label: { tr: 'Xposed', en: 'Xposed' } },
  { needle: 'de.robv.android.xposed', label: { tr: 'Xposed', en: 'Xposed' } },
  { needle: 'com.saurik.substrate', label: { tr: 'Substrate', en: 'Substrate' } },
  { needle: 'ld_preload', label: { tr: 'LD_PRELOAD', en: 'LD_PRELOAD' } },
  { needle: 'chmod 777', label: { tr: 'chmod 777', en: 'chmod 777' } },
  { needle: 'pm install', label: { tr: 'pm install komutu', en: 'pm install command' } },
  { needle: 'pm grant', label: { tr: 'pm grant komutu', en: 'pm grant command' } },
  { needle: 'appops set', label: { tr: 'appops set komutu', en: 'appops set command' } },
];

/** Publicly documented packer / app-hardening library file names (partial list). */
export const PACKER_LIBS = new Set<string>([
  'libjiagu.so', 'libjiagu_art.so', 'libjiagu_a64.so', 'libjiagu_x86.so',
  'libshell.so', 'libshellx.so', 'libdexhelper.so', 'libmobisec.so',
  'libprotectclass.so', 'libnesec.so', 'libnqshield.so', 'libsecshell.so',
  'libsgmain.so', 'libsgmiddleware.so', 'libexec.so', 'libexecmain.so',
  'libbaiduprotect.so',
]);

export interface ElfImportRule {
  id: string;
  severity: ScanSeverity;
  title: LocalizedText;
  detail: LocalizedText;
  names: string[];
}

export const ELF_IMPORT_RULES: ElfImportRule[] = [
  {
    id: 'elf-injection', severity: 'high',
    title: { tr: 'Süreç belleği / süreç izleme sembolleri', en: 'Process memory / process tracing symbols' },
    detail: {
      tr: 'ptrace veya process_vm_* içe aktarılıyor. Başka süreçlerin belleğine erişim, hata ayıklama veya kod enjeksiyonu için kullanılır.',
      en: 'ptrace or process_vm_* is imported. Used to access other processes\' memory, for debugging or code injection.',
    },
    names: ['ptrace', 'process_vm_readv', 'process_vm_writev'],
  },
  {
    id: 'elf-exec', severity: 'medium',
    title: { tr: 'Komut çalıştırma sembolleri', en: 'Command execution symbols' },
    detail: {
      tr: 'system, popen veya exec* aile çağrıları içe aktarılıyor. Kabuk komutu çalıştıran yerel kod zararlı olabilir; bazı meşru kütüphaneler de kullanır.',
      en: 'system, popen or exec* family calls are imported. Native code that runs shell commands can be malicious; some legitimate libraries also use them.',
    },
    names: ['system', 'popen', 'execve', 'execl', 'execv', 'execvp', 'execlp', 'posix_spawn', 'posix_spawnp'],
  },
  {
    id: 'elf-network', severity: 'low',
    title: { tr: 'Ağ sembolleri', en: 'Network symbols' },
    detail: {
      tr: 'socket, connect veya send gibi ağ çağrıları içe aktarılıyor. Yerel kütüphanenin ağ erişimi olabilir.',
      en: 'Network calls such as socket, connect or send are imported. The native library may have network access.',
    },
    names: ['socket', 'connect', 'bind', 'listen', 'accept', 'send', 'sendto', 'recv', 'recvfrom', 'getaddrinfo'],
  },
  {
    id: 'elf-dynamic', severity: 'low',
    title: { tr: 'Dinamik yükleme / bellek koruması', en: 'Dynamic loading / memory protection' },
    detail: {
      tr: 'dlopen, dlsym, android_dlopen_ext veya mprotect içe aktarılıyor. Çalışma zamanında kod yükleme veya çalıştırılabilir bellek oluşturma için kullanılabilir; JIT ve eklenti sistemleri de kullanır.',
      en: 'dlopen, dlsym, android_dlopen_ext or mprotect is imported. Can be used for runtime code loading or creating executable memory; JIT and plugin systems also use them.',
    },
    names: ['dlopen', 'dlsym', 'android_dlopen_ext', 'mprotect'],
  },
];
