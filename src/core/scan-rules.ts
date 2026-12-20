/**
 * Rules for the original, offline malware-indicator scanner.
 * No third-party scanning engine, code or signature database is used.
 * Android permission/API names are public identifiers; the packer library list
 * is a short list of publicly documented file names (not a signature database).
 */

export type ScanSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type ScanCategory =
  | 'permissions' | 'components' | 'manifest' | 'code' | 'native'
  | 'strings' | 'network' | 'obfuscation' | 'hardening';
export type ScanVerdict = 'clean' | 'low' | 'suspicious' | 'dangerous';

export const SEVERITY_LABELS: Record<ScanSeverity, string> = {
  critical: 'Kritik', high: 'Yüksek', medium: 'Orta', low: 'Düşük', info: 'Bilgi',
};

export const VERDICT_LABELS: Record<ScanVerdict, string> = {
  clean: 'Belirgin risk yok', low: 'Düşük risk', suspicious: 'Şüpheli', dangerous: 'Yüksek risk',
};

export interface PermissionRule {
  severity: ScanSeverity;
  title: string;
  detail: string;
}

/** Risky Android permissions. Full names are public Android SDK identifiers. */
export const PERMISSION_RULES: Record<string, PermissionRule> = {
  'android.permission.SEND_SMS': { severity: 'high', title: 'SMS gönderme izni', detail: 'Uygulama SMS gönderebilir. Onay kodu ele geçirme, ücretli SMS dolandırıcılığı ve truva atı yayılımında kullanılır.' },
  'android.permission.RECEIVE_SMS': { severity: 'high', title: 'SMS alma izni', detail: 'Gelen SMS ve onay kodları okunabilir. Bankacılık truva atlarının sık istediği izinlerden biridir.' },
  'android.permission.READ_SMS': { severity: 'high', title: 'SMS okuma izni', detail: 'Kayıtlı SMS ve onay kodları okunabilir.' },
  'android.permission.RECEIVE_MMS': { severity: 'high', title: 'MMS alma izni', detail: 'Gelen MMS iletileri okunabilir.' },
  'android.permission.RECEIVE_WAP_PUSH': { severity: 'high', title: 'WAP push alma izni', detail: 'WAP push iletileri alınabilir; eski zararlı yazılımlar yapılandırma iletileri için kullanır.' },
  'android.permission.REQUEST_INSTALL_PACKAGES': { severity: 'high', title: 'APK yükleme izni', detail: 'Uygulama başka APK dosyaları kurabilir. İndirilen yükleyiciler ve truva atları bu yolu kullanır.' },
  'android.permission.SYSTEM_ALERT_WINDOW': { severity: 'high', title: 'Ekran üstü pencere izni', detail: 'Diğer uygulamaların üzerine pencere çizebilir. Sahte giriş ekranı (overlay) ve tıklama hilelerinde kullanılır.' },
  'android.permission.WRITE_SECURE_SETTINGS': { severity: 'high', title: 'Güvenli ayar yazma izni', detail: 'Sistem ayarlarını değiştirebilir. Normal uygulamalara nadiren verilir.' },
  'android.permission.BIND_ACCESSIBILITY_SERVICE': { severity: 'high', title: 'Erişilebilirlik hizmeti izni', detail: 'Erişilebilirlik hizmeti bağlama izni. Ekranı okuma ve kullanıcı adına eylem yetkisi verir.' },
  'android.permission.BIND_DEVICE_ADMIN': { severity: 'high', title: 'Cihaz yöneticisi izni', detail: 'Cihaz yöneticisi bağlama izni. Kilit ekranı, silme ve politika değiştirme yetkisi verir.' },
  'android.permission.BIND_NOTIFICATION_LISTENER_SERVICE': { severity: 'high', title: 'Bildirim dinleme izni', detail: 'Tüm bildirimleri (banka ve doğrulama kodları dahil) okuyabilir.' },
  'android.permission.CALL_PHONE': { severity: 'medium', title: 'Telefon arama izni', detail: 'Kullanıcı onayı olmadan arama başlatabilir; ücretli numara dolandırıcılığında kullanılır.' },
  'android.permission.READ_CALL_LOG': { severity: 'medium', title: 'Arama kaydı okuma izni', detail: 'Arama geçmişi okunabilir.' },
  'android.permission.WRITE_CALL_LOG': { severity: 'medium', title: 'Arama kaydı yazma izni', detail: 'Arama geçmişi değiştirilebilir.' },
  'android.permission.PROCESS_OUTGOING_CALLS': { severity: 'medium', title: 'Giden aramaları izleme izni', detail: 'Giden aramalar izlenebilir ve değiştirilebilir.' },
  'android.permission.READ_CONTACTS': { severity: 'medium', title: 'Kişileri okuma izni', detail: 'Rehber verileri okunabilir; veri toplama ve yayılım için kullanılır.' },
  'android.permission.WRITE_CONTACTS': { severity: 'medium', title: 'Kişileri yazma izni', detail: 'Rehber verileri değiştirilebilir.' },
  'android.permission.RECORD_AUDIO': { severity: 'medium', title: 'Mikrofon izni', detail: 'Ses kaydı alınabilir; gizli dinleme riski taşır.' },
  'android.permission.CAMERA': { severity: 'medium', title: 'Kamera izni', detail: 'Kamera ve ekran görüntüsü alınabilir.' },
  'android.permission.ACCESS_FINE_LOCATION': { severity: 'medium', title: 'Kesin konum izni', detail: 'Konum izlenebilir; casus yazılımlarda kullanılır.' },
  'android.permission.ACCESS_COARSE_LOCATION': { severity: 'medium', title: 'Yaklaşık konum izni', detail: 'Bölgesel konum öğrenilebilir.' },
  'android.permission.READ_PHONE_STATE': { severity: 'medium', title: 'Telefon durumu izni', detail: 'Cihaz ve SIM kimlikleri okunabilir.' },
  'android.permission.READ_PHONE_NUMBERS': { severity: 'medium', title: 'Telefon numarası okuma izni', detail: 'Cihazdaki telefon numaraları okunabilir.' },
  'android.permission.PACKAGE_USAGE_STATS': { severity: 'medium', title: 'Uygulama kullanımı izni', detail: 'Hangi uygulamanın ne zaman açıldığı izlenebilir.' },
  'android.permission.QUERY_ALL_PACKAGES': { severity: 'medium', title: 'Tüm paketleri sorgulama izni', detail: 'Cihazdaki tüm uygulamalar listelenebilir; hedefleme için kullanılır.' },
  'android.permission.GET_TASKS': { severity: 'medium', title: 'Çalışan görevleri görme izni', detail: 'Açık uygulamalar izlenebilir.' },
  'android.permission.REQUEST_DELETE_PACKAGES': { severity: 'medium', title: 'Paket silme izni', detail: 'Uygulama kaldırma isteği başlatabilir.' },
  'android.permission.WRITE_SETTINGS': { severity: 'medium', title: 'Sistem ayarı yazma izni', detail: 'Bazı sistem ayarları değiştirilebilir.' },
  'android.permission.READ_EXTERNAL_STORAGE': { severity: 'medium', title: 'Depolama okuma izni', detail: 'Paylaşılan depolama dosyaları okunabilir.' },
  'android.permission.WRITE_EXTERNAL_STORAGE': { severity: 'medium', title: 'Depolama yazma izni', detail: 'Paylaşılan depolamaya dosya yazılabilir.' },
  'android.permission.MANAGE_EXTERNAL_STORAGE': { severity: 'medium', title: 'Tüm dosyalara erişim izni', detail: 'Tüm paylaşılan depolama dosyaları okunabilir ve değiştirilebilir.' },
  'android.permission.RECEIVE_BOOT_COMPLETED': { severity: 'low', title: 'Önyüklemede başlama izni', detail: 'Cihaz açıldığında uygulama kendini başlatabilir; kalıcılık için kullanılır.' },
  'android.permission.READ_MEDIA_IMAGES': { severity: 'low', title: 'Görsel okuma izni', detail: 'Galerideki görseller okunabilir.' },
  'android.permission.READ_MEDIA_VIDEO': { severity: 'low', title: 'Video okuma izni', detail: 'Galerideki videolar okunabilir.' },
  'android.permission.READ_MEDIA_AUDIO': { severity: 'low', title: 'Ses dosyası okuma izni', detail: 'Cihazdaki ses dosyaları okunabilir.' },
};

/** Permissions that are not risky by themselves but worth showing as information. */
export const INFO_PERMISSIONS: Record<string, string> = {
  'android.permission.INTERNET': 'internet erişimi (veri gönderebilir)',
  'android.permission.ACCESS_NETWORK_STATE': 'ağ durumu',
  'android.permission.ACCESS_WIFI_STATE': 'Wi-Fi durumu',
  'android.permission.CHANGE_WIFI_STATE': 'Wi-Fi değiştirme',
  'android.permission.FOREGROUND_SERVICE': 'ön plan hizmeti',
  'android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS': 'pil optimizasyonundan muaf olma',
  'android.permission.SCHEDULE_EXACT_ALARM': 'tam zamanlı alarm',
  'android.permission.USE_FULL_SCREEN_INTENT': 'tam ekran bildirim',
  'android.permission.POST_NOTIFICATIONS': 'bildirim gösterme',
};

export interface ApiMatcher {
  id: string;
  severity: ScanSeverity;
  title: string;
  detail: string;
  /** class descriptor -> method names (all public Android/Java identifiers). */
  methods: Record<string, string[]>;
  /** class descriptors that are enough to signal use. */
  types: string[];
}

export const API_MATCHERS: ApiMatcher[] = [
  {
    id: 'api-dynamic-loading', severity: 'high',
    title: 'Dinamik kod yükleme API\'si',
    detail: 'DexClassLoader, InMemoryDexClassLoader veya DexFile.loadDex kullanılıyor. Uygulama çalışma zamanında DEX yükleyebilir; zararlı kod gizlemede ve eklenti sistemlerinde görülür.',
    methods: {
      'Ldalvik/system/DexClassLoader;': ['<init>'],
      'Ldalvik/system/InMemoryDexClassLoader;': ['<init>'],
      'Ldalvik/system/DexFile;': ['loadDex', 'loadClass'],
    },
    types: ['Ldalvik/system/DexClassLoader;', 'Ldalvik/system/InMemoryDexClassLoader;'],
  },
  {
    id: 'api-command-exec', severity: 'high',
    title: 'Komut çalıştırma API\'si',
    detail: 'Runtime.exec veya ProcessBuilder.start ile işletim sistemi komutu çalıştırılıyor. Normal uygulamalarda nadirdir; root araçları ve zararlı yazılımlar kullanır.',
    methods: { 'Ljava/lang/Runtime;': ['exec'], 'Ljava/lang/ProcessBuilder;': ['start'] },
    types: [],
  },
  {
    id: 'api-sms-send', severity: 'high',
    title: 'SMS gönderme API\'si',
    detail: 'SmsManager ile SMS gönderen kod var. Manifest izniyle birlikte onay kodu ele geçirme veya ücretli SMS dolandırıcılığında kullanılabilir.',
    methods: {
      'Landroid/telephony/SmsManager;': ['sendTextMessage', 'sendMultipartTextMessage', 'sendDataMessage'],
      'Landroid/telephony/gsm/SmsManager;': ['sendTextMessage', 'sendMultipartTextMessage', 'sendDataMessage'],
    },
    types: [],
  },
  {
    id: 'api-telephony-ids', severity: 'medium',
    title: 'Telefon/kimlik bilgisi API\'leri',
    detail: 'TelephonyManager cihaz kimliği veya SIM bilgisi okuyor. Cihaz parmak izi ve hedefleme için kullanılır; meşru uygulamalar da kullanır.',
    methods: {
      'Landroid/telephony/TelephonyManager;': ['getDeviceId', 'getImei', 'getMeid', 'getSubscriberId', 'getSimSerialNumber', 'getLine1Number', 'getIccSerialNumber'],
    },
    types: [],
  },
  {
    id: 'api-media-capture', severity: 'medium',
    title: 'Kamera/mikrofon API\'leri',
    detail: 'Kamera veya mikrofon kaydı için API kullanılıyor. İzinlerle birlikte gizli kayıt riski oluşturur; meşru uygulamalar da kullanır.',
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
    title: 'Erişilebilirlik API\'leri',
    detail: 'AccessibilityService veya AccessibilityNodeInfo ile ekran içeriğini okuma/eylem API\'leri kullanılıyor. Bankacılık truva atlarının sık kullandığı bir yetkidir.',
    methods: { 'Landroid/view/accessibility/AccessibilityNodeInfo;': ['performAction', 'getText', 'getChild'] },
    types: ['Landroid/accessibilityservice/AccessibilityService;'],
  },
  {
    id: 'api-reflection', severity: 'low',
    title: 'Yansıma (reflection) kullanımı',
    detail: 'Class.forName, Method.invoke veya ClassLoader.loadClass gibi yansıma API\'leri var. Çerçeveler ve kitaplıklar sık kullanır; gizleme veya atlatma amacıyla da kullanılabilir.',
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
    title: 'Şifreleme API\'si',
    detail: 'Cipher.doFinal ile şifreleme kullanılıyor. Meşru uygulamalar veri korumak için kullanır; fidye yazılımları da dosyaları şifrelemek için kullanır.',
    methods: { 'Ljavax/crypto/Cipher;': ['doFinal'] },
    types: [],
  },
  {
    id: 'api-debugger-check', severity: 'low',
    title: 'Hata ayıklayıcı/analiz kontrolü',
    detail: 'Debug.isDebuggerConnected veya Debug.waitForDebugger çağrılıyor. Anti-analiz davranışı olabilir; bazı uygulamalar güvenlik veya günlük amaçlı kullanır.',
    methods: { 'Landroid/os/Debug;': ['isDebuggerConnected', 'waitForDebugger'] },
    types: [],
  },
];

/** Lower-case substrings that hint at root, instrumentation or anti-analysis. */
export const SUSPICIOUS_STRINGS: { needle: string; label: string }[] = [
  { needle: '/system/bin/su', label: 'root shell yolu' },
  { needle: '/system/xbin/su', label: 'root shell yolu' },
  { needle: 'frida-server', label: 'Frida sunucusu' },
  { needle: 'frida-agent', label: 'Frida ajanı' },
  { needle: 'magisk', label: 'Magisk' },
  { needle: 'xposedbridge', label: 'Xposed' },
  { needle: 'de.robv.android.xposed', label: 'Xposed' },
  { needle: 'com.saurik.substrate', label: 'Substrate' },
  { needle: 'ld_preload', label: 'LD_PRELOAD' },
  { needle: 'chmod 777', label: 'chmod 777' },
  { needle: 'pm install', label: 'pm install komutu' },
  { needle: 'pm grant', label: 'pm grant komutu' },
  { needle: 'appops set', label: 'appops set komutu' },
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
  title: string;
  detail: string;
  names: string[];
}

export const ELF_IMPORT_RULES: ElfImportRule[] = [
  {
    id: 'elf-injection', severity: 'high',
    title: 'Süreç belleği / süreç izleme sembolleri',
    detail: 'ptrace veya process_vm_* içe aktarılıyor. Başka süreçlerin belleğine erişim, hata ayıklama veya kod enjeksiyonu için kullanılır.',
    names: ['ptrace', 'process_vm_readv', 'process_vm_writev'],
  },
  {
    id: 'elf-exec', severity: 'medium',
    title: 'Komut çalıştırma sembolleri',
    detail: 'system, popen veya exec* aile çağrıları içe aktarılıyor. Kabuk komutu çalıştıran yerel kod zararlı olabilir; bazı meşru kütüphaneler de kullanır.',
    names: ['system', 'popen', 'execve', 'execl', 'execv', 'execvp', 'execlp', 'posix_spawn', 'posix_spawnp'],
  },
  {
    id: 'elf-network', severity: 'low',
    title: 'Ağ sembolleri',
    detail: 'socket, connect veya send gibi ağ çağrıları içe aktarılıyor. Yerel kütüphanenin ağ erişimi olabilir.',
    names: ['socket', 'connect', 'bind', 'listen', 'accept', 'send', 'sendto', 'recv', 'recvfrom', 'getaddrinfo'],
  },
  {
    id: 'elf-dynamic', severity: 'low',
    title: 'Dinamik yükleme / bellek koruması',
    detail: 'dlopen, dlsym, android_dlopen_ext veya mprotect içe aktarılıyor. Çalışma zamanında kod yükleme veya çalıştırılabilir bellek oluşturma için kullanılabilir; JIT ve eklenti sistemleri de kullanır.',
    names: ['dlopen', 'dlsym', 'android_dlopen_ext', 'mprotect'],
  },
];
