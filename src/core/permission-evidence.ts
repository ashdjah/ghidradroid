/**
 * Maps manifest permissions to API call evidence in the DEX cross-reference
 * index. Each row answers: which permission is requested, which API would use
 * it, and which project methods call that API. Missing evidence is not proof
 * that the permission is unused (native code, reflection and IPC can use it).
 */

import type { XrefEntry } from './analyze';
import type { LocalizedText } from './method-summary-rules';

export interface PermissionApiRule {
  /** Human-readable API label. */
  label: LocalizedText;
  /** Matched against the target method/field ref key. */
  patterns: readonly RegExp[];
}

export interface PermissionEvidenceRule {
  permission: string;
  label: LocalizedText;
  apis: readonly PermissionApiRule[];
  /** Permission is used through the manifest/system rather than a direct API. */
  manifestOnly?: boolean;
}

export interface PermissionApiHit {
  api: LocalizedText;
  callers: { key: string; label: string }[];
}

export interface PermissionEvidence {
  permission: string;
  label: LocalizedText;
  status: 'found' | 'not-found' | 'manifest-only';
  hits: PermissionApiHit[];
  totalCallers: number;
}

const CONTACTS = /Landroid\/provider\/ContactsContract|Landroid\/provider\/Contacts->/;
const LOCATION = /Landroid\/location\/|Lcom\/google\/android\/gms\/location\/|Landroidx\/core\/location\//;
const CAMERA = /Landroid\/hardware\/Camera|Landroid\/hardware\/camera2\/|Landroidx\/camera\/|Landroid\/media\/MediaRecorder;->setVideo/;
const AUDIO = /Landroid\/media\/(AudioRecord|MediaRecorder)|Landroid\/media\/AudioRecord\$Builder/;
const CALL_LOG = /Landroid\/provider\/CallLog/;
const PHONE_ID = /Landroid\/telephony\/TelephonyManager;->(getDeviceId|getImei|getMeid|getSubscriberId|getSimSerialNumber|getLine1Number|getAllCellInfo|getCellLocation)/;
const OVERLAY = /Landroid\/view\/WindowManager;->addView|Landroid\/provider\/Settings;->canDrawOverlays|TYPE_APPLICATION_OVERLAY|Landroid\/view\/WindowManager\$LayoutParams->type/;
const PACKAGES = /Landroid\/content\/pm\/PackageManager;->(getInstalledPackages|getInstalledApplications|queryIntentActivities|queryIntentServices|getPackagesForUid)|Landroid\/content\/pm\/PackageInstaller/;
const NOTIFICATION_LISTENER = /Landroid\/service\/notification\/NotificationListenerService/;
const BOOT = /BOOT_COMPLETED|Landroid\/content\/Intent;->ACTION_BOOT_COMPLETED/;
const NETWORK = /Ljava\/net\/|Lokhttp3\/|Ljavax\/net\/|Landroid\/net\/|Lcom\/android\/volley\/|Lorg\/apache\/http\//;
const STORAGE = /Landroid\/os\/Environment;->getExternalStorage|Landroid\/provider\/MediaStore|Landroid\/os\/storage\//;
const BIOMETRIC = /Landroidx\/biometric\/|Landroid\/hardware\/biometrics\/|Landroid\/hwb\/fingerprint\//;
const BLUETOOTH = /Landroid\/bluetooth\//;
const ACCESSIBILITY = /Landroid\/accessibilityservice\/|Landroid\/view\/accessibility\/AccessibilityNodeInfo|Landroid\/accessibilityservice\/GestureDescription/;
const OUTGOING_CALL = /ACTION_NEW_OUTGOING_CALL|NEW_OUTGOING_CALL|Landroid\/telephony\/TelephonyManager;->listen/;
const PHONE_NUMBER = /Landroid\/telephony\/TelephonyManager;->(getLine1Number|getMsisdn|getPhoneNumber)/;
const USAGE_STATS = /Landroid\/app\/usage\/UsageStatsManager|Landroid\/app\/AppOpsManager;->(checkOpNoThrow|unsafeCheckOpNoThrow)/;
const RECENT_TASKS = /Landroid\/app\/ActivityManager;->(getRunningTasks|getRecentTasks)/;
const SECURE_SETTINGS = /Landroid\/provider\/Settings\$(Secure|System|Global)->put/;
const WIFI = /Landroid\/net\/wifi\/WifiManager/;
const FOREGROUND = /Landroid\/app\/Service;->startForeground|FOREGROUND_SERVICE_TYPE/;
const BATTERY_OPT = /ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS|Landroid\/os\/PowerManager;->isIgnoringBatteryOptimizations/;
const FULL_SCREEN = /Landroid\/app\/Notification\$Builder;->setFullScreenIntent|Landroid\/app\/Notification;->fullScreenIntent/;
const MMS = /Landroid\/provider\/Telephony\$Sms;->|MMS_RECEIVED|content:\/\/mms|downloadMultimediaMessage/;
const WAP_PUSH = /WAP_PUSH_RECEIVED|Telephony\$Sms/;
const DELETE_PACKAGE = /Landroid\/content\/Intent;->ACTION_DELETE|Landroid\/content\/pm\/PackageInstaller;->uninstall/;
const ADMIN = /Landroid\/app\/admin\/DevicePolicyManager/;
const CALL = /Landroid\/telephony\/TelecomManager;->placeCall|Landroid\/content\/Intent;->ACTION_CALL/;
const ALARM = /Landroid\/app\/AlarmManager;->set(Exact|Repeating|AndAllowWhileIdle|Window)/;

/** Original permission-to-API table used for code evidence. */
export const PERMISSION_EVIDENCE_RULES: readonly PermissionEvidenceRule[] = [
  {
    permission: 'android.permission.SEND_SMS',
    label: { tr: 'SMS gönderme', en: 'Sending SMS' },
    apis: [{ label: { tr: 'SmsManager ile SMS gönderme', en: 'SMS send through SmsManager' }, patterns: [/Landroid\/telephony\/SmsManager;->(sendTextMessage|sendMultipartTextMessage|sendDataMessage)/] }],
  },
  {
    permission: 'android.permission.READ_SMS',
    label: { tr: 'SMS okuma', en: 'Reading SMS' },
    apis: [{ label: { tr: 'SMS içeriği sorgulama', en: 'Querying SMS content' }, patterns: [/Landroid\/provider\/Telephony\$Sms/, /Landroid\/telephony\/SmsMessage;->createFromPdu/, /content:\/\/sms/] }],
  },
  {
    permission: 'android.permission.RECEIVE_SMS',
    label: { tr: 'SMS alma', en: 'Receiving SMS' },
    apis: [{ label: { tr: 'SMS alıcısı', en: 'SMS receiver' }, patterns: [/SMS_RECEIVED|Landroid\/provider\/Telephony\$Sms/] }],
  },
  {
    permission: 'android.permission.READ_CONTACTS',
    label: { tr: 'Kişileri okuma', en: 'Reading contacts' },
    apis: [{ label: { tr: 'Kişi rehberi erişimi', en: 'Contacts provider access' }, patterns: [CONTACTS] }],
  },
  {
    permission: 'android.permission.WRITE_CONTACTS',
    label: { tr: 'Kişileri değiştirme', en: 'Changing contacts' },
    apis: [{ label: { tr: 'Kişi rehberine yazma', en: 'Writing to contacts provider' }, patterns: [CONTACTS] }],
  },
  {
    permission: 'android.permission.ACCESS_FINE_LOCATION',
    label: { tr: 'Kesin konum', en: 'Precise location' },
    apis: [{ label: { tr: 'Konum servisleri', en: 'Location services' }, patterns: [LOCATION] }],
  },
  {
    permission: 'android.permission.ACCESS_COARSE_LOCATION',
    label: { tr: 'Yaklaşık konum', en: 'Approximate location' },
    apis: [{ label: { tr: 'Konum servisleri', en: 'Location services' }, patterns: [LOCATION] }],
  },
  {
    permission: 'android.permission.CAMERA',
    label: { tr: 'Kamera', en: 'Camera' },
    apis: [{ label: { tr: 'Kamera API’leri', en: 'Camera APIs' }, patterns: [CAMERA] }],
  },
  {
    permission: 'android.permission.RECORD_AUDIO',
    label: { tr: 'Mikrofon', en: 'Microphone' },
    apis: [{ label: { tr: 'Ses kaydı API’leri', en: 'Audio recording APIs' }, patterns: [AUDIO] }],
  },
  {
    permission: 'android.permission.READ_CALL_LOG',
    label: { tr: 'Arama kaydı okuma', en: 'Reading call log' },
    apis: [{ label: { tr: 'CallLog sorgulama', en: 'CallLog query' }, patterns: [CALL_LOG] }],
  },
  {
    permission: 'android.permission.WRITE_CALL_LOG',
    label: { tr: 'Arama kaydı yazma', en: 'Writing call log' },
    apis: [{ label: { tr: 'CallLog değiştirme', en: 'CallLog write' }, patterns: [CALL_LOG] }],
  },
  {
    permission: 'android.permission.READ_PHONE_STATE',
    label: { tr: 'Telefon durumu', en: 'Phone state' },
    apis: [{ label: { tr: 'Cihaz/SIM kimlikleri', en: 'Device/SIM identifiers' }, patterns: [PHONE_ID, /Landroid\/telephony\/TelephonyManager;/] }],
  },
  {
    permission: 'android.permission.SYSTEM_ALERT_WINDOW',
    label: { tr: 'Ekran üstünde pencere', en: 'Draw over other apps' },
    apis: [{ label: { tr: 'Kaplama penceresi', en: 'Overlay window' }, patterns: [OVERLAY] }],
  },
  {
    permission: 'android.permission.QUERY_ALL_PACKAGES',
    label: { tr: 'Tüm uygulamaları listeleme', en: 'List all apps' },
    apis: [{ label: { tr: 'Paket yöneticisi sorguları', en: 'Package manager queries' }, patterns: [PACKAGES] }],
  },
  {
    permission: 'android.permission.REQUEST_INSTALL_PACKAGES',
    label: { tr: 'APK kurma', en: 'Install APKs' },
    apis: [{ label: { tr: 'Paket kurulum API’leri', en: 'Package install APIs' }, patterns: [PACKAGES, /Landroid\/content\/pm\/PackageInstaller/] }],
  },
  {
    permission: 'android.permission.POST_NOTIFICATIONS',
    label: { tr: 'Bildirim gösterme', en: 'Post notifications' },
    apis: [{ label: { tr: 'Bildirim yöneticisi', en: 'Notification manager' }, patterns: [/Landroid\/app\/NotificationManager;->notify/] }],
  },
  {
    permission: 'android.permission.INTERNET',
    label: { tr: 'İnternet erişimi', en: 'Internet access' },
    apis: [{ label: { tr: 'Ağ çağrıları', en: 'Network calls' }, patterns: [NETWORK] }],
  },
  {
    permission: 'android.permission.READ_EXTERNAL_STORAGE',
    label: { tr: 'Dış depolama okuma', en: 'Read shared storage' },
    apis: [{ label: { tr: 'Dış depolama/MediaStore erişimi', en: 'External storage/MediaStore access' }, patterns: [STORAGE] }],
  },
  {
    permission: 'android.permission.WRITE_EXTERNAL_STORAGE',
    label: { tr: 'Dış depolama yazma', en: 'Write shared storage' },
    apis: [{ label: { tr: 'Dış depolama/MediaStore erişimi', en: 'External storage/MediaStore access' }, patterns: [STORAGE] }],
  },
  {
    permission: 'android.permission.READ_MEDIA_IMAGES',
    label: { tr: 'Galeri erişimi', en: 'Photo access' },
    apis: [{ label: { tr: 'MediaStore erişimi', en: 'MediaStore access' }, patterns: [/Landroid\/provider\/MediaStore/] }],
  },
  {
    permission: 'android.permission.READ_MEDIA_VIDEO',
    label: { tr: 'Video erişimi', en: 'Video access' },
    apis: [{ label: { tr: 'MediaStore erişimi', en: 'MediaStore access' }, patterns: [/Landroid\/provider\/MediaStore/] }],
  },
  {
    permission: 'android.permission.READ_MEDIA_AUDIO',
    label: { tr: 'Ses dosyası erişimi', en: 'Audio file access' },
    apis: [{ label: { tr: 'MediaStore erişimi', en: 'MediaStore access' }, patterns: [/Landroid\/provider\/MediaStore/] }],
  },
  {
    permission: 'android.permission.USE_BIOMETRIC',
    label: { tr: 'Biyometrik doğrulama', en: 'Biometric authentication' },
    apis: [{ label: { tr: 'Biyometrik API’ler', en: 'Biometric APIs' }, patterns: [BIOMETRIC] }],
  },
  {
    permission: 'android.permission.BLUETOOTH_CONNECT',
    label: { tr: 'Bluetooth bağlantısı', en: 'Bluetooth connection' },
    apis: [{ label: { tr: 'Bluetooth API’leri', en: 'Bluetooth APIs' }, patterns: [BLUETOOTH] }],
  },
  {
    permission: 'android.permission.BLUETOOTH_SCAN',
    label: { tr: 'Bluetooth taraması', en: 'Bluetooth scan' },
    apis: [{ label: { tr: 'Bluetooth API’leri', en: 'Bluetooth APIs' }, patterns: [BLUETOOTH] }],
  },
  {
    permission: 'android.permission.CALL_PHONE',
    label: { tr: 'Telefon araması', en: 'Phone calls' },
    apis: [{ label: { tr: 'Arama başlatma', en: 'Placing calls' }, patterns: [CALL] }],
  },
  {
    permission: 'android.permission.RECEIVE_BOOT_COMPLETED',
    label: { tr: 'Açılışta başlama', en: 'Start at boot' },
    apis: [{ label: { tr: 'Önyükleme alıcısı', en: 'Boot receiver' }, patterns: [BOOT] }],
    manifestOnly: true,
  },
  {
    permission: 'android.permission.BIND_NOTIFICATION_LISTENER_SERVICE',
    label: { tr: 'Bildirim dinleme', en: 'Notification listening' },
    apis: [{ label: { tr: 'Bildirim dinleyici', en: 'Notification listener' }, patterns: [NOTIFICATION_LISTENER] }],
    manifestOnly: true,
  },
  {
    permission: 'android.permission.BIND_DEVICE_ADMIN',
    label: { tr: 'Cihaz yöneticisi', en: 'Device admin' },
    apis: [{ label: { tr: 'Cihaz yöneticisi API’leri', en: 'Device admin APIs' }, patterns: [ADMIN] }],
    manifestOnly: true,
  },
  {
    permission: 'android.permission.SCHEDULE_EXACT_ALARM',
    label: { tr: 'Kesin alarm', en: 'Exact alarm' },
    apis: [{ label: { tr: 'AlarmManager', en: 'AlarmManager' }, patterns: [ALARM] }],
  },
  {
    permission: 'android.permission.USE_EXACT_ALARM',
    label: { tr: 'Kesin alarm', en: 'Exact alarm' },
    apis: [{ label: { tr: 'AlarmManager', en: 'AlarmManager' }, patterns: [ALARM] }],
  },
  {
    permission: 'android.permission.ACCESS_NETWORK_STATE',
    label: { tr: 'Ağ durumu', en: 'Network state' },
    apis: [{ label: { tr: 'Bağlantı yöneticisi', en: 'Connectivity manager' }, patterns: [/Landroid\/net\/(ConnectivityManager|NetworkInfo|NetworkCapabilities)/] }],
  },
  {
    permission: 'android.permission.RECEIVE_MMS',
    label: { tr: 'MMS alma', en: 'Receiving MMS' },
    apis: [{ label: { tr: 'MMS alıcısı', en: 'MMS receiver' }, patterns: [MMS] }],
    manifestOnly: true,
  },
  {
    permission: 'android.permission.RECEIVE_WAP_PUSH',
    label: { tr: 'WAP push alma', en: 'Receiving WAP push' },
    apis: [{ label: { tr: 'WAP push alıcısı', en: 'WAP push receiver' }, patterns: [WAP_PUSH] }],
    manifestOnly: true,
  },
  {
    permission: 'android.permission.WRITE_SECURE_SETTINGS',
    label: { tr: 'Güvenli ayar yazma', en: 'Write secure settings' },
    apis: [{ label: { tr: 'Settings.Secure yazma', en: 'Writing Settings.Secure' }, patterns: [/Landroid\/provider\/Settings\$Secure;->put/] }],
  },
  {
    permission: 'android.permission.BIND_ACCESSIBILITY_SERVICE',
    label: { tr: 'Erişilebilirlik hizmeti', en: 'Accessibility service' },
    apis: [{ label: { tr: 'Erişilebilirlik API’leri', en: 'Accessibility APIs' }, patterns: [ACCESSIBILITY] }],
    manifestOnly: true,
  },
  {
    permission: 'android.permission.PROCESS_OUTGOING_CALLS',
    label: { tr: 'Giden aramaları izleme', en: 'Monitor outgoing calls' },
    apis: [{ label: { tr: 'Giden arama alıcısı', en: 'Outgoing call receiver' }, patterns: [OUTGOING_CALL] }],
    manifestOnly: true,
  },
  {
    permission: 'android.permission.READ_PHONE_NUMBERS',
    label: { tr: 'Telefon numarası okuma', en: 'Read phone numbers' },
    apis: [{ label: { tr: 'Telefon numarası API’leri', en: 'Phone number APIs' }, patterns: [PHONE_NUMBER] }],
  },
  {
    permission: 'android.permission.PACKAGE_USAGE_STATS',
    label: { tr: 'Uygulama kullanımı', en: 'App usage stats' },
    apis: [{ label: { tr: 'Kullanım istatistikleri', en: 'Usage stats APIs' }, patterns: [USAGE_STATS] }],
  },
  {
    permission: 'android.permission.GET_TASKS',
    label: { tr: 'Çalışan görevler', en: 'Running tasks' },
    apis: [{ label: { tr: 'ActivityManager görev sorguları', en: 'ActivityManager task queries' }, patterns: [RECENT_TASKS] }],
  },
  {
    permission: 'android.permission.REQUEST_DELETE_PACKAGES',
    label: { tr: 'Paket silme isteği', en: 'Request package deletion' },
    apis: [{ label: { tr: 'Paket silme API’leri', en: 'Package delete APIs' }, patterns: [DELETE_PACKAGE] }],
  },
  {
    permission: 'android.permission.WRITE_SETTINGS',
    label: { tr: 'Sistem ayarı yazma', en: 'Write system settings' },
    apis: [{ label: { tr: 'Sistem ayarlarını yazma', en: 'Writing system settings' }, patterns: [SECURE_SETTINGS] }],
  },
  {
    permission: 'android.permission.MANAGE_EXTERNAL_STORAGE',
    label: { tr: 'Tüm dosyalara erişim', en: 'All files access' },
    apis: [{ label: { tr: 'Depolama yöneticisi/MediaStore', en: 'Storage manager/MediaStore' }, patterns: [STORAGE] }],
  },
  {
    permission: 'android.permission.ACCESS_WIFI_STATE',
    label: { tr: 'Wi-Fi durumu', en: 'Wi-Fi state' },
    apis: [{ label: { tr: 'Wi-Fi yöneticisi', en: 'Wi-Fi manager' }, patterns: [WIFI] }],
  },
  {
    permission: 'android.permission.CHANGE_WIFI_STATE',
    label: { tr: 'Wi-Fi değiştirme', en: 'Change Wi-Fi state' },
    apis: [{ label: { tr: 'Wi-Fi yapılandırma', en: 'Wi-Fi configuration' }, patterns: [WIFI] }],
  },
  {
    permission: 'android.permission.FOREGROUND_SERVICE',
    label: { tr: 'Ön plan hizmeti', en: 'Foreground service' },
    apis: [{ label: { tr: 'Ön plan servisi başlatma', en: 'Starting a foreground service' }, patterns: [FOREGROUND] }],
  },
  {
    permission: 'android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS',
    label: { tr: 'Pil optimizasyonundan muafiyet', en: 'Ignore battery optimizations' },
    apis: [{ label: { tr: 'Pil optimizasyonu kontrolü', en: 'Battery optimization check' }, patterns: [BATTERY_OPT] }],
  },
  {
    permission: 'android.permission.USE_FULL_SCREEN_INTENT',
    label: { tr: 'Tam ekran bildirim', en: 'Full-screen notification' },
    apis: [{ label: { tr: 'Tam ekran bildirim niyeti', en: 'Full-screen intent' }, patterns: [FULL_SCREEN] }],
  },
];

interface XrefSource {
  all: readonly XrefEntry[];
}

function ruleMatches(rule: PermissionEvidenceRule, permission: string): boolean {
  return rule.permission === permission;
}

/** Builds per-permission API/caller evidence for the given manifest permissions. */
export function buildPermissionEvidence(permissions: readonly string[], xrefs: XrefSource, maxCallersPerApi = 3): PermissionEvidence[] {
  const callEntries = xrefs.all.filter((x) => x.kind === 'call');
  const out: PermissionEvidence[] = [];
  for (const permission of permissions) {
    const rule = PERMISSION_EVIDENCE_RULES.find((r) => ruleMatches(r, permission));
    if (!rule) continue;
    const hits: PermissionApiHit[] = [];
    const seenCallerKeys = new Set<string>();
    let totalCallers = 0;
    for (const apiRule of rule.apis) {
      const matching = callEntries.filter((x) => apiRule.patterns.some((re) => re.test(x.targetKey)));
      if (matching.length === 0) continue;
      const callers: { key: string; label: string }[] = [];
      const localSeen = new Set<string>();
      for (const x of matching) {
        if (localSeen.has(x.fromKey)) continue;
        localSeen.add(x.fromKey);
        seenCallerKeys.add(x.fromKey);
        if (callers.length < maxCallersPerApi) callers.push({ key: x.fromKey, label: x.fromLabel });
      }
      totalCallers = seenCallerKeys.size;
      hits.push({ api: apiRule.label, callers });
      if (hits.length >= 4) break;
    }
    let status: PermissionEvidence['status'];
    if (hits.length > 0) status = 'found';
    else if (rule.manifestOnly) status = 'manifest-only';
    else status = 'not-found';
    out.push({ permission, label: rule.label, status, hits, totalCallers });
  }
  return out;
}

/** Whether a permission is documented in the evidence table. */
export function hasPermissionEvidenceRule(permission: string): boolean {
  return PERMISSION_EVIDENCE_RULES.some((r) => r.permission === permission);
}
