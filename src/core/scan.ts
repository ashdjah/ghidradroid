/**
 * Original heuristic malware-indicator scanner for SmaliAtlas.
 * It looks at manifest permissions/components, DEX API references, ELF imports,
 * hardening flags and embedded strings. It is not an antivirus engine and does
 * not use ClamAV, YARA or any third-party signature database.
 *
 * All generated text is localized (Turkish / English) through the `locale`
 * argument of `scanFile`.
 */

import { formatNumber, getLocale, type Locale } from '../i18n/locale';
import {
  API_MATCHERS, ELF_IMPORT_RULES, INFO_PERMISSIONS, PACKER_LIBS, PERMISSION_RULES, SUSPICIOUS_STRINGS,
  pickText, type ScanCategory, type ScanSeverity, type ScanVerdict,
} from './scan-rules';
import {
  DROPPER_FAMILIES, DROPPER_SIGNATURE_SEVERITY, DROPPER_SIGNATURES, DROPPER_SOURCES,
  dropperRoleLabel, matchDropperSignatures, type DropperMatch, type DropperRole,
} from './dropper-signatures';

export {
  SEVERITY_LABELS, VERDICT_LABELS,
  type ScanCategory, type ScanSeverity, type ScanVerdict,
} from './scan-rules';

export interface ScanFinding {
  id: string;
  title: string;
  severity: ScanSeverity;
  category: ScanCategory;
  detail: string;
  evidence: string[];
  /** Total matches when the evidence list is capped. */
  evidenceTotal?: number;
}

export interface ScanStats {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

export interface ScoreBreakdownItem {
  findingId: string;
  title: string;
  severity: ScanSeverity;
  /** Weight of the finding from its severity. */
  points: number;
  /** Effective points added to the capped score (0 after the cap is reached). */
  counted: number;
}

export interface RiskScoreExplanation {
  /** Sum of all finding weights before the cap. */
  raw: number;
  /** Maximum score after capping (100). */
  cap: number;
  /** Effective score shown as riskScore (min(raw, cap)). */
  capped: number;
  breakdown: ScoreBreakdownItem[];
  verdictThresholds: { suspicious: number; dangerous: number; critical: boolean };
}

export interface SignatureScanSummary {
  /** Number of exact indicators loaded from public dropper reports. */
  indicators: number;
  /** Number of dropper families those indicators cover. */
  families: number;
  /** Number of indicators that matched this file. */
  matches: number;
  /** Families with at least one matched indicator. */
  matchedFamilies: string[];
  /** True when the whole-file SHA-256 was available for sample-hash comparison. */
  hashChecked: boolean;
  /** Whole-file SHA-256 (lower-case hex) when computed. */
  sha256?: string;
}

export interface ScanReport {
  verdict: ScanVerdict;
  riskScore: number;
  /** Explains how riskScore was formed from the findings. */
  score: RiskScoreExplanation;
  findings: ScanFinding[];
  stats: ScanStats;
  scanned: { dexes: number; methodRefs: number; strings: number; nativeLibs: number };
  /** Exact-match Trojan dropper signature results (not heuristic). */
  signatureScan: SignatureScanSummary;
  notes: string[];
}

export const SCAN_DISCLAIMER =
  'Sezgisel tarama ve sınırlı dropper imzası kontrolü: bilinen izin, bileşen, API ve dize kalıplarına ek olarak kamuya açık raporlardan derlenen kesin trojan dropper göstergeleri (paket adı, sunucu/adres, SHA-256) birebir karşılaştırılır. Bu bir antivirüs değildir; ClamAV veya başka bir motor/veritabanı içermez. Sonuçlar yanlış pozitif veya negatif olabilir.';

const DISCLAIMERS: Record<Locale, string> = {
  tr: SCAN_DISCLAIMER,
  en: 'Heuristic scan and limited dropper-signature check: permission, component, API and string patterns are scored, and exact Trojan dropper indicators from public reports (package name, server/URL, SHA-256) are matched one-to-one. It is not an antivirus and contains no ClamAV or other engine or database. Results can include false positives or false negatives.',
};

/** Localized scan disclaimer for the active or given locale. */
export function scanDisclaimer(locale: Locale = getLocale()): string {
  return DISCLAIMERS[locale];
}

export interface ScanComponent {
  kind: string;
  name: string;
  exported: boolean | null;
  intentActions: string[];
  isLauncher: boolean;
}

export interface ScanManifest {
  packageName?: string;
  permissions: string[];
  debuggable?: boolean;
  allowBackup?: boolean;
  usesCleartextTraffic?: boolean;
  rawXml?: string;
  components: ScanComponent[];
}

export interface ScanDex {
  types: string[];
  methodRefs: { classType: string; name: string; ref: string }[];
  classes: { descriptor: string; simpleName: string }[];
}

export interface ScanApk {
  entries: { name: string }[];
  nativeLibs: { name: string; path: string }[];
}

export interface ScanElf {
  imports: { name: string }[];
  security: { nx: boolean | null; canary: boolean; relro: string; pie: boolean | null; fortify: boolean; stripped: boolean };
  segments: { flags: number; filesz: number }[];
}

export interface ScanInput {
  format: 'apk' | 'dex' | 'elf' | 'raw';
  size: number;
  /** Whole-file SHA-256 (lower-case hex) when the analyzer hashed the complete file. */
  fileSha256?: string;
  manifest?: ScanManifest;
  apk?: ScanApk;
  elf?: ScanElf;
  dexes: ScanDex[];
  strings: readonly { text: string }[];
  xrefs?: { byTarget: { get(key: string): readonly { fromLabel: string }[] | undefined } };
  entropy?: number;
}

const SEVERITY_ORDER: Record<ScanSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
export const SEVERITY_WEIGHT: Record<ScanSeverity, number> = { critical: 40, high: 20, medium: 8, low: 3, info: 0 };
export const SCORE_CAP = 100;
export const SUSPICIOUS_THRESHOLD = 16;
export const DANGEROUS_THRESHOLD = 50;
const MAX_EVIDENCE = 12;
const MAX_LABELS = 10;
const MAX_SCAN_STRINGS = 1_000_000;
const MAX_URLS = 200;
const URL_RE = /https?:\/\/[^\s"'<>\\]+/gi;
const RAW_IP_URL_RE = /^https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/?#]|$)/i;
const ONION_URL_RE = /\.onion(?:[/?#:]|$)/i;

/** Tiny helper for inline bilingual strings. */
function trEn(locale: Locale, tr: string, en: string): string {
  return locale === 'tr' ? tr : en;
}

function shortType(desc: string): string {
  const inner = desc.startsWith('L') && desc.endsWith(';') ? desc.slice(1, -1) : desc;
  const slash = inner.lastIndexOf('/');
  return slash >= 0 ? inner.slice(slash + 1) : inner;
}

function addFinding(list: ScanFinding[], f: Omit<ScanFinding, 'evidence'> & { evidence?: string[] }): void {
  const seen = new Set<string>();
  const unique: string[] = [];
  for (const e of f.evidence ?? []) {
    if (!seen.has(e)) { seen.add(e); unique.push(e); }
  }
  const total = Math.max(f.evidenceTotal ?? unique.length, unique.length);
  const finding: ScanFinding = {
    id: f.id, title: f.title, severity: f.severity, category: f.category, detail: f.detail,
    evidence: unique.slice(0, MAX_EVIDENCE),
  };
  if (total > finding.evidence.length) finding.evidenceTotal = total;
  list.push(finding);
}

function callerLabels(xrefs: ScanInput['xrefs'], key: string, locale: Locale): string[] {
  const entries = xrefs?.byTarget.get(key);
  if (!entries) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const e of entries) {
    if (!e.fromLabel || seen.has(e.fromLabel)) continue;
    seen.add(e.fromLabel);
    out.push(trEn(locale, `çağıran: ${e.fromLabel}`, `caller: ${e.fromLabel}`));
    if (out.length >= 3) break;
  }
  return out;
}

function addPerm(list: ScanFinding[], id: string, title: string, severity: ScanSeverity, detail: string, evidence?: string[], evidenceTotal?: number): void {
  addFinding(list, { id, title, severity, category: 'permissions', detail, evidence, evidenceTotal });
}

export function scanFile(input: ScanInput, locale: Locale = getLocale()): ScanReport {
  const findings: ScanFinding[] = [];
  const notes: string[] = [DISCLAIMERS[locale]];
  const m = input.manifest;
  const perms = m ? [...new Set(m.permissions)] : [];
  const permSet = new Set(perms);
  const serviceLabel = trEn(locale, 'hizmet', 'service');
  const receiverLabel = trEn(locale, 'alıcı', 'receiver');
  const a11yEvidence = trEn(locale, 'erişilebilirlik hizmeti', 'accessibility service');

  // Permissions and permission combinations.
  if (m) {
    const infoPerms: string[] = [];
    for (const p of perms) {
      const rule = PERMISSION_RULES[p];
      if (rule) {
        addPerm(findings, `perm:${p}`, pickText(rule.title, locale), rule.severity, `${p} — ${pickText(rule.detail, locale)}`);
      } else if (INFO_PERMISSIONS[p]) {
        infoPerms.push(`${p} — ${pickText(INFO_PERMISSIONS[p], locale)}`);
      }
    }
    if (infoPerms.length) {
      addPerm(
        findings, 'perm-info',
        trEn(locale, 'Bilgilendirici izinler', 'Informational permissions'), 'info',
        trEn(
          locale,
          'Tek başına risk sayılmayan ama veri erişimi veya iletişim anlamına gelen izinler:',
          'Permissions that are not risky on their own but indicate data access or communication:',
        ),
        infoPerms,
      );
    }
  }

  const comps = m?.components ?? [];
  const accessibilityComps = comps.filter((c) => c.intentActions.includes('android.accessibilityservice.AccessibilityService'));
  const rawA11y = !!m?.rawXml && /BIND_ACCESSIBILITY_SERVICE/.test(m.rawXml);
  const hasAccessibility = accessibilityComps.length > 0 || rawA11y;
  const adminComps = comps.filter((c) => c.intentActions.includes('android.app.action.DEVICE_ADMIN_ENABLED'));
  const rawAdmin = !!m?.rawXml && /BIND_DEVICE_ADMIN|DEVICE_ADMIN_ENABLED/.test(m.rawXml);
  const hasAdmin = adminComps.length > 0 || rawAdmin;

  if (m) {
    if (hasAccessibility) {
      addFinding(findings, {
        id: 'comp-accessibility',
        title: trEn(locale, 'Erişilebilirlik hizmeti', 'Accessibility service'), severity: 'high', category: 'components',
        detail: trEn(
          locale,
          'Manifest bir AccessibilityService bildiriyor (veya BIND_ACCESSIBILITY_SERVICE iznini kullanıyor). Bu hizmet ekran içeriğini okuyabilir ve kullanıcı adına tıklama/eylem yapabilir; bankacılık truva atları ve casus yazılımlar bunu kötüye kullanır.',
          'The manifest declares an AccessibilityService (or uses the BIND_ACCESSIBILITY_SERVICE permission). This service can read screen content and tap or act on behalf of the user; banking Trojans and spyware abuse it.',
        ),
        evidence: [
          ...accessibilityComps.map((c) => `${serviceLabel}: ${c.name}`),
          ...(rawA11y && accessibilityComps.length === 0 ? ['manifest: BIND_ACCESSIBILITY_SERVICE'] : []),
        ],
      });
    }
    if (hasAdmin) {
      addFinding(findings, {
        id: 'comp-device-admin',
        title: trEn(locale, 'Cihaz yöneticisi bileşeni', 'Device administrator component'), severity: 'high', category: 'components',
        detail: trEn(
          locale,
          'Manifest bir cihaz yöneticisi (DeviceAdminReceiver) bildiriyor. Ekran kilidi, veri silme ve politika değiştirme yetkisi verir; fidye yazılımları ve kilitleyici truva atları kullanır.',
          'The manifest declares a device administrator (DeviceAdminReceiver). It grants lock screen, data wipe and policy change abilities; ransomware and locker Trojans use it.',
        ),
        evidence: [
          ...adminComps.map((c) => `${receiverLabel}: ${c.name}`),
          ...(rawAdmin && adminComps.length === 0 ? ['manifest: DEVICE_ADMIN'] : []),
        ],
      });
    }
    const notifComps = comps.filter((c) => c.intentActions.includes('android.service.notification.NotificationListenerService'));
    const rawNotif = !!m.rawXml && /BIND_NOTIFICATION_LISTENER_SERVICE|NotificationListenerService/.test(m.rawXml);
    if (notifComps.length || rawNotif) {
      addFinding(findings, {
        id: 'comp-notification-listener',
        title: trEn(locale, 'Bildirim dinleyici hizmeti', 'Notification listener service'), severity: 'high', category: 'components',
        detail: trEn(
          locale,
          'Manifest bir NotificationListenerService bildiriyor. Tüm bildirimler (banka ve doğrulama kodları dahil) okunabilir.',
          'The manifest declares a NotificationListenerService. All notifications (including bank and verification codes) can be read.',
        ),
        evidence: [
          ...notifComps.map((c) => `${serviceLabel}: ${c.name}`),
          ...(rawNotif && notifComps.length === 0 ? ['manifest: NotificationListenerService'] : []),
        ],
      });
    }
    const bootComps = comps.filter((c) => c.kind === 'receiver' && c.intentActions.includes('android.intent.action.BOOT_COMPLETED'));
    if (bootComps.length) {
      addFinding(findings, {
        id: 'comp-boot-receiver',
        title: trEn(locale, 'Önyüklemede başlayan alıcı', 'Receiver started at boot'), severity: 'low', category: 'components',
        detail: trEn(
          locale,
          'Cihaz açıldığında çalışacak bir receiver var. Kalıcılık için kullanılabilir; bazı meşru uygulamalar da kullanır.',
          'A receiver runs when the device powers on. It can be used for persistence; some legitimate apps also use this.',
        ),
        evidence: bootComps.map((c) => `${receiverLabel}: ${c.name}`),
      });
    }
    const exportedComps = comps.filter((c) => c.exported === true && !c.isLauncher);
    if (exportedComps.length) {
      addFinding(findings, {
        id: 'manifest-exported',
        title: trEn(locale, 'Dışa açık bileşenler', 'Exported components'), severity: 'medium', category: 'manifest',
        detail: trEn(
          locale,
          `${exportedComps.length} bileşen exported=true. Dışa açık bileşenler diğer uygulamalardan çağrılabilir. Bu tarama bileşen düzeyindeki android:permission kısıtını denetlemez; exported değeri belirtilmeyen bileşenlerin örtük dışa açıklığı da değerlendirilmez.`,
          `${exportedComps.length} components have exported=true. Exported components can be invoked by other apps. This scan does not check the component-level android:permission restriction; implicit exposure of components without an explicit exported value is not evaluated either.`,
        ),
        evidence: exportedComps.map((c) => `${c.kind}: ${c.name}`),
        evidenceTotal: exportedComps.length,
      });
    }
    if (m.debuggable === true) {
      addFinding(findings, {
        id: 'manifest-debuggable',
        title: trEn(locale, 'Debuggable uygulama', 'Debuggable application'), severity: 'medium', category: 'manifest',
        detail: trEn(
          locale,
          'android:debuggable="true". Hata ayıklanabilir uygulamalara ekleme yapılabilir ve hassas veriler debug araçlarıyla okunabilir.',
          'android:debuggable="true". Debuggable apps can be patched and sensitive data can be read with debug tools.',
        ),
      });
    }
    if (m.usesCleartextTraffic === true) {
      addFinding(findings, {
        id: 'manifest-cleartext', title: trEn(locale, 'Şifresiz (cleartext) ağ trafiği', 'Cleartext network traffic'), severity: 'low', category: 'manifest',
        detail: trEn(
          locale,
          'android:usesCleartextTraffic="true". Ağ trafiği şifrelenmeden gönderilebilir; yerel ağdaki saldırganlar okuyabilir.',
          'android:usesCleartextTraffic="true". Network traffic can be sent unencrypted; attackers on the local network can read it.',
        ),
      });
    }
    if (m.allowBackup === true) {
      addFinding(findings, {
        id: 'manifest-backup', title: trEn(locale, 'Yedeklemeye izin veriliyor', 'Backup allowed'), severity: 'low', category: 'manifest',
        detail: trEn(
          locale,
          'android:allowBackup="true". ADB veya bulut yedeğiyle uygulama verileri çıkarılabilir. Birçok meşru uygulamada varsayılan değerdir.',
          'android:allowBackup="true". App data can be extracted with ADB or cloud backup. This is the default value in many legitimate apps.',
        ),
      });
    }

    const smsPerms = ['android.permission.SEND_SMS', 'android.permission.RECEIVE_SMS', 'android.permission.READ_SMS'].filter((p) => permSet.has(p));
    if (hasAccessibility && smsPerms.length) {
      addFinding(findings, {
        id: 'combo-sms-accessibility', title: trEn(locale, 'SMS izni + erişilebilirlik hizmeti', 'SMS permissions + accessibility service'), severity: 'critical', category: 'permissions',
        detail: trEn(
          locale,
          'SMS izinleri ve erişilebilirlik hizmeti birlikte. Tek kullanımlık kodları okuma, gizli SMS gönderme ve ekranı ele geçirme riski var; bankacılık truva atlarının tipik bileşimidir.',
          'SMS permissions and an accessibility service together. This creates a risk of reading one-time codes, sending hidden SMS and taking over the screen; it is a typical banking Trojan combination.',
        ),
        evidence: smsPerms,
      });
    }
    if (hasAccessibility && permSet.has('android.permission.SYSTEM_ALERT_WINDOW')) {
      addFinding(findings, {
        id: 'combo-overlay-accessibility', title: trEn(locale, 'Ekran üstü pencere + erişilebilirlik', 'Overlay window + accessibility'), severity: 'critical', category: 'permissions',
        detail: trEn(
          locale,
          'Ekran üstü pencere ve erişilebilirlik hizmeti birlikte. Sahte giriş ekranı çizip erişilebilirlik API\'leriyle tıklama yapmak (overlay + accessibility) için kullanılabilir.',
          'An overlay window and an accessibility service together. This can be used to draw a fake login screen and tap through accessibility APIs (overlay + accessibility).',
        ),
        evidence: ['android.permission.SYSTEM_ALERT_WINDOW', a11yEvidence],
      });
    }
    if (hasAdmin && (hasAccessibility || permSet.has('android.permission.SYSTEM_ALERT_WINDOW') || permSet.has('android.permission.REQUEST_INSTALL_PACKAGES'))) {
      const adminComboEvidence = [
        ...(hasAccessibility ? [a11yEvidence] : []),
        ...(permSet.has('android.permission.SYSTEM_ALERT_WINDOW') ? ['android.permission.SYSTEM_ALERT_WINDOW'] : []),
        ...(permSet.has('android.permission.REQUEST_INSTALL_PACKAGES') ? ['android.permission.REQUEST_INSTALL_PACKAGES'] : []),
      ];
      addFinding(findings, {
        id: 'combo-admin', title: trEn(locale, 'Cihaz yöneticisi + yüksek riskli yetki', 'Device administrator + high-risk permission'), severity: 'high', category: 'permissions',
        detail: trEn(
          locale,
          'Cihaz yöneticisi bileşeni ekran üstü pencere, erişilebilirlik veya APK yükleme yetkisiyle birlikte. Kilit ekranı ve kaldırma engelleme davranışı fidye yazılımlarında görülür.',
          'A device administrator component together with overlay, accessibility or APK install ability. Lock screen and uninstall blocking behavior is seen in ransomware.',
        ),
        evidence: adminComboEvidence,
      });
    }
  } else if (input.format === 'apk') {
    notes.push(trEn(
      locale,
      'Manifest çözümlenemedi; izin ve bileşen kuralları uygulanmadı.',
      'The manifest could not be parsed; permission and component rules were not applied.',
    ));
  }

  // DEX API references, types and class-name obfuscation.
  let methodRefCount = 0;
  let hasFileList = false;
  for (const dex of input.dexes) {
    methodRefCount += dex.methodRefs.length;
    for (const ref of dex.methodRefs) {
      if (ref.classType === 'Ljava/io/File;' && (ref.name === 'listFiles' || ref.name === 'list')) hasFileList = true;
    }
  }

  for (const matcher of API_MATCHERS) {
    const labels: string[] = [];
    const seenLabels = new Set<string>();
    const keys: string[] = [];
    const seenKeys = new Set<string>();
    let total = 0;
    const hit = (label: string, key: string): void => {
      total++;
      if (!seenLabels.has(label) && labels.length < MAX_LABELS) { seenLabels.add(label); labels.push(label); }
      if (!seenKeys.has(key) && keys.length < 40) { seenKeys.add(key); keys.push(key); }
    };
    const typeSet = new Set(matcher.types);
    for (const dex of input.dexes) {
      if (typeSet.size) {
        for (const t of dex.types) if (typeSet.has(t)) hit(shortType(t), t);
      }
      for (const ref of dex.methodRefs) {
        const names = matcher.methods[ref.classType];
        if (!names || !names.includes(ref.name)) continue;
        hit(`${shortType(ref.classType)}.${ref.name}`, ref.ref);
      }
    }
    if (total === 0) continue;
    if (matcher.id === 'api-accessibility' && hasAccessibility) continue;
    const callers: string[] = [];
    for (const key of keys) {
      for (const c of callerLabels(input.xrefs, key, locale)) {
        if (!callers.includes(c)) callers.push(c);
        if (callers.length >= 3) break;
      }
      if (callers.length >= 3) break;
    }
    let severity = matcher.severity;
    let title = pickText(matcher.title, locale);
    let detail = pickText(matcher.detail, locale);
    if (matcher.id === 'api-sms-send' && permSet.has('android.permission.SEND_SMS')) {
      severity = 'critical';
      detail += trEn(
        locale,
        ' Manifest SEND_SMS iznini de istiyor; kod izinle birlikte doğrudan SMS gönderebilir.',
        ' The manifest also requests the SEND_SMS permission; the code can send SMS directly with that permission.',
      );
    }
    if (matcher.id === 'api-crypto' && hasFileList) {
      severity = 'medium';
      title = trEn(locale, 'Dosya listeleme + şifreleme işareti', 'File listing + encryption indicator');
      detail += trEn(
        locale,
        ' Dosya listeleme API\'si de var; fidye yazılımı davranışı olabilir, ancak önbellek/veri şifreleme için de kullanılır.',
        ' A file listing API is also present; this may be ransomware behavior, but it is also used for cache/data encryption.',
      );
    }
    addFinding(findings, {
      id: matcher.id, title, severity, category: 'code', detail,
      evidence: [...labels, ...callers], evidenceTotal: total,
    });
  }

  // Obfuscation: mostly 1-2 character class names across many classes.
  const uniqueClasses = new Map<string, string>();
  for (const dex of input.dexes) {
    for (const c of dex.classes) if (!uniqueClasses.has(c.descriptor)) uniqueClasses.set(c.descriptor, c.simpleName);
  }
  if (uniqueClasses.size >= 30) {
    let shortNames = 0;
    for (const name of uniqueClasses.values()) if (name.length > 0 && name.length <= 2) shortNames++;
    if (shortNames / uniqueClasses.size >= 0.5) {
      addFinding(findings, {
        id: 'dex-obfuscated', title: trEn(locale, 'Kod karartma (obfuscation) işareti', 'Code obfuscation indicator'), severity: 'low', category: 'obfuscation',
        detail: trEn(
          locale,
          `${shortNames}/${uniqueClasses.size} sınıfın adı 1-2 karakter. ProGuard/R8 gibi araçların normal çıktısı olabilir; tek başına zararlı kanıtı değildir.`,
          `${shortNames}/${uniqueClasses.size} classes have 1-2 character names. This can be normal output from tools like ProGuard/R8; it is not proof of malware on its own.`,
        ),
        evidence: [trEn(locale, `kısa adlı sınıf: ${shortNames} / ${uniqueClasses.size}`, `short-named classes: ${shortNames} / ${uniqueClasses.size}`)],
      });
    }
  }

  // APK-level indicators: packer libraries, embedded DEX/JAR assets.
  const apk = input.apk;
  if (apk) {
    const packerHits: string[] = [];
    for (const e of apk.entries) {
      const base = e.name.split('/').pop()?.toLowerCase() ?? '';
      if (PACKER_LIBS.has(base)) packerHits.push(e.name);
    }
    if (packerHits.length) {
      addFinding(findings, {
        id: 'apk-packer-lib', title: trEn(locale, 'Koruma/packer kütüphanesi olabilir', 'Possible protection/packer library'), severity: 'low', category: 'obfuscation',
        detail: trEn(
          locale,
          'Bilinen paketleme/kod koruma kütüphanelerinden biriyle aynı ada sahip dosya var (ör. 360 Jiagu, Tencent Shell, Alibaba SecurityGuard, Baidu). Bu kütüphaneler meşru uygulama koruması için de kullanılır; tek başına zararlı kanıtı değildir.',
          'A file has the same name as one of the known packing/code protection libraries (for example 360 Jiagu, Tencent Shell, Alibaba SecurityGuard, Baidu). These libraries are also used for legitimate app protection; this is not proof of malware on its own.',
        ),
        evidence: packerHits, evidenceTotal: packerHits.length,
      });
    }
    const embedded = apk.entries.filter((e) => /^assets\/.+\.(dex|jar)$/i.test(e.name)).map((e) => e.name);
    if (embedded.length) {
      addFinding(findings, {
        id: 'apk-embedded-dex', title: trEn(locale, 'Varlıklar içinde DEX/JAR dosyası', 'DEX/JAR file inside assets'), severity: 'low', category: 'obfuscation',
        detail: trEn(
          locale,
          'assets klasöründe DEX/JAR dosyası var. Çalışma zamanında dinamik kod yüklemek için kullanılabilir; eklenti sistemleri de böyle paketler.',
          'There is a DEX/JAR file in the assets folder. It can be used to load code dynamically at runtime; plugin systems are packaged this way too.',
        ),
        evidence: embedded, evidenceTotal: embedded.length,
      });
    }
  }

  // Strings: embedded URLs and anti-analysis/root markers.
  const strings = input.strings;
  const limit = Math.min(strings.length, MAX_SCAN_STRINGS);
  if (strings.length > limit) {
    notes.push(trEn(
      locale,
      `Dize taraması ilk ${formatNumber(limit, locale)} benzersiz dizeyle sınırlandı (${formatNumber(strings.length, locale)} dize var).`,
      `String scan was limited to the first ${formatNumber(limit, locale)} unique strings (${formatNumber(strings.length, locale)} strings present).`,
    ));
  }
  const urls = new Map<string, number>();
  let urlMatches = 0;
  let riskyUrl = false;
  const markerHits = new Map<string, { label: string; text: string }>();
  for (let i = 0; i < limit; i++) {
    const text = strings[i].text;
    if (!text) continue;
    if (text.length <= 8192 && (text.includes('http://') || text.includes('https://'))) {
      const found = text.match(URL_RE);
      if (found) {
        for (const raw of found) {
          const url = raw.length > 180 ? raw.slice(0, 180) : raw;
          urlMatches++;
          if (urls.size < MAX_URLS || urls.has(url)) urls.set(url, (urls.get(url) ?? 0) + 1);
          if (RAW_IP_URL_RE.test(url) || ONION_URL_RE.test(url)) riskyUrl = true;
        }
      }
    }
    if (text.length <= 512) {
      const lower = text.toLowerCase();
      for (const marker of SUSPICIOUS_STRINGS) {
        if (!lower.includes(marker.needle)) continue;
        if (!markerHits.has(marker.needle) && markerHits.size < 40) {
          markerHits.set(marker.needle, { label: pickText(marker.label, locale), text: text.length > 120 ? `${text.slice(0, 120)}…` : text });
        }
      }
    }
  }
  if (urlMatches > 0) {
    addFinding(findings, {
      id: 'strings-urls', title: trEn(locale, 'Gömülü ağ adresleri', 'Embedded network addresses'), severity: riskyUrl ? 'medium' : 'low', category: 'network',
      detail: trEn(
        locale,
        `${formatNumber(urlMatches, locale)} adres eşleşmesi bulundu (${formatNumber(urls.size, locale)} benzersiz). ${riskyUrl ? 'Ham IP adresi veya .onion adresi içerenler var; komuta-kontrol (C2) veya veri sızıntısı işareti olabilir. ' : ''}HTTP (şifresiz) adresler ve meşru SDK uç noktaları da yaygındır.`,
        `${formatNumber(urlMatches, locale)} address matches found (${formatNumber(urls.size, locale)} unique). ${riskyUrl ? 'Some contain a raw IP address or .onion address; this may indicate command-and-control (C2) or data exfiltration. ' : ''}HTTP (unencrypted) addresses and legitimate SDK endpoints are also common.`,
      ),
      evidence: [...urls.keys()].slice(0, MAX_EVIDENCE), evidenceTotal: urls.size,
    });
  }
  if (markerHits.size > 0) {
    addFinding(findings, {
      id: 'strings-anti-analysis', title: trEn(locale, 'Şüpheli sistem/anti-analiz dizeleri', 'Suspicious system/anti-analysis strings'), severity: 'low', category: 'strings',
      detail: trEn(
        locale,
        'Dizelerde root, enjeksiyon veya anti-analiz araçlarına işaret eden ifadeler var. Hata ayıklama ve test kütüphaneleri de bu dizeleri içerebilir.',
        'Strings contain expressions that point to root, injection or anti-analysis tools. Debug and test libraries can also contain these strings.',
      ),
      evidence: [...markerHits.values()].map((v) => `${v.label}: ${v.text}`), evidenceTotal: markerHits.size,
    });
  }

  // Exact-match signatures of known Trojan droppers. These are not heuristic:
  // only whole-file SHA-256, manifest package name, bare host names and full
  // URL/host values from public reports are compared one-to-one.
  const sigMatches = matchDropperSignatures({
    ...(input.fileSha256 ? { fileSha256: input.fileSha256 } : {}),
    ...(m?.packageName ? { packageName: m.packageName } : {}),
    strings,
    stringLimit: limit,
  });
  const sigByFamily = new Map<string, DropperMatch[]>();
  for (const match of sigMatches) {
    const list = sigByFamily.get(match.signature.family);
    if (list) list.push(match);
    else sigByFamily.set(match.signature.family, [match]);
  }
  for (const [family, matches] of sigByFamily) {
    const roleCounts = new Map<DropperRole, number>();
    for (const match of matches) {
      const role = match.signature.role;
      roleCounts.set(role, (roleCounts.get(role) ?? 0) + 1);
    }
    const roleText = [...roleCounts.entries()]
      .map(([role, count]) => `${dropperRoleLabel(role, locale)}${count > 1 ? ` ×${count}` : ''}`)
      .join(', ');
    const sourceIds = [...new Set(matches.map((match) => match.signature.source))];
    const sourceLabels = sourceIds.map((id) => DROPPER_SOURCES[id].label).join(' · ');
    const evidence = matches.map((match) => {
      const value = match.matched.length > 140 ? `${match.matched.slice(0, 140)}…` : match.matched;
      return `[${dropperRoleLabel(match.signature.role, locale)}] ${value} — ${DROPPER_SOURCES[match.signature.source].label}`;
    });
    const slug = family.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
    addFinding(findings, {
      id: `dropper-signature-${slug}`,
      title: trEn(locale, `Trojan dropper imzası: ${family}`, `Trojan dropper signature: ${family}`),
      severity: DROPPER_SIGNATURE_SEVERITY,
      category: 'signature',
      detail: trEn(
        locale,
        `${matches.length} bilinen ${family} göstergesi dosyanın içeriğiyle tam olarak eşleşti (${roleText}). Bu değerler gerçek dropper örneklerini inceleyen kamuya açık teknik raporlardan alındı ve sezgisel puanlama olmadan birebir karşılaştırıldı. Eşleşme güçlü bir işarettir; yine de bu bir antivirüs hükmü değildir, dosyanın kaynağını doğrulayın. Kaynaklar: ${sourceLabels}`,
        `${matches.length} known ${family} indicators exactly matched the file contents (${roleText}). These values come from public technical reports on real dropper samples and were compared one-to-one without heuristic scoring. A match is a strong indicator; it is still not an antivirus verdict, so verify the file source. Sources: ${sourceLabels}`,
      ),
      evidence,
      evidenceTotal: matches.length,
    });
  }
  const signatureScan: SignatureScanSummary = {
    indicators: DROPPER_SIGNATURES.length,
    families: DROPPER_FAMILIES.length,
    matches: sigMatches.length,
    matchedFamilies: [...sigByFamily.keys()],
    hashChecked: Boolean(input.fileSha256),
    ...(input.fileSha256 ? { sha256: input.fileSha256.toLowerCase() } : {}),
  };

  // Native ELF indicators.
  const elf = input.elf;
  if (elf) {
    const importSet = new Set(elf.imports.map((i) => i.name));
    for (const rule of ELF_IMPORT_RULES) {
      const matched = rule.names.filter((n) => importSet.has(n));
      if (!matched.length) continue;
      addFinding(findings, {
        id: rule.id, title: pickText(rule.title, locale), severity: rule.severity, category: 'native', detail: pickText(rule.detail, locale),
        evidence: matched.map((n) => trEn(locale, `içe aktarılan: ${n}`, `imported: ${n}`)), evidenceTotal: matched.length,
      });
    }
    const rwx = elf.segments.filter((s) => (s.flags & 0x1) !== 0 && (s.flags & 0x2) !== 0 && s.filesz > 0);
    if (rwx.length) {
      addFinding(findings, {
        id: 'elf-rwx', title: trEn(locale, 'Yazılabilir ve çalıştırılabilir (RWX) segment', 'Writable and executable (RWX) segment'), severity: 'medium', category: 'native',
        detail: trEn(
          locale,
          'ELF içinde hem yazılabilir hem çalıştırılabilir segment var. Kendini değiştiren kod, paketleyici veya JIT motorları kullanır; zararlı kod yükleme işareti olabilir.',
          'The ELF contains a segment that is both writable and executable. Self-modifying code, packers or JIT engines use it; it can indicate malicious code loading.',
        ),
        evidence: rwx.map((s) => trEn(
          locale,
          `segment: flags=0x${s.flags.toString(16)} boyut=${s.filesz}`,
          `segment: flags=0x${s.flags.toString(16)} size=${s.filesz}`,
        )), evidenceTotal: rwx.length,
      });
    }
    const sec = elf.security;
    if (sec.nx === false) {
      addFinding(findings, {
        id: 'elf-nx', title: trEn(locale, 'Çalıştırılabilir yığın (NX yok)', 'Executable stack (no NX)'), severity: 'low', category: 'hardening',
        detail: trEn(
          locale,
          'PT_GNU_STACK çalıştırılabilir; klasik bellek bozma saldırılarına karşı koruma yok.',
          'PT_GNU_STACK is executable; there is no protection against classic memory corruption attacks.',
        ),
      });
    }
    const gaps: string[] = [];
    if (!sec.canary) gaps.push(trEn(locale, 'Stack canary yok', 'No stack canary'));
    if (sec.pie === false) gaps.push(trEn(locale, 'PIE yok', 'No PIE'));
    if (sec.relro !== 'full') gaps.push(`RELRO: ${sec.relro}`);
    if (!sec.fortify) gaps.push(trEn(locale, 'FORTIFY yok', 'No FORTIFY'));
    if (sec.stripped) gaps.push(trEn(locale, 'Semboller soyulmuş', 'Symbols stripped'));
    if (gaps.length) {
      addFinding(findings, {
        id: 'elf-hardening', title: trEn(locale, 'Sertleştirme eksikleri', 'Hardening gaps'), severity: 'info', category: 'hardening',
        detail: trEn(
          locale,
          'İkili dosyada bazı derleyici sertleştirmeleri yok. Bu bir güvenlik zayıflığıdır; tek başına zararlı yazılım göstergesi değildir.',
          'The binary lacks some compiler hardening features. This is a security weakness; it is not a malware indicator on its own.',
        ),
        evidence: gaps,
      });
    }
  }

  // Raw files: high entropy note.
  if (input.format === 'raw' && input.entropy !== undefined && input.entropy >= 7.5 && input.size >= 4096) {
    addFinding(findings, {
      id: 'raw-entropy', title: trEn(locale, 'Yüksek entropi', 'High entropy'), severity: 'info', category: 'strings',
      detail: trEn(
        locale,
        `Entropi ${input.entropy.toFixed(2)} bit/bayt. Veri sıkıştırılmış veya şifrelenmiş olabilir; tek başına zararlılık göstergesi değildir.`,
        `Entropy is ${input.entropy.toFixed(2)} bits/byte. The data may be compressed or encrypted; this is not a malware indicator on its own.`,
      ),
    });
  }

  // Scope notes.
  if (input.format === 'apk') {
    notes.push(trEn(
      locale,
      'Bileşen düzeyindeki android:permission kısıtları ve exported değeri belirtilmeyen bileşenlerin örtük dışa açıklığı değerlendirilmez.',
      'Component-level android:permission restrictions and the implicit exposure of components without an explicit exported value are not evaluated.',
    ));
    const libs = input.apk?.nativeLibs.length ?? 0;
    if (libs > 0) {
      notes.push(trEn(
        locale,
        `APK içindeki ${libs} yerel kütüphane (.so) bu taramada ayrıştırılmaz; ayrı dosya olarak açıp tarayın.`,
        `The ${libs} native libraries (.so) inside the APK are not parsed in this scan; open and scan them as separate files.`,
      ));
    }
    notes.push(trEn(
      locale,
      'Çalışma zamanı davranışı izlenmez; şifreli veya tamamen karartılmış kodda göstergeler görünmeyebilir.',
      'Runtime behavior is not monitored; indicators may not be visible in encrypted or fully obfuscated code.',
    ));
  } else if (input.format === 'dex') {
    notes.push(trEn(
      locale,
      'Yalnızca DEX başvuru tabloları, sınıflar ve dizeler taranır; manifest izinleri bu dosyada yoktur.',
      'Only DEX reference tables, classes and strings are scanned; manifest permissions are not in this file.',
    ));
  } else if (input.format === 'elf') {
    notes.push(trEn(
      locale,
      'ELF taraması içe aktarılan sembollere, segment/sertleştirme bayraklarına ve dizelere bakar; çalışma zamanı davranışı izlenmez.',
      'The ELF scan checks imported symbols, segment/hardening flags and strings; runtime behavior is not monitored.',
    ));
  } else {
    notes.push(trEn(
      locale,
      'Ham veride yalnızca dizeler ve entropi taranır; yapısal kod analizi yapılmaz.',
      'Only strings and entropy are scanned in raw data; no structural code analysis is done.',
    ));
  }

  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.title.localeCompare(b.title, locale === 'tr' ? 'tr' : 'en'));
  const stats: ScanStats = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: findings.length };
  // Build the score explanation in the same sorted finding order used for display. Each finding
  // contributes its severity weight until the running total reaches the cap of 100; later findings
  // count as 0. The effective score is always min(raw sum, cap).
  let rawScore = 0;
  const breakdown: ScoreBreakdownItem[] = [];
  let remaining = SCORE_CAP;
  for (const f of findings) {
    stats[f.severity]++;
    const points = SEVERITY_WEIGHT[f.severity];
    rawScore += points;
    const counted = Math.min(points, remaining);
    remaining -= counted;
    breakdown.push({ findingId: f.id, title: f.title, severity: f.severity, points, counted });
  }
  const riskScore = Math.min(SCORE_CAP, rawScore);
  const verdict: ScanVerdict = stats.critical > 0 || riskScore >= DANGEROUS_THRESHOLD
    ? 'dangerous'
    : riskScore >= SUSPICIOUS_THRESHOLD ? 'suspicious' : riskScore > 0 ? 'low' : 'clean';
  const score: RiskScoreExplanation = {
    raw: rawScore,
    cap: SCORE_CAP,
    capped: riskScore,
    breakdown,
    verdictThresholds: { suspicious: SUSPICIOUS_THRESHOLD, dangerous: DANGEROUS_THRESHOLD, critical: stats.critical > 0 },
  };

  return {
    verdict,
    riskScore,
    score,
    findings,
    stats,
    scanned: {
      dexes: input.dexes.length,
      methodRefs: methodRefCount,
      strings: limit,
      nativeLibs: input.apk?.nativeLibs.length ?? 0,
    },
    signatureScan,
    notes,
  };
}
