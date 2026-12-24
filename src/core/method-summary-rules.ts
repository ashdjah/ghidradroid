/**
 * Original heuristic knowledge base for method behavior summaries.
 *
 * Rules are written for SmaliAtlas from public Android API names, Android
 * developer documentation, OWASP MASTG, MITRE ATT&CK Mobile and the behavior
 * categories described by open-source analysis projects (Quark-Engine, MobSF,
 * APKiD, capa). No third-party rule text, code or signature database is copied.
 * Every match is a heuristic indicator, not a malware verdict.
 */

import { parseFieldRef, parseMethodRef } from './dex';

export interface LocalizedText {
  tr: string;
  en: string;
}

export type SignalSeverity = 'high' | 'suspicious' | 'caution';

export interface SummaryCallFact {
  ref: string;
  label: string;
  count: number;
  /** Dotted full class name; inner classes use dots. */
  cls: string;
  name: string;
  params: readonly string[];
  returnType: string;
}

export interface SummaryFieldFact {
  ref: string;
  label: string;
  count: number;
  cls: string;
  name: string;
}

export interface BehaviorContext {
  kind: 'constructor' | 'static-init' | 'method';
  methodName: string;
  className: string;
  isStatic: boolean;
  returnType: string;
  params: readonly string[];
  calls: readonly SummaryCallFact[];
  fields: readonly SummaryFieldFact[];
  strings: readonly string[];
  encodedStrings: readonly string[];
  loops: number;
  branches: number;
  handlers: number;
  mnemonics: ReadonlySet<string>;
}

export interface BehaviorRule {
  id: string;
  severity: SignalSeverity;
  title: LocalizedText;
  detail: LocalizedText;
  /** Generic action categories this rule already explains. */
  covers?: readonly string[];
  /** Returns evidence labels; an empty list means the rule did not match. */
  match: (ctx: BehaviorContext) => string[];
}

export interface BehaviorRuleHit {
  rule: BehaviorRule;
  evidence: string[];
}

export const SEVERITY_RANK: Record<SignalSeverity, number> = { high: 0, suspicious: 1, caution: 2 };

function fullClassName(desc: string): string {
  if (!desc.startsWith('L') || !desc.endsWith(';')) return desc;
  return desc.slice(1, -1).replace(/\//g, '.').replace(/\$/g, '.');
}

export function summaryCallFact(ref: string, label: string, count = 1): SummaryCallFact | null {
  const parsed = parseMethodRef(ref);
  if (!parsed) return null;
  return {
    ref, label, count, cls: fullClassName(parsed.classType), name: parsed.name,
    params: parsed.params, returnType: parsed.returnType,
  };
}

export function summaryFieldFact(ref: string, label: string, count = 1): SummaryFieldFact | null {
  const parsed = parseFieldRef(ref);
  if (!parsed) return null;
  return { ref, label, count, cls: fullClassName(parsed.classType), name: parsed.name };
}

export function emptyBehaviorContext(patch: Partial<BehaviorContext> = {}): BehaviorContext {
  return {
    kind: 'method', methodName: '', className: '', isStatic: false, returnType: 'void',
    params: [], calls: [], fields: [], strings: [], encodedStrings: [], loops: 0, branches: 0,
    handlers: 0, mnemonics: new Set(), ...patch,
  };
}

/** True when `cls` is the class itself, an inner class of it, or inside a package ending with a dot. */
function classMatches(cls: string, spec: string): boolean {
  if (spec.endsWith('.')) return cls.startsWith(spec);
  return cls === spec || cls.startsWith(spec + '.');
}

function findCalls(
  ctx: BehaviorContext,
  classes: string | readonly string[],
  names?: string | readonly string[],
): SummaryCallFact[] {
  const clsList = typeof classes === 'string' ? [classes] : classes;
  const nameList = names === undefined ? null : typeof names === 'string' ? [names] : names;
  return ctx.calls.filter((call) => clsList.some((spec) => classMatches(call.cls, spec))
    && (!nameList || nameList.includes(call.name)));
}

function findCallsBy(ctx: BehaviorContext, pred: (call: SummaryCallFact) => boolean): SummaryCallFact[] {
  return ctx.calls.filter(pred);
}

function findFields(
  ctx: BehaviorContext,
  classes: string | readonly string[],
  names?: string | readonly string[],
): SummaryFieldFact[] {
  const clsList = typeof classes === 'string' ? [classes] : classes;
  const nameList = names === undefined ? null : typeof names === 'string' ? [names] : names;
  return ctx.fields.filter((field) => clsList.some((spec) => classMatches(field.cls, spec))
    && (!nameList || nameList.includes(field.name)));
}

function matchingStrings(ctx: BehaviorContext, pattern: RegExp): string[] {
  return ctx.strings.filter((value) => pattern.test(value));
}

function uniqueEvidence(items: readonly string[], limit = 8): string[] {
  const out: string[] = [];
  for (const raw of items) {
    const item = raw.trim();
    if (!item || out.includes(item)) continue;
    out.push(item.length > 64 ? item.slice(0, 63).trimEnd() + '…' : item);
    if (out.length >= limit) break;
  }
  return out;
}

function labels(facts: readonly { label: string }[], limit = 5): string[] {
  const out: string[] = [];
  for (const fact of facts) {
    if (!out.includes(fact.label)) out.push(fact.label);
    if (out.length >= limit) break;
  }
  return out;
}

function quoteStrings(values: readonly string[], limit = 3): string[] {
  return values.slice(0, limit).map((value) => `"${value.length > 42 ? value.slice(0, 41).trimEnd() + '…' : value}"`);
}

/** Decodes a Base64/hex literal for evidence preview only when it yields printable text. */
function decodeReadableLiteral(value: string): string | null {
  let bytes: Uint8Array | null = null;
  if (value.length >= 24 && value.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(value)) {
    const out = new Uint8Array(value.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
    bytes = out;
  } else if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(value)) {
    try {
      const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/'));
      const out = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
      bytes = out;
    } catch {
      return null;
    }
  }
  if (!bytes || bytes.length < 8) return null;
  let printable = 0;
  for (const byte of bytes) if (byte >= 0x20 && byte <= 0x7e) printable += 1;
  if (printable / bytes.length < 0.8) return null;
  const text = Array.from(bytes, (byte) => (byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : ' ')).join('').trim();
  return text.length >= 8 ? text : null;
}

function mergeEvidence(...groups: readonly (readonly string[])[]): string[] {
  return uniqueEvidence(groups.flat(), 8);
}

function hasMnemonic(ctx: BehaviorContext, pattern: RegExp): boolean {
  for (const mnemonic of ctx.mnemonics) if (pattern.test(mnemonic)) return true;
  return false;
}

const DEX_LOADER_CLASSES = [
  'dalvik.system.DexClassLoader', 'dalvik.system.PathClassLoader',
  'dalvik.system.BaseDexClassLoader', 'dalvik.system.DelegateLastClassLoader',
] as const;

function dexLoaderCalls(ctx: BehaviorContext, includeInMemory = true): SummaryCallFact[] {
  const classes: string[] = [...DEX_LOADER_CLASSES];
  if (includeInMemory) classes.push('dalvik.system.InMemoryDexClassLoader');
  return [
    ...findCalls(ctx, classes, ['<init>', 'loadClass']),
    ...findCalls(ctx, 'dalvik.system.DexFile', ['loadDex', 'openDexFile', 'openDexFileNative', 'loadDexFile', 'loadClass']),
  ];
}

function reflectionCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return [
    ...findCalls(ctx, 'java.lang.reflect.'),
    ...findCalls(ctx, 'java.lang.invoke.'),
    ...findCalls(ctx, 'java.lang.Class', [
      'forName', 'getDeclaredMethod', 'getMethod', 'getDeclaredMethods', 'getMethods',
      'getDeclaredField', 'getField', 'getDeclaredFields', 'getFields', 'getDeclaredConstructor',
      'getConstructor', 'getDeclaredConstructors', 'newInstance', 'getDeclaredClasses', 'getClassLoader',
    ]),
    ...findCalls(ctx, ['java.lang.ClassLoader', 'dalvik.system.BaseDexClassLoader',
      'dalvik.system.PathClassLoader', 'dalvik.system.DexClassLoader'], ['loadClass', 'findClass']),
  ];
}

function hiddenApiEvidence(ctx: BehaviorContext): string[] {
  const api = [
    ...findCalls(ctx, 'dalvik.system.VMRuntime'),
    ...findCalls(ctx, ['sun.misc.Unsafe', 'org.lsposed.hiddenapibypass.HiddenApiBypass',
      'android.os.ServiceManager', 'android.app.ActivityThread', 'android.app.LoadedApk']),
  ];
  const strings = matchingStrings(ctx, /setHiddenApiExemptions|setApiBlacklistExemptions|setApiDenylistExemptions|getHiddenApiEnforcementPolicy|HiddenApiBypass|android\.app\.ActivityThread|android\.app\.LoadedApk|android\.os\.ServiceManager|mClassLoader|dalvik\.system\.VMRuntime|sun\.misc\.Unsafe/);
  if (api.length === 0 && !(strings.length > 0 && reflectionCalls(ctx).length > 0)) return [];
  return mergeEvidence(labels(api), quoteStrings(strings));
}

function overlayEvidence(ctx: BehaviorContext): string[] {
  const addView = findCalls(ctx, 'android.view.WindowManager', ['addView', 'updateViewLayout']);
  if (addView.length === 0) return [];
  const layoutCalls = findCalls(ctx, 'android.view.WindowManager.LayoutParams', ['<init>']);
  const layoutFields = findFields(ctx, 'android.view.WindowManager.LayoutParams', ['type', 'flags', 'format', 'alpha']);
  const layoutParam = ctx.params.some((type) => /WindowManager\.LayoutParams/.test(type));
  const overlayStrings = matchingStrings(ctx, /TYPE_APPLICATION_OVERLAY|TYPE_SYSTEM_ALERT|TYPE_ACCESSIBILITY_OVERLAY|TYPE_SYSTEM_OVERLAY|FLAG_NOT_TOUCHABLE|FLAG_NOT_FOCUSABLE|SYSTEM_ALERT_WINDOW|MANAGE_OVERLAY_PERMISSION|canDrawOverlays/);
  if (layoutCalls.length === 0 && layoutFields.length === 0 && !layoutParam && overlayStrings.length === 0) return [];
  return mergeEvidence(
    labels(addView), labels(layoutCalls), labels(layoutFields),
    layoutParam ? ctx.params.filter((type) => /WindowManager\.LayoutParams/.test(type)) : [],
    quoteStrings(overlayStrings),
  );
}

function webviewCalls(ctx: BehaviorContext): SummaryCallFact[] {
  const names = ['loadUrl', 'loadData', 'loadDataWithBaseURL', 'postUrl', 'evaluateJavascript',
    'addJavascriptInterface', 'setJavaScriptEnabled'];
  return findCallsBy(ctx, (call) => call.cls.startsWith('android.webkit.') || names.includes(call.name));
}

function accessibilityCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return findCallsBy(ctx, (call) => !call.cls.startsWith('android.view.accessibility.AccessibilityManager')
    && (call.cls.startsWith('android.accessibilityservice.')
      || call.cls.startsWith('android.view.accessibility.')
      || ['onAccessibilityEvent', 'onServiceConnected', 'getRootInActiveWindow', 'getWindows',
        'performGlobalAction', 'dispatchGesture', 'takeScreenshot'].includes(call.name)));
}

function smsSendCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return findCalls(ctx, 'android.telephony.SmsManager', [
    'sendTextMessage', 'sendMultipartTextMessage', 'sendDataMessage', 'sendMultimediaMessage',
    'divideMessage', 'injectSmsPdu',
  ]);
}

function smsReadCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return findCalls(ctx, ['android.telephony.SmsMessage', 'android.provider.Telephony.Sms.Intents'], [
    'createFromPdu', 'getMessageBody', 'getDisplayMessageBody', 'getDisplayOriginatingAddress',
    'getOriginatingAddress', 'getMessagesFromIntent', 'getPdus',
  ]);
}

function smsContentStrings(ctx: BehaviorContext): string[] {
  return matchingStrings(ctx, /content:\/\/sms|content:\/\/mms|android\.provider\.Telephony\.Sms|SMS_RECEIVED|SMS_DELIVER|android\.provider\.Telephony\.SmsManager/);
}

function encryptionCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return [
    ...findCalls(ctx, 'javax.crypto.Cipher', ['doFinal', 'init', 'update']),
    ...findCalls(ctx, ['javax.crypto.CipherOutputStream', 'javax.crypto.CipherInputStream'], ['write', 'read']),
  ];
}

function fileMutationCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return [
    ...findCalls(ctx, 'java.io.File', ['listFiles', 'list', 'walk', 'delete', 'deleteOnExit', 'renameTo']),
    ...findCalls(ctx, 'java.nio.file.Files', ['delete', 'deleteIfExists', 'move', 'copy', 'walk', 'list']),
    ...findCalls(ctx, ['android.content.Context', 'android.content.ContextWrapper'], ['deleteFile', 'deleteDatabase', 'openFileOutput']),
  ];
}

/** Destructive file operations only; a plain `openFileOutput` does not count. */
function destructiveFileCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return fileMutationCalls(ctx).filter((call) => call.name !== 'openFileOutput' && call.name !== 'copy');
}

function shellCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return findCallsBy(ctx, (call) => (call.cls === 'java.lang.Runtime' && call.name === 'exec')
    || (call.cls === 'java.lang.ProcessBuilder' && call.name === 'start'));
}

function networkCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return findCallsBy(ctx, (call) => ['java.net.', 'javax.net.', 'okhttp3.', 'retrofit2.',
    'org.apache.http.', 'com.android.okhttp.', 'com.android.volley.'].some((prefix) => call.cls.startsWith(prefix)));
}

function sensitiveDataCalls(ctx: BehaviorContext): SummaryCallFact[] {
  const packages = ['android.location.', 'com.google.android.gms.location.', 'android.accounts.'];
  const telephony = findCalls(ctx, 'android.telephony.TelephonyManager', [
    'getDeviceId', 'getImei', 'getMeid', 'getSubscriberId', 'getSimSerialNumber', 'getLine1Number',
    'getAllCellInfo', 'getCellLocation', 'getNeighboringCellInfo',
  ]);
  const sms = [
    ...findCalls(ctx, 'android.telephony.SmsManager', ['sendTextMessage', 'sendMultipartTextMessage', 'sendDataMessage']),
    ...findCalls(ctx, 'android.telephony.SmsMessage', ['createFromPdu', 'getMessageBody', 'getDisplayMessageBody']),
  ];
  const androidId = matchingStrings(ctx, /ANDROID_ID|android_id/).length > 0
    ? findCalls(ctx, 'android.provider.Settings.Secure', ['getString'])
    : [];
  return [
    ...findCallsBy(ctx, (call) => packages.some((prefix) => call.cls.startsWith(prefix))
      || classMatches(call.cls, 'android.content.ClipboardManager')
      || classMatches(call.cls, 'android.provider.ContactsContract')
      || (classMatches(call.cls, 'android.provider.CallLog') && ['query', 'getLastKnownLocation'].includes(call.name))
      || (classMatches(call.cls, 'android.content.pm.PackageManager')
        && ['getInstalledPackages', 'getInstalledApplications', 'queryIntentActivities'].includes(call.name))),
    ...telephony, ...sms, ...androidId,
  ];
}

function stringDecodeCalls(ctx: BehaviorContext): { calls: SummaryCallFact[]; xor: boolean } {
  const calls = [
    ...findCalls(ctx, ['android.util.Base64', 'java.util.Base64'], ['decode', 'decodeToString']),
    ...findCalls(ctx, ['javax.crypto.Cipher', 'javax.crypto.CipherInputStream'], ['getInstance', 'doFinal', 'read']),
    ...findCalls(ctx, ['java.lang.String', 'java.lang.StringBuilder', 'java.lang.StringBuffer'], ['<init>', 'append', 'reverse']),
  ];
  const xor = ctx.loops > 0
    && hasMnemonic(ctx, /^xor-(int|long)/)
    && hasMnemonic(ctx, /^(aget|aput)/);
  return { calls, xor };
}

const BUILD_FINGERPRINT_FIELDS = [
  'MODEL', 'MANUFACTURER', 'BRAND', 'DEVICE', 'PRODUCT', 'HARDWARE', 'FINGERPRINT', 'BOARD',
  'BOOTLOADER', 'DISPLAY', 'HOST', 'ID', 'TAGS', 'TYPE', 'USER', 'SERIAL', 'RADIO', 'SDK_INT',
  'RELEASE', 'INCREMENTAL', 'CPU_ABI', 'CPU_ABI2',
];

function writerCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return [
    ...findCalls(ctx, ['java.io.FileOutputStream', 'java.io.FileWriter', 'java.io.BufferedOutputStream',
      'java.io.BufferedWriter', 'java.io.PrintWriter', 'java.io.RandomAccessFile'], ['<init>', 'write', 'append']),
    ...findCalls(ctx, ['android.content.Context', 'android.content.ContextWrapper'], ['openFileOutput']),
    ...findCalls(ctx, 'java.nio.file.Files', ['write', 'newOutputStream', 'newBufferedWriter', 'copy']),
  ];
}

function installEvidence(ctx: BehaviorContext): string[] {
  const installer = findCallsBy(ctx, (call) => call.cls.startsWith('android.content.pm.PackageInstaller')
    || (classMatches(call.cls, 'android.content.pm.PackageManager') && call.name === 'getPackageArchiveInfo'));
  const strings = matchingStrings(ctx, /REQUEST_INSTALL_PACKAGES|application\/vnd\.android\.package-archive|ACTION_INSTALL_PACKAGE|android\.content\.pm\.install/);
  return mergeEvidence(labels(installer, 3), quoteStrings(strings, 2));
}

function cameraCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return findCallsBy(ctx, (call) => call.cls.startsWith('android.hardware.camera2.')
    || call.cls.startsWith('androidx.camera.')
    || (call.cls === 'android.hardware.Camera' && ['open', '<init>'].includes(call.name))
    || call.cls === 'com.google.android.gms.vision.CameraSource');
}

function microphoneCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return findCallsBy(ctx, (call) => (call.cls === 'android.media.MediaRecorder' && ['setAudioSource', 'start', 'prepare', '<init>'].includes(call.name))
    || (call.cls === 'android.media.AudioRecord' && ['startRecording', 'read', '<init>'].includes(call.name)));
}

function locationCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return findCallsBy(ctx, (call) => ['android.location.', 'com.google.android.gms.location.', 'androidx.core.location.'].some((prefix) => call.cls.startsWith(prefix))
    || ['getLastKnownLocation', 'requestLocationUpdates', 'requestSingleUpdate', 'getCurrentLocation'].includes(call.name));
}

function buildFieldFacts(ctx: BehaviorContext): SummaryFieldFact[] {
  return findFields(ctx, 'android.os.Build', BUILD_FINGERPRINT_FIELDS);
}

function settingsPutCalls(ctx: BehaviorContext): SummaryCallFact[] {
  return findCalls(ctx, ['android.provider.Settings.Global', 'android.provider.Settings.Secure', 'android.provider.Settings.System'],
    ['putInt', 'putString', 'putLong', 'putFloat']);
}

function receiverContext(ctx: BehaviorContext): boolean {
  return ctx.methodName === 'onReceive'
    || findCallsBy(ctx, (call) => call.name === 'onReceive' || call.name === 'registerReceiver').length > 0;
}

// @@RULE_LIST@@
export const BEHAVIOR_RULES: readonly BehaviorRule[] = [
  // ---- Code loading, injection and hooks ----
  {
    id: 'dynamic-code',
    severity: 'high',
    title: { tr: 'Çalışma anında kod yükleyebilir (DEX/APK/JAR)', en: 'Can load code at runtime (DEX/APK/JAR)' },
    detail: {
      tr: 'DexClassLoader, PathClassLoader veya BaseDexClassLoader gibi sınıf yükleyicileri kullanır. İnternetten ya da gömülü bir dosyadan gelen kodu çalıştırabilir; yükleyici (dropper), packer ve kod enjeksiyonu için tipik kalıptır.',
      en: 'Uses class loaders such as DexClassLoader, PathClassLoader or BaseDexClassLoader. Can run code that comes from the network or an embedded file; a typical pattern for droppers, packers and code injection.',
    },
    covers: ['reflection'],
    match: (ctx) => labels(findCalls(ctx, DEX_LOADER_CLASSES, ['<init>', 'loadClass'])),
  },
  {
    id: 'in-memory-dex',
    severity: 'high',
    title: { tr: 'Bellekten DEX yükler (diske yazmadan)', en: 'Loads DEX from memory (no file on disk)' },
    detail: {
      tr: 'InMemoryDexClassLoader bir ByteBuffer içindeki DEX kodunu doğrudan bellekten çalıştırır. Şifresi çözülen yük (payload) diskte iz bırakmadan çalıştırılabilir; gizli kod yüklemenin en güçlü işaretlerinden biridir.',
      en: 'InMemoryDexClassLoader runs DEX code straight from a ByteBuffer in memory. A decrypted payload can run without leaving a file on disk; one of the strongest signs of hidden code loading.',
    },
    covers: ['reflection'],
    match: (ctx) => labels(findCalls(ctx, 'dalvik.system.InMemoryDexClassLoader', ['<init>', 'loadClass'])),
  },
  {
    id: 'dex-file-load',
    severity: 'high',
    title: { tr: 'DexFile API’siyle harici DEX yükler', en: 'Loads an external DEX through the DexFile API' },
    detail: {
      tr: 'DexFile.loadDex, openDexFile veya loadClass çağrıları bir dosyadaki sınıfları çalışma anında yükler. İkinci aşama yükleyicilerde ve enjeksiyon araçlarında kullanılan klasik yöntemdir.',
      en: 'DexFile.loadDex, openDexFile or loadClass loads classes from a file at runtime. A classic method used by second-stage loaders and injection tools.',
    },
    covers: ['reflection'],
    match: (ctx) => labels(findCalls(ctx, 'dalvik.system.DexFile', ['loadDex', 'openDexFile', 'openDexFileNative', 'loadDexFile', 'loadClass'])),
  },
  {
    id: 'class-loader-surgery',
    severity: 'suspicious',
    title: { tr: 'Sınıf yükleyicisinin iç yapısını değiştirmeye çalışır', en: 'Tries to alter the class loader internals' },
    detail: {
      tr: 'pathList, dexElements veya DexPathList gibi sınıf yükleyicisinin iç alanlarını kullanır. Çalışma anında yüklenen DEX’i uygulamanın sınıf yükleyicisine eklemek (hot-fix / enjeksiyon) için kullanılan bir kalıptır.',
      en: 'Uses class loader internals such as pathList, dexElements or DexPathList. A pattern used to merge dynamically loaded DEX code into the app class loader (hot-fix / injection).',
    },
    covers: ['reflection'],
    match: (ctx) => {
      const strings = matchingStrings(ctx, /(?:^|[.;/])(pathList|dexElements|makeDexElements|makePathElements)(?:$|[.;/])|DexPathList|BaseDexClassLoader/);
      const fields = findFields(ctx, 'dalvik.system.DexPathList');
      const calls = findCalls(ctx, 'dalvik.system.DexPathList');
      return mergeEvidence(quoteStrings(strings), labels(fields), labels(calls));
    },
  },
  {
    id: 'payload-assets',
    severity: 'suspicious',
    title: { tr: 'Gömülü dosyayı okuyup çözme veya yazma zinciri', en: 'Reads an embedded asset and decodes or writes it' },
    detail: {
      tr: 'Uygulama varlıklarından (assets/res/raw) veri okur ve bunu çözüp dosyaya yazar ya da kod olarak yükler. Paketlenmiş (packer) veya şifreli yükleyicilerde sık görülen bir zincirdir.',
      en: 'Reads data from app assets/resources and then decodes it into a file or loads it as code. A common chain in packed or encrypted loaders.',
    },
    match: (ctx) => {
      const asset = findCalls(ctx, ['android.content.res.AssetManager', 'android.content.res.Resources'], ['open', 'openFd', 'openRawResource', 'openRawResourceFd', 'getAssets']);
      const sink = [
        ...dexLoaderCalls(ctx),
        ...findCalls(ctx, ['java.io.FileOutputStream', 'java.io.FileWriter'], ['<init>', 'write']),
        ...findCalls(ctx, ['android.content.Context', 'android.content.ContextWrapper'], ['openFileOutput']),
        ...findCalls(ctx, ['javax.crypto.Cipher', 'android.util.Base64'], ['doFinal', 'decode']),
      ];
      if (asset.length === 0 || sink.length === 0) return [];
      return mergeEvidence(labels(asset, 2), labels(sink, 4));
    },
  },
  {
    id: 'cross-package-code',
    severity: 'suspicious',
    title: { tr: 'Başka bir paketin kodunu yüklemeye çalışır', en: 'Tries to load code from another package' },
    detail: {
      tr: 'Başka uygulamaların bağlamını (createPackageContext) veya APK yolunu alıp sınıf yükler. Kod paylaşımı için kullanılabilir; aynı zamanda başka bir kurulu uygulamanın içine sızmak veya yüklemeyi gizlemek için de kullanılır.',
      en: 'Takes another app context (createPackageContext) or APK path and loads classes. It can be used for code sharing; it is also used to reach into another installed app or hide loading.',
    },
    covers: ['reflection'],
    match: (ctx) => {
      const loader = findCalls(ctx, ['java.lang.ClassLoader', 'dalvik.system.PathClassLoader', 'dalvik.system.DexClassLoader'], ['loadClass', '<init>']);
      if (loader.length === 0) return [];
      const contextCalls = findCalls(ctx, ['android.content.Context', 'android.content.ContextWrapper'], ['createPackageContext']);
      const pathCalls = findCallsBy(ctx, (call) => ['getPackageCodePath', 'getPackageResourcePath', 'getSplitApks', 'getSplitPaths'].includes(call.name));
      const strings = matchingStrings(ctx, /getPackageCodePath|getPackageResourcePath|splitSourceDirs|splitNames|addAssetPath|publicSourceDir|sourceDir/);
      if (contextCalls.length === 0 && pathCalls.length === 0) return [];
      return mergeEvidence(labels(contextCalls), labels(pathCalls), labels(loader, 2), quoteStrings(strings, 2));
    },
  },
  {
    id: 'reflection-api',
    severity: 'caution',
    title: { tr: 'Yansıma (reflection) kullanır', en: 'Uses reflection' },
    detail: {
      tr: 'Sınıf, metot veya alanlara ad üzerinden erişir. Normal kütüphanelerde de sık görülür; ancak gizli API, şifreli adlar veya dinamik yükleme ile birleşince şüpheli hale gelir.',
      en: 'Accesses classes, methods or fields by name. Common in normal libraries; becomes suspicious when combined with hidden APIs, encrypted names or dynamic loading.',
    },
    covers: ['reflection'],
    match: (ctx) => labels(reflectionCalls(ctx)),
  },
  {
    id: 'dynamic-reflection',
    severity: 'suspicious',
    title: { tr: 'Sınıf ve metot adlarını çalışma anında çözerek çağırır', en: 'Resolves class and method names at runtime and invokes them' },
    detail: {
      tr: 'Yansımayı dinamik kod yükleme, şifreli dizeler veya sistem komutlarıyla birlikte kullanır. Hedef API adları DEX’te düz metin görünmeyebilir; bu kalıp enjeksiyon ve gizlenmiş yükleyicilerde sıktır.',
      en: 'Uses reflection together with dynamic code loading, encrypted strings or shell commands. Target API names may not appear in plain text in the DEX; common in injection and hidden loaders.',
    },
    covers: ['reflection'],
    match: (ctx) => {
      const reflection = reflectionCalls(ctx);
      if (reflection.length === 0) return [];
      const loader = dexLoaderCalls(ctx);
      const shell = shellCalls(ctx);
      const hidden = hiddenApiEvidence(ctx);
      const decode = stringDecodeCalls(ctx);
      const decodeOp = decode.calls.some((call) =>
        ((call.cls === 'android.util.Base64' || call.cls === 'java.util.Base64') && ['decode', 'decodeToString'].includes(call.name))
        || (call.cls === 'javax.crypto.Cipher' && call.name === 'doFinal'));
      const buildsText = decode.calls.some((call) => call.name === 'append' || (call.cls === 'java.lang.String' && call.name === '<init>'));
      const hasDecode = decode.xor || (decodeOp && (ctx.loops > 0 || ctx.encodedStrings.length > 0 || buildsText));
      if (loader.length === 0 && shell.length === 0 && hidden.length === 0 && ctx.encodedStrings.length === 0 && !hasDecode) return [];
      return mergeEvidence(labels(reflection, 4), labels(loader, 2), labels(shell, 2), quoteStrings(ctx.encodedStrings, 1));
    },
  },
  {
    id: 'proxy-hook',
    severity: 'suspicious',
    title: { tr: 'Dinamik vekil (proxy) ile sistem çağrılarına araya girebilir', en: 'Can intercept system calls with a dynamic proxy' },
    detail: {
      tr: 'Java Proxy veya InvocationHandler ile sistem servislerinin çağrılarını yakalayabilir. Android servis arayüzleri (IActivityManager, IPackageManager, IClipboard) hedefleniyorsa bu bir hook kalıbıdır.',
      en: 'Can intercept system service calls through a Java Proxy or InvocationHandler. When Android service interfaces (IActivityManager, IPackageManager, IClipboard) are targeted, this is a hook pattern.',
    },
    covers: ['reflection'],
    match: (ctx) => {
      const proxy = findCalls(ctx, 'java.lang.reflect.Proxy', ['newProxyInstance', 'getInvocationHandler']);
      const handler = findCalls(ctx, 'java.lang.reflect.InvocationHandler', ['invoke']);
      const strings = matchingStrings(ctx, /IActivityManager|IActivityTaskManager|IPackageManager|IClipboard|IBinder|BinderProxy|queryLocalInterface|android\.os\.ServiceManager/);
      if (proxy.length === 0 && handler.length === 0 && !(strings.length > 0 && reflectionCalls(ctx).length > 0)) return [];
      return mergeEvidence(labels(proxy), labels(handler), quoteStrings(strings));
    },
  },
  {
    id: 'hidden-api',
    severity: 'suspicious',
    title: { tr: 'Gizli (non-SDK) Android API’lerine erişimi açmaya çalışır', en: 'Tries to unlock hidden (non-SDK) Android APIs' },
    detail: {
      tr: 'VMRuntime, Unsafe veya ActivityThread, LoadedApk, ServiceManager gibi gizli çerçeve sınıflarını kullanır. Android sürüm kısıtlarını aşmak ve belgelenmemiş API’lere erişmek için tipik yöntemdir.',
      en: 'Uses hidden framework classes such as VMRuntime, Unsafe, ActivityThread, LoadedApk or ServiceManager. A typical way to bypass Android version limits and reach undocumented APIs.',
    },
    covers: ['reflection'],
    match: (ctx) => hiddenApiEvidence(ctx),
  },
  {
    id: 'native-load',
    severity: 'caution',
    title: { tr: 'Yerel (JNI) kütüphane yükler', en: 'Loads a native (JNI) library' },
    detail: {
      tr: 'Cihaz mimarisine özel bir .so kütüphanesi yükler. Meşru uygulamalar da kullanır; ancak asıl işlev DEX’te görünmeyen yerel kodda saklanabilir.',
      en: 'Loads a .so library for the device architecture. Legitimate apps use it too; however, the real work can be hidden in native code that the DEX does not show.',
    },
    covers: ['native'],
    match: (ctx) => labels(findCalls(ctx, ['java.lang.System', 'java.lang.Runtime'], ['loadLibrary', 'load'])),
  },
  {
    id: 'frida-load',
    severity: 'high',
    title: { tr: 'Frida gadget veya hook kütüphanesi yükler', en: 'Loads a Frida gadget or hook library' },
    detail: {
      tr: 'Yerel kütüphane yüklemesi Frida adlarıyla birlikte görünür. Frida gadget, uygulamaya sonradan kod enjekte etmek ve çalışma anını izlemek için kullanılan bir araçtır.',
      en: 'Native library loading appears together with Frida names. Frida gadget is a tool used to inject code into the app and inspect it at runtime.',
    },
    covers: ['native'],
    match: (ctx) => {
      const native = findCalls(ctx, ['java.lang.System', 'java.lang.Runtime'], ['loadLibrary', 'load']);
      const strings = matchingStrings(ctx, /frida|frida[-_]gadget|frida_agent|LIBFRIDA/i);
      if (native.length === 0 || strings.length === 0) return [];
      return mergeEvidence(labels(native, 2), quoteStrings(strings));
    },
  },
  {
    id: 'hook-framework',
    severity: 'suspicious',
    title: { tr: 'Xposed, Substrate veya ART hook çatısı kullanır', en: 'Uses an Xposed, Substrate or ART hook framework' },
    detail: {
      tr: 'Xposed, LSPosed, Substrate, ShadowHook, SandHook veya Pine gibi hook çerçevelerinin sınıflarını ya da adlarını içerir. Çalışma anında metotları değiştirmek için kullanılır.',
      en: 'Contains classes or names of hook frameworks such as Xposed, LSPosed, Substrate, ShadowHook, SandHook or Pine. Used to modify methods at runtime.',
    },
    covers: ['reflection'],
    match: (ctx) => {
      const classes = findCalls(ctx, ['de.robv.android.xposed.', 'com.saurik.substrate.', 'org.lsposed.', 'com.bytedance.shadowhook.', 'com.github.canyie.pine.', 'me.weishu.epic.']);
      const strings = matchingStrings(ctx, /XposedBridge|XposedHelpers|XC_MethodHook|IXposedHook|LSPosedBridge|libsubstrate|ShadowHook|SandHook|de\.robv\.android\.xposed|com\.saurik\.substrate/);
      return mergeEvidence(labels(classes, 3), quoteStrings(strings, 3));
    },
  },
  // ---- Shell, WebView, accessibility and overlays ----
  {
    id: 'shell-exec',
    severity: 'suspicious',
    title: { tr: 'Sistem komutu çalıştırır', en: 'Runs system commands' },
    detail: {
      tr: 'İşletim sistemi kabuğunda komut çalıştırır (Runtime.exec veya ProcessBuilder). Cihaz bilgisi toplama, root denetimi, dosya değiştirme ve kendini yeniden başlatmada kullanılır.',
      en: 'Runs a command in the OS shell (Runtime.exec or ProcessBuilder). Used for collecting device data, root checks, file changes and restarting itself.',
    },
    covers: ['shell'],
    match: (ctx) => {
      const calls = shellCalls(ctx);
      if (calls.length === 0) return [];
      const runtime = findCalls(ctx, 'java.lang.Runtime', ['getRuntime']);
      const commands = matchingStrings(ctx, /(?:^|[\s/])su(?:\s|$)|(?:^|\s)(?:sh|bash|pm|chmod|mount|ps|cat|ls|id|whoami|getprop|setprop|rm|cp|mv|mkdir|kill|am|cmd|busybox|logcat)(?:\s|$)|\/system\/|\/data\/|\/proc\/|\/sdcard\//i);
      return mergeEvidence(labels(calls, 2), labels(runtime, 1), quoteStrings(commands, 3));
    },
  },
  {
    id: 'js-bridge',
    severity: 'suspicious',
    title: { tr: 'WebView’e JavaScript köprüsü açar veya JS çalıştırır', en: 'Opens a JavaScript bridge or runs JS in a WebView' },
    detail: {
      tr: 'WebView içindeki sayfaya yerel API erişimi verir ya da JavaScript çalıştırır. Sahte giriş ekranı, reklam tıklama ve veri sızıntısı kalıplarında kullanılır.',
      en: 'Gives the page inside a WebView access to local APIs or runs JavaScript. Used in fake login screens, ad click fraud and data leaks.',
    },
    covers: ['webview'],
    match: (ctx) => {
      const bridge = findCallsBy(ctx, (call) => ['addJavascriptInterface', 'evaluateJavascript'].includes(call.name));
      const jsStrings = matchingStrings(ctx, /^javascript:/i);
      if (bridge.length === 0 && jsStrings.length === 0) return [];
      return mergeEvidence(labels(bridge, 3), quoteStrings(jsStrings, 2));
    },
  },
  {
    id: 'webview-config',
    severity: 'caution',
    title: { tr: 'WebView ayarlarını gevşetir', en: 'Relaxes WebView settings' },
    detail: {
      tr: 'JavaScript, dosya erişimi veya karma içerik gibi ayarları açar. Zararlı ya da saldırgan bir sayfa yüklenirse yerel içeriğe erişim riskini artırır.',
      en: 'Enables settings such as JavaScript, file access or mixed content. If a malicious or hostile page loads, the risk of local data access increases.',
    },
    covers: ['webview'],
    match: (ctx) => labels(findCallsBy(ctx, (call) => [
      'setJavaScriptEnabled', 'setAllowFileAccess', 'setAllowContentAccess',
      'setAllowUniversalAccessFromFileURLs', 'setAllowFileAccessFromFileURLs',
      'setMixedContentMode', 'setDomStorageEnabled', 'setDatabaseEnabled',
    ].includes(call.name)), 5),
  },
  {
    id: 'phishing-overlay',
    severity: 'high',
    title: { tr: 'Diğer uygulamaların üzerine WebView ile sahte ekran çizebilir (kimlik avı)', en: 'Can draw a WebView over other apps as a fake screen (phishing)' },
    detail: {
      tr: 'Pencere yöneticisiyle üstte gösterilen bir WebView bulunur. Hedef uygulamanın giriş ekranını taklit ederek kullanıcı adı, parola veya kart bilgisi toplamak için kullanılan overlay phishing kalıbıdır.',
      en: 'A WebView is shown on top of other apps through the window manager. An overlay phishing pattern used to mimic a target app login screen and collect usernames, passwords or card data.',
    },
    covers: ['webview', 'ui'],
    match: (ctx) => {
      const overlay = overlayEvidence(ctx);
      if (overlay.length === 0) return [];
      const web = webviewCalls(ctx);
      if (web.length === 0) return [];
      return mergeEvidence(overlay.slice(0, 3), labels(web, 3));
    },
  },
  {
    id: 'accessibility-service',
    severity: 'high',
    title: { tr: 'Erişilebilirlik hizmeti ekranı okuyabilir ve eylem yapabilir', en: 'Accessibility service can read the screen and act for the user' },
    detail: {
      tr: 'Kullanıcının ekran içeriğini, pencereleri ve olaylarını okuyabilir; tıklama, metin yazma ve gezinme eylemlerini kullanıcı adına yapabilir. Bankacılık truva atlarının en sık kullandığı yetkidir.',
      en: 'Can read screen content, windows and events, and can click, type and navigate on the user’s behalf. The capability most used by banking Trojans.',
    },
    covers: ['ui'],
    match: (ctx) => labels(accessibilityCalls(ctx), 5),
  },
  {
    id: 'accessibility-keylog',
    severity: 'high',
    title: { tr: 'Ekrandaki metinleri ve parola alanlarını okuyabilir (keylogger kalıbı)', en: 'Can read on-screen text and password fields (keylogger pattern)' },
    detail: {
      tr: 'Erişilebilirlik olaylarından ve düğümlerden ekran metnini, parola alanlarını ve girişleri toplar. Tuş kaydı, giriş bilgisi hırsızlığı ve onay kodu yakalamada kullanılır.',
      en: 'Collects screen text, password fields and inputs from accessibility events and nodes. Used for keylogging, credential theft and catching OTP codes.',
    },
    covers: ['ui', 'text'],
    match: (ctx) => {
      const calls = findCallsBy(ctx, (call) => (call.cls.startsWith('android.view.accessibility.') || call.cls.startsWith('android.accessibilityservice.'))
        && ['getText', 'getBeforeText', 'isPassword', 'getContentDescription', 'findAccessibilityNodeInfosByText', 'findAccessibilityNodeInfosByViewId', 'getViewIdResourceName', 'getSource'].includes(call.name));
      const core = calls.some((call) => ['getText', 'getBeforeText', 'isPassword', 'findAccessibilityNodeInfosByText', 'findAccessibilityNodeInfosByViewId'].includes(call.name));
      if (!core) return [];
      return labels(calls, 5);
    },
  },
  {
    id: 'accessibility-gesture',
    severity: 'suspicious',
    title: { tr: 'Kullanıcı adına dokunma ve gezinme eylemleri yapabilir (jest enjeksiyonu)', en: 'Can tap and navigate for the user (gesture injection)' },
    detail: {
      tr: 'Erişilebilirlik API’leriyle düğmelere basar, metin yazar, kaydırır veya ekranı kilitler. Otomatik izin verme, işlem onaylama ve kaldırma engellemede kullanılır.',
      en: 'Uses accessibility APIs to tap buttons, type text, scroll or lock the screen. Used for auto-granting permissions, confirming transactions and blocking uninstall.',
    },
    covers: ['ui'],
    match: (ctx) => labels(findCallsBy(ctx, (call) => ['performGlobalAction', 'dispatchGesture', 'performAction'].includes(call.name)
      || call.cls.startsWith('android.accessibilityservice.GestureDescription')), 5),
  },
  {
    id: 'overlay',
    severity: 'high',
    title: { tr: 'Diğer uygulamaların üzerine pencere çizebilir (overlay / tapjacking)', en: 'Can draw windows over other apps (overlay / tapjacking)' },
    detail: {
      tr: 'WindowManager ile sistemin üstünde pencere açar. Sahte giriş ekranı (overlay), tıklama hileleri (tapjacking) ve izin istemlerini taklit etmek için kullanılır.',
      en: 'Opens a window above the system with WindowManager. Used for fake login screens (overlays), tapjacking and mimicking permission prompts.',
    },
    covers: ['ui'],
    match: (ctx) => overlayEvidence(ctx),
  },
  {
    id: 'screen-capture',
    severity: 'suspicious',
    title: { tr: 'Ekran görüntüsünü yakalayabilir veya yayınlayabilir', en: 'Can capture or stream the screen' },
    detail: {
      tr: 'MediaProjection sanal ekranı açar. Bankacılık truva atları ekranı canlı izlemek, girişleri kaydetmek ve onay kodlarını görmek için kullanır.',
      en: 'Starts a MediaProjection virtual display. Banking Trojans use it to watch the screen live, record inputs and see OTP codes.',
    },
    covers: ['ui'],
    match: (ctx) => {
      const core = findCallsBy(ctx, (call) => call.cls.startsWith('android.media.projection.')
        || ['createScreenCaptureIntent', 'getMediaProjection', 'createVirtualDisplay'].includes(call.name));
      if (core.length === 0) return [];
      const extra = findCallsBy(ctx, (call) => ['android.hardware.display.VirtualDisplay', 'android.media.ImageReader'].includes(call.cls));
      const strings = matchingStrings(ctx, /MediaProjection|mediaProjection/);
      return mergeEvidence(labels(core, 3), labels(extra, 2), quoteStrings(strings, 1));
    },
  },
  // ---- Messaging, notifications and communication ----
  {
    id: 'sms-send',
    severity: 'high',
    title: { tr: 'SMS gönderebilir', en: 'Can send SMS messages' },
    detail: {
      tr: 'Sessizce veya kullanıcıdan gizli SMS yollayabilir. Ücretli SMS dolandırıcılığı, onay kodlarını iletme ve truva atı yayılımı için kullanılır.',
      en: 'Can send SMS silently or hidden from the user. Used for premium-rate SMS fraud, forwarding OTP codes and Trojan spreading.',
    },
    covers: ['deviceId'],
    match: (ctx) => labels(smsSendCalls(ctx), 4),
  },
  {
    id: 'sms-read',
    severity: 'high',
    title: { tr: 'SMS’leri okuyabilir (onay kodu toplama)', en: 'Can read SMS messages (OTP collection)' },
    detail: {
      tr: 'Gelen SMS’leri veya SMS veritabanını okur. Banka doğrulama kodlarını (OTP) ele geçirmek ve iki adımlı doğrulamayı aşmak için kullanılır.',
      en: 'Reads incoming SMS messages or the SMS database. Used to steal bank verification codes (OTP) and bypass two-factor authentication.',
    },
    covers: ['deviceId', 'database'],
    match: (ctx) => {
      const messages = smsReadCalls(ctx);
      const content = smsContentStrings(ctx);
      const resolver = findCalls(ctx, 'android.content.ContentResolver', ['query', 'registerContentObserver']);
      const contentRead = resolver.length > 0 && content.some((value) => /content:\/\/(sms|mms)/i.test(value));
      if (messages.length === 0 && !contentRead) return [];
      return mergeEvidence(labels(messages, 4), labels(resolver, 1), quoteStrings(content, 2));
    },
  },
  {
    id: 'sms-receiver',
    severity: 'suspicious',
    title: { tr: 'Gelen SMS’lerde tetiklenen alıcı', en: 'Receiver triggered by incoming SMS' },
    detail: {
      tr: 'SMS geldiğinde çalışan bir BroadcastReceiver içerir. Mesajı gizleyebilir, okuyabilir veya başka bir yere iletebilir.',
      en: 'Contains a BroadcastReceiver that runs when an SMS arrives. It can hide, read or forward the message.',
    },
    covers: ['intent'],
    match: (ctx) => {
      const receiver = ctx.methodName === 'onReceive'
        || findCallsBy(ctx, (call) => call.name === 'onReceive' && call.cls.startsWith('android.content.')).length > 0
        || findCalls(ctx, 'android.content.BroadcastReceiver').length > 0;
      if (!receiver) return [];
      const messages = smsReadCalls(ctx);
      const strings = matchingStrings(ctx, /SMS_RECEIVED|SMS_DELIVER|android\.provider\.Telephony\.Sms|pdus|abortBroadcast|content:\/\/sms/i);
      const abort = findCallsBy(ctx, (call) => call.name === 'abortBroadcast');
      if (messages.length === 0 && strings.length === 0 && abort.length === 0) return [];
      return mergeEvidence(labels(messages, 2), labels(abort, 1), quoteStrings(strings, 3));
    },
  },
  {
    id: 'notification-listener',
    severity: 'high',
    title: { tr: 'Bildirimleri okuyabilir veya silebilir (2FA kodları)', en: 'Can read or dismiss notifications (2FA codes)' },
    detail: {
      tr: 'NotificationListenerService, tüm uygulamaların bildirimlerini görür ve silebilir. Onay kodlarını ve banka uyarılarını toplamak, kullanıcıyı uyarmamak için kullanılır.',
      en: 'NotificationListenerService sees and can dismiss notifications of all apps. Used to collect OTP codes and bank alerts, and to keep the user from noticing them.',
    },
    match: (ctx) => {
      const calls = findCallsBy(ctx, (call) => call.cls.startsWith('android.service.notification.')
        || ['onNotificationPosted', 'onNotificationRemoved', 'getActiveNotifications', 'cancelNotification', 'cancelNotifications', 'cancelAllNotifications', 'requestRebind', 'getCurrentInterruptionFilter'].includes(call.name));
      const strings = matchingStrings(ctx, /BIND_NOTIFICATION_LISTENER_SERVICE|NotificationListenerService|android\.service\.notification\./);
      if (calls.length === 0 && strings.length === 0) return [];
      return mergeEvidence(labels(calls, 4), quoteStrings(strings, 2));
    },
  },
  // ---- Device control, finance and data collection ----
  {
    id: 'device-admin',
    severity: 'high',
    title: { tr: 'Cihaz yöneticisi yetkilerini kullanır (kilitleme, silme, parola değiştirme)', en: 'Uses device administrator powers (lock, wipe, password change)' },
    detail: {
      tr: 'Cihazı kilitler, verileri siler, parola üretir veya kamera gibi kısıtlamalar koyar. Fidye yazılımı ve uzaktan kontrol truva atlarında görülür.',
      en: 'Locks the device, wipes data, generates a password or applies restrictions such as disabling the camera. Seen in ransomware and remote-control Trojans.',
    },
    match: (ctx) => {
      const calls = findCalls(ctx, 'android.app.admin.', ['lockNow', 'wipeData', 'resetPassword', 'setCameraDisabled',
        'addUserRestriction', 'removeActiveAdmin', 'isAdminActive', 'setPasswordQuality', 'setPasswordMinimumLength',
        'setKeyguardDisabled', 'setStatusBarDisabled', 'setPermissionGrantState', 'setPackagesSuspended']);
      const receiver = findCalls(ctx, 'android.app.admin.DeviceAdminReceiver');
      return mergeEvidence(labels(calls, 4), labels(receiver, 2));
    },
  },
  {
    id: 'install-apk',
    severity: 'suspicious',
    title: { tr: 'Başka bir APK’yı kurabilir (ikinci aşama yükleyici)', en: 'Can install another APK (second-stage dropper)' },
    detail: {
      tr: 'Sistem kurulum ekranını veya PackageInstaller oturumunu kullanarak dışarıdan APK yükleyebilir. İndirilen yükleyici (dropper) ailelerinin tipik davranışıdır.',
      en: 'Can install an external APK through the system installer screen or a PackageInstaller session. A typical behavior of downloader/dropper families.',
    },
    covers: ['deviceId'],
    match: (ctx) => {
      const installer = findCallsBy(ctx, (call) => call.cls.startsWith('android.content.pm.PackageInstaller')
        || (classMatches(call.cls, 'android.content.pm.PackageManager') && call.name === 'getPackageArchiveInfo'));
      const strings = matchingStrings(ctx, /REQUEST_INSTALL_PACKAGES|application\/vnd\.android\.package-archive|ACTION_INSTALL_PACKAGE|android\.content\.pm\.install/);
      if (installer.length === 0 && strings.length === 0) return [];
      const fileProvider = findCallsBy(ctx, (call) => (call.cls.startsWith('androidx.core.content.FileProvider') || call.cls.startsWith('android.support.v4.content.FileProvider'))
        && call.name === 'getUriForFile');
      const calls = [...installer, ...fileProvider];
      return mergeEvidence(labels(calls, 4), quoteStrings(strings, 2));
    },
  },
  {
    id: 'ransomware',
    severity: 'high',
    title: { tr: 'Dosyaları şifreleyip silme zinciri (fidye yazılımı kalıbı)', en: 'Encrypt-and-delete file chain (ransomware pattern)' },
    detail: {
      tr: 'Şifreleme API’lerini dosya listeleme veya silme ile birlikte kullanır. Dosyaları kilitleyip fidye isteyen (ransomware) yazılımların temel davranışıdır.',
      en: 'Uses crypto APIs together with file listing or deletion. The core behavior of ransomware that locks files and demands payment.',
    },
    covers: ['crypto', 'fileRead', 'fileWrite'],
    match: (ctx) => {
      const crypto = encryptionCalls(ctx);
      const fileOps = destructiveFileCalls(ctx);
      if (crypto.length === 0 || fileOps.length === 0) return [];
      return mergeEvidence(labels(crypto, 2), labels(fileOps, 4));
    },
  },
  {
    id: 'vpn-tunnel',
    severity: 'suspicious',
    title: { tr: 'VPN tüneli açabilir (trafiği araya alabilir)', en: 'Can open a VPN tunnel (intercept traffic)' },
    detail: {
      tr: 'VpnService ile cihazın ağ trafiğini yönlendirebilir. Trafiği izlemek, değiştirmek veya reklam engellemek için kullanılır; kötüye kullanımda veriler araya girilerek okunabilir.',
      en: 'Can route device traffic through VpnService. Used to inspect, modify or block traffic; in abuse, data can be read by intercepting it.',
    },
    covers: ['network'],
    match: (ctx) => labels(findCallsBy(ctx, (call) => call.cls.startsWith('android.net.VpnService')
      || (call.cls.startsWith('android.net.VpnService.Builder'))), 4),
  },
  {
    id: 'nfc-payment',
    severity: 'caution',
    title: { tr: 'NFC kart okuyabilir veya taklit edebilir', en: 'Can read or emulate NFC cards' },
    detail: {
      tr: 'NFC etiketleriyle etkileşir veya kart emülasyonu yapar. Ödeme kartı bilgisini aktarmak (NFC relay) ve temassız dolandırıcılık için kullanılabilir.',
      en: 'Interacts with NFC tags or emulates a card. Can be used to relay payment card data (NFC relay) and for contactless fraud.',
    },
    match: (ctx) => labels(findCalls(ctx, 'android.nfc.'), 4),
  },
  {
    id: 'camera-access',
    severity: 'caution',
    title: { tr: 'Kamerayı açabilir', en: 'Can open the camera' },
    detail: {
      tr: 'Kamera donanımına erişir. Meşru uygulamalar da kullanır; arka planda izinsiz görüntü almak için kötüye kullanılabilir.',
      en: 'Accesses camera hardware. Legitimate apps use it too; it can be abused to capture images in the background.',
    },
    match: (ctx) => labels(findCallsBy(ctx, (call) => call.cls.startsWith('android.hardware.camera2.')
      || call.cls.startsWith('androidx.camera.')
      || (call.cls === 'android.hardware.Camera' && ['open', '<init>'].includes(call.name))
      || call.cls === 'com.google.android.gms.vision.CameraSource'), 4),
  },
  {
    id: 'microphone-access',
    severity: 'caution',
    title: { tr: 'Mikrofonu kaydedebilir', en: 'Can record the microphone' },
    detail: {
      tr: 'Ses kaydı başlatabilir. Çağrı veya ortam dinleme için kötüye kullanılabilir; meşru kayıt uygulamaları da bu API’leri kullanır.',
      en: 'Can start audio recording. It can be abused for call or ambient listening; legitimate recording apps use these APIs too.',
    },
    match: (ctx) => {
      const calls = findCallsBy(ctx, (call) => (call.cls === 'android.media.MediaRecorder' && ['setAudioSource', 'start', 'prepare', '<init>'].includes(call.name))
        || (call.cls === 'android.media.AudioRecord' && ['startRecording', 'read', '<init>'].includes(call.name)));
      const strings = matchingStrings(ctx, /VOICE_CALL|VOICE_COMMUNICATION|AudioSource\.MIC|MEDIA_RECORDER_AUDIO_API/);
      return mergeEvidence(labels(calls, 3), quoteStrings(strings, 2));
    },
  },
  {
    id: 'location-tracking',
    severity: 'caution',
    title: { tr: 'Konum okur veya izler', en: 'Reads or tracks location' },
    detail: {
      tr: 'GPS veya şebeke konumunu ister ya da periyodik konum güncellemesi alır. Konum takibi ve hedefleme için kullanılır.',
      en: 'Requests GPS or network location, or receives periodic location updates. Used for location tracking and targeting.',
    },
    covers: ['location'],
    match: (ctx) => labels(findCallsBy(ctx, (call) => ['android.location.', 'com.google.android.gms.location.', 'androidx.core.location.'].some((prefix) => call.cls.startsWith(prefix))
      || ['getLastKnownLocation', 'requestLocationUpdates', 'requestSingleUpdate', 'getCurrentLocation'].includes(call.name)), 4),
  },
  {
    id: 'device-identifiers',
    severity: 'caution',
    title: { tr: 'Cihaz kimliklerini ve SIM/şebeke bilgisini okur', en: 'Reads device identifiers and SIM/network info' },
    detail: {
      tr: 'IMEI, abone kimliği, Android ID, Wi-Fi adresi veya SIM operatörü gibi cihazı tanımlayan değerleri okur. Cihazı izlemek ve kalıcı kimlik oluşturmak için kullanılır.',
      en: 'Reads values that identify the device, such as IMEI, subscriber ID, Android ID, Wi-Fi address or SIM operator. Used to track devices and build persistent identities.',
    },
    covers: ['deviceId'],
    match: (ctx) => {
      const telephony = findCalls(ctx, 'android.telephony.TelephonyManager', ['getDeviceId', 'getImei', 'getMeid',
        'getSubscriberId', 'getSimSerialNumber', 'getLine1Number', 'getSimOperator', 'getSimOperatorName',
        'getNetworkOperator', 'getNetworkOperatorName', 'getSimCountryIso', 'getNetworkCountryIso',
        'getAllCellInfo', 'getCellLocation', 'getNeighboringCellInfo']);
      const wifi = findCalls(ctx, 'android.net.wifi.WifiInfo', ['getMacAddress', 'getSSID', 'getBSSID', 'getIpAddress']);
      const wifiManager = findCalls(ctx, 'android.net.wifi.WifiManager', ['getConnectionInfo']);
      const advertising = findCalls(ctx, 'com.google.android.gms.ads.identifier.AdvertisingIdClient');
      const androidIdStrings = matchingStrings(ctx, /ANDROID_ID|android_id/);
      const settings = androidIdStrings.length > 0 ? findCalls(ctx, 'android.provider.Settings.Secure', ['getString']) : [];
      const facts = [...telephony, ...wifi, ...wifiManager, ...advertising, ...settings];
      if (facts.length === 0) return [];
      return mergeEvidence(labels(facts, 4), quoteStrings(androidIdStrings, 1));
    },
  },
  {
    id: 'installed-apps',
    severity: 'caution',
    title: { tr: 'Yüklü uygulamaları ve kullanım geçmişini listeler', en: 'Lists installed apps and usage history' },
    detail: {
      tr: 'Cihazdaki uygulamaları veya hangi uygulamanın ne kadar kullanıldığını sorgular. Hedef banka uygulamasını seçmek ve kullanıcıyı izlemek için kullanılır.',
      en: 'Queries installed apps or how much each app is used. Used to pick a target banking app and watch the user.',
    },
    covers: ['deviceId'],
    match: (ctx) => labels(findCallsBy(ctx, (call) => (classMatches(call.cls, 'android.content.pm.PackageManager')
      && ['getInstalledPackages', 'getInstalledApplications', 'getInstalledModules', 'queryIntentActivities', 'queryIntentServices', 'getPackagesForUid'].includes(call.name))
      || (call.cls === 'android.app.usage.UsageStatsManager' && ['queryUsageStats', 'queryEvents', 'queryAndAggregateUsageStats'].includes(call.name))
      || (call.cls === 'android.app.ActivityManager' && ['getRunningTasks', 'getRunningAppProcesses'].includes(call.name))
      || (call.cls === 'android.content.pm.LauncherApps' && ['getActivityList', 'getProfiles'].includes(call.name))), 4),
  },
  {
    id: 'clipboard',
    severity: 'caution',
    title: { tr: 'Pano içeriğini okur veya değiştirir', en: 'Reads or changes clipboard content' },
    detail: {
      tr: 'Kopyalanan metinleri (parola, kart numarası, kripto adresi) okuyabilir veya değiştirebilir.',
      en: 'Can read or change copied text (passwords, card numbers, crypto addresses).',
    },
    covers: ['clipboard'],
    match: (ctx) => {
      const read = findCalls(ctx, ['android.content.ClipboardManager', 'android.text.ClipboardManager'], ['getPrimaryClip', 'hasPrimaryClip', 'addPrimaryClipChangedListener', 'getText']);
      const write = findCalls(ctx, ['android.content.ClipboardManager', 'android.text.ClipboardManager'], ['setPrimaryClip', 'setText']);
      if (read.length > 0 && write.length > 0) return [];
      const facts = [...read, ...write, ...findCalls(ctx, 'android.content.ClipData', ['newPlainText', 'newUri', 'newIntent', 'newHtmlText'])];
      return labels(facts, 4);
    },
  },
  {
    id: 'clipboard-hijack',
    severity: 'suspicious',
    title: { tr: 'Panodaki içeriği okuyup değiştirebilir (clipper kalıbı)', en: 'Can read and replace clipboard content (clipper pattern)' },
    detail: {
      tr: 'Aynı metotta hem panoyu okur hem de panoya yazar. Kopyalanan kripto cüzdan adresini veya ödeme bilgisini saldırganın adresiyle değiştirmek için kullanılır.',
      en: 'Reads the clipboard and writes to it in the same method. Used to swap a copied crypto wallet address or payment details for the attacker’s.',
    },
    covers: ['clipboard'],
    match: (ctx) => {
      const read = findCalls(ctx, ['android.content.ClipboardManager', 'android.text.ClipboardManager'], ['getPrimaryClip', 'hasPrimaryClip', 'getText']);
      const write = findCalls(ctx, ['android.content.ClipboardManager', 'android.text.ClipboardManager'], ['setPrimaryClip', 'setText']);
      if (read.length === 0 || write.length === 0) return [];
      return mergeEvidence(labels(read, 2), labels(write, 2));
    },
  },
  {
    id: 'contacts-read',
    severity: 'caution',
    title: { tr: 'Kişileri okuyabilir', en: 'Can read contacts' },
    detail: {
      tr: 'Rehberdeki ad, telefon ve e-posta bilgilerini sorgular. Kişi toplama, kimlik avı ve kendini yayma için kullanılır.',
      en: 'Queries names, phone numbers and e-mail addresses from the contact list. Used for harvesting contacts, phishing and self-spreading.',
    },
    covers: ['database'],
    match: (ctx) => {
      const calls = findCalls(ctx, 'android.provider.ContactsContract');
      const strings = matchingStrings(ctx, /content:\/\/com\.android\.contacts|content:\/\/contacts/);
      const resolver = findCalls(ctx, 'android.content.ContentResolver', ['query', 'registerContentObserver']);
      if (calls.length === 0 && !(resolver.length > 0 && strings.length > 0)) return [];
      return mergeEvidence(labels(calls, 3), resolver.length > 0 ? labels(resolver, 2) : [], quoteStrings(strings, 1));
    },
  },
  {
    id: 'call-log-read',
    severity: 'caution',
    title: { tr: 'Arama kayıtlarını veya telefon durumunu okur', en: 'Reads call logs or phone state' },
    detail: {
      tr: 'Arama geçmişini veya gelen/giden çağrı olaylarını izler. Kullanıcı etkinliğini takip etmek için kullanılır.',
      en: 'Reads call history or listens to incoming/outgoing call events. Used to track user activity.',
    },
    covers: ['database'],
    match: (ctx) => {
      const calls = [
        ...findCalls(ctx, 'android.provider.CallLog'),
        ...findCalls(ctx, 'android.telephony.PhoneStateListener', ['onCallStateChanged']),
      ];
      const strings = matchingStrings(ctx, /content:\/\/call_log/);
      if (calls.length === 0 && strings.length === 0) return [];
      return mergeEvidence(labels(calls, 3), quoteStrings(strings, 1));
    },
  },
  {
    id: 'accounts-read',
    severity: 'caution',
    title: { tr: 'Hesap listesini ister', en: 'Requests the account list' },
    detail: {
      tr: 'Cihaza ekli hesapların adlarını ve türlerini okur. Kimlik avı ve hesap ele geçirme için kullanılabilir.',
      en: 'Reads the names and types of accounts on the device. Can be used for phishing and account takeover.',
    },
    match: (ctx) => labels(findCalls(ctx, 'android.accounts.AccountManager', ['getAccounts', 'getAccountsByType', 'getAccountsByTypeAndFeatures', 'getAuthToken', 'getUserData']), 4),
  },
  {
    id: 'shared-storage',
    severity: 'caution',
    title: { tr: 'Paylaşılan depolama ve medya dosyalarına erişir', en: 'Accesses shared storage and media files' },
    detail: {
      tr: 'Kamera, indirilenler veya resim/galeri gibi ortak klasörlerdeki dosyaları listeler, okur veya yazar. Belge ve fotoğraf hırsızlığında kullanılır.',
      en: 'Lists, reads or writes files in shared folders such as camera, downloads or pictures/gallery. Used to steal documents and photos.',
    },
    covers: ['fileRead', 'fileWrite'],
    match: (ctx) => mergeEvidence(
      labels(findCallsBy(ctx, (call) => call.cls.startsWith('android.provider.MediaStore')
        || call.cls.startsWith('android.os.Environment')
        || call.cls === 'android.media.MediaScannerConnection'), 4),
      labels(findFields(ctx, ['android.provider.MediaStore', 'android.os.Environment']), 2),
    ),
  },
  {
    id: 'file-delete',
    severity: 'caution',
    title: { tr: 'Dosya veya veritabanı silebilir', en: 'Can delete files or databases' },
    detail: {
      tr: 'Dosya silme API’leri kullanır. Fidye yazılımı, iz temizleme veya veri yok etmede kullanılır.',
      en: 'Uses file deletion APIs. Used in ransomware, trace cleanup or data destruction.',
    },
    covers: ['fileWrite'],
    match: (ctx) => labels([
      ...findCalls(ctx, 'java.io.File', ['delete', 'deleteOnExit']),
      ...findCalls(ctx, 'java.nio.file.Files', ['delete', 'deleteIfExists']),
      ...findCalls(ctx, ['android.content.Context', 'android.content.ContextWrapper'], ['deleteFile', 'deleteDatabase']),
    ], 4),
  },
  // ---- Evasion, persistence, C2 and obfuscation ----
  {
    id: 'anti-debug',
    severity: 'suspicious',
    title: { tr: 'Hata ayıklayıcı veya analiz ortamı arar (anti-debug)', en: 'Looks for a debugger or analysis environment (anti-debug)' },
    detail: {
      tr: 'Debugger veya izleme araçları bağlıysa farklı davranmak için ortam denetimi yapar. Analizden kaçınma (anti-debug) kalıbıdır.',
      en: 'Checks whether a debugger or tracing tool is attached so it can behave differently. An anti-analysis (anti-debug) pattern.',
    },
    match: (ctx) => {
      const calls = findCalls(ctx, 'android.os.Debug', ['isDebuggerConnected', 'waitingForDebugger']);
      const strings = matchingStrings(ctx, /TracerPid|\/proc\/self\/status|\/proc\/self\/maps|\bptrace\b/i);
      return mergeEvidence(labels(calls, 2), quoteStrings(strings, 3));
    },
  },
  {
    id: 'hook-detect',
    severity: 'suspicious',
    title: { tr: 'Frida veya Magisk gibi analiz araçlarını arar', en: 'Looks for analysis tools such as Frida or Magisk' },
    detail: {
      tr: 'Frida, Frida gadget, enjeksiyon iş parçacıkları veya Magisk izlerini arar. Çalışma anında izlenmemek ve enstrümantasyondan kaçınmak için kullanılır.',
      en: 'Looks for Frida, Frida gadget, injection threads or Magisk traces. Used to avoid runtime inspection and instrumentation.',
    },
    match: (ctx) => quoteStrings(matchingStrings(ctx, /frida|frida[-_]gadget|frida_agent|LIBFRIDA|gum-js-loop|linjector|re\.frida\.server|\b27042\b|magisk|magiskhide/i), 3),
  },
  {
    id: 'root-check',
    severity: 'suspicious',
    title: { tr: 'Root veya cihaz bütünlüğü denetimi yapar', en: 'Checks for root or device integrity' },
    detail: {
      tr: 'Root dosyaları, sistem özellikleri veya Superuser/Magisk kalıntılarını arar. Analizden kaçınmak ya da root erişimi aramak için kullanılır.',
      en: 'Looks for root files, system properties or Superuser/Magisk traces. Used to evade analysis or to look for root access.',
    },
    match: (ctx) => {
      const calls = findCalls(ctx, 'com.scottyab.rootbeer.');
      const strings = matchingStrings(ctx, /\/system\/bin\/su\b|\/system\/xbin\/su\b|\/sbin\/su\b|\/data\/local\/su\b|Superuser\.apk|daemonsu|\/system\/xbin\/busybox|ro\.debuggable|ro\.secure|test-keys|magisk/i);
      const suCommand = shellCalls(ctx).length > 0 ? matchingStrings(ctx, /(?:^|[\s/])su(?:\s|$)/i) : [];
      if (calls.length === 0 && strings.length === 0 && suCommand.length === 0) return [];
      return mergeEvidence(labels(calls, 2), quoteStrings(strings.length > 0 ? strings : suCommand, 3));
    },
  },
  {
    id: 'emulator-check',
    severity: 'caution',
    title: { tr: 'Emülatör ortamı denetler', en: 'Checks for an emulator environment' },
    detail: {
      tr: 'Emülatör ve test cihazı işaretlerini arar. Zararlı yazılım yalnızca gerçek cihazlarda etkinleşmek için kullanır; test araçları da bu değerleri okuyabilir.',
      en: 'Looks for emulator and test-device markers. Malware uses this to activate only on real devices; test tools can read these values too.',
    },
    match: (ctx) => quoteStrings(matchingStrings(ctx, /goldfish|ranchu|vbox86|genymotion|test-keys|ro\.kernel\.qemu|qemu\.prop|bluestacks|nox_player|generic_x86/i), 3),
  },
  {
    id: 'hidden-component',
    severity: 'suspicious',
    title: { tr: 'Uygulama bileşenlerini (ör. launcher ikonu) açıp kapatabilir', en: 'Can enable or disable app components (for example the launcher icon)' },
    detail: {
      tr: 'Bileşenleri devre dışı bırakarak simgeyi gizler veya kendini sonradan etkinleştirir. Gizlenme ve kalıcılık için kullanılır.',
      en: 'Disables components to hide the icon or enables itself later. Used for stealth and persistence.',
    },
    match: (ctx) => labels(findCallsBy(ctx, (call) => classMatches(call.cls, 'android.content.pm.PackageManager')
      && ['setComponentEnabledSetting', 'setApplicationEnabledSetting', 'setComponentEnabledSettings'].includes(call.name)), 4),
  },
  {
    id: 'persistence-boot',
    severity: 'caution',
    title: { tr: 'Cihaz açılışında veya paket olaylarında tetiklenebilir', en: 'Can be triggered on boot or package events' },
    detail: {
      tr: 'BOOT_COMPLETED gibi yayınlara tepki verir. Yeniden başlatma sonrası kendini başlatmak (kalıcılık) için kullanılır.',
      en: 'Reacts to broadcasts such as BOOT_COMPLETED. Used to start itself after a reboot (persistence).',
    },
    covers: ['intent'],
    match: (ctx) => quoteStrings(matchingStrings(ctx, /BOOT_COMPLETED|LOCKED_BOOT_COMPLETED|QUICKBOOT_POWERON|MY_PACKAGE_REPLACED|android\.intent\.action\.BOOT/), 3),
  },
  {
    id: 'persistence-scheduler',
    severity: 'caution',
    title: { tr: 'Periyodik veya kalıcı arka plan görevi planlar', en: 'Schedules periodic or persistent background work' },
    detail: {
      tr: 'AlarmManager, JobScheduler veya WorkManager ile tekrarlayan görevler ya da kalıcı bir ön plan servisi kurar. Kalıcılık ve düzenli veri toplama için kullanılır.',
      en: 'Sets up repeating work with AlarmManager, JobScheduler or WorkManager, or a persistent foreground service. Used for persistence and regular data collection.',
    },
    match: (ctx) => mergeEvidence(
      labels(findCalls(ctx, 'android.app.AlarmManager', ['setRepeating', 'setInexactRepeating', 'setExactAndAllowWhileIdle', 'setWindow', 'setAlarmClock']), 2),
      labels(findCalls(ctx, ['android.app.job.JobScheduler', 'android.app.job.JobInfo', 'android.app.job.JobInfo.Builder'], ['schedule', 'setPersisted', 'setPeriodic', 'build']), 2),
      labels(findCalls(ctx, 'androidx.work.WorkManager', ['enqueue', 'enqueueUniquePeriodicWork', 'enqueueUniqueWork']), 2),
      labels(findCallsBy(ctx, (call) => call.name === 'startForeground'), 1),
      quoteStrings(matchingStrings(ctx, /START_STICKY|START_REDELIVER_INTENT/), 1),
    ),
  },
  {
    id: 'dex-write-decode',
    severity: 'suspicious',
    title: { tr: 'Çözülen veriyi dosyaya yazar (gömülü yük bırakma kalıbı)', en: 'Writes decoded data to a file (dropped payload pattern)' },
    detail: {
      tr: 'Base64 veya şifre çözme çağrılarıyla birlikte dosyaya yazma kullanır. Şifreli bir DEX/APK’yı açıp diskte bırakmak ve sonra yüklemek için kullanılan zincirdir.',
      en: 'Combines Base64 or decryption calls with file writes. A chain used to unpack an encrypted DEX/APK to disk and load it afterwards.',
    },
    covers: ['crypto', 'fileWrite'],
    match: (ctx) => {
      const decoder = findCalls(ctx, ['android.util.Base64', 'java.util.Base64', 'javax.crypto.Cipher'], ['decode', 'decodeToString', 'doFinal']);
      const writer = [
        ...findCalls(ctx, ['java.io.FileOutputStream', 'java.io.FileWriter'], ['<init>', 'write']),
        ...findCalls(ctx, ['android.content.Context', 'android.content.ContextWrapper'], ['openFileOutput']),
      ];
      if (decoder.length === 0 || writer.length === 0) return [];
      return mergeEvidence(labels(decoder, 2), labels(writer, 2));
    },
  },
  {
    id: 'string-decrypt',
    severity: 'suspicious',
    title: { tr: 'Dizeleri çalışma anında çözer (şifreli sabitler)', en: 'Decrypts strings at runtime (encrypted constants)' },
    detail: {
      tr: 'Döngü içinde Base64, Cipher, XOR veya ters çevirme ile metin üretir. Sabitler DEX’te düz görünmez; gizlenmiş API adları, adresler ve komutlar bu yolla açığa çıkar.',
      en: 'Builds text in a loop with Base64, Cipher, XOR or reversal. Constants do not appear in plain text in the DEX; hidden API names, addresses and commands are revealed this way.',
    },
    covers: ['crypto', 'text', 'collection'],
    match: (ctx) => {
      const decode = stringDecodeCalls(ctx);
      const hasBase64 = decode.calls.some((call) => call.cls === 'android.util.Base64' || call.cls === 'java.util.Base64');
      const hasCipher = decode.calls.some((call) => call.cls === 'javax.crypto.Cipher' || call.cls === 'javax.crypto.CipherInputStream');
      const reverse = decode.calls.some((call) => call.name === 'reverse');
      const stringBuild = decode.calls.some((call) => call.name === 'append' || (call.cls === 'java.lang.String' && call.name === '<init>'));
      if (!(hasBase64 || hasCipher || decode.xor || reverse)) return [];
      if (!(ctx.loops > 0 || reverse || (hasBase64 && hasCipher))) return [];
      if (!(stringBuild || ['String', 'byte[]', 'char[]'].includes(ctx.returnType))) return [];
      const evidence = labels(decode.calls.filter((call) => ['android.util.Base64', 'java.util.Base64', 'javax.crypto.Cipher', 'javax.crypto.CipherInputStream'].includes(call.cls)
        || call.name === 'reverse' || call.name === 'append'), 4);
      if (decode.xor) evidence.push('XOR (loop)');
      return evidence;
    },
  },
  {
    id: 'encoded-strings',
    severity: 'caution',
    title: { tr: 'Kodlanmış olabilecek uzun sabitler içerir', en: 'Contains long constants that may be encoded' },
    detail: {
      tr: 'Base64 veya onaltılık (hex) görünümlü uzun dizeler var. Şifreli yapılandırma, gömülü yük (payload) veya gizlenmiş adres olabilir; çözücü sekmesiyle inceleyebilirsin.',
      en: 'Long strings look like Base64 or hex. They may be encrypted config, an embedded payload or a hidden address; inspect them with the Decoder tab.',
    },
    covers: ['crypto', 'text'],
    match: (ctx) => mergeEvidence(ctx.encodedStrings.slice(0, 3).map((value) => {
      const clip = (text: string, max: number): string => (text.length > max ? text.slice(0, max - 1).trimEnd() + '…' : text);
      const decoded = decodeReadableLiteral(value);
      return decoded ? `"${clip(value, 26)}" → "${clip(decoded, 32)}"` : `"${clip(value, 42)}"`;
    })),
  },
  {
    id: 'c2-telegram',
    severity: 'suspicious',
    title: { tr: 'Telegram Bot API üzerinden uzaktan yönetim işareti', en: 'Sign of remote control through the Telegram Bot API' },
    detail: {
      tr: 'api.telegram.org veya t.me adresleri görülür. Zararlı yazılımlar komut almak ve çalınan verileri göndermek için Telegram botlarını komuta-kontrol (C2) kanalı olarak kullanır.',
      en: 'api.telegram.org or t.me addresses appear. Malware uses Telegram bots as a command-and-control (C2) channel to receive commands and send stolen data.',
    },
    covers: ['network'],
    match: (ctx) => {
      const strings = matchingStrings(ctx, /api\.telegram\.org|t\.me\//i);
      if (strings.length === 0) return [];
      return mergeEvidence(quoteStrings(strings, 2), labels(networkCalls(ctx), 2));
    },
  },
  {
    id: 'c2-covert',
    severity: 'suspicious',
    title: { tr: 'Gizli komuta-kontrol kanalı işareti (Tor, DoH, MQTT)', en: 'Hidden command-and-control channel sign (Tor, DoH, MQTT)' },
    detail: {
      tr: '.onion adresi, DNS-over-HTTPS veya MQTT gibi izlemeyi zorlaştıran kanallar görülür. Uzak yönetim ve veri sızıntısı için kullanılabilir.',
      en: 'Channels that make monitoring harder appear, such as .onion addresses, DNS-over-HTTPS or MQTT. Can be used for remote control and data exfiltration.',
    },
    covers: ['network'],
    match: (ctx) => {
      const strings = matchingStrings(ctx, /\.onion\b|cloudflare-dns\.com\/dns-query|^mqtts?:\/\/|mqtt/i);
      const calls = findCalls(ctx, ['org.eclipse.paho.', 'com.hivemq.']);
      if (strings.length === 0 && calls.length === 0) return [];
      return mergeEvidence(quoteStrings(strings, 3), labels(calls, 2), labels(networkCalls(ctx), 1));
    },
  },
  {
    id: 'direct-ip-url',
    severity: 'caution',
    title: { tr: 'Doğrudan IP adresine bağlanır', en: 'Connects directly to an IP address' },
    detail: {
      tr: 'Sabit bir IP adresine HTTP/HTTPS adresi kullanır. DNS adı kullanmamak komuta-kontrol (C2) sunucularında ve gizleme amacında sık görülür.',
      en: 'Uses an HTTP/HTTPS URL with a literal IP address. Skipping DNS names is common for command-and-control (C2) servers and concealment.',
    },
    covers: ['network'],
    match: (ctx) => {
      const strings = matchingStrings(ctx, /\bhttps?:\/\/\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:\/|\b)/);
      if (strings.length === 0) return [];
      const socket = findCalls(ctx, ['java.net.Socket', 'java.net.DatagramSocket']);
      return mergeEvidence(quoteStrings(strings, 3), labels(socket, 2));
    },
  },
  {
    id: 'exfil-chain',
    severity: 'suspicious',
    title: { tr: 'Topladığı veriyi ağ üzerinden dışarı gönderebilir', en: 'Can send collected data out over the network' },
    detail: {
      tr: 'Aynı metotta hem hassas veri okuyan API’ler hem de ağ çağrıları var. Veri sızıntısı (exfiltration) zinciri olabilir.',
      en: 'The same method has both APIs that read sensitive data and network calls. It may be a data exfiltration chain.',
    },
    covers: ['network'],
    match: (ctx) => {
      const network = networkCalls(ctx);
      const sensitive = sensitiveDataCalls(ctx);
      if (network.length === 0 || sensitive.length === 0) return [];
      return mergeEvidence(labels(network, 2), labels(sensitive, 4));
    },
  },
  {
    id: 'suspicious-name',
    severity: 'caution',
    title: { tr: 'Adı şüpheli bir davranışı çağrıştırıyor', en: 'Name hints at a suspicious behavior' },
    detail: {
      tr: 'Metot veya sınıf adı inject, payload, hook, stealer gibi bir sözcük içeriyor. Adlar yanıltıcı olabilir; işlevi çağrılar ve sabitlerle doğrula.',
      en: 'The method or class name contains a word such as inject, payload, hook or stealer. Names can mislead; confirm the function with calls and strings.',
    },
    match: (ctx) => {
      const tokens = new Set(['inject', 'injector', 'payload', 'dropper', 'stealer', 'keylog', 'keylogger', 'ransom',
        'phish', 'shellcode', 'exploit', 'spyware', 'trojan', 'malware', 'backdoor', 'rootkit', 'clipper', 'hook',
        'frida', 'xposed', 'bypass', 'hijack']);
      const parts = `${ctx.className} ${ctx.methodName}`
        .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
        .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
        .split(/[^A-Za-z0-9]+/)
        .map((part) => part.toLowerCase())
        .filter(Boolean);
      if (!parts.some((part) => tokens.has(part))) return [];
      return uniqueEvidence([ctx.methodName, ctx.className], 2);
    },
  },
  // ---- Additional behavior rules (v0.15.0-beta knowledge base) ----
  {
    id: 'native-load-path',
    severity: 'suspicious',
    title: { tr: 'Yerel kütüphaneyi dosya yolundan yükler', en: 'Loads a native library from a file path' },
    detail: {
      tr: 'System.load veya loadLibrary çağrısı bir dosya yolu ya da .so adıyla birlikte görünür. Kütüphane gömülü varlıktan çıkarılıp yazılabilir bir klasörden yüklenebilir.',
      en: 'A System.load or loadLibrary call appears together with a file path or .so name. The library can be dropped from an asset and loaded from a writable folder.',
    },
    covers: ['native'],
    match: (ctx) => {
      const native = findCalls(ctx, ['java.lang.System', 'java.lang.Runtime'], ['loadLibrary', 'load']);
      if (native.length === 0) return [];
      const paths = matchingStrings(ctx, /^(?:\/|\.\/|\.\.\/)|\/data\/|\/sdcard\/|\/tmp\/|\.so\b/i);
      if (paths.length === 0) return [];
      return mergeEvidence(labels(native, 2), quoteStrings(paths, 3));
    },
  },
  {
    id: 'jniregister-native',
    severity: 'suspicious',
    title: { tr: 'JNI ile yerel metotları çalışma anında bağlar', en: 'Binds native methods at runtime through JNI' },
    detail: {
      tr: 'RegisterNatives veya JNI_OnLoad izleri yerel kütüphane yüklemesiyle birlikte görünür. Metot adları DEX’te görünmeden yerel koda yönlendirilebilir.',
      en: 'RegisterNatives or JNI_OnLoad traces appear together with native library loading. Methods can be routed to native code without their names showing in the DEX.',
    },
    covers: ['native'],
    match: (ctx) => {
      const strings = matchingStrings(ctx, /RegisterNatives|JNI_OnLoad|Java_[A-Za-z0-9]+_[A-Za-z0-9]+_/);
      const native = findCalls(ctx, ['java.lang.System', 'java.lang.Runtime'], ['loadLibrary', 'load']);
      const calls = findCallsBy(ctx, (call) => /RegisterNatives|JNI_OnLoad/i.test(call.name) || call.name.startsWith('Java_'));
      if (strings.length === 0 && calls.length === 0) return [];
      if (native.length === 0 && calls.length === 0) return [];
      return mergeEvidence(quoteStrings(strings, 3), labels(calls, 2), labels(native, 2));
    },
  },
  {
    id: 'reflection-set-accessible',
    severity: 'caution',
    title: { tr: 'Yansıma erişim kısıtlarını kaldırır (setAccessible)', en: 'Lifts reflection access checks (setAccessible)' },
    detail: {
      tr: 'Gizli veya özel alan/metotlara erişmek için setAccessible çağırır. Bazı kütüphaneler de kullanır; gizli API ve dinamik çağrılarla birleşince şüphelidir.',
      en: 'Calls setAccessible to reach private fields or methods. Some libraries use it too; it is suspicious when combined with hidden APIs and dynamic calls.',
    },
    covers: ['reflection'],
    match: (ctx) => {
      const calls = findCallsBy(ctx, (call) => call.name === 'setAccessible' || call.name === 'trySetAccessible');
      if (calls.length === 0) return [];
      const targets = findCalls(ctx, 'java.lang.reflect.', ['getDeclaredField', 'getDeclaredMethod', 'getDeclaredConstructor']);
      return mergeEvidence(labels(calls, 2), labels(targets, 2));
    },
  },
  {
    id: 'shell-privileged-command',
    severity: 'suspicious',
    title: { tr: 'Kabukta ayrıcalıklı sistem komutu çalıştırır', en: 'Runs a privileged system command in the shell' },
    detail: {
      tr: 'pm grant/install, appops set, settings put veya mount komutları kabuk çağrısıyla birlikte görünür. İzin verme, ayar değiştirme ve kurulum işlemlerini kullanıcı arayüzü olmadan yapmayı dener.',
      en: 'Commands such as pm grant/install, appops set, settings put or mount appear with a shell call. Tries to grant permissions, change settings and install without the user interface.',
    },
    covers: ['shell'],
    match: (ctx) => {
      const shell = shellCalls(ctx);
      if (shell.length === 0) return [];
      const commands = matchingStrings(ctx, /\b(?:pm\s+(?:install|grant|revoke|uninstall|disable|enable|clear)|cmd\s+package\s+|appops\s+set|settings\s+put|mount\s+-o\s+rw|chmod\s+(?:777|666)|setenforce\s+0|iptables)\b/i);
      if (commands.length === 0) return [];
      return mergeEvidence(labels(shell, 2), quoteStrings(commands, 3));
    },
  },
  {
    id: 'shell-recon',
    severity: 'caution',
    title: { tr: 'Kabukta cihaz keşif komutları çalıştırır', en: 'Runs device reconnaissance commands in the shell' },
    detail: {
      tr: 'getprop, dumpsys, uname, whoami, ps veya /proc okuma gibi komutlar kabuk çağrısıyla kullanılır. Cihazın yapılandırmasını ve çalışan süreçleri toplamak için kullanılır.',
      en: 'Commands such as getprop, dumpsys, uname, whoami, ps or reading /proc are used with a shell call. Used to collect device configuration and running processes.',
    },
    covers: ['shell'],
    match: (ctx) => {
      const shell = shellCalls(ctx);
      if (shell.length === 0) return [];
      const commands = matchingStrings(ctx, /(?:^|[\s;|&])(?:getprop|dumpsys|uname|whoami|id|ps|netstat|ifconfig|ip\s+addr|cat\s+\/proc|ls\s+\/|find\s+\/|logcat)(?=$|[\s;|&])/i);
      if (commands.length === 0) return [];
      return mergeEvidence(labels(shell, 2), quoteStrings(commands, 3));
    },
  },
  {
    id: 'payload-file-drop',
    severity: 'suspicious',
    title: { tr: 'Çalıştırılabilir dosya (APK/DEX/SO) yazabilir', en: 'Can write an executable file (APK/DEX/SO)' },
    detail: {
      tr: 'Dosya yazma çağrıları .apk, .dex, .jar veya .so uzantılı yollarla birlikte görünür. İndirilen veya gömülü bir yükü diske bırakıp sonra çalıştırma zincirinin parçasıdır.',
      en: 'File write calls appear together with paths ending in .apk, .dex, .jar or .so. Part of a chain that drops a downloaded or embedded payload onto disk and runs it later.',
    },
    covers: ['fileWrite'],
    match: (ctx) => {
      const writers = writerCalls(ctx);
      if (writers.length === 0) return [];
      const paths = matchingStrings(ctx, /\.(?:apk|dex|jar|so)\b/i);
      if (paths.length === 0) return [];
      return mergeEvidence(labels(writers, 3), quoteStrings(paths, 3));
    },
  },
  {
    id: 'archive-extraction',
    severity: 'caution',
    title: { tr: 'Arşivden dosya çıkarıp yazabilir', en: 'Can extract archive entries to files' },
    detail: {
      tr: 'ZipInputStream, ZipFile veya ZipEntry çağrıları dosya yazmayla birlikte kullanılır. Gömülü APK/DEX/SO yüklerini arşivden çıkarıp diske yazmak için kullanılır.',
      en: 'ZipInputStream, ZipFile or ZipEntry calls are used together with file writes. Used to unpack embedded APK/DEX/SO payloads from an archive onto disk.',
    },
    covers: ['fileWrite', 'fileRead'],
    match: (ctx) => {
      const zip = findCallsBy(ctx, (call) => ['java.util.zip.ZipInputStream', 'java.util.zip.ZipFile', 'java.util.zip.ZipEntry', 'java.util.jar.JarFile'].includes(call.cls)
        || call.cls.startsWith('net.lingala.zip4j.') || call.cls.startsWith('org.apache.commons.compress.archivers.'));
      const writers = writerCalls(ctx);
      if (zip.length === 0 || writers.length === 0) return [];
      return mergeEvidence(labels(zip, 2), labels(writers, 2));
    },
  },
  {
    id: 'packer-artifact',
    severity: 'suspicious',
    title: { tr: 'Paketleyici (packer) kütüphane adları içerir', en: 'Contains packer library names' },
    detail: {
      tr: 'Yaygın Android paketleyici ve koruma kütüphanelerinin adları geçer. Kodun gerçek içeriği sıkıştırılmış veya şifrelenmiş olabilir; bu durumda davranış yalnızca çalışma anında görünür.',
      en: 'Names of common Android packers and protection libraries appear. The real code may be compressed or encrypted, so behavior is visible only at runtime.',
    },
    covers: ['native', 'fileRead'],
    match: (ctx) => quoteStrings(matchingStrings(ctx, /libjiagu|libshell|libprotectclass|libsecshell|libdexhelper|libmobisec|libnqshield|libbaiduprotect|libegis|libtersafe|libtup|libnesec|libkwscmm|libexec\.so|com\.tencent\.StubShell|com\.baidu\.protect|com\.qihoo\.util\.protect|com\.netease\.nmmp/i), 3),
  },
  {
    id: 'webview-file-access',
    severity: 'suspicious',
    title: { tr: 'WebView’de dosya ve içerik erişimini açar', en: 'Enables file and content access in the WebView' },
    detail: {
      tr: 'WebView ayarlarında dosya erişimi veya dosya URL’lerinden evrensel erişim açılır. Yüklenen yerel bir HTML dosyası cihazdaki verilere erişebilir; kimlik avı ve yükleme kalıplarında kullanılır.',
      en: 'File access or universal access from file URLs is enabled in WebView settings. A loaded local HTML file can reach data on the device; used in phishing and loader patterns.',
    },
    covers: ['webview'],
    match: (ctx) => {
      const calls = findCallsBy(ctx, (call) => ['setAllowFileAccess', 'setAllowFileAccessFromFileURLs', 'setAllowUniversalAccessFromFileURLs', 'setAllowContentAccess'].includes(call.name));
      if (calls.length === 0) return [];
      const strings = matchingStrings(ctx, /^file:\/\/|^content:\/\/|file:\/\/\/|content:\/\//i);
      return mergeEvidence(labels(calls, 3), quoteStrings(strings, 2));
    },
  },
  {
    id: 'webview-remote-bridge',
    severity: 'suspicious',
    title: { tr: 'Uzak sayfayı JavaScript köprüsüyle yükler', en: 'Loads a remote page with a JavaScript bridge' },
    detail: {
      tr: 'WebView’de JavaScript açıkken veya yerel köprü varken uzak bir HTTP/HTTPS adresi yüklenir. Uzak sayfa yerel API’lere erişebilir; sahte giriş ekranı ve uzaktan kontrol için kullanılır.',
      en: 'Loads a remote HTTP/HTTPS address while JavaScript or a native bridge is enabled in the WebView. The remote page can reach local APIs; used for fake login screens and remote control.',
    },
    covers: ['webview', 'network'],
    match: (ctx) => {
      const bridge = findCallsBy(ctx, (call) => ['addJavascriptInterface', 'evaluateJavascript'].includes(call.name));
      const js = findCalls(ctx, 'android.webkit.', ['setJavaScriptEnabled']);
      const urls = matchingStrings(ctx, /^https?:\/\//i);
      if (urls.length === 0 || (bridge.length === 0 && js.length === 0)) return [];
      return mergeEvidence(labels(bridge.length > 0 ? bridge : js, 2), quoteStrings(urls, 2));
    },
  },
  {
    id: 'webview-phishing-input',
    severity: 'suspicious',
    title: { tr: 'WebView içinde giriş/ödeme bilgisi toplayabilir (kimlik avı)', en: 'Can collect login/payment data in a WebView (phishing)' },
    detail: {
      tr: 'WebView yükleme veya JavaScript çağrıları parola, giriş, kart, IBAN ve doğrulama kodu gibi alanlarla birlikte görünür. Sahte giriş ekranıyla kimlik bilgisi toplamak için kullanılan bir kalıptır.',
      en: 'WebView load or JavaScript calls appear together with fields such as password, login, card, IBAN and verification code. A pattern used to collect credentials through a fake login screen.',
    },
    covers: ['webview'],
    match: (ctx) => {
      const web = webviewCalls(ctx);
      if (web.length === 0) return [];
      const strings = matchingStrings(ctx, /password|passwd|login|signin|sign in|username|credit card|card number|iban|cvv|otp|one[- ]time|şifre|parola|kullanıcı adı|giriş|kart numarası|doğrulama kodu/i);
      if (strings.length === 0) return [];
      return mergeEvidence(labels(web, 2), quoteStrings(strings, 3));
    },
  },
  {
    id: 'ssl-error-bypass',
    severity: 'suspicious',
    title: { tr: 'SSL sertifika hatalarını yok sayar', en: 'Ignores SSL certificate errors' },
    detail: {
      tr: 'WebView’in SslErrorHandler.proceed çağrısıyla geçersiz sertifika uyarısı kapatılır. Araya giren (MITM) saldırılarında trafiğin okunmasını kolaylaştırır.',
      en: 'Dismisses the invalid certificate warning through WebView SslErrorHandler.proceed. Makes it easier to read traffic in man-in-the-middle (MITM) attacks.',
    },
    covers: ['webview', 'network'],
    match: (ctx) => {
      const calls = findCallsBy(ctx, (call) => call.cls === 'android.webkit.SslErrorHandler' && call.name === 'proceed');
      const handler = ctx.methodName === 'onReceivedSslError' && (calls.length > 0 || matchingStrings(ctx, /SslErrorHandler|proceed\(\)/).length > 0);
      if (calls.length === 0 && !handler) return [];
      return mergeEvidence(labels(calls, 2), handler ? [ctx.methodName] : []);
    },
  },
  {
    id: 'tls-trust-bypass',
    severity: 'caution',
    title: { tr: 'TLS güven doğrulamasını özelleştirir (trust manager / hostname verifier)', en: 'Customizes TLS trust checks (trust manager / hostname verifier)' },
    detail: {
      tr: 'X509TrustManager veya HostnameVerifier, SSLContext ile birlikte kullanılır. Özel ağ kütüphaneleri de yapar; doğrulamayı gevşetirse sertifika denetimi atlanabilir.',
      en: 'Uses X509TrustManager or HostnameVerifier together with SSLContext. Custom networking libraries do this too; if verification is relaxed, certificate checks can be skipped.',
    },
    covers: ['network'],
    match: (ctx) => {
      const trust = findCallsBy(ctx, (call) => call.cls.includes('X509TrustManager') || call.cls === 'javax.net.ssl.TrustManager'
        || call.name === 'checkServerTrusted' || call.name === 'getAcceptedIssuers');
      const other = findCallsBy(ctx, (call) => call.name === 'setDefaultHostnameVerifier' || call.name === 'setHostnameVerifier'
        || call.cls.includes('HostnameVerifier') || call.name === 'setSSLSocketFactory' || call.cls === 'javax.net.ssl.SSLContext');
      const trustStrings = matchingStrings(ctx, /X509TrustManager|checkServerTrusted|getAcceptedIssuers|HostnameVerifier/);
      const sslStrings = matchingStrings(ctx, /SSLContext|setDefaultHostnameVerifier|setHostnameVerifier|setSSLSocketFactory/);
      if ((trust.length === 0 && trustStrings.length === 0) || (other.length === 0 && sslStrings.length === 0)) return [];
      return mergeEvidence(labels([...trust, ...other], 4), quoteStrings([...trustStrings, ...sslStrings], 3));
    },
  },
  {
    id: 'intent-deeplink-redirect',
    severity: 'caution',
    title: { tr: 'Intent verisini doğrulamadan başka hedefe yönlendirebilir', en: 'Can redirect intent data to another target without validation' },
    detail: {
      tr: 'Intent veya URI parametrelerini okuyup başka bir bileşen, servis veya URL başlatır. Derin bağlantı (deep link) yönlendirmesiyle kullanıcı sahte ekrana veya dışarıya gönderilebilir.',
      en: 'Reads Intent or URI parameters and starts another component, service or URL. Deep-link redirection can send the user to a fake screen or outside.',
    },
    covers: ['intent'],
    match: (ctx) => {
      const sources = findCallsBy(ctx, (call) => (call.cls === 'android.net.Uri' && ['getQueryParameter', 'getQuery', 'parse'].includes(call.name))
        || (call.name === 'getData' || call.name === 'getDataString' || call.name === 'getIntent' || call.name === 'getExtras'));
      const sinks = findCallsBy(ctx, (call) => ['startActivity', 'startActivityForResult', 'startService', 'setClassName', 'setComponent', 'loadUrl', 'parse'].includes(call.name));
      const values = matchingStrings(ctx, /^(?:intent:)?\/\/|redirect=|url=|next=|returnUrl=|continue=|intent:\/\//i);
      if (sources.length === 0 || sinks.length === 0 || values.length === 0) return [];
      return mergeEvidence(labels(sources, 2), labels(sinks, 2), quoteStrings(values, 2));
    },
  },
  {
    id: 'accessibility-event-monitor',
    severity: 'suspicious',
    title: { tr: 'Pencere ve metin değişim olaylarını izler (ekran gözetleme)', en: 'Watches window and text change events (screen monitoring)' },
    detail: {
      tr: 'Erişilebilirlik olay türlerini (pencere durumu, içerik, metin değişimi) dinler. Hangi ekranın açıldığını izlemek ve hedef uygulamada tetiklenmek için kullanılır.',
      en: 'Listens to accessibility event types (window state, content, text change). Used to watch which screen opens and trigger on a target app.',
    },
    covers: ['ui'],
    match: (ctx) => {
      const a11y = accessibilityCalls(ctx);
      if (a11y.length === 0) return [];
      const events = matchingStrings(ctx, /TYPE_WINDOW_STATE_CHANGED|TYPE_WINDOW_CONTENT_CHANGED|TYPE_VIEW_TEXT_CHANGED|TYPE_VIEW_SCROLLED|TYPE_NOTIFICATION_STATE_CHANGED/);
      const method = ctx.methodName === 'onAccessibilityEvent' ? ['onAccessibilityEvent'] : [];
      if (events.length === 0 && method.length === 0) return [];
      return mergeEvidence(method, quoteStrings(events, 3), labels(a11y, 2));
    },
  },
  {
    id: 'ime-key-capture',
    severity: 'suspicious',
    title: { tr: 'Klavye girişlerini yakalayıp bir yere gönderebilir (keylogger)', en: 'Can capture keyboard input and send it on (keylogger)' },
    detail: {
      tr: 'Giriş yöntemi (IME) tuş olayları ağ, dosya veya tercih kaydıyla aynı metotta bulunur. Yazılan parola ve mesajları kaydetmek için kullanılan keylogger kalıbıdır.',
      en: 'Input method (IME) key events appear in the same method with network, file or preference writes. A keylogger pattern used to record typed passwords and messages.',
    },
    covers: ['ui', 'text'],
    match: (ctx) => {
      const keyMethods = ['onKeyDown', 'onKeyUp', 'onUpdateSelection', 'onFinishInputView'];
      const calls = findCallsBy(ctx, (call) => keyMethods.includes(call.name));
      if (calls.length === 0 && !keyMethods.includes(ctx.methodName)) return [];
      const sink = [
        ...networkCalls(ctx), ...writerCalls(ctx),
        ...findCalls(ctx, ['android.content.SharedPreferences$Editor', 'android.content.SharedPreferences'], ['putString', 'edit', 'commit', 'apply']),
      ];
      if (sink.length === 0) return [];
      return mergeEvidence(keyMethods.includes(ctx.methodName) ? [ctx.methodName] : labels(calls, 2), labels(sink, 3));
    },
  },
  {
    id: 'screen-capture-upload',
    severity: 'suspicious',
    title: { tr: 'Ekran görüntüsünü kaydedip dışarı gönderebilir', en: 'Can record the screen and send it out' },
    detail: {
      tr: 'MediaProjection ekran yakalama çağrıları ağ veya dosya yazma ile birlikte görünür. Bankacılık ekranlarını kaydedip uzak sunucuya iletmek için kullanılır.',
      en: 'MediaProjection screen capture calls appear together with network or file writes. Used to record banking screens and send them to a remote server.',
    },
    covers: ['ui', 'network', 'fileWrite'],
    match: (ctx) => {
      const capture = findCallsBy(ctx, (call) => call.cls.startsWith('android.media.projection.')
        || ['createScreenCaptureIntent', 'getMediaProjection', 'createVirtualDisplay'].includes(call.name));
      if (capture.length === 0) return [];
      const sink = [...networkCalls(ctx), ...writerCalls(ctx)];
      if (sink.length === 0) return [];
      return mergeEvidence(labels(capture, 2), labels(sink, 3));
    },
  },
  {
    id: 'camera-exfil',
    severity: 'suspicious',
    title: { tr: 'Kamera görüntüsünü ağa veya dosyaya aktarabilir', en: 'Can send camera images to the network or a file' },
    detail: {
      tr: 'Kamera API’leri ağ bağlantısı veya dosya yazma ile aynı metotta bulunur. Fotoğraf çekip dışarı sızdıran casus yazılım kalıbıdır; meşru kamera uygulamaları da dosyaya yazar.',
      en: 'Camera APIs appear in the same method with network access or file writes. A spyware pattern that takes photos and leaks them; legitimate camera apps also write files.',
    },
    covers: ['network', 'fileWrite'],
    match: (ctx) => {
      const camera = cameraCalls(ctx);
      if (camera.length === 0) return [];
      const sink = [...networkCalls(ctx), ...writerCalls(ctx)];
      if (sink.length === 0) return [];
      return mergeEvidence(labels(camera, 2), labels(sink, 3));
    },
  },
  {
    id: 'microphone-call-recording',
    severity: 'suspicious',
    title: { tr: 'Çağrı veya ortam sesini kaydedebilir', en: 'Can record calls or ambient audio' },
    detail: {
      tr: 'Mikrofon kaydı VOICE_CALL, VOICE_COMMUNICATION veya telefon durumu çağrılarıyla birlikte kullanılır. Görüşmeleri dinlemek ve ortam sesi toplamak için kullanılan casus yazılım kalıbıdır.',
      en: 'Microphone recording is used together with VOICE_CALL, VOICE_COMMUNICATION or phone state calls. A spyware pattern used to listen to calls and collect ambient audio.',
    },
    covers: ['ui'],
    match: (ctx) => {
      const mic = microphoneCalls(ctx);
      if (mic.length === 0) return [];
      const phone = [
        ...findCallsBy(ctx, (call) => call.cls.startsWith('android.telephony.') && ['listen', 'onCallStateChanged', 'getCallState'].includes(call.name)),
        ...findCalls(ctx, 'android.media.MediaRecorder', ['setAudioSource']),
      ];
      const strings = matchingStrings(ctx, /VOICE_CALL|VOICE_COMMUNICATION|AudioSource\.VOICE|CALL_STATE|PhoneStateListener/);
      if (phone.length === 0 && strings.length === 0) return [];
      return mergeEvidence(labels(mic, 2), labels(phone, 2), quoteStrings(strings, 2));
    },
  },
  {
    id: 'location-upload',
    severity: 'suspicious',
    title: { tr: 'Konum verisini ağa veya dosyaya aktarabilir', en: 'Can send location data to the network or a file' },
    detail: {
      tr: 'Konum API’leri ağ çağrıları veya dosya yazmayla aynı metotta bulunur. Kullanıcının konumunu izleyip dışarı gönderen casus yazılım kalıbıdır.',
      en: 'Location APIs appear in the same method with network calls or file writes. A spyware pattern that tracks the user’s location and sends it out.',
    },
    covers: ['location', 'network', 'fileWrite'],
    match: (ctx) => {
      const location = locationCalls(ctx);
      if (location.length === 0) return [];
      const sink = [...networkCalls(ctx), ...writerCalls(ctx)];
      if (sink.length === 0) return [];
      return mergeEvidence(labels(location, 2), labels(sink, 3));
    },
  },
  {
    id: 'foreground-surveillance',
    severity: 'suspicious',
    title: { tr: 'Kalıcı ön plan servisiyle kamera/mikrofon/konum kullanabilir', en: 'Can use camera/microphone/location with a persistent foreground service' },
    detail: {
      tr: 'startForeground çağrısı kamera, mikrofon veya konum API’leriyle aynı metotta görünür. Kullanıcıdan gizli, sürekli çalışan gözetleme servisi kurmak için kullanılır.',
      en: 'A startForeground call appears in the same method with camera, microphone or location APIs. Used to set up a persistent surveillance service hidden from the user.',
    },
    covers: ['ui', 'location'],
    match: (ctx) => {
      const fg = findCallsBy(ctx, (call) => call.name === 'startForeground');
      if (fg.length === 0) return [];
      const sensors = [...cameraCalls(ctx), ...microphoneCalls(ctx), ...locationCalls(ctx)];
      if (sensors.length === 0) return [];
      return mergeEvidence(labels(fg, 1), labels(sensors, 4));
    },
  },
  {
    id: 'contacts-bulk',
    severity: 'suspicious',
    title: { tr: 'Kişileri döngüyle toplu okuyabilir', en: 'Can read contacts in bulk in a loop' },
    detail: {
      tr: 'Kişi sağlayıcısına sorgu bir döngü içinde yapılır. Rehberdeki tüm kayıtları topluca kopyalamak için kullanılan kişi hasadı kalıbıdır.',
      en: 'Queries the contacts provider inside a loop. A contact-harvesting pattern used to copy all records from the address book in bulk.',
    },
    covers: ['database', 'collection'],
    match: (ctx) => {
      if (ctx.loops === 0) return [];
      const query = findCalls(ctx, 'android.content.ContentResolver', ['query']);
      if (query.length === 0) return [];
      const contacts = findCalls(ctx, 'android.provider.ContactsContract');
      const strings = matchingStrings(ctx, /content:\/\/com\.android\.contacts|content:\/\/contacts/);
      if (contacts.length === 0 && strings.length === 0) return [];
      return mergeEvidence(labels(query, 2), labels(contacts, 3), quoteStrings(strings, 2));
    },
  },
  {
    id: 'sms-bulk',
    severity: 'suspicious',
    title: { tr: 'SMS kutusunu döngüyle toplu okuyabilir', en: 'Can read the SMS inbox in bulk in a loop' },
    detail: {
      tr: 'SMS içerik sağlayıcısına sorgu bir döngü içinde yapılır. Gelen kutusundaki tüm mesajları ve doğrulama kodlarını topluca kopyalamak için kullanılır.',
      en: 'Queries the SMS content provider inside a loop. Used to copy all inbox messages and verification codes in bulk.',
    },
    covers: ['database', 'collection'],
    match: (ctx) => {
      if (ctx.loops === 0) return [];
      const query = findCalls(ctx, 'android.content.ContentResolver', ['query', 'registerContentObserver']);
      const strings = smsContentStrings(ctx);
      if (query.length === 0 || strings.length === 0) return [];
      return mergeEvidence(labels(query, 2), quoteStrings(strings, 2));
    },
  },
  {
    id: 'device-fingerprint',
    severity: 'caution',
    title: { tr: 'Cihaz parmak izi için Build alanlarını toplar', en: 'Collects Build fields for a device fingerprint' },
    detail: {
      tr: 'Model, üretici, parmak izi veya seri numarası gibi birden çok Build alanı okunur. Cihazı uygulamalar arasında tanımak ve kalıcı iz oluşturmak için kullanılır.',
      en: 'Reads multiple Build fields such as model, manufacturer, fingerprint or serial. Used to recognize a device across apps and build a persistent identifier.',
    },
    covers: ['deviceId'],
    match: (ctx) => {
      const fields = buildFieldFacts(ctx);
      const advertising = findCalls(ctx, 'com.google.android.gms.ads.identifier.AdvertisingIdClient');
      if (fields.length < 2 && !(fields.length >= 1 && advertising.length > 0)) return [];
      return mergeEvidence(labels(fields, 5), labels(advertising, 1));
    },
  },
  {
    id: 'device-fingerprint-upload',
    severity: 'suspicious',
    title: { tr: 'Cihaz parmak izini ağ üzerinden gönderebilir', en: 'Can send the device fingerprint over the network' },
    detail: {
      tr: 'Build alanları ağ çağrılarıyla aynı metotta okunur. Cihaz kimliğini uzak sunucuya bildirmek ve kullanıcıyı izlemek için kullanılır.',
      en: 'Build fields are read in the same method as network calls. Used to report a device identity to a remote server and track the user.',
    },
    covers: ['deviceId', 'network'],
    match: (ctx) => {
      const fields = buildFieldFacts(ctx);
      if (fields.length === 0) return [];
      const network = networkCalls(ctx);
      if (network.length === 0) return [];
      return mergeEvidence(labels(fields, 3), labels(network, 2));
    },
  },
  {
    id: 'call-log-bulk',
    severity: 'suspicious',
    title: { tr: 'Arama kayıtlarını döngüyle toplu okuyabilir', en: 'Can read call logs in bulk in a loop' },
    detail: {
      tr: 'Arama kaydı sağlayıcısına sorgu bir döngü içinde yapılır. Kimlerle ne zaman görüşüldüğünü topluca çıkarmak için kullanılır.',
      en: 'Queries the call log provider inside a loop. Used to extract who was called and when in bulk.',
    },
    covers: ['database', 'collection'],
    match: (ctx) => {
      if (ctx.loops === 0) return [];
      const query = findCalls(ctx, 'android.content.ContentResolver', ['query']);
      if (query.length === 0) return [];
      const calls = findCalls(ctx, 'android.provider.CallLog');
      const strings = matchingStrings(ctx, /content:\/\/call_log/);
      if (calls.length === 0 && strings.length === 0) return [];
      return mergeEvidence(labels(query, 2), labels(calls, 3), quoteStrings(strings, 2));
    },
  },
  {
    id: 'contacts-sms-chain',
    severity: 'suspicious',
    title: { tr: 'Kişileri okuyup SMS ile yayılabilir', en: 'Can read contacts and spread through SMS' },
    detail: {
      tr: 'Aynı metotta hem kişi okuma hem SMS gönderme vardır. Rehberdeki kişilere kendini yayan truva atı (self-spreading) kalıbıdır.',
      en: 'The same method both reads contacts and sends SMS. A self-spreading Trojan pattern that sends itself to people in the address book.',
    },
    covers: ['database'],
    match: (ctx) => {
      const sms = smsSendCalls(ctx);
      if (sms.length === 0) return [];
      const contacts = findCalls(ctx, 'android.provider.ContactsContract');
      const strings = matchingStrings(ctx, /content:\/\/com\.android\.contacts|content:\/\/contacts/);
      if (contacts.length === 0 && strings.length === 0) return [];
      return mergeEvidence(labels(sms, 2), labels(contacts, 2), quoteStrings(strings, 2));
    },
  },
  {
    id: 'embedded-private-key',
    severity: 'high',
    title: { tr: 'Gömülü özel anahtar (private key) içerir', en: 'Contains an embedded private key' },
    detail: {
      tr: 'PEM biçiminde özel anahtar bloğu bir sabit olarak uygulamada durur. Anahtar herkesin çıkarabileceği DEX içinde olduğu için şifreleme ve imza güvenliği çöker.',
      en: 'A PEM private key block sits as a constant in the app. Because the key is in the DEX that anyone can extract, encryption and signature security collapse.',
    },
    covers: ['crypto', 'text'],
    match: (ctx) => {
      const keys = matchingStrings(ctx, /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|PRIVATE KEY-----/);
      if (keys.length === 0) return [];
      return quoteStrings(keys, 2).map((value) => value.replace(/[A-Za-z0-9+/=]{16,}/g, '…'));
    },
  },
  {
    id: 'weak-cipher',
    severity: 'caution',
    title: { tr: 'Zayıf veya eski şifreleme algoritması kullanır', en: 'Uses a weak or legacy cipher algorithm' },
    detail: {
      tr: 'Cipher.getInstance çağrısı AES/ECB, DES, RC4 veya Blowfish gibi zayıf bir algoritma adıyla görünür. Veri gizleme (obfuscation) veya eski protokoller için kullanılır; güvenlik sağlamaz.',
      en: 'A Cipher.getInstance call appears with a weak algorithm name such as AES/ECB, DES, RC4 or Blowfish. Used for data hiding (obfuscation) or legacy protocols; it does not provide security.',
    },
    covers: ['crypto'],
    match: (ctx) => {
      const cipher = findCalls(ctx, 'javax.crypto.Cipher', ['getInstance']);
      if (cipher.length === 0) return [];
      const weak = matchingStrings(ctx, /\b(?:AES\/ECB|DES|DESede|3DES|RC4|ARCFOUR|Blowfish)\b/i);
      if (weak.length === 0) return [];
      return mergeEvidence(labels(cipher, 2), quoteStrings(weak, 3));
    },
  },
  {
    id: 'java-deserialization',
    severity: 'suspicious',
    title: { tr: 'Java nesne akışını (ObjectInputStream) çözer', en: 'Deserializes a Java object stream (ObjectInputStream)' },
    detail: {
      tr: 'ObjectInputStream.readObject ile dışarıdan gelen baytlar nesneye dönüştürülür. Güvenilmeyen veride uzaktan kod çalıştırmaya (deserialization) yol açabilir.',
      en: 'Converts external bytes into objects with ObjectInputStream.readObject. With untrusted data this can lead to remote code execution (deserialization).',
    },
    covers: ['fileRead', 'serialization'],
    match: (ctx) => labels(findCalls(ctx, 'java.io.ObjectInputStream', ['readObject', 'readUnshared']), 3),
  },
  {
    id: 'proxy-hosts-tamper',
    severity: 'suspicious',
    title: { tr: 'Sistem proxy veya hosts ayarlarını değiştirmeye çalışır', en: 'Tries to change system proxy or hosts settings' },
    detail: {
      tr: 'hosts dosyası, http.proxyHost özelliği veya ProxySelector.setDefault ile ağ trafiği başka bir adrese yönlendirilebilir. Trafiği izlemek veya reklam engellemek için kullanılır.',
      en: 'Through the hosts file, http.proxyHost property or ProxySelector.setDefault, network traffic can be routed to another address. Used to inspect traffic or block ads.',
    },
    covers: ['network'],
    match: (ctx) => {
      const calls = findCallsBy(ctx, (call) => (call.cls === 'java.net.ProxySelector' && call.name === 'setDefault')
        || (call.cls === 'java.net.Proxy' && call.name === '<init>'));
      const strings = matchingStrings(ctx, /\/system\/etc\/hosts|http\.proxyHost|https\.proxyHost|global_http_proxy|setHttpProxy|ProxySelector\.setDefault|java\.net\.ProxySelector/);
      if (strings.length === 0 && calls.length === 0) return [];
      return mergeEvidence(quoteStrings(strings, 3), labels(calls, 2));
    },
  },
  {
    id: 'emulator-fingerprint',
    severity: 'suspicious',
    title: { tr: 'Build alanlarıyla emülatör ortamını karşılaştırır', en: 'Compares Build fields to detect an emulator' },
    detail: {
      tr: 'Build alanları goldfish, ranchu, test-keys veya generic_x86 gibi emülatör adlarıyla aynı metotta okunur. Zararlı yazılım gerçek cihazı seçmek için emülatör denetimi yapar.',
      en: 'Build fields are read in the same method as emulator names such as goldfish, ranchu, test-keys or generic_x86. Malware checks for an emulator to pick out real devices.',
    },
    covers: ['deviceId'],
    match: (ctx) => {
      const fields = buildFieldFacts(ctx);
      if (fields.length === 0) return [];
      const markers = matchingStrings(ctx, /goldfish|ranchu|vbox86|genymotion|test-keys|ro\.kernel\.qemu|qemu\.prop|bluestacks|nox_player|generic_x86|sdk_gphone|google_sdk/i);
      if (markers.length === 0) return [];
      return mergeEvidence(labels(fields, 3), quoteStrings(markers, 3));
    },
  },
  {
    id: 'security-settings-disable',
    severity: 'suspicious',
    title: { tr: 'Güvenlik ayarlarını değiştirmeye çalışır (ADB, bilinmeyen uygulamalar)', en: 'Tries to change security settings (ADB, unknown apps)' },
    detail: {
      tr: 'Settings.Global/Secure yazma çağrıları adb_enabled, development_settings_enabled veya install_non_market_apps gibi anahtarlarla birlikte görünür. Cihazın güvenlik korumalarını kapatmak için kullanılır.',
      en: 'Settings.Global/Secure write calls appear with keys such as adb_enabled, development_settings_enabled or install_non_market_apps. Used to turn off device security protections.',
    },
    covers: ['prefs'],
    match: (ctx) => {
      const puts = settingsPutCalls(ctx);
      if (puts.length === 0) return [];
      const keys = matchingStrings(ctx, /\b(?:adb_enabled|development_settings_enabled|install_non_market_apps|package_verifier_user_consent|verifier_verify_adb_installs|wifi_verbose_logging_enabled)\b/);
      if (keys.length === 0) return [];
      return mergeEvidence(labels(puts, 2), quoteStrings(keys, 3));
    },
  },
  {
    id: 'permission-grant-api',
    severity: 'suspicious',
    title: { tr: 'Çalışma anında izin verir veya geri alır', en: 'Grants or revokes permissions at runtime' },
    detail: {
      tr: 'PackageManager.grantRuntimePermission veya pm grant komutu kullanılır. Kullanıcı onayı olmadan izin verme ve diğer uygulamaların izinlerini değiştirme girişimidir.',
      en: 'Uses PackageManager.grantRuntimePermission or a pm grant command. An attempt to grant permissions without user consent or to change other apps’ permissions.',
    },
    covers: ['shell'],
    match: (ctx) => {
      const calls = findCallsBy(ctx, (call) => classMatches(call.cls, 'android.content.pm.PackageManager')
        && ['grantRuntimePermission', 'revokeRuntimePermission', 'setPermissionFlags'].includes(call.name));
      const strings = matchingStrings(ctx, /\bpm\s+(?:grant|revoke)\b/i);
      if (calls.length === 0 && strings.length === 0) return [];
      return mergeEvidence(labels(calls, 3), quoteStrings(strings, 2));
    },
  },
  {
    id: 'appops-modify',
    severity: 'suspicious',
    title: { tr: 'Uygulama izinlerini (AppOps) değiştirmeye çalışır', en: 'Tries to change app operations (AppOps) permissions' },
    detail: {
      tr: 'AppOpsManager.setMode çağrısı veya appops set komutu görünür. Kamera, mikrofon ve konum gibi çalışma anı izinlerini kullanıcı dışında değiştirmek için kullanılır.',
      en: 'An AppOpsManager.setMode call or an appops set command appears. Used to change runtime permissions such as camera, microphone and location outside the user’s control.',
    },
    covers: ['shell', 'reflection'],
    match: (ctx) => {
      const calls = findCallsBy(ctx, (call) => call.cls === 'android.app.AppOpsManager' && call.name === 'setMode');
      const strings = matchingStrings(ctx, /\bappops\s+set\b/i);
      if (calls.length === 0 && strings.length === 0) return [];
      return mergeEvidence(labels(calls, 2), quoteStrings(strings, 2));
    },
  },
  {
    id: 'encoded-code-load',
    severity: 'suspicious',
    title: { tr: 'Kodlanmış veya şifreli veriyi kod olarak yükler', en: 'Loads encoded or encrypted data as code' },
    detail: {
      tr: 'Sınıf yükleyici veya DexFile çağrıları Base64/hex sabitler ya da şifre çözme çağrılarıyla aynı metotta bulunur. Şifreli bir DEX/APK yükünü çözüp çalıştırma (dropper) kalıbıdır.',
      en: 'Class loader or DexFile calls appear in the same method with Base64/hex constants or decryption calls. A loader pattern that decrypts a DEX/APK payload and runs it.',
    },
    covers: ['reflection', 'crypto'],
    match: (ctx) => {
      const loaders = dexLoaderCalls(ctx);
      if (loaders.length === 0) return [];
      const decode = findCalls(ctx, ['android.util.Base64', 'java.util.Base64'], ['decode', 'decodeToString']);
      const cipher = findCalls(ctx, 'javax.crypto.Cipher', ['doFinal']);
      if (ctx.encodedStrings.length === 0 && decode.length === 0 && cipher.length === 0) return [];
      return mergeEvidence(labels(loaders, 2), quoteStrings(ctx.encodedStrings, 2), labels(decode, 1), labels(cipher, 1));
    },
  },
  {
    id: 'c2-webhook',
    severity: 'suspicious',
    title: { tr: 'Webhook veya dosya paylaşım servisi üzerinden komuta-kontrol işareti', en: 'Command-and-control sign through a webhook or file-sharing service' },
    detail: {
      tr: 'Discord webhook, Slack webhook, Pastebin, Transfer.sh veya tünel adresleri görülür. Zararlı yazılımlar komut almak ve çalınan veriyi bırakmak için bu servisleri kullanır.',
      en: 'Discord webhook, Slack webhook, Pastebin, Transfer.sh or tunnel addresses appear. Malware uses these services to receive commands and drop stolen data.',
    },
    covers: ['network'],
    match: (ctx) => {
      const strings = matchingStrings(ctx, /discord(?:app)?\.com\/api\/webhooks|discord\.gg\/|hooks\.slack\.com|webhook\.site|pastebin\.com\/raw|transfer\.sh|anonfiles\.com|hooks\.zapier\.com/i);
      if (strings.length === 0) return [];
      return mergeEvidence(quoteStrings(strings, 3), labels(networkCalls(ctx), 2));
    },
  },
  {
    id: 'telegram-bot-token',
    severity: 'suspicious',
    title: { tr: 'Telegram bot token’ı içerir', en: 'Contains a Telegram bot token' },
    detail: {
      tr: 'Telegram bot API token biçimine uyan bir sabit bulunur. Bot token’ı komut almak ve veri göndermek için doğrudan hesabı ele geçirmeye izin verir.',
      en: 'A constant matching the Telegram bot API token format is present. The bot token allows direct control to receive commands and send data.',
    },
    covers: ['network', 'crypto'],
    match: (ctx) => {
      const tokens = matchingStrings(ctx, /(?:bot)?\d{6,}:[A-Za-z0-9_-]{30,}/);
      if (tokens.length === 0) return [];
      return tokens.slice(0, 2).map((value) => value.length > 18 ? `${value.slice(0, 12)}…` : value);
    },
  },
  {
    id: 'shortened-url',
    severity: 'caution',
    title: { tr: 'Kısaltılmış URL kullanır', en: 'Uses a shortened URL' },
    detail: {
      tr: 'bit.ly, tinyurl ve benzeri kısaltma servisleri görülür. Gerçek hedef gizlendiği için indirme ve kimlik avı bağlantılarında sık kullanılır.',
      en: 'Shortening services such as bit.ly and tinyurl appear. The real target is hidden, so they are common in download and phishing links.',
    },
    covers: ['network'],
    match: (ctx) => quoteStrings(matchingStrings(ctx, /\b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rebrand\.ly|shorturl\.at|ow\.ly|rb\.gy|tiny\.cc)\//i), 3),
  },
  {
    id: 'dynamic-dns',
    severity: 'caution',
    title: { tr: 'Dinamik DNS veya tünel adresi kullanır', en: 'Uses a dynamic DNS or tunnel address' },
    detail: {
      tr: 'DuckDNS, No-IP, ngrok veya benzeri dinamik adresler görülür. Sabit alan adı olmadan komuta-kontrol sunucusunu değiştirmek ve izi gizlemek için kullanılır.',
      en: 'Dynamic addresses such as DuckDNS, No-IP or ngrok appear. Used to change the command-and-control server without a fixed domain and hide the trail.',
    },
    covers: ['network'],
    match: (ctx) => quoteStrings(matchingStrings(ctx, /\b(?:duckdns\.org|no-ip\.(?:org|com|biz)|ddns\.net|dyndns\.(?:org|com)|hopto\.org|zapto\.org|serveo\.net|ngrok(?:-free)?\.(?:io|app)|trycloudflare\.com|localtunnel\.me|pagekite\.me)\b/i), 3),
  },
  {
    id: 'raw-socket-endpoint',
    severity: 'caution',
    title: { tr: 'Ham soket üzerinden sabit adrese bağlanabilir', en: 'Can connect to a fixed endpoint over a raw socket' },
    detail: {
      tr: 'Socket veya DatagramSocket çağrıları ham veri akışları ya da sabit IP:port sabitleriyle birlikte görünür. HTTP dışı özel bir komuta-kontrol protokolü kullanılıyor olabilir.',
      en: 'Socket or DatagramSocket calls appear together with raw data streams or fixed IP:port constants. A custom command-and-control protocol outside HTTP may be in use.',
    },
    covers: ['network'],
    match: (ctx) => {
      const sockets = findCallsBy(ctx, (call) => call.cls === 'java.net.Socket' || call.cls === 'java.net.DatagramSocket');
      if (sockets.length === 0) return [];
      const streams = findCalls(ctx, ['java.io.DataInputStream', 'java.io.DataOutputStream', 'java.io.BufferedInputStream', 'java.io.BufferedOutputStream'], ['<init>', 'read', 'write']);
      const endpoints = matchingStrings(ctx, /^(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}$|^[a-z0-9.-]+:\d{4,5}$/i);
      if (streams.length === 0 && endpoints.length === 0) return [];
      return mergeEvidence(labels(sockets, 2), labels(streams, 2), quoteStrings(endpoints, 2));
    },
  },
  {
    id: 'download-manager-drop',
    severity: 'suspicious',
    title: { tr: 'İndirme yöneticisiyle APK indirebilir', en: 'Can download an APK with the download manager' },
    detail: {
      tr: 'DownloadManager çağrıları .apk uzantısı veya APK MIME türüyle birlikte görünür. Uygulama dışından ikinci aşama kurulum dosyası indirmek için kullanılır.',
      en: 'DownloadManager calls appear with an .apk extension or the APK MIME type. Used to download a second-stage installer from outside the app.',
    },
    covers: ['network', 'fileWrite'],
    match: (ctx) => {
      const dm = findCallsBy(ctx, (call) => call.cls.startsWith('android.app.DownloadManager'));
      if (dm.length === 0) return [];
      const apk = matchingStrings(ctx, /\.apk\b|application\/vnd\.android\.package-archive/i);
      const dest = findCallsBy(ctx, (call) => ['setDestinationInExternalFilesDir', 'setDestinationInExternalPublicDir', 'setDestinationUri'].includes(call.name));
      if (apk.length === 0 && dest.length === 0) return [];
      return mergeEvidence(labels(dm, 2), labels(dest, 2), quoteStrings(apk, 2));
    },
  },
  {
    id: 'dropper-download-install',
    severity: 'suspicious',
    title: { tr: 'Ağdan indirip dosyaya yazıp kurabilir (dropper zinciri)', en: 'Can download, write to a file and install (dropper chain)' },
    detail: {
      tr: 'Aynı metotta ağ bağlantısı, dosya yazma ve APK kurulum işaretleri birlikte bulunur. Uzaktan yükleyici indirip kuran (dropper) ailelerin temel zinciridir.',
      en: 'Network access, file writes and APK install signs appear together in the same method. The core chain of dropper families that download and install a remote loader.',
    },
    covers: ['network', 'fileWrite'],
    match: (ctx) => {
      const network = networkCalls(ctx);
      if (network.length === 0) return [];
      const dm = findCallsBy(ctx, (call) => call.cls.startsWith('android.app.DownloadManager'));
      const writers = [...writerCalls(ctx), ...dm];
      if (writers.length === 0) return [];
      const install = installEvidence(ctx);
      if (install.length === 0) return [];
      return mergeEvidence(labels(network, 2), labels(writers, 2), install);
    },
  },
  {
    id: 'cleartext-credential-url',
    severity: 'suspicious',
    title: { tr: 'Kimlik bilgisi gönderilen şifresiz (HTTP) adres kullanır', en: 'Uses a cleartext (HTTP) URL that carries credentials' },
    detail: {
      tr: 'http:// adresi login, auth, token, otp veya bankacılık sözcükleriyle birlikte görünür. Parola ve oturum bilgisi şifresiz ağda okunabilir.',
      en: 'An http:// URL appears together with login, auth, token, otp or banking words. Passwords and session data can be read on an unencrypted network.',
    },
    covers: ['network'],
    match: (ctx) => {
      const urls = matchingStrings(ctx, /http:\/\/[^\s"']*(?:login|signin|auth|token|otp|password|passwd|pay|bank|card|api)/i);
      if (urls.length === 0) return [];
      return quoteStrings(urls, 3);
    },
  },
  {
    id: 'url-credentials',
    severity: 'suspicious',
    title: { tr: 'URL içine gömülmüş kullanıcı adı ve parola içerir', en: 'Contains a username and password embedded in a URL' },
    detail: {
      tr: 'http://kullanici:parola@adres biçiminde bir sabit görülür. Giriş bilgileri kaynak kodda açık durur ve ağ loglarına sızabilir.',
      en: 'A constant in http://user:password@host form appears. Credentials sit in plain sight in the code and can leak into network logs.',
    },
    covers: ['network', 'text'],
    match: (ctx) => {
      const urls = matchingStrings(ctx, /https?:\/\/[^/\s:@]+:[^/\s@]+@/i);
      if (urls.length === 0) return [];
      return urls.slice(0, 3).map((value) => value.replace(/:\/\/[^:@/]+:[^@/]+@/, '://…:***@'));
    },
  },
  {
    id: 'location-sms-exfil',
    severity: 'suspicious',
    title: { tr: 'Konumu SMS ile dışarı gönderebilir', en: 'Can send location out through SMS' },
    detail: {
      tr: 'Konum API’leri SMS gönderme çağrılarıyla aynı metotta bulunur. Kullanıcının konumunu gizlice başka bir numaraya ileten casus yazılım kalıbıdır.',
      en: 'Location APIs appear in the same method with SMS send calls. A spyware pattern that quietly forwards the user’s location to another number.',
    },
    covers: ['location'],
    match: (ctx) => {
      const location = locationCalls(ctx);
      const sms = smsSendCalls(ctx);
      if (location.length === 0 || sms.length === 0) return [];
      return mergeEvidence(labels(location, 2), labels(sms, 2));
    },
  },
  {
    id: 'key-event-hook',
    severity: 'caution',
    title: { tr: 'Erişilebilirlikte tuş olaylarını yakalayabilir', en: 'Can capture key events through accessibility' },
    detail: {
      tr: 'onKeyEvent veya erişilebilirlik tuş işleyicisi ekran okuma, ağ veya dosya çağrılarıyla birlikte görülür. Donanım tuşlarını ve girişleri izlemek için kullanılabilir.',
      en: 'onKeyEvent or an accessibility key handler appears with screen reads, network or file calls. Can be used to watch hardware keys and input.',
    },
    covers: ['ui'],
    match: (ctx) => {
      const calls = findCallsBy(ctx, (call) => call.name === 'onKeyEvent');
      if (calls.length === 0 && ctx.methodName !== 'onKeyEvent') return [];
      const sink = [
        ...networkCalls(ctx), ...writerCalls(ctx),
        ...findCallsBy(ctx, (call) => ['getText', 'getRootInActiveWindow', 'dispatchGesture', 'getWindows'].includes(call.name)),
      ];
      if (sink.length === 0) return [];
      return mergeEvidence(ctx.methodName === 'onKeyEvent' ? [ctx.methodName] : labels(calls, 2), labels(sink, 3));
    },
  },
  {
    id: 'package-event-monitor',
    severity: 'caution',
    title: { tr: 'Paket kurulum/kaldırma olaylarını dinler', en: 'Listens to package install/remove events' },
    detail: {
      tr: 'PACKAGE_ADDED, PACKAGE_REMOVED veya PACKAGE_REPLACED yayınları bir alıcı içinde dinlenir. Cihaza hangi uygulamaların kurulduğunu izlemek ve tetiklenmek için kullanılır.',
      en: 'PACKAGE_ADDED, PACKAGE_REMOVED or PACKAGE_REPLACED broadcasts are listened to inside a receiver. Used to watch which apps get installed and to trigger on them.',
    },
    covers: ['intent'],
    match: (ctx) => {
      if (!receiverContext(ctx)) return [];
      const strings = matchingStrings(ctx, /\bPACKAGE_(?:ADDED|REMOVED|REPLACED|FULLY_REMOVED|INSTALL)\b/);
      if (strings.length === 0) return [];
      return quoteStrings(strings, 3);
    },
  },
  {
    id: 'screen-event-monitor',
    severity: 'caution',
    title: { tr: 'Ekran açma/kilit açma olaylarını dinler', en: 'Listens to screen-on/unlock events' },
    detail: {
      tr: 'USER_PRESENT, SCREEN_ON veya SCREEN_OFF yayınları bir alıcı içinde dinlenir. Kullanıcı cihazı açtığında gizli işlem başlatmak için kullanılır.',
      en: 'USER_PRESENT, SCREEN_ON or SCREEN_OFF broadcasts are listened to inside a receiver. Used to start hidden work when the user turns the device on.',
    },
    covers: ['intent'],
    match: (ctx) => {
      if (!receiverContext(ctx)) return [];
      const strings = matchingStrings(ctx, /\b(?:ACTION_USER_PRESENT|USER_PRESENT|ACTION_SCREEN_ON|ACTION_SCREEN_OFF|SCREEN_ON|SCREEN_OFF)\b/);
      if (strings.length === 0) return [];
      return quoteStrings(strings, 3);
    },
  },
];

/** Runs the knowledge base over one method context and sorts hits by severity. */
export function evaluateRules(ctx: BehaviorContext): BehaviorRuleHit[] {
  const hits: BehaviorRuleHit[] = [];
  for (const rule of BEHAVIOR_RULES) {
    const evidence = uniqueEvidence(rule.match(ctx));
    if (evidence.length > 0) hits.push({ rule, evidence });
  }
  const present = new Set(hits.map((hit) => hit.rule.id));
  const suppressed = new Set<string>();
  const genericUnder: readonly (readonly [string, readonly string[]])[] = [
    ['frida-load', ['native-load']],
    ['phishing-overlay', ['overlay']],
    ['dynamic-reflection', ['reflection-api']],
    ['proxy-hook', ['reflection-api']],
    ['hidden-api', ['reflection-api']],
    ['clipboard-hijack', ['clipboard']],
    ['webview-file-access', ['webview-config']],
    ['webview-remote-bridge', ['webview-config']],
    ['camera-exfil', ['camera-access']],
    ['microphone-call-recording', ['microphone-access']],
    ['location-upload', ['location-tracking']],
    ['screen-capture-upload', ['screen-capture']],
    ['emulator-fingerprint', ['emulator-check']],
    ['device-fingerprint-upload', ['device-fingerprint']],
    ['contacts-bulk', ['contacts-read']],
    ['sms-bulk', ['sms-read']],
    ['call-log-bulk', ['call-log-read']],
    ['dropper-download-install', ['install-apk', 'download-manager-drop']],
  ];
  for (const [specific, generic] of genericUnder) {
    if (!present.has(specific)) continue;
    for (const id of generic) suppressed.add(id);
  }
  return hits
    .filter((hit) => !suppressed.has(hit.rule.id))
    .map((hit, index) => ({ hit, index }))
    .sort((a, b) => SEVERITY_RANK[a.hit.rule.severity] - SEVERITY_RANK[b.hit.rule.severity] || a.index - b.index)
    .map(({ hit }) => hit);
}
