/**
 * Heuristic behavior summary for a Dalvik method.
 *
 * Facts come from bytecode cross-references, parameter register use and the
 * decompiled code shape. The summary is descriptive, not a claim about the
 * method's exact purpose.
 */

import {
  getMethodCode, javaType, parseMethodRef, shortClass,
  type DexFile, type DexMethod,
} from './dex';
import { defUse, type DecompileResult } from './decompiler-ir';
import {
  SEVERITY_RANK, evaluateRules, summaryCallFact, summaryFieldFact,
  type BehaviorContext, type LocalizedText, type SignalSeverity,
  type SummaryCallFact, type SummaryFieldFact,
} from './method-summary-rules';

export type { LocalizedText, SignalSeverity };

export type ActionCategory =
  | 'webview'
  | 'network'
  | 'fileRead'
  | 'fileWrite'
  | 'prefs'
  | 'database'
  | 'crypto'
  | 'reflection'
  | 'shell'
  | 'deviceId'
  | 'location'
  | 'clipboard'
  | 'logging'
  | 'intent'
  | 'threading'
  | 'serialization'
  | 'native'
  | 'ui'
  | 'convert'
  | 'text'
  | 'collection'
  | 'time';

/** Stable tie-break order for categories. */
export const ACTION_CATEGORY_ORDER: readonly ActionCategory[] = [
  'webview', 'network', 'fileRead', 'fileWrite', 'prefs', 'database', 'crypto',
  'reflection', 'shell', 'deviceId', 'location', 'clipboard', 'logging', 'intent',
  'threading', 'serialization', 'native', 'ui', 'convert', 'text', 'collection', 'time',
];

export interface SummaryXref {
  kind: string;
  targetKey: string;
  targetLabel: string;
  targetInProject?: boolean;
}

export interface SummaryCall {
  label: string;
  count: number;
  category: ActionCategory | null;
}

export interface SummaryField {
  label: string;
  count: number;
}

export interface MethodSignal {
  id: string;
  severity: SignalSeverity;
  title: LocalizedText;
  detail: LocalizedText;
  /** Generic action categories that this signal already explains. */
  covers: string[];
  evidence: string[];
}

export interface SummaryParam {
  name: string;
  type: string;
  used: boolean;
}

export type BehaviorChainStepKind = 'source' | 'decode' | 'network' | 'file' | 'execute' | 'persist' | 'exfil' | 'ui';

export interface BehaviorChainStep {
  kind: BehaviorChainStepKind;
  label: LocalizedText;
  evidence: string[];
}

export interface BehaviorChain {
  id: string;
  severity: SignalSeverity;
  title: LocalizedText;
  steps: BehaviorChainStep[];
}

export interface BehaviorChainInput {
  calls: readonly SummaryCallFact[];
  fields: readonly SummaryFieldFact[];
  strings: readonly string[];
  encodedStrings: readonly string[];
  loops: number;
  mnemonics: ReadonlySet<string>;
}

export interface MethodSummary {
  kind: 'constructor' | 'static-init' | 'method';
  className: string;
  categories: ActionCategory[];
  signals: MethodSignal[];
  chains: BehaviorChain[];
  apiCalls: SummaryCall[];
  projectCalls: SummaryCall[];
  fields: SummaryField[];
  params: SummaryParam[];
  literals: string[];
  returnType: string;
  returnPoints: number;
  returnValues: string[];
  branches: number;
  loops: number;
  switches: number;
  throws: number;
  handlers: number;
  hasCode: boolean;
}

const FILE_READ_CLASSES = new Set([
  'FileInputStream', 'FileReader', 'BufferedInputStream', 'BufferedReader',
  'InputStreamReader', 'LineNumberReader', 'ObjectInputStream', 'DataInputStream',
  'ZipInputStream', 'GZIPInputStream', 'StringReader', 'ByteArrayInputStream',
]);

const FILE_WRITE_CLASSES = new Set([
  'FileOutputStream', 'FileWriter', 'BufferedOutputStream', 'BufferedWriter',
  'OutputStreamWriter', 'ObjectOutputStream', 'DataOutputStream', 'ZipOutputStream',
  'GZIPOutputStream', 'StringWriter', 'ByteArrayOutputStream', 'PrintWriter',
]);

function fullClassName(desc: string): string {
  if (!desc.startsWith('L') || !desc.endsWith(';')) return desc;
  return desc.slice(1, -1).replace(/\//g, '.').replace(/\$/g, '.');
}

function inPackage(cls: string, pkg: string): boolean {
  return cls === pkg || cls.startsWith(pkg + '.');
}

/** Maps a method reference to a coarse behavior category, or null when none fits. */
export function classifyCall(ref: string): ActionCategory | null {
  const parsed = parseMethodRef(ref);
  if (!parsed) return null;
  const cls = fullClassName(parsed.classType);
  const name = parsed.name;
  const short = cls.slice(cls.lastIndexOf('.') + 1);
  const is = (...names: string[]): boolean => names.includes(name);

  if (inPackage(cls, 'android.webkit') || is(
    'addJavascriptInterface', 'evaluateJavascript', 'loadUrl', 'loadData',
    'loadDataWithBaseURL', 'postUrl', 'setWebViewClient', 'setWebChromeClient', 'setJavaScriptEnabled',
  )) return 'webview';

  if (name === 'loadLibrary' || (cls === 'java.lang.System' && name === 'load')) return 'native';

  if ((cls === 'java.lang.Runtime' && name === 'exec') || (cls === 'java.lang.ProcessBuilder' && name === 'start')) {
    return 'shell';
  }

  if (inPackage(cls, 'java.lang.reflect') || inPackage(cls, 'dalvik.system') || inPackage(cls, 'com.android.dex')
    || (cls === 'java.lang.Class' && is(
      'forName', 'getDeclaredMethod', 'getMethod', 'getDeclaredField', 'getField',
      'getDeclaredConstructor', 'getConstructor', 'newInstance', 'getDeclaredClasses',
    ))
    || (cls.endsWith('ClassLoader') && is('loadClass', 'findClass'))
    || is('loadDex', 'openDexFile')) return 'reflection';

  if (inPackage(cls, 'java.net') || inPackage(cls, 'javax.net') || inPackage(cls, 'okhttp3')
    || inPackage(cls, 'retrofit2') || inPackage(cls, 'org.apache.http') || inPackage(cls, 'com.android.okhttp')
    || inPackage(cls, 'com.android.volley')
    || (inPackage(cls, 'android.net') && ['ConnectivityManager', 'NetworkInfo', 'NetworkCapabilities', 'TrafficStats'].includes(short))) {
    return 'network';
  }

  if (short === 'Files' && inPackage(cls, 'java.nio.file')) {
    if (/^(read|lines|newBufferedReader|newInputStream|newByteChannel|walk|list)/.test(name)) return 'fileRead';
    if (/^(write|newBufferedWriter|newOutputStream|copy|move|delete|create)/.test(name)) return 'fileWrite';
  }
  if (inPackage(cls, 'java.io')) {
    if (FILE_READ_CLASSES.has(short) || /^(read|skip|available)/.test(name)) return 'fileRead';
    if (FILE_WRITE_CLASSES.has(short) || /^(write|append|flush)/.test(name)) return 'fileWrite';
    if (short === 'PrintStream') return 'logging';
    if (short === 'File' && /^(delete|mkdir|mkdirs|createNewFile|renameTo|setWritable|setReadable)/.test(name)) return 'fileWrite';
    if (short === 'File' && /^(exists|isFile|isDirectory|length|lastModified|canRead|list|listFiles|getFreeSpace|getTotalSpace)/.test(name)) return 'fileRead';
    return null;
  }
  if (cls === 'android.content.res.AssetManager' && is('open', 'openFd', 'list')) return 'fileRead';
  if (cls === 'android.content.res.Resources' && name === 'openRawResource') return 'fileRead';
  if ((cls === 'android.content.Context' || cls === 'android.app.Activity') && name === 'openFileInput') return 'fileRead';
  if ((cls === 'android.content.Context' || cls === 'android.app.Activity') && name === 'openFileOutput') return 'fileWrite';
  if (cls === 'android.content.ContentResolver' && is('openInputStream', 'openAssetFileDescriptor')) return 'fileRead';
  if (cls === 'android.content.ContentResolver' && name === 'openOutputStream') return 'fileWrite';

  if (inPackage(cls, 'android.content.SharedPreferences') || inPackage(cls, 'android.preference')
    || inPackage(cls, 'androidx.preference') || is('getSharedPreferences', 'getPreferences', 'deleteSharedPreferences')) {
    return 'prefs';
  }

  if (inPackage(cls, 'android.database') || inPackage(cls, 'net.sqlcipher') || inPackage(cls, 'androidx.room')
    || inPackage(cls, 'androidx.sqlite') || inPackage(cls, 'com.google.firebase.firestore')
    || inPackage(cls, 'com.google.firebase.database') || cls === 'android.content.ContentResolver'
    || cls === 'android.content.ContentValues' || name === 'openOrCreateDatabase') return 'database';

  if (inPackage(cls, 'javax.crypto') || inPackage(cls, 'java.security') || inPackage(cls, 'android.security')
    || inPackage(cls, 'androidx.security') || inPackage(cls, 'org.bouncycastle') || inPackage(cls, 'com.google.crypto')
    || short === 'Base64' || inPackage(cls, 'android.util.Base64')) return 'crypto';

  if (inPackage(cls, 'android.telephony') || inPackage(cls, 'android.net.wifi') || inPackage(cls, 'android.provider.Settings')
    || inPackage(cls, 'android.os.Build') || inPackage(cls, 'android.content.pm') || inPackage(cls, 'android.app.ActivityManager')
    || inPackage(cls, 'com.google.android.gms.ads.identifier')
    || is('getDeviceId', 'getImei', 'getMeid', 'getSubscriberId', 'getSimSerialNumber', 'getLine1Number',
      'getAndroidId', 'getMacAddress', 'getSSID', 'getBSSID', 'getAdvertisingId', 'getPackageName')) return 'deviceId';

  if (inPackage(cls, 'android.location') || inPackage(cls, 'com.google.android.gms.location')
    || inPackage(cls, 'androidx.core.location')) return 'location';

  if (short === 'ClipboardManager' || short === 'ClipData'
    || inPackage(cls, 'android.content.ClipboardManager') || inPackage(cls, 'android.text.ClipboardManager')) return 'clipboard';

  if (inPackage(cls, 'android.util.Log') || inPackage(cls, 'android.util.Slog') || inPackage(cls, 'android.util.EventLog')
    || inPackage(cls, 'java.util.logging') || inPackage(cls, 'org.slf4j') || short === 'PrintStream'
    || name === 'printStackTrace') return 'logging';

  if (inPackage(cls, 'android.content.Intent') || inPackage(cls, 'android.app.PendingIntent') || is(
    'startActivity', 'startActivityForResult', 'startService', 'startForegroundService', 'bindService',
    'sendBroadcast', 'sendOrderedBroadcast', 'registerReceiver', 'unregisterReceiver',
  )) return 'intent';

  if (inPackage(cls, 'java.util.concurrent') || cls === 'java.lang.Thread' || cls.startsWith('java.lang.Thread.')
    || inPackage(cls, 'android.os.Handler') || inPackage(cls, 'android.os.Looper') || inPackage(cls, 'android.os.AsyncTask')
    || inPackage(cls, 'android.os.HandlerThread') || inPackage(cls, 'kotlinx.coroutines')
    || inPackage(cls, 'java.util.Timer') || inPackage(cls, 'androidx.work')) return 'threading';

  if (inPackage(cls, 'org.json') || inPackage(cls, 'com.google.gson') || inPackage(cls, 'android.util.JsonReader')
    || inPackage(cls, 'android.util.JsonWriter') || inPackage(cls, 'org.xmlpull') || inPackage(cls, 'javax.xml')
    || inPackage(cls, 'android.os.Parcel') || inPackage(cls, 'kotlinx.serialization')
    || short === 'JSONObject' || short === 'JSONArray' || inPackage(cls, 'com.fasterxml.jackson')) return 'serialization';

  if (inPackage(cls, 'android.widget') || inPackage(cls, 'android.view') || inPackage(cls, 'android.graphics')
    || inPackage(cls, 'android.animation') || inPackage(cls, 'android.transition')
    || inPackage(cls, 'androidx.appcompat') || inPackage(cls, 'androidx.fragment')
    || inPackage(cls, 'com.google.android.material') || inPackage(cls, 'android.support')
    || cls === 'android.app.Activity' || cls === 'android.app.Dialog' || cls === 'android.app.AlertDialog'
    || inPackage(cls, 'androidx.activity')
    || is('setContentView', 'findViewById', 'runOnUiThread')) return 'ui';

  if (/^(Integer|Long|Short|Byte|Double|Float|Boolean)$/.test(short)
    && (name.startsWith('parse') || (name === 'valueOf' && parsed.params[0] === 'Ljava/lang/String;'))) return 'convert';
  if (/^(SimpleDateFormat|DateFormat|DateTimeFormatter)$/.test(short) && /^(parse|format)$/.test(name)) return 'convert';
  if (/^(Instant|LocalDate|LocalDateTime|LocalTime|OffsetDateTime|ZonedDateTime)$/.test(short) && name === 'parse') return 'convert';

  if (short === 'String' || short === 'StringBuilder' || short === 'StringBuffer' || short === 'CharSequence'
    || short === 'Character' || short === 'TextUtils' || inPackage(cls, 'android.text') || inPackage(cls, 'java.util.regex')
    || inPackage(cls, 'kotlin.text') || short === 'Pattern' || short === 'Matcher' || short === 'URLEncoder'
    || short === 'URLDecoder' || short === 'StringJoiner' || short === 'StringTokenizer'
    || short === 'SpannableString' || short === 'SpannableStringBuilder') return 'text';

  if (short === 'Collections' || short === 'Arrays' || inPackage(cls, 'java.util.stream')
    || inPackage(cls, 'kotlin.collections') || inPackage(cls, 'com.google.common.collect')
    || inPackage(cls, 'android.util.SparseArray') || inPackage(cls, 'android.util.ArrayMap')
    || inPackage(cls, 'android.util.SparseBooleanArray')
    || (inPackage(cls, 'java.util') && /(?:List|Set|Map|Collection|Iterator|Iterable|Queue|Deque|Enumeration)$/.test(short))) {
    return 'collection';
  }

  if ((cls === 'java.lang.System' && (name === 'currentTimeMillis' || name === 'nanoTime'))
    || (inPackage(cls, 'android.os.SystemClock') && /^(uptimeMillis|elapsedRealtime|elapsedRealtimeNanos|currentThreadTimeMillis)/.test(name))
    || /^(Instant|Clock|Date|Calendar|GregorianCalendar|TimeZone|Duration)$/.test(short)) return 'time';

  return null;
}

function shorten(value: string, max: number): string {
  return value.length > max ? value.slice(0, max - 1).trimEnd() + '…' : value;
}

const BASE64_RE = /^[A-Za-z0-9+/_-]+={0,2}$/;
const HEX_RE = /^[0-9a-fA-F]+$/;

function printableRatio(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  let ok = 0;
  for (const b of bytes) if (b === 9 || b === 10 || b === 13 || (b >= 0x20 && b <= 0x7e)) ok++;
  return ok / bytes.length;
}

function decodeBase64Like(value: string): Uint8Array | null {
  if (!BASE64_RE.test(value) || value.length % 4 === 1) return null;
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.length % 4 === 0 ? normalized : normalized + '='.repeat(4 - (normalized.length % 4));
  try {
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function decodeHexLike(value: string): Uint8Array | null {
  if (value.length % 2 !== 0) return null;
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Finds long string literals that look like Base64 or hex of readable text.
 * Hashes (hex of random bytes) are not reported; only decoded plain text counts.
 */
export function findEncodedStrings(values: readonly string[]): string[] {
  const out: string[] = [];
  for (const raw of values) {
    const value = raw.trim();
    if (value.length < 16 || value.length > 4096 || out.includes(value)) continue;
    let decoded: Uint8Array | null = null;
    if (value.length >= 24 && HEX_RE.test(value) && value.length % 2 === 0) decoded = decodeHexLike(value);
    else if (BASE64_RE.test(value) && /[0-9+/=_-]/.test(value)) decoded = decodeBase64Like(value);
    if (decoded && decoded.length >= 8 && printableRatio(decoded) >= 0.8) out.push(value);
    if (out.length >= 8) break;
  }
  return out;
}

const CHAIN_NETWORK_PREFIXES = [
  'java.net.', 'javax.net.', 'okhttp3.', 'retrofit2.', 'org.apache.http.', 'com.android.okhttp.', 'com.android.volley.',
];
const CHAIN_LOADER_CLASSES = [
  'dalvik.system.DexClassLoader', 'dalvik.system.PathClassLoader', 'dalvik.system.BaseDexClassLoader',
  'dalvik.system.DelegateLastClassLoader', 'dalvik.system.InMemoryDexClassLoader',
];

const STEP_LABELS: Record<'source' | 'decode' | 'network' | 'file' | 'execute' | 'persist' | 'exfil', LocalizedText> = {
  source: { tr: 'Hassas veriyi okur', en: 'Reads sensitive data' },
  decode: { tr: 'Kodlanmış veya şifreli veriyi çözer', en: 'Decodes or decrypts data' },
  network: { tr: 'Ağ üzerinden gönderir', en: 'Sends it over the network' },
  file: { tr: 'Dosyaya yazar', en: 'Writes to a file' },
  execute: { tr: 'Kodu çalıştırır veya yükler', en: 'Runs or loads code' },
  persist: { tr: 'Kalıcı olarak başlar (boot/alarm/servis/yönetici)', en: 'Starts persistently (boot/alarm/service/admin)' },
  exfil: { tr: 'Topladığı veriyi dışarı gönderir', en: 'Sends collected data out' },
};

function chainStep(kind: BehaviorChainStepKind, label: LocalizedText, evidence: readonly string[]): BehaviorChainStep {
  return { kind, label, evidence: [...new Set(evidence)].slice(0, 4) };
}

function chainCallLabels(calls: readonly SummaryCallFact[], limit = 3): string[] {
  const out: string[] = [];
  for (const call of calls) {
    if (!out.includes(call.label)) out.push(call.label);
    if (out.length >= limit) break;
  }
  return out;
}

function chainFieldLabels(fields: readonly SummaryFieldFact[], limit = 2): string[] {
  const out: string[] = [];
  for (const field of fields) {
    if (!out.includes(field.label)) out.push(field.label);
    if (out.length >= limit) break;
  }
  return out;
}

function chainQuoteStrings(values: readonly string[], limit = 2): string[] {
  return values.slice(0, limit).map((value) => `"${value.length > 40 ? value.slice(0, 39).trimEnd() + '…' : value}"`);
}

function isChainNetworkCall(call: SummaryCallFact): boolean {
  return CHAIN_NETWORK_PREFIXES.some((prefix) => call.cls.startsWith(prefix));
}

function sensitiveChainEvidence(input: BehaviorChainInput): string[] {
  const contentUris = input.strings.filter((value) => /content:\/\/(?:sms|mms|contacts|com\.android\.contacts|call_log)/i.test(value));
  const androidId = input.strings.some((value) => /ANDROID_ID|android_id/.test(value));
  const calls = input.calls.filter((call) => {
    if (['android.location.', 'com.google.android.gms.location.', 'androidx.core.location.'].some((prefix) => call.cls.startsWith(prefix))) return true;
    if (call.cls === 'android.telephony.TelephonyManager' && ['getDeviceId', 'getImei', 'getMeid', 'getSubscriberId', 'getSimSerialNumber', 'getLine1Number', 'getAllCellInfo', 'getCellLocation'].includes(call.name)) return true;
    if (call.cls === 'android.telephony.SmsManager' && call.name.startsWith('send')) return true;
    if (call.cls === 'android.telephony.SmsMessage' && ['createFromPdu', 'getMessageBody', 'getDisplayMessageBody', 'getOriginatingAddress', 'getDisplayOriginatingAddress'].includes(call.name)) return true;
    if (call.cls.startsWith('android.provider.ContactsContract') || call.cls.startsWith('android.provider.CallLog')) return true;
    if (call.cls === 'android.content.ClipboardManager' && ['getPrimaryClip', 'hasPrimaryClip', 'getText'].includes(call.name)) return true;
    if (call.cls === 'android.accounts.AccountManager' && ['getAccounts', 'getAccountsByType', 'getAuthToken', 'getUserData'].includes(call.name)) return true;
    if (call.cls === 'android.content.pm.PackageManager' && ['getInstalledPackages', 'getInstalledApplications', 'queryIntentActivities'].includes(call.name)) return true;
    if (call.cls === 'android.app.usage.UsageStatsManager' && ['queryUsageStats', 'queryEvents'].includes(call.name)) return true;
    if (call.cls === 'android.provider.Settings.Secure' && call.name === 'getString' && androidId) return true;
    return call.cls === 'android.content.ContentResolver' && call.name === 'query' && contentUris.length > 0;
  });
  const fields = input.fields.filter((field) => field.cls === 'android.os.Build' || field.cls.startsWith('android.os.Build.'));
  return [...new Set([
    ...chainCallLabels(calls, 3), ...chainFieldLabels(fields, 2), ...chainQuoteStrings(contentUris, 1),
  ])].slice(0, 4);
}

function decodeChainEvidence(input: BehaviorChainInput): string[] {
  const calls = input.calls.filter((call) => ((call.cls === 'android.util.Base64' || call.cls === 'java.util.Base64') && ['decode', 'decodeToString'].includes(call.name))
    || (call.cls === 'javax.crypto.Cipher' && call.name === 'doFinal')
    || (call.cls === 'javax.crypto.CipherInputStream' && call.name === 'read'));
  const xor = input.loops > 0
    && [...input.mnemonics].some((mnemonic) => /^xor-(int|long)/.test(mnemonic))
    && [...input.mnemonics].some((mnemonic) => /^(aget|aput)/.test(mnemonic));
  const evidence = [...chainQuoteStrings(input.encodedStrings, 2), ...chainCallLabels(calls, 2)];
  if (xor) evidence.push('XOR (loop)');
  return [...new Set(evidence)].slice(0, 4);
}

function executeChainEvidence(input: BehaviorChainInput): { evidence: string[]; loader: boolean } {
  const calls = input.calls.filter((call) => (CHAIN_LOADER_CLASSES.includes(call.cls) && ['<init>', 'loadClass'].includes(call.name))
    || (call.cls === 'dalvik.system.DexFile' && ['loadDex', 'openDexFile', 'loadClass'].includes(call.name))
    || (call.cls === 'java.lang.reflect.Method' && call.name === 'invoke')
    || (call.cls === 'java.lang.reflect.Constructor' && call.name === 'newInstance')
    || (call.cls === 'java.lang.invoke.MethodHandle' && call.name.startsWith('invoke'))
    || (call.cls === 'java.lang.System' && call.name === 'loadLibrary')
    || (call.cls === 'java.lang.Runtime' && ['load', 'exec'].includes(call.name))
    || (call.cls === 'java.lang.ProcessBuilder' && call.name === 'start'));
  const loader = calls.some((call) => CHAIN_LOADER_CLASSES.includes(call.cls) || call.cls === 'dalvik.system.DexFile');
  return { evidence: chainCallLabels(calls, 3), loader };
}

function fileWriteChainEvidence(input: BehaviorChainInput): string[] {
  const calls = input.calls.filter((call) => (['java.io.FileOutputStream', 'java.io.FileWriter', 'java.io.BufferedOutputStream', 'java.io.BufferedWriter', 'java.io.PrintWriter', 'java.io.RandomAccessFile'].includes(call.cls)
    && ['<init>', 'write', 'append'].includes(call.name))
    || (['android.content.Context', 'android.content.ContextWrapper'].includes(call.cls) && call.name === 'openFileOutput')
    || (call.cls === 'java.nio.file.Files' && ['write', 'newOutputStream', 'newBufferedWriter', 'copy'].includes(call.name)));
  return chainCallLabels(calls, 3);
}

function installChainEvidence(input: BehaviorChainInput): string[] {
  const calls = input.calls.filter((call) => call.cls.startsWith('android.content.pm.PackageInstaller')
    || (call.cls === 'android.content.pm.PackageManager' && call.name === 'getPackageArchiveInfo'));
  const strings = input.strings.filter((value) => /REQUEST_INSTALL_PACKAGES|application\/vnd\.android\.package-archive|ACTION_INSTALL_PACKAGE|android\.content\.pm\.install/.test(value));
  return [...chainCallLabels(calls, 2), ...chainQuoteStrings(strings, 1)].slice(0, 3);
}

function persistenceChainEvidence(input: BehaviorChainInput): string[] {
  const strings = input.strings.filter((value) => /BOOT_COMPLETED|LOCKED_BOOT_COMPLETED|QUICKBOOT_POWERON|START_STICKY|START_REDELIVER_INTENT/.test(value));
  const calls = input.calls.filter((call) => (call.cls === 'android.app.AlarmManager' && ['setRepeating', 'setInexactRepeating', 'setExactAndAllowWhileIdle', 'setWindow', 'setAlarmClock'].includes(call.name))
    || (call.cls === 'android.app.job.JobScheduler' && ['schedule', 'setPersisted', 'setPeriodic'].includes(call.name))
    || (call.cls.startsWith('android.app.job.JobInfo') && ['setPersisted', 'setPeriodic', 'build'].includes(call.name))
    || (call.cls === 'androidx.work.WorkManager' && ['enqueue', 'enqueueUniquePeriodicWork', 'enqueueUniqueWork'].includes(call.name))
    || call.name === 'startForeground'
    || (call.cls === 'android.app.admin.DevicePolicyManager' && ['lockNow', 'wipeData', 'resetPassword', 'setCameraDisabled', 'addUserRestriction', 'setKeyguardDisabled', 'setStatusBarDisabled'].includes(call.name)));
  return [...chainCallLabels(calls, 3), ...chainQuoteStrings(strings, 1)].slice(0, 4);
}

function ransomwareChainSteps(input: BehaviorChainInput): BehaviorChainStep[] | null {
  const crypto = input.calls.filter((call) => (call.cls === 'javax.crypto.Cipher' && ['doFinal', 'init', 'update'].includes(call.name))
    || ['javax.crypto.CipherOutputStream', 'javax.crypto.CipherInputStream'].includes(call.cls));
  const destructive = input.calls.filter((call) => (call.cls === 'java.io.File' && ['listFiles', 'list', 'delete', 'deleteOnExit', 'renameTo'].includes(call.name))
    || (call.cls === 'java.nio.file.Files' && ['delete', 'deleteIfExists', 'move', 'walk', 'list'].includes(call.name))
    || (['android.content.Context', 'android.content.ContextWrapper'].includes(call.cls) && ['deleteFile', 'deleteDatabase'].includes(call.name)));
  if (crypto.length === 0 || destructive.length === 0) return null;
  const listOps = destructive.filter((call) => ['listFiles', 'list', 'walk'].includes(call.name));
  const deleteOps = destructive.filter((call) => ['delete', 'deleteOnExit', 'renameTo', 'deleteIfExists', 'move', 'deleteFile', 'deleteDatabase'].includes(call.name));
  return [
    chainStep('file', { tr: 'Hedef dosyaları listeler veya bulur', en: 'Lists or finds target files' }, chainCallLabels(listOps.length > 0 ? listOps : destructive, 2)),
    chainStep('decode', { tr: 'Dosyaları şifreler', en: 'Encrypts files' }, chainCallLabels(crypto, 2)),
    chainStep('file', { tr: 'Dosyaları siler veya kilitler', en: 'Deletes or locks files' }, chainCallLabels(deleteOps.length > 0 ? deleteOps : destructive, 2)),
  ];
}

/** Builds behavior chains that only appear when the underlying behavior facts exist. */
export function buildBehaviorChains(input: BehaviorChainInput): BehaviorChain[] {
  const chains: BehaviorChain[] = [];
  const sensitive = sensitiveChainEvidence(input);
  const network = chainCallLabels(input.calls.filter(isChainNetworkCall), 3);
  const file = fileWriteChainEvidence(input);
  const execution = executeChainEvidence(input);
  const decoded = decodeChainEvidence(input);
  const install = installChainEvidence(input);
  const persist = persistenceChainEvidence(input);

  if (sensitive.length > 0 && network.length > 0) {
    chains.push({
      id: 'chain-data-theft',
      severity: 'suspicious',
      title: { tr: 'Veri toplama ve gönderme zinciri (hassas kaynak → ağ)', en: 'Data collection and sending chain (sensitive source → network)' },
      steps: [
        chainStep('source', STEP_LABELS.source, sensitive),
        chainStep('network', STEP_LABELS.network, network),
      ],
    });
  }

  if (decoded.length > 0 && execution.evidence.length > 0 && (network.length > 0 || file.length > 0)) {
    const steps = [
      chainStep('decode', STEP_LABELS.decode, decoded),
      chainStep('execute', STEP_LABELS.execute, execution.evidence),
    ];
    if (network.length > 0) steps.push(chainStep('network', STEP_LABELS.network, network));
    if (file.length > 0) steps.push(chainStep('file', STEP_LABELS.file, file));
    chains.push({
      id: 'chain-decode-execute',
      severity: execution.loader ? 'high' : 'suspicious',
      title: { tr: 'Çözülen yükü çalıştırma zinciri (çözme → çalıştırma → ağ/dosya)', en: 'Decrypted payload execution chain (decode → execute → network/file)' },
      steps,
    });
  }

  if (network.length > 0 && file.length > 0 && (execution.evidence.length > 0 || install.length > 0)) {
    const finalEvidence = execution.evidence.length > 0 ? execution.evidence : install;
    const finalLabel = execution.evidence.length > 0
      ? STEP_LABELS.execute
      : { tr: 'İndirilen dosyayı kurar', en: 'Installs the downloaded file' };
    chains.push({
      id: 'chain-dropper',
      severity: 'suspicious',
      title: { tr: 'İndirme ve çalıştırma zinciri (ağ → dosya → çalıştırma/kurulum)', en: 'Download and run chain (network → file → execute/install)' },
      steps: [
        chainStep('network', STEP_LABELS.network, network),
        chainStep('file', STEP_LABELS.file, file),
        chainStep('execute', finalLabel, finalEvidence),
      ],
    });
  }

  const ransomSteps = ransomwareChainSteps(input);
  if (ransomSteps) {
    chains.push({
      id: 'chain-ransomware',
      severity: 'high',
      title: { tr: 'Dosya şifreleme ve silme zinciri (fidye yazılımı)', en: 'File encryption and deletion chain (ransomware)' },
      steps: ransomSteps,
    });
  }

  if (persist.length > 0 && (sensitive.length > 0 || network.length > 0)) {
    const steps = [chainStep('persist', STEP_LABELS.persist, persist)];
    if (sensitive.length > 0) steps.push(chainStep('source', STEP_LABELS.source, sensitive));
    if (network.length > 0) {
      steps.push(chainStep(sensitive.length > 0 ? 'exfil' : 'network', sensitive.length > 0 ? STEP_LABELS.exfil : STEP_LABELS.network, network));
    }
    chains.push({
      id: 'chain-persistence',
      severity: 'suspicious',
      title: { tr: 'Kalıcılık ve veri toplama/gönderme zinciri', en: 'Persistence and data collection/sending chain' },
      steps,
    });
  }

  const seen = new Set<string>();
  return chains
    .filter((chain) => {
      if (seen.has(chain.id)) return false;
      seen.add(chain.id);
      return true;
    })
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
}

function byLabel(a: { label: string }, b: { label: string }): number {
  return a.label < b.label ? -1 : a.label > b.label ? 1 : 0;
}

/** Builds a heuristic behavior summary for one method. */
export function summarizeMethod(
  dex: DexFile,
  method: DexMethod,
  decomp: DecompileResult,
  outgoing: readonly SummaryXref[],
): MethodSummary {
  const code = getMethodCode(dex, method);
  const usedRegs = new Set<number>();
  if (code) {
    for (const insn of code.insns) {
      if (insn.isPayload) continue;
      for (const r of defUse(insn).use) usedRegs.add(r);
    }
  }

  const params: SummaryParam[] = [];
  let reg = code ? code.registersSize - code.insSize : 0;
  if (code && !method.isStatic) reg += 1;
  let argIndex = 0;
  for (const p of method.proto.params) {
    const name = method.isStatic ? `p${argIndex}` : `p${argIndex + 1}`;
    const wide = p === 'J' || p === 'D';
    const used = !code ? true : usedRegs.has(reg) || (wide && usedRegs.has(reg + 1));
    params.push({ name, type: javaType(p), used });
    reg += wide ? 2 : 1;
    argIndex++;
  }

  const callMap = new Map<string, { label: string; count: number; category: ActionCategory | null; inProject: boolean }>();
  const fieldMap = new Map<string, { label: string; count: number }>();
  const fieldFactMap = new Map<string, SummaryFieldFact>();
  const stringPool: string[] = [];
  const seenStrings = new Set<string>();
  const pushString = (raw: string): void => {
    if (!raw.trim() || raw.length > 4096 || seenStrings.has(raw) || stringPool.length >= 200) return;
    seenStrings.add(raw);
    stringPool.push(raw);
  };
  for (const x of outgoing) {
    if (x.kind === 'call') {
      const cur = callMap.get(x.targetKey);
      if (cur) cur.count++;
      else callMap.set(x.targetKey, {
        label: x.targetLabel, count: 1, category: classifyCall(x.targetKey), inProject: !!x.targetInProject,
      });
    } else if (x.kind === 'field') {
      const cur = fieldMap.get(x.targetKey);
      if (cur) cur.count++;
      else fieldMap.set(x.targetKey, { label: x.targetLabel, count: 1 });
      const fact = fieldFactMap.get(x.targetKey);
      if (fact) fact.count++;
      else {
        const created = summaryFieldFact(x.targetKey, x.targetLabel, 1);
        if (created) fieldFactMap.set(x.targetKey, created);
      }
    } else if (x.kind === 'string') {
      pushString(x.targetKey);
    }
  }

  const categoryCounts = new Map<ActionCategory, number>();
  for (const call of callMap.values()) {
    if (call.category) categoryCounts.set(call.category, (categoryCounts.get(call.category) ?? 0) + call.count);
  }
  const categories = [...categoryCounts.entries()]
    .sort((a, b) => b[1] - a[1] || ACTION_CATEGORY_ORDER.indexOf(a[0]) - ACTION_CATEGORY_ORDER.indexOf(b[0]))
    .map(([category]) => category);

  const compareCalls = (
    a: { label: string; count: number; category: ActionCategory | null },
    b: { label: string; count: number; category: ActionCategory | null },
  ): number => {
    const ac = a.category ? 1 : 0;
    const bc = b.category ? 1 : 0;
    if (ac !== bc) return bc - ac;
    if (a.count !== b.count) return b.count - a.count;
    return byLabel(a, b);
  };
  const toCall = (c: { label: string; count: number; category: ActionCategory | null }): SummaryCall => ({
    label: c.label, count: c.count, category: c.category,
  });
  const allCalls = [...callMap.values()];
  const apiCalls = allCalls.filter((c) => !c.inProject).sort(compareCalls).map(toCall);
  const projectCalls = allCalls.filter((c) => c.inProject).sort(compareCalls).map(toCall);
  const fields = [...fieldMap.values()].sort((a, b) => b.count - a.count || byLabel(a, b));

  let branches = 0;
  let loops = 0;
  let switches = 0;
  let throws = 0;
  let handlers = 0;
  let returnPoints = 0;
  const returnValues: string[] = [];
  const literals: string[] = [];
  const seenLiterals = new Set<string>();
  const seenAllLiterals = new Set<string>();

  for (const line of decomp.lines) {
    if (line.kind === 'comment') {
      if (line.text.trim().startsWith('// handler for ')) handlers++;
      continue;
    }
    if (line.kind !== 'code') continue;
    const text = line.text.trim();
    if (/^(?:\}\s*else\s+)?if\b/.test(text)) branches++;
    else if (/^(?:while|for|do)\b/.test(text)) loops++;
    else if (/^switch\b/.test(text)) switches++;
    else if (/^throw\b/.test(text)) throws++;
    else if (/^return\b/.test(text)) {
      returnPoints++;
      const m = /^return(?:\s+(.+?))?;$/.exec(text);
      if (m?.[1]) returnValues.push(shorten(m[1], 60));
    }
    const re = /"((?:\\.|[^"\\])*)"/g;
    let lm: RegExpExecArray | null;
    while ((lm = re.exec(line.text)) !== null) {
      const raw = lm[1];
      if (!raw.trim() || raw.length > 120 || seenAllLiterals.has(raw)) continue;
      seenAllLiterals.add(raw);
      pushString(raw);
      if (literals.length < 6 && raw.length <= 60 && !seenLiterals.has(raw)) {
        seenLiterals.add(raw);
        literals.push(raw);
      }
    }
  }

  const kind: MethodSummary['kind'] = method.name === '<init>' ? 'constructor' : method.name === '<clinit>' ? 'static-init' : 'method';
  const returnType = javaType(method.proto.returnType);
  const callFacts: SummaryCallFact[] = [];
  for (const [ref, call] of callMap) {
    const fact = summaryCallFact(ref, call.label, call.count);
    if (fact) callFacts.push(fact);
  }
  const mnemonics = new Set<string>();
  if (code) {
    for (const insn of code.insns) if (!insn.isPayload) mnemonics.add(insn.mnemonic);
  }
  const encodedStrings = findEncodedStrings(stringPool);
  const behaviorContext: BehaviorContext = {
    kind, methodName: method.name, className: shortClass(method.classType), isStatic: method.isStatic,
    returnType, params: params.map((param) => param.type), calls: callFacts,
    fields: [...fieldFactMap.values()], strings: stringPool, encodedStrings,
    loops, branches, handlers, mnemonics,
  };
  const signals: MethodSignal[] = evaluateRules(behaviorContext).map(({ rule, evidence }) => ({
    id: rule.id, severity: rule.severity, title: rule.title, detail: rule.detail,
    covers: rule.covers ? [...rule.covers] : [], evidence,
  }));
  const chains = buildBehaviorChains({
    calls: callFacts, fields: [...fieldFactMap.values()], strings: stringPool, encodedStrings, loops, mnemonics,
  });

  return {
    kind,
    className: shortClass(method.classType),
    categories,
    signals,
    chains,
    apiCalls,
    projectCalls,
    fields,
    params,
    literals,
    returnType,
    returnPoints,
    returnValues,
    branches,
    loops,
    switches,
    throws,
    handlers,
    hasCode: !!code,
  };
}
