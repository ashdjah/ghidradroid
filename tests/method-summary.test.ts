import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { unzipSync } from 'fflate';
import {
  methodLabelFromRef, parseDex, parseFieldRef, scanDexRefs, shortClass,
  type DexCode, type DexMethod,
} from '../src/core/dex';
import { decompileMethod, type DecompileResult } from '../src/core/decompiler';
import {
  classifyCall, findEncodedStrings, summarizeMethod, type MethodSummary, type SummaryXref,
} from '../src/core/method-summary';
import {
  BEHAVIOR_RULES, emptyBehaviorContext, evaluateRules, summaryCallFact, summaryFieldFact,
  type BehaviorContext,
} from '../src/core/method-summary-rules';
import { I18nProvider, setLocale } from '../src/i18n';
import { MethodSummaryCard } from '../src/ui/CodeView';

const zip = unzipSync(new Uint8Array(fs.readFileSync('samples/demo.apk')));
const dex = parseDex(zip['classes.dex']);

afterEach(() => {
  setLocale('tr');
});

function xrefsFor(method: DexMethod): SummaryXref[] {
  const defined = new Set(dex.methods.map((m) => m.ref));
  return scanDexRefs(dex).filter((ref) => ref.fromRef === method.ref).map((ref) => {
    let label = ref.target;
    if (ref.kind === 'call') label = methodLabelFromRef(ref.target);
    else if (ref.kind === 'field') {
      const field = parseFieldRef(ref.target);
      label = field ? `${shortClass(field.classType)}.${field.name}` : ref.target;
    }
    return {
      kind: ref.kind,
      targetKey: ref.target,
      targetLabel: label,
      targetInProject: ref.kind === 'call' && defined.has(ref.target),
    };
  });
}

function summaryFor(name: string) {
  const method = dex.methods.find((m) => m.name === name)!;
  return summarizeMethod(dex, method, decompileMethod(dex, method), xrefsFor(method));
}

interface ContextPatch {
  refs?: string[];
  fieldRefs?: string[];
  strings?: string[];
  methodName?: string;
  className?: string;
  loops?: number;
  mnemonics?: string[];
  returnType?: string;
}

function contextWith(patch: ContextPatch): BehaviorContext {
  const calls = (patch.refs ?? []).flatMap((ref) => {
    const fact = summaryCallFact(ref, methodLabelFromRef(ref));
    return fact ? [fact] : [];
  });
  const fields = (patch.fieldRefs ?? []).flatMap((ref) => {
    const parsed = parseFieldRef(ref);
    const label = parsed ? `${shortClass(parsed.classType)}.${parsed.name}` : ref;
    const fact = summaryFieldFact(ref, label);
    return fact ? [fact] : [];
  });
  const strings = patch.strings ?? [];
  return emptyBehaviorContext({
    methodName: patch.methodName ?? 'run',
    className: patch.className ?? 'com.example.Test',
    calls,
    fields,
    strings,
    encodedStrings: findEncodedStrings(strings),
    loops: patch.loops ?? 0,
    mnemonics: new Set(patch.mnemonics ?? []),
    returnType: patch.returnType ?? 'void',
  });
}

function ruleIds(ctx: BehaviorContext): string[] {
  return evaluateRules(ctx).map((hit) => hit.rule.id);
}

describe('method behavior summary', () => {
  it('classifies common API calls into behavior categories', () => {
    const cases: [string, ReturnType<typeof classifyCall>][] = [
      ['Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V', 'webview'],
      ['Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V', 'webview'],
      ['Ljava/net/HttpURLConnection;->getInputStream()Ljava/io/InputStream;', 'network'],
      ['Lokhttp3/OkHttpClient;->newCall(Lokhttp3/Request;)Lokhttp3/Call;', 'network'],
      ['Landroid/net/ConnectivityManager;->getActiveNetworkInfo()Landroid/net/NetworkInfo;', 'network'],
      ['Ljava/io/FileInputStream;-><init>(Ljava/lang/String;)V', 'fileRead'],
      ['Ljava/io/FileOutputStream;-><init>(Ljava/lang/String;)V', 'fileWrite'],
      ['Ljava/nio/file/Files;->readAllBytes(Ljava/nio/file/Path;)[B', 'fileRead'],
      ['Landroid/content/SharedPreferences$Editor;->putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;', 'prefs'],
      ['Landroid/content/Context;->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;', 'prefs'],
      ['Landroid/database/sqlite/SQLiteDatabase;->rawQuery(Ljava/lang/String;[Ljava/lang/String;)Landroid/database/Cursor;', 'database'],
      ['Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;', 'crypto'],
      ['Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;', 'crypto'],
      ['Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;', 'reflection'],
      ['Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;', 'shell'],
      ['Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;', 'deviceId'],
      ['Landroid/location/LocationManager;->getLastKnownLocation(Ljava/lang/String;)Landroid/location/Location;', 'location'],
      ['Landroid/content/ClipboardManager;->getPrimaryClip()Landroid/content/ClipData;', 'clipboard'],
      ['Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I', 'logging'],
      ['Landroid/widget/Toast;->makeText(Landroid/content/Context;Ljava/lang/CharSequence;I)Landroid/widget/Toast;', 'ui'],
      ['Landroid/os/Handler;->post(Ljava/lang/Runnable;)Z', 'threading'],
      ['Lorg/json/JSONObject;->getString(Ljava/lang/String;)Ljava/lang/String;', 'serialization'],
      ['Landroid/content/Intent;-><init>(Ljava/lang/String;)V', 'intent'],
      ['Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V', 'native'],
      ['Ljava/lang/String;->equals(Ljava/lang/Object;)Z', 'text'],
      ['Ljava/util/List;->isEmpty()Z', 'collection'],
      ['Ljava/lang/Integer;->parseInt(Ljava/lang/String;)I', 'convert'],
      ['Landroid/os/SystemClock;->elapsedRealtime()J', 'time'],
      ['Ljava/lang/Math;->max(II)I', null],
      ['Lcom/example/Helper;->send()V', null],
    ];
    for (const [ref, expected] of cases) {
      expect(classifyCall(ref), ref).toBe(expected);
    }
  });

  it('summarizes a parsing method with categories, return facts, handlers and literals', () => {
    const summary = summaryFor('parseAmount');
    expect(summary.kind).toBe('method');
    expect(summary.categories).toContain('convert');
    expect(summary.categories).toContain('text');
    expect(summary.apiCalls.some((call) => call.label === 'Integer.parseInt(String)')).toBe(true);
    expect(summary.returnType).toBe('int');
    expect(summary.returnPoints).toBeGreaterThanOrEqual(1);
    expect(summary.handlers).toBe(1);
    expect(summary.literals).toContain('bad amount: ');
    expect(summary.params).toEqual([{ name: 'p1', type: 'String', used: true }]);
  });

  it('reports loops, project calls and field accesses for demo methods', () => {
    const factorial = summaryFor('factorial');
    expect(factorial.loops).toBeGreaterThanOrEqual(1);
    expect(factorial.returnPoints).toBeGreaterThanOrEqual(1);
    expect(factorial.params).toEqual([{ name: 'p0', type: 'int', used: true }]);

    const describe = summaryFor('describe');
    expect(describe.returnType).toBe('String');
    expect(describe.fields.map((field) => field.label)).toEqual(expect.arrayContaining(['Vault.owner', 'Vault.balance']));
    expect(describe.projectCalls.some((call) => call.label.includes('classify'))).toBe(true);
    expect(describe.returnPoints).toBe(1);
    expect(describe.returnValues).toHaveLength(1);
    expect(describe.returnValues[0]).toContain('this.owner');
  });

  it('marks registers that the bytecode never reads as unused parameters', () => {
    const template = dex.methods.find((m) => m.name === 'factorial')!;
    const code: DexCode = {
      registersSize: 3,
      insSize: 2,
      outsSize: 0,
      triesSize: 0,
      debugInfoOff: 0,
      units: new Uint16Array(0),
      insns: [{
        pc: 0, addr: 0, opcode: 0x0e, mnemonic: 'return-void', format: '10x', size: 1, regs: [],
      }],
      tries: [],
      lines: [],
    };
    const method: DexMethod = {
      ...template,
      name: 'unused',
      classType: 'Lcom/example/Test;',
      proto: { ...template.proto, params: ['Ljava/lang/String;', 'I'], returnType: 'V' },
      isStatic: true,
      codeOff: 1,
      codeLoaded: true,
      code,
    };
    const result: DecompileResult = {
      className: 'com.example.Test',
      methodName: 'unused',
      signature: 'static void unused(String p0, int p1)',
      lines: [{ text: 'return;', kind: 'code', depth: 0, links: [] }],
      warnings: [],
    };
    const summary = summarizeMethod(dex, method, result, []);
    expect(summary.hasCode).toBe(true);
    expect(summary.params).toEqual([
      { name: 'p0', type: 'String', used: false },
      { name: 'p1', type: 'int', used: false },
    ]);
    expect(summary.returnType).toBe('void');
    expect(summary.categories).toEqual([]);
  });

  it('marks a register read by an invoke argument as used', () => {
    const template = dex.methods.find((m) => m.name === 'factorial')!;
    const code: DexCode = {
      registersSize: 3,
      insSize: 2,
      outsSize: 0,
      triesSize: 0,
      debugInfoOff: 0,
      units: new Uint16Array(0),
      insns: [
        { pc: 0, addr: 0, opcode: 0x71, mnemonic: 'invoke-static', format: '35c', size: 1, regs: [], argRegs: [2] },
        { pc: 3, addr: 6, opcode: 0x0e, mnemonic: 'return-void', format: '10x', size: 1, regs: [] },
      ],
      tries: [],
      lines: [],
    };
    const method: DexMethod = {
      ...template,
      classType: 'Lcom/example/Test;',
      proto: { ...template.proto, params: ['Ljava/lang/String;', 'I'], returnType: 'V' },
      isStatic: true,
      codeOff: 1,
      codeLoaded: true,
      code,
    };
    const result: DecompileResult = {
      className: 'com.example.Test',
      methodName: 'unused',
      signature: 'static void unused(String p0, int p1)',
      lines: [{ text: 'return;', kind: 'code', depth: 0, links: [] }],
      warnings: [],
    };
    const summary = summarizeMethod(dex, method, result, []);
    expect(summary.params.map((p) => p.used)).toEqual([false, true]);
  });

  it('renders the summary card with Turkish and English behavior facts', () => {
    const summary: MethodSummary = {
      kind: 'method',
      className: 'p0',
      categories: ['text', 'collection'],
      signals: [],
      chains: [],
      apiCalls: [
        { label: 'String.equals', count: 1, category: 'text' },
        { label: 'List.isEmpty', count: 2, category: 'collection' },
      ],
      projectCalls: [],
      fields: [{ label: 'p0.e', count: 1 }, { label: 'p0.n', count: 1 }, { label: 'p0.d', count: 1 }],
      params: [{ name: 'p1', type: 'WebView', used: false }],
      literals: ['bad', 'x'],
      returnType: 'void',
      returnPoints: 0,
      returnValues: [],
      branches: 2,
      loops: 0,
      switches: 0,
      throws: 0,
      handlers: 0,
      hasCode: true,
    };
    const htmlFor = (locale: 'tr' | 'en') => renderToStaticMarkup(
      createElement(I18nProvider, { locale, children: createElement(MethodSummaryCard, { summary }) }),
    );

    const tr = htmlFor('tr');
    expect(tr).toContain('Ne yapar?');
    expect(tr).toContain('Bu metot metin karşılaştırır veya işler ve liste veya koleksiyon içeriğini denetler.');
    expect(tr).toContain('void · değer döndürmez');
    expect(tr).toContain('if ×2');
    expect(tr).toContain('String.equals · List.isEmpty ×2');
    expect(tr).toContain('p0.e · p0.n · p0.d');
    expect(tr).toContain('WebView p1');
    expect(tr).toContain('Kullanılmayan parametre');
    expect(tr).toContain('Sabitler');
    expect(tr).toContain('bad');

    const en = htmlFor('en');
    expect(en).toContain('What it does');
    expect(en).toContain('This method compares or processes text and checks collection contents.');
    expect(en).toContain('void · no value');
    expect(en).toContain('Unused params');
  });

  it('renders a constructor lead without API categories', () => {
    const summary: MethodSummary = {
      kind: 'constructor',
      className: 'Vault',
      categories: [],
      signals: [],
      chains: [],
      apiCalls: [],
      projectCalls: [],
      fields: [],
      params: [],
      literals: [],
      returnType: 'void',
      returnPoints: 0,
      returnValues: [],
      branches: 0,
      loops: 0,
      switches: 0,
      throws: 0,
      handlers: 0,
      hasCode: true,
    };
    const html = renderToStaticMarkup(
      createElement(I18nProvider, { locale: 'tr', children: createElement(MethodSummaryCard, { summary }) }),
    );
    expect(html).toContain('Yeni bir Vault nesnesi oluşturur.');
    expect(html).toContain('düz akış');
  });

  it('keeps benign demo methods free of behavior signals', () => {
    for (const name of ['parseAmount', 'factorial', 'describe', 'join', 'checksum', 'isStrong', 'deposit', 'withdraw', 'add']) {
      expect(summaryFor(name).signals, name).toEqual([]);
    }
  });

  it('knowledge base has unique ids, bilingual text and no match on an empty context', () => {
    expect(BEHAVIOR_RULES.length).toBeGreaterThanOrEqual(100);
    const ids = BEHAVIOR_RULES.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const rule of BEHAVIOR_RULES) {
      expect(rule.title.tr.length, rule.id).toBeGreaterThan(3);
      expect(rule.title.en.length, rule.id).toBeGreaterThan(3);
      expect(rule.detail.tr.length, rule.id).toBeGreaterThan(20);
      expect(rule.detail.en.length, rule.id).toBeGreaterThan(20);
    }
    expect(evaluateRules(emptyBehaviorContext())).toEqual([]);
  });

  it('detects runtime code loading, dynamic reflection and suspicious names', () => {
    const ctx = contextWith({
      methodName: 'inject',
      className: 'com.example.Loader',
      refs: [
        'Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V',
        'Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;',
        'Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;',
        'Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;',
      ],
      strings: ['https://example.test/payload.dex'],
    });
    const hits = evaluateRules(ctx);
    const ids = hits.map((hit) => hit.rule.id);
    expect(ids).toEqual(expect.arrayContaining(['dynamic-code', 'dynamic-reflection', 'suspicious-name']));
    expect(ids).not.toContain('reflection-api');
    const dynamic = hits.find((hit) => hit.rule.id === 'dynamic-code')!;
    expect(dynamic.rule.severity).toBe('high');
    expect(dynamic.rule.covers).toContain('reflection');
    expect(dynamic.evidence).toContain('DexClassLoader(String, String, String, ClassLoader)');
    expect(hits[0].rule.severity).toBe('high');
    expect(hits.find((hit) => hit.rule.id === 'suspicious-name')?.evidence).toContain('inject');
  });

  it('detects in-memory DEX loading, DexFile loading and class loader surgery', () => {
    expect(ruleIds(contextWith({
      refs: ['Ldalvik/system/InMemoryDexClassLoader;-><init>(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V'],
    }))).toContain('in-memory-dex');
    expect(ruleIds(contextWith({
      refs: ['Ldalvik/system/DexFile;->loadDex(Ljava/lang/String;Ljava/lang/String;I)Ldalvik/system/DexFile;'],
    }))).toContain('dex-file-load');
    expect(ruleIds(contextWith({ strings: ['pathList', 'dexElements'] }))).toContain('class-loader-surgery');
  });

  it('detects accessibility abuse, overlay phishing and screen capture', () => {
    const a11y = contextWith({
      refs: [
        'Landroid/accessibilityservice/AccessibilityService;->getRootInActiveWindow()Landroid/view/accessibility/AccessibilityNodeInfo;',
        'Landroid/view/accessibility/AccessibilityNodeInfo;->getText()Ljava/lang/CharSequence;',
        'Landroid/view/accessibility/AccessibilityNodeInfo;->isPassword()Z',
        'Landroid/accessibilityservice/AccessibilityService;->dispatchGesture(Landroid/accessibilityservice/GestureDescription;Landroid/accessibilityservice/AccessibilityService$GestureResultCallback;Landroid/os/Handler;)Z',
      ],
    });
    expect(ruleIds(a11y)).toEqual(expect.arrayContaining(['accessibility-service', 'accessibility-keylog', 'accessibility-gesture']));

    const overlay = contextWith({
      refs: [
        'Landroid/view/WindowManager;->addView(Landroid/view/View;Landroid/view/ViewGroup$LayoutParams;)V',
        'Landroid/view/WindowManager$LayoutParams;-><init>(IIIII)V',
        'Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V',
      ],
    });
    expect(ruleIds(overlay)).toContain('phishing-overlay');
    expect(ruleIds(overlay)).not.toContain('overlay');

    const capture = contextWith({
      refs: [
        'Landroid/media/projection/MediaProjectionManager;->createScreenCaptureIntent()Landroid/content/Intent;',
        'Landroid/media/projection/MediaProjection;->createVirtualDisplay(Ljava/lang/String;IIIIILandroid/view/Surface;Landroid/hardware/display/VirtualDisplay$Callback;Landroid/os/Handler;)Landroid/hardware/display/VirtualDisplay;',
      ],
    });
    expect(ruleIds(capture)).toContain('screen-capture');
  });

  it('detects messaging, notification, device admin, install and exfiltration patterns', () => {
    const sms = contextWith({
      refs: [
        'Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V',
        'Landroid/telephony/SmsMessage;->createFromPdu([BLjava/lang/String;)Landroid/telephony/SmsMessage;',
        'Landroid/content/ContentResolver;->query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;',
        'Ljava/net/HttpURLConnection;->getInputStream()Ljava/io/InputStream;',
      ],
      strings: ['content://sms/inbox'],
    });
    expect(ruleIds(sms)).toEqual(expect.arrayContaining(['sms-send', 'sms-read', 'exfil-chain']));

    expect(ruleIds(contextWith({
      refs: [
        'Landroid/service/notification/NotificationListenerService;->onNotificationPosted(Landroid/service/notification/StatusBarNotification;)V',
        'Landroid/service/notification/NotificationListenerService;->cancelNotification(Ljava/lang/String;)V',
      ],
    }))).toContain('notification-listener');

    expect(ruleIds(contextWith({
      refs: [
        'Landroid/app/admin/DevicePolicyManager;->lockNow()V',
        'Landroid/app/admin/DevicePolicyManager;->resetPassword(Ljava/lang/String;)Z',
      ],
    }))).toContain('device-admin');

    expect(ruleIds(contextWith({
      refs: ['Landroid/content/pm/PackageInstaller;->createSession(Landroid/content/pm/PackageInstaller$SessionParams;)I'],
    }))).toContain('install-apk');
  });

  it('detects ransomware, shell, hidden APIs, hooks, anti-debug and string decryption', () => {
    const ransom = ruleIds(contextWith({
      refs: [
        'Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;',
        'Ljavax/crypto/Cipher;->doFinal([B)[B',
        'Ljava/io/File;->listFiles()[Ljava/io/File;',
        'Ljava/io/File;->delete()Z',
      ],
    }));
    expect(ransom).toContain('ransomware');

    const shell = ruleIds(contextWith({
      refs: ['Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;'],
      strings: ['/system/bin/su'],
    }));
    expect(shell).toEqual(expect.arrayContaining(['shell-exec', 'root-check']));

    const hidden = ruleIds(contextWith({
      refs: [
        'Ldalvik/system/VMRuntime;->setHiddenApiExemptions([Ljava/lang/String;)V',
        'Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;',
      ],
    }));
    expect(hidden).toEqual(expect.arrayContaining(['hidden-api', 'dynamic-reflection']));
    expect(hidden).not.toContain('reflection-api');

    expect(ruleIds(contextWith({
      refs: ['Ljava/lang/reflect/Proxy;->newProxyInstance(Ljava/lang/ClassLoader;[Ljava/lang/Class;Ljava/lang/reflect/InvocationHandler;)Ljava/lang/Object;'],
    }))).toContain('proxy-hook');

    const frida = ruleIds(contextWith({
      refs: ['Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V'],
      strings: ['frida-gadget', 'de.robv.android.xposed.XposedBridge'],
    }));
    expect(frida).toEqual(expect.arrayContaining(['frida-load', 'hook-detect', 'hook-framework']));
    expect(frida).not.toContain('native-load');

    expect(ruleIds(contextWith({
      refs: ['Landroid/os/Debug;->isDebuggerConnected()Z'],
      strings: ['/proc/self/status'],
    }))).toContain('anti-debug');

    const decrypt = ruleIds(contextWith({
      refs: [
        'Landroid/util/Base64;->decode(Ljava/lang/String;I)[B',
        'Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;',
        'Ljava/lang/String;-><init>([BLjava/lang/String;)V',
      ],
      loops: 1,
      mnemonics: ['aget-byte', 'xor-int/lit8', 'aput-byte'],
      returnType: 'String',
    }));
    expect(decrypt).toContain('string-decrypt');
  });

  it('does not flag benign API combinations (false-positive guards)', () => {
    const hashAndWrite = ruleIds(contextWith({
      refs: [
        'Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;',
        'Landroid/content/Context;->openFileOutput(Ljava/lang/String;I)Ljava/io/FileOutputStream;',
      ],
    }));
    expect(hashAndWrite).not.toContain('ransomware');

    const hashAndDelete = ruleIds(contextWith({
      refs: [
        'Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;',
        'Ljava/io/File;->delete()Z',
      ],
    }));
    expect(hashAndDelete).not.toContain('ransomware');

    const cipherAndWrite = ruleIds(contextWith({
      refs: [
        'Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;',
        'Ljavax/crypto/Cipher;->doFinal([B)[B',
        'Landroid/content/Context;->openFileOutput(Ljava/lang/String;I)Ljava/io/FileOutputStream;',
      ],
    }));
    expect(cipherAndWrite).not.toContain('ransomware');

    expect(ruleIds(contextWith({ refs: ['Landroidx/fragment/app/FragmentTransaction;->commit()I'] }))).not.toContain('install-apk');
    expect(ruleIds(contextWith({ refs: ['Landroidx/core/content/FileProvider;->getUriForFile(Landroid/content/Context;Ljava/lang/String;Ljava/io/File;)Landroid/net/Uri;'] }))).not.toContain('install-apk');
    expect(ruleIds(contextWith({ refs: ['Landroid/view/accessibility/AccessibilityManager;->addAccessibilityStateChangeListener(Landroid/view/accessibility/AccessibilityManager$AccessibilityStateChangeListener;)Z'] }))).not.toContain('accessibility-service');

    const simAndNetwork = ruleIds(contextWith({
      refs: [
        'Landroid/telephony/TelephonyManager;->getSimOperator()Ljava/lang/String;',
        'Ljava/net/URL;->openConnection()Ljava/net/URLConnection;',
      ],
    }));
    expect(simAndNetwork).not.toContain('exfil-chain');

    const settingsAndNetwork = ruleIds(contextWith({
      refs: [
        'Landroid/provider/Settings$Secure;->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;',
        'Ljava/net/URL;->openConnection()Ljava/net/URLConnection;',
      ],
    }));
    expect(settingsAndNetwork).not.toContain('exfil-chain');

    const androidIdAndNetwork = ruleIds(contextWith({
      refs: [
        'Landroid/provider/Settings$Secure;->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;',
        'Ljava/net/URL;->openConnection()Ljava/net/URLConnection;',
      ],
      strings: ['android_id'],
    }));
    expect(androidIdAndNetwork).toContain('exfil-chain');

    const refAndBareDecode = ruleIds(contextWith({
      refs: [
        'Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;',
        'Landroid/util/Base64;->decode(Ljava/lang/String;I)[B',
      ],
    }));
    expect(refAndBareDecode).not.toContain('dynamic-reflection');

    const refAndDecodeLoop = ruleIds(contextWith({
      refs: [
        'Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;',
        'Landroid/util/Base64;->decode(Ljava/lang/String;I)[B',
        'Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;',
      ],
      loops: 1,
    }));
    expect(refAndDecodeLoop).toContain('dynamic-reflection');

    expect(ruleIds(contextWith({ className: 'com.example.WebhookClient', methodName: 'send' }))).not.toContain('suspicious-name');
    expect(ruleIds(contextWith({ className: 'com.example.Loader', methodName: 'injectPayload' }))).toContain('suspicious-name');
  });

  it('shows the decoded preview for encoded literals in rule evidence', () => {
    const hits = evaluateRules(contextWith({ strings: ['c2VjcmV0IHBheWxvYWQ='] }));
    expect(hits.find((hit) => hit.rule.id === 'encoded-strings')?.evidence[0]).toContain('→ "secret payload"');
  });

  it('finds base64 and hex text literals but ignores hashes and identifiers', () => {
    const encoded = findEncodedStrings([
      'c2VjcmV0IHBheWxvYWQ=',
      '68747470733a2f2f6578616d706c652e636f6d',
      'a'.repeat(64),
      'com.example.some.LongClassNameIdentifier',
    ]);
    expect(encoded).toEqual(['c2VjcmV0IHBheWxvYWQ=', '68747470733a2f2f6578616d706c652e636f6d']);
  });

  it('builds signals from bytecode shape, literals and xrefs in summarizeMethod', () => {
    const template = dex.methods.find((m) => m.name === 'factorial')!;
    const code: DexCode = {
      registersSize: 4, insSize: 1, outsSize: 0, triesSize: 0, debugInfoOff: 0,
      units: new Uint16Array(0),
      insns: [
        { pc: 0, addr: 0, opcode: 0x48, mnemonic: 'aget-byte', format: '23x', size: 1, regs: [] },
        { pc: 2, addr: 4, opcode: 0xd7, mnemonic: 'xor-int/lit8', format: '22b', size: 1, regs: [] },
        { pc: 4, addr: 8, opcode: 0x4c, mnemonic: 'aput-byte', format: '23x', size: 1, regs: [] },
        { pc: 6, addr: 12, opcode: 0x0e, mnemonic: 'return-void', format: '10x', size: 1, regs: [] },
      ],
      tries: [], lines: [],
    };
    const method: DexMethod = {
      ...template, name: 'inject', classType: 'Lcom/example/Loader;',
      proto: { ...template.proto, params: ['Ljava/lang/String;'], returnType: 'Ljava/lang/String;' },
      isStatic: true, codeOff: 1, codeLoaded: true, code,
    };
    const result: DecompileResult = {
      className: 'com.example.Loader', methodName: 'inject', signature: 'static String inject(String p0)',
      lines: [
        { text: 'for (int i = 0; i < p0.length(); i++) {', kind: 'code', depth: 0, links: [] },
        { text: 'byte[] b = Base64.decode(p0, 0);', kind: 'code', depth: 1, links: [] },
        { text: 'sb.append(b[i] ^ 0x5a);', kind: 'code', depth: 1, links: [] },
        { text: '}', kind: 'code', depth: 0, links: [] },
        { text: 'String s = "c2VjcmV0IHBheWxvYWQ=";', kind: 'code', depth: 0, links: [] },
        { text: 'return sb.toString();', kind: 'code', depth: 0, links: [] },
      ],
      warnings: [],
    };
    const call = (ref: string): SummaryXref => ({ kind: 'call', targetKey: ref, targetLabel: methodLabelFromRef(ref) });
    const xrefs: SummaryXref[] = [
      call('Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V'),
      call('Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;'),
      call('Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;'),
      call('Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;'),
      call('Landroid/util/Base64;->decode(Ljava/lang/String;I)[B'),
      call('Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;'),
      { kind: 'string', targetKey: 'https://example.test/payload.dex', targetLabel: 'https://example.test/payload.dex' },
    ];
    const summary = summarizeMethod(dex, method, result, xrefs);
    const ids = summary.signals.map((signal) => signal.id);
    expect(ids).toEqual(expect.arrayContaining(['dynamic-code', 'dynamic-reflection', 'string-decrypt', 'encoded-strings', 'suspicious-name']));
    expect(summary.categories).toContain('reflection');
    expect(summary.signals[0].severity).toBe('high');
    expect(summary.signals.find((signal) => signal.id === 'dynamic-code')?.covers).toContain('reflection');
    expect(summary.signals.find((signal) => signal.id === 'string-decrypt')?.evidence).toEqual(
      expect.arrayContaining(['Base64.decode(String, int)', 'XOR (loop)']),
    );
    expect(summary.literals).toContain('c2VjcmV0IHBheWxvYWQ=');
    expect(summary.returnType).toBe('String');
  });

  it('renders signal badges, titles, explanations, evidence and hides covered categories', () => {
    const summary: MethodSummary = {
      kind: 'method',
      className: 'Loader',
      categories: ['reflection', 'network'],
      signals: [
        {
          id: 'dynamic-code',
          severity: 'high',
          title: { tr: 'Çalışma anında kod yükleyebilir (DEX/APK/JAR)', en: 'Can load code at runtime (DEX/APK/JAR)' },
          detail: { tr: 'DexClassLoader kullanır.', en: 'Uses DexClassLoader.' },
          covers: ['reflection'],
          evidence: ['DexClassLoader(String, String, String, ClassLoader)'],
        },
      ],
      chains: [],
      apiCalls: [
        { label: 'DexClassLoader(String, String, String, ClassLoader)', count: 1, category: 'reflection' },
        { label: 'URL.openConnection()', count: 1, category: 'network' },
      ],
      projectCalls: [],
      fields: [],
      params: [],
      literals: [],
      returnType: 'void',
      returnPoints: 0,
      returnValues: [],
      branches: 0,
      loops: 0,
      switches: 0,
      throws: 0,
      handlers: 0,
      hasCode: true,
    };
    const htmlFor = (locale: 'tr' | 'en') => renderToStaticMarkup(
      createElement(I18nProvider, { locale, children: createElement(MethodSummaryCard, { summary }) }),
    );
    const tr = htmlFor('tr');
    expect(tr).toContain('Yüksek risk');
    expect(tr).toContain('Bu metotta yüksek riskli 1 kalıp var: Çalışma anında kod yükleyebilir (DEX/APK/JAR).');
    expect(tr).toContain('DexClassLoader kullanır.');
    expect(tr).toContain('DexClassLoader(String, String, String, ClassLoader)');
    expect(tr).toContain('Ayrıca');
    expect(tr).toContain('ağ isteği yapar');
    expect(tr).not.toContain('yansıma veya dinamik kod kullanır');

    const en = htmlFor('en');
    expect(en).toContain('High risk');
    expect(en).toContain('High-risk patterns in this method: Can load code at runtime (DEX/APK/JAR).');
    expect(en).toContain('Uses DexClassLoader.');
    expect(en).toContain('Also');
    expect(en).toContain('makes network requests');
  });
});
