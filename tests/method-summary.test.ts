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
  classifyCall, summarizeMethod, type MethodSummary, type SummaryXref,
} from '../src/core/method-summary';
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
});
