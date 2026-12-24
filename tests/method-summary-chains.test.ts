import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { unzipSync } from 'fflate';
import { methodLabelFromRef, parseDex, parseFieldRef, shortClass, type DexCode, type DexMethod } from '../src/core/dex';
import type { DecompileResult } from '../src/core/decompiler';
import {
  buildBehaviorChains, findEncodedStrings, summarizeMethod,
  type BehaviorChainInput, type SummaryXref,
} from '../src/core/method-summary';
import {
  BEHAVIOR_RULES, evaluateRules, emptyBehaviorContext, summaryCallFact, summaryFieldFact,
  type BehaviorContext, type SummaryCallFact, type SummaryFieldFact,
} from '../src/core/method-summary-rules';

const zip = unzipSync(new Uint8Array(fs.readFileSync('samples/demo.apk')));
const dex = parseDex(zip['classes.dex']);

function calls(...refs: string[]): SummaryCallFact[] {
  return refs.map((ref) => {
    const fact = summaryCallFact(ref, methodLabelFromRef(ref));
    if (!fact) throw new Error(`bad call ref: ${ref}`);
    return fact;
  });
}

function fields(...refs: string[]): SummaryFieldFact[] {
  return refs.map((ref) => {
    const parsed = parseFieldRef(ref);
    const label = parsed ? `${shortClass(parsed.classType)}.${parsed.name}` : ref;
    const fact = summaryFieldFact(ref, label);
    if (!fact) throw new Error(`bad field ref: ${ref}`);
    return fact;
  });
}

function input(patch: Partial<BehaviorChainInput> = {}): BehaviorChainInput {
  return {
    calls: [], fields: [], strings: [], encodedStrings: [], loops: 0, mnemonics: new Set<string>(), ...patch,
  };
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
  const stringList = patch.strings ?? [];
  return emptyBehaviorContext({
    methodName: patch.methodName ?? 'run',
    className: patch.className ?? 'com.example.Test',
    calls: calls(...(patch.refs ?? [])),
    fields: fields(...(patch.fieldRefs ?? [])),
    strings: stringList,
    encodedStrings: findEncodedStrings(stringList),
    loops: patch.loops ?? 0,
    mnemonics: new Set(patch.mnemonics ?? []),
    returnType: patch.returnType ?? 'void',
  });
}

function ids(ctx: BehaviorContext): string[] {
  return evaluateRules(ctx).map((hit) => hit.rule.id);
}

describe('expanded method summary knowledge base', () => {
  it('has at least 100 distinct bilingual rules with a balanced severity mix', () => {
    expect(BEHAVIOR_RULES.length).toBeGreaterThanOrEqual(100);
    const ruleIds = BEHAVIOR_RULES.map((rule) => rule.id);
    expect(new Set(ruleIds).size).toBe(ruleIds.length);
    const counts = { high: 0, suspicious: 0, caution: 0 };
    for (const rule of BEHAVIOR_RULES) {
      counts[rule.severity] += 1;
      expect(rule.title.tr.length, rule.id).toBeGreaterThan(3);
      expect(rule.title.en.length, rule.id).toBeGreaterThan(3);
      expect(rule.detail.tr.length, rule.id).toBeGreaterThan(20);
      expect(rule.detail.en.length, rule.id).toBeGreaterThan(20);
    }
    expect(counts.high).toBeGreaterThanOrEqual(10);
    expect(counts.suspicious).toBeGreaterThanOrEqual(25);
    expect(counts.caution).toBeGreaterThanOrEqual(15);
    expect(evaluateRules(emptyBehaviorContext())).toEqual([]);
  });

  it('does not match new rules on the benign demo methods', () => {
    for (const name of ['parseAmount', 'factorial', 'describe', 'join', 'checksum', 'isStrong', 'deposit', 'withdraw', 'add']) {
      const method = dex.methods.find((m) => m.name === name)!;
      const outgoing: SummaryXref[] = [];
      const summary = summarizeMethod(dex, method, {
        className: shortClass(method.classType),
        methodName: method.name,
        signature: '',
        lines: [{ text: 'return;', kind: 'code', depth: 0, links: [] }],
        warnings: [],
      }, outgoing);
      expect(summary.signals, name).toEqual([]);
      expect(summary.chains, name).toEqual([]);
    }
  });

  it('detects native path loading, JNI binding, privileged shell and payload drops', () => {
    expect(ids(contextWith({
      refs: ['Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V'],
      strings: ['/data/local/tmp/libpayload.so'],
    }))).toContain('native-load-path');
    expect(ids(contextWith({
      refs: ['Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V'],
      strings: ['RegisterNatives', 'JNI_OnLoad'],
    }))).toEqual(expect.arrayContaining(['jniregister-native', 'native-load']));
    expect(ids(contextWith({
      refs: ['Landroidx/fragment/app/FragmentTransaction;->commit()I'],
    }))).not.toContain('shell-privileged-command');
    expect(ids(contextWith({
      refs: ['Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;'],
      strings: ['pm grant com.example.app android.permission.CAMERA'],
    }))).toEqual(expect.arrayContaining(['shell-exec', 'shell-privileged-command']));
    expect(ids(contextWith({
      refs: ['Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;'],
      strings: ['getprop ro.product.model'],
    }))).toContain('shell-recon');
    expect(ids(contextWith({
      refs: ['Ljava/io/FileOutputStream;->write([B)V'],
      strings: ['/sdcard/Download/update.apk'],
    }))).toContain('payload-file-drop');
    expect(ids(contextWith({
      refs: [
        'Ljava/util/zip/ZipInputStream;-><init>(Ljava/io/InputStream;)V',
        'Landroid/content/Context;->openFileOutput(Ljava/lang/String;I)Ljava/io/FileOutputStream;',
      ],
    }))).toContain('archive-extraction');
  });

  it('detects WebView, TLS, accessibility and input-method abuse without benign hits', () => {
    expect(ids(contextWith({
      refs: [
        'Landroid/webkit/WebSettings;->setAllowUniversalAccessFromFileURLs(Z)V',
        'Landroid/webkit/WebSettings;->setAllowFileAccess(Z)V',
      ],
      strings: ['file:///android_asset/index.html'],
    }))).toEqual(expect.arrayContaining(['webview-file-access']));
    expect(ids(contextWith({
      refs: [
        'Landroid/webkit/WebSettings;->setAllowFileAccess(Z)V',
      ],
    }))).not.toContain('webview-config');
    expect(ids(contextWith({
      refs: [
        'Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V',
        'Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V',
      ],
      strings: ['https://example.test/login'],
    }))).toEqual(expect.arrayContaining(['webview-remote-bridge']));
    expect(ids(contextWith({
      refs: ['Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V'],
      strings: ['Enter your password and OTP code'],
    }))).toContain('webview-phishing-input');
    expect(ids(contextWith({
      refs: ['Landroid/webkit/SslErrorHandler;->proceed()V'],
    }))).toContain('ssl-error-bypass');
    expect(ids(contextWith({
      refs: [
        'Ljavax/net/ssl/X509TrustManager;->checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V',
        'Ljavax/net/ssl/SSLContext;->init([Ljavax/net/ssl/KeyManager;[Ljavax/net/ssl/TrustManager;Ljava/security/SecureRandom;)V',
      ],
    }))).toContain('tls-trust-bypass');
    expect(ids(contextWith({
      methodName: 'onKeyDown',
      refs: ['Landroid/inputmethodservice/InputMethodService;-><init>()V'],
      strings: ['https://example.test/collect'],
      mnemonics: ['sget-object'],
    }))).not.toContain('ime-key-capture');
    expect(ids(contextWith({
      methodName: 'onKeyDown',
      refs: ['Ljava/net/URL;->openConnection()Ljava/net/URLConnection;'],
    }))).toContain('ime-key-capture');
    expect(ids(contextWith({
      methodName: 'onAccessibilityEvent',
      refs: ['Landroid/accessibilityservice/AccessibilityService;->getRootInActiveWindow()Landroid/view/accessibility/AccessibilityNodeInfo;'],
      strings: ['TYPE_WINDOW_STATE_CHANGED'],
    }))).toContain('accessibility-event-monitor');
  });

  it('detects sensor/data harvesting combinations and suppresses generic rules', () => {
    expect(ids(contextWith({
      refs: [
        'Landroid/hardware/camera2/CameraManager;->openCamera(Ljava/lang/String;Landroid/hardware/camera2/CameraDevice$StateCallback;Landroid/os/Handler;)V',
        'Ljava/io/FileOutputStream;->write([B)V',
      ],
    }))).toContain('camera-exfil');
    expect(ids(contextWith({
      refs: ['Landroid/hardware/camera2/CameraManager;->openCamera(Ljava/lang/String;Landroid/hardware/camera2/CameraDevice$StateCallback;Landroid/os/Handler;)V'],
    }))).toEqual(['camera-access']);
    expect(ids(contextWith({
      refs: [
        'Landroid/media/MediaRecorder;->start()V',
        'Landroid/telephony/PhoneStateListener;->onCallStateChanged(ILjava/lang/String;)V',
      ],
      strings: ['VOICE_CALL'],
    }))).toContain('microphone-call-recording');
    expect(ids(contextWith({
      refs: [
        'Landroid/location/LocationManager;->getLastKnownLocation(Ljava/lang/String;)Landroid/location/Location;',
        'Ljava/net/URL;->openConnection()Ljava/net/URLConnection;',
      ],
    }))).toContain('location-upload');
    expect(ids(contextWith({
      refs: [
        'Landroid/content/ContentResolver;->query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;',
        'Landroid/content/ContentResolver;->query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;',
      ],
      strings: ['content://com.android.contacts/contacts'],
      loops: 1,
    }))).toContain('contacts-bulk');
    expect(ids(contextWith({
      fieldRefs: ['Landroid/os/Build;->MODEL:Ljava/lang/String;', 'Landroid/os/Build;->MANUFACTURER:Ljava/lang/String;'],
    }))).toEqual(['device-fingerprint']);
    expect(ids(contextWith({
      fieldRefs: ['Landroid/os/Build;->MODEL:Ljava/lang/String;', 'Landroid/os/Build;->FINGERPRINT:Ljava/lang/String;'],
      refs: ['Ljava/net/URL;->openConnection()Ljava/net/URLConnection;'],
    }))).toContain('device-fingerprint-upload');
    expect(ids(contextWith({
      refs: ['Landroid/location/LocationManager;->getLastKnownLocation(Ljava/lang/String;)Landroid/location/Location;'],
    }))).toEqual(['location-tracking']);
  });

  it('detects crypto, C2, credential and security-setting indicators', () => {
    expect(ids(contextWith({
      strings: ['-----BEGIN RSA PRIVATE KEY-----MIIEowIBAAKCAQEA'],
    }))).toContain('embedded-private-key');
    expect(ids(contextWith({
      refs: ['Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;'],
      strings: ['AES/ECB/PKCS5Padding'],
    }))).toContain('weak-cipher');
    expect(ids(contextWith({
      refs: ['Ljava/io/ObjectInputStream;->readObject()Ljava/lang/Object;'],
    }))).toContain('java-deserialization');
    expect(ids(contextWith({
      strings: ['https://discord.com/api/webhooks/123/abcdef'],
    }))).toContain('c2-webhook');
    expect(ids(contextWith({
      strings: ['https://api.telegram.org/bot123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg/sendMessage'],
    }))).toEqual(expect.arrayContaining(['c2-telegram', 'telegram-bot-token']));
    expect(ids(contextWith({
      strings: ['http://user:secret@example.test/upload'],
    }))).toContain('url-credentials');
    expect(ids(contextWith({
      strings: ['http://example.test/login.php'],
    }))).toContain('cleartext-credential-url');
    expect(ids(contextWith({
      refs: ['Landroid/provider/Settings$Global;->putInt(Landroid/content/ContentResolver;Ljava/lang/String;I)Z'],
      strings: ['adb_enabled'],
    }))).toContain('security-settings-disable');
    expect(ids(contextWith({
      refs: ['Landroid/content/pm/PackageManager;->grantRuntimePermission(Ljava/lang/String;Ljava/lang/String;Landroid/os/UserHandle;)V'],
    }))).toContain('permission-grant-api');
    expect(ids(contextWith({
      refs: ['Landroid/app/AppOpsManager;->setMode(Ljava/lang/String;ILjava/lang/String;I)V'],
    }))).toContain('appops-modify');
    expect(ids(contextWith({
      refs: [
        'Ljava/net/URL;->openConnection()Ljava/net/URLConnection;',
        'Ljava/io/FileOutputStream;->write([B)V',
        'Landroid/content/pm/PackageInstaller;->createSession(Landroid/content/pm/PackageInstaller$SessionParams;)I',
      ],
    }))).toEqual(expect.arrayContaining(['dropper-download-install']));
    expect(ids(contextWith({
      strings: ['https://example.test'],
    }))).not.toContain('c2-webhook');
    expect(ids(contextWith({
      refs: ['Ljava/util/Locale;->setDefault(Ljava/util/Locale;)V'],
    }))).not.toContain('proxy-hosts-tamper');
    expect(ids(contextWith({
      refs: ['Ljava/net/ProxySelector;->setDefault(Ljava/net/ProxySelector;)V'],
    }))).toContain('proxy-hosts-tamper');
    expect(ids(contextWith({
      fieldRefs: ['Landroid/os/Build;->MODEL:Ljava/lang/String;'],
    }))).not.toContain('device-fingerprint');
    expect(ids(contextWith({
      refs: ['Ljava/io/FileOutputStream;->write([B)V'],
      strings: ['/sdcard/backup.txt'],
    }))).not.toContain('payload-file-drop');
    expect(ids(contextWith({
      methodName: 'onReceive',
      strings: ['PACKAGE_ADDED'],
    }))).toContain('package-event-monitor');
    expect(ids(contextWith({
      methodName: 'onReceive',
      strings: ['ACTION_USER_PRESENT'],
    }))).toContain('screen-event-monitor');
    expect(ids(contextWith({
      refs: [
        'Landroid/location/LocationManager;->getLastKnownLocation(Ljava/lang/String;)Landroid/location/Location;',
        'Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V',
      ],
    }))).toContain('location-sms-exfil');
  });
});

describe('behavior chains', () => {
  it('returns no chains for a benign or partial context', () => {
    expect(buildBehaviorChains(input())).toEqual([]);
    expect(buildBehaviorChains(input({
      calls: calls('Landroid/content/ClipboardManager;->getPrimaryClip()Landroid/content/ClipData;'),
    }))).toEqual([]);
    expect(buildBehaviorChains(input({
      calls: calls('Ljava/net/URL;->openConnection()Ljava/net/URLConnection;'),
    }))).toEqual([]);
    expect(buildBehaviorChains(input({
      strings: ['BOOT_COMPLETED'],
    }))).toEqual([]);
    expect(buildBehaviorChains(input({
      calls: calls('Landroid/util/Base64;->decode(Ljava/lang/String;I)[B', 'Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;'),
      encodedStrings: ['c2VjcmV0IHBheWxvYWQ='],
    }))).toEqual([]);
  });

  it('builds the data theft chain from a sensitive source and a network call', () => {
    const chains = buildBehaviorChains(input({
      calls: calls(
        'Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;',
        'Ljava/net/HttpURLConnection;->getInputStream()Ljava/io/InputStream;',
      ),
    }));
    expect(chains.map((chain) => chain.id)).toEqual(['chain-data-theft']);
    expect(chains[0].steps.map((step) => step.kind)).toEqual(['source', 'network']);
    expect(chains[0].steps[0].evidence).toContain('TelephonyManager.getDeviceId()');
    expect(chains[0].steps[1].evidence).toContain('HttpURLConnection.getInputStream()');
  });

  it('builds the decode, execute and network/file chain with high severity for code loaders', () => {
    const chains = buildBehaviorChains(input({
      calls: calls(
        'Landroid/util/Base64;->decode(Ljava/lang/String;I)[B',
        'Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V',
        'Ljava/net/URL;->openConnection()Ljava/net/URLConnection;',
      ),
      encodedStrings: ['c2VjcmV0IHBheWxvYWQ='],
    }));
    expect(chains.map((chain) => chain.id)).toEqual(['chain-decode-execute']);
    expect(chains[0].severity).toBe('high');
    expect(chains[0].steps.map((step) => step.kind)).toEqual(['decode', 'execute', 'network']);
    expect(chains[0].steps[0].evidence.join(' ')).toContain('c2VjcmV0IHBheWxvYWQ=');
  });

  it('builds the dropper chain when network, file write and install/execute facts exist', () => {
    const chains = buildBehaviorChains(input({
      calls: calls(
        'Ljava/net/URL;->openConnection()Ljava/net/URLConnection;',
        'Ljava/io/FileOutputStream;->write([B)V',
        'Landroid/content/pm/PackageInstaller;->createSession(Landroid/content/pm/PackageInstaller$SessionParams;)I',
      ),
    }));
    expect(chains.map((chain) => chain.id)).toEqual(['chain-dropper']);
    expect(chains[0].steps.map((step) => step.kind)).toEqual(['network', 'file', 'execute']);
    expect(chains[0].steps[2].label.en).toContain('Installs');
  });

  it('builds the ransomware chain from crypto and destructive file calls', () => {
    const chains = buildBehaviorChains(input({
      calls: calls(
        'Ljavax/crypto/Cipher;->doFinal([B)[B',
        'Ljava/io/File;->listFiles()[Ljava/io/File;',
        'Ljava/io/File;->delete()Z',
      ),
    }));
    expect(chains.map((chain) => chain.id)).toEqual(['chain-ransomware']);
    expect(chains[0].severity).toBe('high');
    expect(chains[0].steps).toHaveLength(3);
    expect(chains[0].steps.map((step) => step.kind)).toEqual(['file', 'decode', 'file']);
  });

  it('builds the persistence chain only with a trigger plus sensitive or network behavior', () => {
    const sensitive = buildBehaviorChains(input({
      strings: ['android.intent.action.BOOT_COMPLETED'],
      calls: calls('Landroid/location/LocationManager;->getLastKnownLocation(Ljava/lang/String;)Landroid/location/Location;'),
    }));
    expect(sensitive.map((chain) => chain.id)).toEqual(['chain-persistence']);
    expect(sensitive[0].steps.map((step) => step.kind)).toEqual(['persist', 'source']);

    const network = buildBehaviorChains(input({
      calls: calls(
        'Landroid/app/AlarmManager;->setRepeating(IJJLandroid/app/PendingIntent;)V',
        'Ljava/net/URL;->openConnection()Ljava/net/URLConnection;',
      ),
    }));
    expect(network.map((chain) => chain.id)).toEqual(['chain-persistence']);
    expect(network[0].steps.map((step) => step.kind)).toEqual(['persist', 'network']);

    const both = buildBehaviorChains(input({
      calls: calls(
        'Landroid/app/admin/DevicePolicyManager;->lockNow()V',
        'Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;',
        'Ljava/net/HttpURLConnection;->getInputStream()Ljava/io/InputStream;',
      ),
    }));
    expect(both.map((chain) => chain.id)).toEqual(['chain-data-theft', 'chain-persistence']);
    expect(both[1].steps.map((step) => step.kind)).toEqual(['persist', 'source', 'exfil']);
  });

  it('populates chains through summarizeMethod from bytecode facts', () => {
    const template = dex.methods.find((m) => m.name === 'factorial')!;
    const code: DexCode = {
      registersSize: 1, insSize: 0, outsSize: 0, triesSize: 0, debugInfoOff: 0,
      units: new Uint16Array(0),
      insns: [{ pc: 0, addr: 0, opcode: 0x0e, mnemonic: 'return-void', format: '10x', size: 1, regs: [] }],
      tries: [], lines: [],
    };
    const method: DexMethod = {
      ...template, name: 'run', classType: 'Lcom/example/Loader;',
      proto: { ...template.proto, params: [], returnType: 'V' },
      isStatic: true, codeOff: 1, codeLoaded: true, code,
    };
    const result: DecompileResult = {
      className: 'com.example.Loader', methodName: 'run', signature: 'static void run()',
      lines: [{ text: 'return;', kind: 'code', depth: 0, links: [] }], warnings: [],
    };
    const call = (ref: string): SummaryXref => ({ kind: 'call', targetKey: ref, targetLabel: methodLabelFromRef(ref) });
    const summary = summarizeMethod(dex, method, result, [
      call('Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V'),
      call('Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;'),
      call('Landroid/util/Base64;->decode(Ljava/lang/String;I)[B'),
      call('Ljava/net/URL;->openConnection()Ljava/net/URLConnection;'),
      { kind: 'string', targetKey: 'c2VjcmV0IHBheWxvYWQ=', targetLabel: 'c2VjcmV0IHBheWxvYWQ=' },
    ]);
    expect(summary.chains.map((chain) => chain.id)).toEqual(['chain-decode-execute']);
    expect(summary.chains[0].steps.map((step) => step.kind)).toEqual(['decode', 'execute', 'network']);
    expect(summary.signals.some((signal) => signal.id === 'encoded-code-load')).toBe(true);
  });
});
