import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { analyzeBytes } from '../src/core/analyze';
import { DANGEROUS_THRESHOLD, SCORE_CAP, SEVERITY_WEIGHT, SUSPICIOUS_THRESHOLD, scanFile, type ScanInput } from '../src/core/scan';

describe('heuristic malware indicator scan', () => {
  it('reports low risk and the info internet finding for the demo APK', async () => {
    const bytes = new Uint8Array(fs.readFileSync('samples/demo.apk'));
    const project = await analyzeBytes('demo.apk', bytes);
    expect(project.scan).toBeDefined();
    expect(project.scan.stats.critical).toBe(0);
    expect(project.scan.stats.high).toBe(0);
    expect(['clean', 'low']).toContain(project.scan.verdict);
    expect(project.scan.findings.some((f) => f.id === 'perm-info')).toBe(true);
    expect(project.scan.riskScore).toBeLessThanOrEqual(10);
  });

  it('flags risky permissions, components, API usage and combos with evidence', () => {
    const input: ScanInput = {
      format: 'apk',
      size: 4096,
      manifest: {
        permissions: [
          'android.permission.SEND_SMS',
          'android.permission.RECEIVE_SMS',
          'android.permission.SYSTEM_ALERT_WINDOW',
          'android.permission.INTERNET',
          'android.permission.RECEIVE_BOOT_COMPLETED',
        ],
        debuggable: true,
        allowBackup: true,
        usesCleartextTraffic: true,
        rawXml: '<manifest><service android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE" /></manifest>',
        components: [
          { kind: 'service', name: 'com.bad.A11y', exported: false, intentActions: ['android.accessibilityservice.AccessibilityService'], isLauncher: false },
          { kind: 'receiver', name: 'com.bad.Admin', exported: true, intentActions: ['android.app.action.DEVICE_ADMIN_ENABLED', 'android.intent.action.BOOT_COMPLETED'], isLauncher: false },
          { kind: 'activity', name: 'com.bad.Main', exported: true, intentActions: ['android.intent.action.MAIN'], isLauncher: true },
        ],
      },
      apk: {
        entries: [
          { name: 'lib/arm64-v8a/libjiagu.so' },
          { name: 'assets/payload.dex' },
          { name: 'classes.dex' },
        ],
        nativeLibs: [{ name: 'libjiagu.so', path: 'lib/arm64-v8a/libjiagu.so' }],
      },
      dexes: [{
        types: ['Ldalvik/system/DexClassLoader;', 'Landroid/accessibilityservice/AccessibilityService;'],
        methodRefs: [
          { classType: 'Landroid/telephony/SmsManager;', name: 'sendTextMessage', ref: 'Landroid/telephony/SmsManager;->sendTextMessage(...)V' },
          { classType: 'Ljava/lang/Runtime;', name: 'exec', ref: 'Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;' },
          { classType: 'Ljavax/crypto/Cipher;', name: 'doFinal', ref: 'Ljavax/crypto/Cipher;->doFinal([B)[B' },
          { classType: 'Ljava/io/File;', name: 'listFiles', ref: 'Ljava/io/File;->listFiles()[Ljava/io/File;' },
        ],
        classes: Array.from({ length: 40 }, (_, i) => ({ descriptor: `La${i};`, simpleName: i % 2 ? 'a' : 'b' })),
      }],
      strings: [
        { text: 'http://203.0.113.9/gate.php' },
        { text: '/system/xbin/su' },
        { text: 'frida-server' },
      ],
      xrefs: {
        byTarget: new Map([
          ['Landroid/telephony/SmsManager;->sendTextMessage(...)V', [{ fromLabel: 'com.bad.Sender.send()' }]],
        ]),
      },
    };
    const report = scanFile(input);
    const ids = new Set(report.findings.map((f) => f.id));
    expect(report.verdict).toBe('dangerous');
    expect(report.riskScore).toBeLessThanOrEqual(100);
    expect(report.stats.critical).toBeGreaterThanOrEqual(1);
    for (const id of [
      'perm:android.permission.SEND_SMS', 'perm-info', 'comp-accessibility', 'comp-device-admin',
      'comp-boot-receiver', 'manifest-exported', 'manifest-debuggable', 'manifest-cleartext',
      'manifest-backup', 'api-dynamic-loading', 'api-command-exec', 'api-sms-send', 'api-crypto',
      'combo-sms-accessibility', 'combo-overlay-accessibility', 'combo-admin', 'strings-urls',
      'strings-anti-analysis', 'apk-packer-lib', 'apk-embedded-dex', 'dex-obfuscated',
    ]) {
      expect(ids.has(id), id).toBe(true);
    }
    const sms = report.findings.find((f) => f.id === 'api-sms-send');
    expect(sms?.severity).toBe('critical');
    expect(sms?.evidence.some((e) => e.includes('SmsManager.sendTextMessage'))).toBe(true);
    expect(sms?.evidence.some((e) => e.startsWith('çağıran:'))).toBe(true);
    expect(report.findings.find((f) => f.id === 'strings-urls')?.severity).toBe('medium');
    expect(report.findings.find((f) => f.id === 'api-crypto')?.severity).toBe('medium');
    expect(report.findings.find((f) => f.id === 'manifest-exported')?.evidence.every((e) => !e.includes('com.bad.Main'))).toBe(true);
    expect(report.stats.total).toBe(report.findings.length);
    expect(report.findings[0].severity).toBe('critical');
    expect(report.notes.length).toBeGreaterThan(1);
    expect(report.scanned.nativeLibs).toBe(1);
  });

  it('flags native indicators and hardening gaps in an ELF', () => {
    const report = scanFile({
      format: 'elf',
      size: 2048,
      dexes: [],
      strings: [{ text: 'http://198.51.100.4/x' }],
      elf: {
        imports: [{ name: 'ptrace' }, { name: 'system' }, { name: 'socket' }, { name: 'mprotect' }, { name: 'printf' }],
        security: { nx: false, canary: false, relro: 'partial', pie: null, fortify: false, stripped: false },
        segments: [{ flags: 7, filesz: 128 }, { flags: 5, filesz: 256 }],
      },
    });
    const ids = new Set(report.findings.map((f) => f.id));
    for (const id of ['elf-injection', 'elf-exec', 'elf-network', 'elf-dynamic', 'elf-rwx', 'elf-nx', 'elf-hardening', 'strings-urls']) {
      expect(ids.has(id), id).toBe(true);
    }
    expect(report.findings.find((f) => f.id === 'elf-injection')?.severity).toBe('high');
    expect(['suspicious', 'dangerous']).toContain(report.verdict);
  });

  it('returns a clean verdict for a harmless input', () => {
    const report = scanFile({
      format: 'apk',
      size: 512,
      manifest: { permissions: [], components: [] },
      dexes: [],
      strings: [{ text: 'hello world' }],
    });
    expect(report.verdict).toBe('clean');
    expect(report.riskScore).toBe(0);
    expect(report.findings).toEqual([]);
    expect(report.stats.total).toBe(0);
    expect(report.notes[0]).toContain('antivirüs');
    expect(report.score.breakdown).toEqual([]);
    expect(report.score.raw).toBe(0);
    expect(report.score.capped).toBe(0);
    expect(report.score.cap).toBe(SCORE_CAP);
  });

  it('explains the risk score with per-finding contributions when uncapped', () => {
    const report = scanFile({
      format: 'apk',
      size: 512,
      manifest: { permissions: ['android.permission.SEND_SMS'], components: [] },
      dexes: [],
      strings: [{ text: 'hello world' }],
    });
    expect(report.score.raw).toBeLessThanOrEqual(SCORE_CAP);
    expect(report.score.capped).toBe(report.riskScore);
    expect(report.score.cap).toBe(SCORE_CAP);
    expect(report.score.breakdown.length).toBe(report.findings.length);
    for (const item of report.score.breakdown) {
      expect(item.points).toBe(SEVERITY_WEIGHT[item.severity]);
      expect(item.counted).toBe(item.points);
      const finding = report.findings.find((f) => f.id === item.findingId);
      expect(finding).toBeDefined();
      expect(finding?.title).toBe(item.title);
      expect(finding?.severity).toBe(item.severity);
    }
    const countedSum = report.score.breakdown.reduce((sum, item) => sum + item.counted, 0);
    const rawSum = report.score.breakdown.reduce((sum, item) => sum + item.points, 0);
    expect(rawSum).toBe(report.score.raw);
    expect(countedSum).toBe(report.riskScore);
    expect(report.score.verdictThresholds).toEqual({
      suspicious: SUSPICIOUS_THRESHOLD,
      dangerous: DANGEROUS_THRESHOLD,
      critical: report.stats.critical > 0,
    });
  });

  it('caps the score at 100 and counts findings in display order until the cap', () => {
    const report = scanFile({
      format: 'apk',
      size: 4096,
      manifest: {
        permissions: [
          'android.permission.SEND_SMS', 'android.permission.RECEIVE_SMS', 'android.permission.READ_SMS',
          'android.permission.REQUEST_INSTALL_PACKAGES', 'android.permission.SYSTEM_ALERT_WINDOW',
          'android.permission.BIND_ACCESSIBILITY_SERVICE', 'android.permission.CALL_PHONE',
          'android.permission.PROCESS_OUTGOING_CALLS', 'android.permission.READ_CONTACTS',
          'android.permission.RECORD_AUDIO', 'android.permission.CAMERA', 'android.permission.READ_PHONE_STATE',
        ],
        rawXml: '<manifest><service android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE" /></manifest>',
        components: [
          { kind: 'service', name: 'com.bad.A11y', exported: false, intentActions: ['android.accessibilityservice.AccessibilityService'], isLauncher: false },
          { kind: 'receiver', name: 'com.bad.Admin', exported: true, intentActions: ['android.app.action.DEVICE_ADMIN_ENABLED'], isLauncher: false },
        ],
      },
      dexes: [{ types: ['Ldalvik/system/DexClassLoader;'], methodRefs: [], classes: [] }],
      strings: [],
    });
    expect(report.score.raw).toBeGreaterThan(SCORE_CAP);
    expect(report.score.cap).toBe(SCORE_CAP);
    expect(report.score.capped).toBe(SCORE_CAP);
    expect(report.riskScore).toBe(SCORE_CAP);
    const countedSum = report.score.breakdown.reduce((sum, item) => sum + item.counted, 0);
    expect(countedSum).toBe(SCORE_CAP);
    expect(report.score.breakdown.some((item) => item.counted < item.points)).toBe(true);
    expect(report.score.breakdown.some((item) => item.counted === 0 && item.points > 0)).toBe(true);
    // Breakdown order matches the sorted finding order used by the UI.
    expect(report.score.breakdown.map((item) => item.findingId)).toEqual(report.findings.map((f) => f.id));
    expect(report.verdict).toBe('dangerous');
    expect(report.score.verdictThresholds.critical).toBe(true);
  });

  it('keeps an info-only finding at zero points and a clean verdict', () => {
    const report = scanFile({
      format: 'apk',
      size: 512,
      manifest: { permissions: ['android.permission.INTERNET'], components: [] },
      dexes: [],
      strings: [],
    });
    expect(report.findings.length).toBeGreaterThan(0);
    expect(report.findings.every((f) => f.severity === 'info')).toBe(true);
    expect(report.riskScore).toBe(0);
    expect(report.score.raw).toBe(0);
    expect(report.score.capped).toBe(0);
    expect(report.verdict).toBe('clean');
    expect(report.score.breakdown.every((item) => item.points === 0 && item.counted === 0)).toBe(true);
    expect(report.score.verdictThresholds).toEqual({
      suspicious: SUSPICIOUS_THRESHOLD,
      dangerous: DANGEROUS_THRESHOLD,
      critical: false,
    });
  });
});
