import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import {
  DROPPER_FAMILIES, DROPPER_SIGNATURES, DROPPER_SOURCES, DROPPER_SIGNATURE_SEVERITY,
  matchDropperSignatures, normalizeDropperUrl,
} from '../src/core/dropper-signatures';
import { analyzeBytes } from '../src/core/analyze';
import { scanFile } from '../src/core/scan';

const ANATSA_HASH = '2db34aa26b1ca5b3619a0cf26d166ae9e85a98babf1bc41f784389ccc6f54afb';
const ANATSA_PACKAGE = 'com.qr.code.generate';

function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

describe('curated Trojan dropper indicator dataset', () => {
  it('covers the documented families with valid, sourced exact values', () => {
    expect(DROPPER_FAMILIES).toEqual([
      'Anatsa (TeaBot)', 'Brunhilda', 'Gymdrop', 'DawDropper', 'DawDropper / Octo',
      'DawDropper / Ermac', 'DawDropper / Hydra', 'SharkBot', 'Joker', 'TsarBot', 'Necro',
    ]);
    expect(DROPPER_SIGNATURES.length).toBeGreaterThanOrEqual(200);
    expect(DROPPER_SIGNATURE_SEVERITY).toBe('critical');
    for (const source of Object.values(DROPPER_SOURCES)) {
      expect(source.url).toMatch(/^https:\/\//);
      expect(source.label.length).toBeGreaterThan(10);
    }
    for (const sig of DROPPER_SIGNATURES) {
      expect(DROPPER_FAMILIES).toContain(sig.family);
      expect(Object.keys(DROPPER_SOURCES)).toContain(sig.source);
      if (sig.kind === 'sha256') expect(sig.value).toMatch(/^[0-9a-f]{64}$/);
      else if (sig.kind === 'package') expect(sig.value).toMatch(/^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$/);
      else if (sig.kind === 'host') expect(sig.value).toMatch(/^[a-z0-9.-]+(:\d{1,5})?$/);
      else {
        expect(sig.value).toMatch(/^https?:\/\/[a-z0-9]/);
        expect(normalizeDropperUrl(sig.value)).toBe(sig.value);
      }
    }
  });

  it('has no duplicate family/kind/value records', () => {
    const keys = DROPPER_SIGNATURES.map((sig) => `${sig.family}\u0000${sig.kind}\u0000${sig.value}`);
    expect(new Set(keys).size).toBe(keys.length);
  });

  it('normalizes URLs without changing path case or query values', () => {
    expect(normalizeDropperUrl(' HTTPS://Menusand.COM:443/pdffile/ ')).toBe('https://menusand.com/pdffile');
    expect(normalizeDropperUrl('http://User:pw@195.201.70.88:80/api/update')).toBe('http://195.201.70.88/api/update');
    expect(normalizeDropperUrl('ftp://example.com/file')).toBeNull();
  });
});

describe('exact dropper signature matching', () => {
  it('matches a whole-file SHA-256 and manifest package name case-insensitively', () => {
    const matches = matchDropperSignatures({
      fileSha256: ANATSA_HASH.toUpperCase(),
      packageName: 'COM.QR.CODE.GENERATE',
      strings: [],
    });
    expect(matches.map((m) => m.signature.kind).sort()).toEqual(['package', 'sha256']);
    expect(matches.every((m) => m.signature.family === 'Anatsa (TeaBot)')).toBe(true);
  });

  it('does not match modified hashes or package names that only share a prefix', () => {
    const matches = matchDropperSignatures({
      fileSha256: `${ANATSA_HASH.slice(0, -1)}0`,
      packageName: `${ANATSA_PACKAGE}.extra`,
      strings: [{ text: 'com.qr.code.generate.extra' }],
    });
    expect(matches).toEqual([]);
  });

  it('matches exact C2 URLs, bare hosts and host:port values', () => {
    const url = matchDropperSignatures({ strings: [{ text: 'http://195.201.70.88/api/update' }] });
    expect(url).toHaveLength(1);
    expect(url[0].signature).toMatchObject({ family: 'Anatsa (TeaBot)', kind: 'url', role: 'c2-url' });

    const host = matchDropperSignatures({ strings: [{ text: 'befukiv.com' }] });
    expect(host).toHaveLength(1);
    expect(host[0].signature).toMatchObject({ kind: 'host', role: 'dropper-server' });

    const port = matchDropperSignatures({ strings: [{ text: '193.106.191.121:3435' }] });
    expect(port).toHaveLength(1);
    expect(port[0].signature).toMatchObject({ family: 'DawDropper / Ermac', kind: 'host' });
  });

  it('normalizes URLs inside longer strings and matches both URL and host indicators', () => {
    const matches = matchDropperSignatures({
      strings: [{ text: 'see https://MENUSAND.COM/pdffile/ for details' }],
    });
    const kinds = matches.map((m) => `${m.signature.kind}:${m.matched}`).sort();
    expect(kinds).toEqual(['host:menusand.com', 'url:https://menusand.com/pdffile']);
  });

  it('matches bare host/path values without a scheme', () => {
    const matches = matchDropperSignatures({ strings: [{ text: 'solphoton.io/PhotonSol.apk' }] });
    expect(matches.some((m) => m.signature.family === 'TsarBot' && m.signature.kind === 'host')).toBe(true);
    expect(matches.some((m) => m.signature.kind === 'url')).toBe(false);
  });

  it('rejects lookalike hosts, longer paths and substring-only appearances', () => {
    const matches = matchDropperSignatures({
      strings: [
        { text: 'befukiv.com.evil.example' },
        { text: 'https://befukiv.com.evil.example/path' },
        { text: 'http://195.201.70.88/api/update/extra' },
        { text: 'http://195.201.70.88/api/update2' },
        { text: 'https://github.com/uliaknazeva888/qs/raw/main/2.apk' },
        { text: 'not-befukiv.com' },
      ],
    });
    expect(matches).toEqual([]);
  });

  it('deduplicates repeated matches and respects the string limit', () => {
    const strings = [{ text: 'befukiv.com' }, { text: 'befukiv.com' }, { text: 'menusand.com' }];
    expect(matchDropperSignatures({ strings })).toHaveLength(2);
    expect(matchDropperSignatures({ strings, stringLimit: 1 })).toHaveLength(1);
    expect(matchDropperSignatures({ strings, stringLimit: 0 })).toEqual([]);
  });
});

describe('scan report integration', () => {
  it('adds one critical signature finding per family with sources and summary', () => {
    const report = scanFile({
      format: 'apk',
      size: 1234,
      fileSha256: ANATSA_HASH,
      manifest: { packageName: ANATSA_PACKAGE, permissions: [], components: [] },
      dexes: [],
      strings: [{ text: 'https://menusand.com/pdffile' }],
    }, 'en');
    const sigFindings = report.findings.filter((f) => f.category === 'signature');
    expect(sigFindings).toHaveLength(1);
    const finding = sigFindings[0];
    expect(finding.id).toBe('dropper-signature-anatsa-teabot');
    expect(finding.severity).toBe('critical');
    expect(finding.title).toBe('Trojan dropper signature: Anatsa (TeaBot)');
    expect(finding.category).toBe('signature');
    expect(finding.evidence).toHaveLength(4);
    expect(finding.evidence.join('\n')).toContain('ThreatFabric');
    expect(finding.evidence.join('\n')).toContain('Zscaler');
    expect(finding.detail).toContain('exactly matched');
    expect(finding.detail).toContain('not an antivirus verdict');
    expect(report.verdict).toBe('dangerous');
    expect(report.signatureScan).toEqual({
      indicators: DROPPER_SIGNATURES.length,
      families: DROPPER_FAMILIES.length,
      matches: 4,
      matchedFamilies: ['Anatsa (TeaBot)'],
      hashChecked: true,
      sha256: ANATSA_HASH,
    });
    const tr = scanFile({
      format: 'apk',
      size: 1234,
      manifest: { packageName: ANATSA_PACKAGE, permissions: [], components: [] },
      dexes: [],
      strings: [],
    }, 'tr');
    expect(tr.findings.find((f) => f.category === 'signature')?.title).toBe('Trojan dropper imzası: Anatsa (TeaBot)');
  });

  it('reports a zero-match summary without a signature finding for unrelated input', () => {
    const report = scanFile({ format: 'raw', size: 10, dexes: [], strings: [{ text: 'hello world' }] });
    expect(report.findings.some((f) => f.category === 'signature')).toBe(false);
    expect(report.signatureScan.matches).toBe(0);
    expect(report.signatureScan.matchedFamilies).toEqual([]);
    expect(report.signatureScan.hashChecked).toBe(false);
    expect(report.signatureScan.sha256).toBeUndefined();
    expect(report.signatureScan.indicators).toBe(DROPPER_SIGNATURES.length);
  });

  it('records the digest when a hash is supplied even without a match', () => {
    const report = scanFile({ format: 'raw', size: 10, fileSha256: 'AB'.repeat(32), dexes: [], strings: [] });
    expect(report.signatureScan.hashChecked).toBe(true);
    expect(report.signatureScan.sha256).toBe('ab'.repeat(32));
    expect(report.signatureScan.matches).toBe(0);
  });
});

describe('analyzer hash wiring', () => {
  it('compares the demo APK SHA-256 against the signature list', async () => {
    const bytes = new Uint8Array(fs.readFileSync('samples/demo.apk'));
    const project = await analyzeBytes('demo.apk', bytes);
    expect(project.scan.signatureScan.hashChecked).toBe(true);
    expect(project.scan.signatureScan.sha256).toBe(sha256Hex(bytes));
    expect(project.scan.signatureScan.matches).toBe(0);
    expect(project.scan.findings.some((f) => f.category === 'signature')).toBe(false);
  });

  it('hashes raw files that fit in the raw read limit', async () => {
    const bytes = new TextEncoder().encode('SmaliAtlas raw signature test payload\n');
    const project = await analyzeBytes('sample.bin', bytes);
    expect(project.scan.signatureScan.hashChecked).toBe(true);
    expect(project.scan.signatureScan.sha256).toBe(sha256Hex(bytes));
  });
});
