import { describe, expect, it, beforeAll } from 'vitest';
import fs from 'node:fs';
import { analyzeBytes, type Project } from '../src/core/analyze';
import { buildAnalysisReport, reportFileName } from '../src/core/report';

const GENERATED = Date.UTC(2026, 11, 23, 12, 0, 0);
const VERSION = '0.9.0-alpha';

let demo: Project;

beforeAll(async () => {
  demo = await analyzeBytes('demo.apk', new Uint8Array(fs.readFileSync('samples/demo.apk')));
});

describe('analysis report', () => {
  it('builds an English Markdown report with the demo facts', () => {
    const md = buildAnalysisReport(demo, 'markdown', { locale: 'en', generatedAt: GENERATED, appVersion: VERSION });
    expect(md).toContain('# Analysis report — demo.apk');
    expect(md).toContain('## Overview');
    expect(md).toContain('## Manifest');
    expect(md).toContain('`com.smaliatlas.demo`');
    expect(md).toContain(demo.manifest?.versionName ?? '');
    for (const permission of demo.manifest?.permissions ?? []) expect(md).toContain(`\`${permission}\``);
    expect(md).toContain('## Scan');
    expect(md).toContain('not an antivirus');
    expect(md).toContain(demo.scan.findings[0].title);
    expect(md).toContain('## Decoder');
    expect(md).toContain('2026-12-23T12:00:00.000Z');
    expect(md).toContain(VERSION);
  });

  it('localizes report headings and labels for Turkish', () => {
    const md = buildAnalysisReport(demo, 'markdown', { locale: 'tr', generatedAt: GENERATED, appVersion: VERSION });
    expect(md).toContain('# Analiz raporu — demo.apk');
    expect(md).toContain('## Genel bakış');
    expect(md).toContain('## Tarama');
    expect(md).toContain('## Çözücü');
    expect(md).toContain('antivirüs değildir');
    expect(md).not.toContain('## Overview');
  });

  it('builds valid JSON matching the project and is deterministic for a fixed time', () => {
    interface JsonReport {
      schema: string;
      meta: { fileName: string; generatedAt: string; appVersion: string; locale: string };
      file: { name: string; classes: number; methods: number };
      permissions: string[];
      manifest: { packageName?: string; versionName?: string } | null;
      scan: { findingsTotal: number; findings: unknown[] };
      decoder: { items: unknown[] } | null;
      annotation: { title: string; note: string };
      truncation: { findings: boolean };
    }
    const opts = {
      locale: 'en' as const,
      generatedAt: GENERATED,
      appVersion: VERSION,
      title: 'Release notes',
      note: 'Checked by hand',
    };
    const json = buildAnalysisReport(demo, 'json', opts);
    const parsed = JSON.parse(json) as JsonReport;
    expect(parsed.schema).toBe('smaliatlas-report/1');
    expect(parsed.meta.fileName).toBe('demo.apk');
    expect(parsed.meta.generatedAt).toBe('2026-12-23T12:00:00.000Z');
    expect(parsed.meta.appVersion).toBe(VERSION);
    expect(parsed.meta.locale).toBe('en');
    expect(parsed.file.name).toBe('demo.apk');
    expect(parsed.file.classes).toBe(demo.classes.length);
    expect(parsed.file.methods).toBe(demo.methods.size);
    expect(parsed.manifest?.packageName).toBe(demo.manifest?.packageName);
    expect(parsed.permissions).toEqual(demo.manifest?.permissions ?? []);
    expect(parsed.scan.findingsTotal).toBe(demo.scan.findings.length);
    expect(parsed.scan.findings.length).toBeGreaterThan(0);
    expect(parsed.decoder?.items.length ?? 0).toBeGreaterThanOrEqual(0);
    expect(parsed.annotation).toEqual({ title: 'Release notes', note: 'Checked by hand' });
    expect(parsed.truncation.findings).toBe(false);
    expect(buildAnalysisReport(demo, 'json', opts)).toBe(json);
  });

  it('builds a standalone HTML report without scripts and escapes user text', () => {
    const html = buildAnalysisReport(demo, 'html', {
      locale: 'en',
      generatedAt: GENERATED,
      appVersion: VERSION,
      title: '<script>alert(1)</script>',
      note: 'x & <b>y</b>',
    });
    expect(html.startsWith('<!doctype html>')).toBe(true);
    expect(html).toContain('<html lang="en">');
    expect(html).toContain('<style>');
    expect(html).toContain('com.smaliatlas.demo');
    expect(html).toContain('SmaliAtlas analysis report');
    expect(html).toContain('<title>&lt;script&gt;alert(1)&lt;/script&gt; — demo.apk</title>');
    expect(html.toLowerCase()).not.toContain('<script');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).toContain('x &amp; &lt;b&gt;y&lt;/b&gt;');
    expect(html).not.toContain('<b>y</b>');
  });

  it('escapes project-derived values in the HTML report', () => {
    expect(demo.manifest).toBeDefined();
    const evil = {
      ...demo,
      manifest: {
        ...demo.manifest!,
        permissions: [...(demo.manifest?.permissions ?? []), '<img src=x onerror=alert(1)>'],
      },
    };
    const html = buildAnalysisReport(evil, 'html', { locale: 'en', generatedAt: GENERATED, appVersion: VERSION });
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(html).not.toContain('<img src=x');
  });

  it('makes safe report file names with the right extension', () => {
    expect(reportFileName('demo.apk', 'markdown')).toBe('demo.apk.report.md');
    expect(reportFileName('demo.apk', 'json')).toBe('demo.apk.report.json');
    expect(reportFileName('demo.apk', 'html')).toBe('demo.apk.report.html');
    const weird = reportFileName('../my file?.apk', 'markdown');
    expect(weird.endsWith('.report.md')).toBe(true);
    expect(weird).not.toContain('/');
    expect(reportFileName('   ', 'json')).toBe('report.report.json');
  });
});
