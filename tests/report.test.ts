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

  it('adds an executive summary with score explanation and top findings to Markdown', () => {
    const md = buildAnalysisReport(demo, 'markdown', { locale: 'en', generatedAt: GENERATED, appVersion: VERSION });
    expect(md).toContain('## Executive summary');
    const summaryAt = md.indexOf('## Executive summary');
    expect(summaryAt).toBeGreaterThan(-1);
    expect(summaryAt).toBeLessThan(md.indexOf('## Overview'));
    expect(md).toContain(`${demo.scan.riskScore}/100`);
    expect(md).toContain('Score explanation: raw total');
    expect(md).toContain('Score contributions');
    expect(md).toContain('### Top findings');
    expect(md).toContain(`[${demo.scan.findings[0].severity.toUpperCase()}] ${demo.scan.findings[0].title}`);
    expect(md).toMatch(/Manifest risk: debuggable (Yes|No|Unknown) · exported components \d+ · risky permissions \d+/);
    expect(md).toMatch(/Splits \d+ · native libraries \d+ · warnings \d+/);
    const tr = buildAnalysisReport(demo, 'markdown', { locale: 'tr', generatedAt: GENERATED, appVersion: VERSION });
    expect(tr).toContain('## Yönetici özeti');
    expect(tr).toContain('Puan açıklaması');
    expect(tr).toContain('### Öne çıkan bulgular');
  });

  it('adds structured summary fields to the JSON report', () => {
    interface JsonSummary {
      summary: {
        verdict: string;
        riskScore: number;
        score: { raw: number; cap: number; capped: boolean; breakdown: { title: string; points: number; counted: number }[] };
        counts: { critical: number; high: number; medium: number; low: number; info: number; findingsTotal: number };
        topFindings: { severity: string; title: string; evidence: string[] }[];
        decoder: { threatCount: number; decodedCount: number } | null;
        manifest: { debuggable: boolean | null; exportedComponents: number; dangerousPermissions: number; accessibilityComponents: number; deviceAdminComponents: number; notificationListeners: number } | null;
        splits: number;
        nativeLibs: number;
        warnings: number;
      };
    }
    const json = buildAnalysisReport(demo, 'json', { locale: 'en', generatedAt: GENERATED, appVersion: VERSION });
    const parsed = JSON.parse(json) as JsonSummary;
    expect(parsed.summary.verdict).toBe(demo.scan.verdict);
    expect(parsed.summary.riskScore).toBe(demo.scan.riskScore);
    expect(parsed.summary.score.breakdown.length).toBe(demo.scan.findings.length);
    expect(parsed.summary.score.raw).toBe(demo.scan.score.raw);
    expect(parsed.summary.score.cap).toBe(demo.scan.score.cap);
    expect(parsed.summary.counts.findingsTotal).toBe(demo.scan.findings.length);
    expect(parsed.summary.topFindings.length).toBeGreaterThan(0);
    expect(parsed.summary.topFindings[0].title).toBe(demo.scan.findings[0].title);
    expect(parsed.summary.topFindings.every((finding) => Array.isArray(finding.evidence))).toBe(true);
    expect(parsed.summary.topFindings.some((finding) => finding.evidence.length > 0)).toBe(true);
    expect(parsed.summary.manifest?.debuggable).toBe(demo.manifest?.debuggable ?? null);
    expect(parsed.summary.manifest?.dangerousPermissions).toBeGreaterThanOrEqual(0);
    expect(parsed.summary.decoder).not.toBeNull();
    expect(parsed.summary.warnings).toBe(demo.warnings.length);
    expect(JSON.parse(buildAnalysisReport(demo, 'json', { locale: 'en', generatedAt: GENERATED, appVersion: VERSION }))).toEqual(parsed);
  });

  it('renders the HTML summary card and escapes summary-derived text', () => {
    const html = buildAnalysisReport(demo, 'html', { locale: 'en', generatedAt: GENERATED, appVersion: VERSION });
    expect(html).toContain('class="summary-card verdict-');
    expect(html).toContain('Executive summary');
    expect(html).toContain('class="summary-score"');
    expect(html).toContain('summary-stats');
    const first = demo.scan.findings[0];
    const evil = {
      ...demo,
      scan: {
        ...demo.scan,
        findings: [{ ...first, title: '<script>alert(2)</script>', evidence: ['<b onclick=x>ev</b>'] }, ...demo.scan.findings.slice(1)],
        score: {
          ...demo.scan.score,
          breakdown: [{ findingId: first.id, title: '<img src=x onerror=alert(3)>', severity: first.severity, points: 40, counted: 40 }],
        },
      },
    };
    const evilHtml = buildAnalysisReport(evil, 'html', { locale: 'en', generatedAt: GENERATED, appVersion: VERSION });
    expect(evilHtml.toLowerCase()).not.toContain('<script');
    expect(evilHtml).toContain('&lt;script&gt;alert(2)&lt;/script&gt;');
    expect(evilHtml).toContain('&lt;b onclick=x&gt;ev&lt;/b&gt;');
    expect(evilHtml).not.toContain('<img src=x onerror=alert(3)>');
  });

  it('keeps a clean report deterministic in all formats', () => {
    const clean: Project = {
      ...demo,
      scan: {
        ...demo.scan,
        verdict: 'clean',
        riskScore: 0,
        findings: [],
        stats: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
        score: {
          raw: 0,
          cap: 100,
          capped: 0,
          breakdown: [],
          verdictThresholds: { suspicious: 16, dangerous: 50, critical: false },
        },
      },
    };
    const opts = { locale: 'en' as const, generatedAt: GENERATED, appVersion: VERSION };
    const md = buildAnalysisReport(clean, 'markdown', opts);
    expect(md).toContain('## Executive summary');
    expect(md).toContain('No findings.');
    expect(buildAnalysisReport(clean, 'markdown', opts)).toBe(md);
    expect(buildAnalysisReport(clean, 'json', opts)).toBe(buildAnalysisReport(clean, 'json', opts));
    expect(buildAnalysisReport(clean, 'html', opts)).toBe(buildAnalysisReport(clean, 'html', opts));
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
