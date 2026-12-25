import { describe, expect, it } from 'vitest';
import {
  batchReportFileName, buildBatchReport, runBatchScan,
  type BatchAnalysisLike, type BatchItemResult,
} from '../src/core/batch';
import { analyzeSource } from '../src/core/analyze';
import { memorySource, type ByteSource } from '../src/core/source';

const GENERATED = Date.UTC(2026, 11, 23, 12, 0, 0);
const VERSION = '0.24.0-beta';

function analysis(verdict: string, riskScore: number, findings: BatchAnalysisLike['scan']['findings'] = []): BatchAnalysisLike {
  return {
    formatLabel: 'APK',
    scan: { verdict, riskScore, findings },
  };
}

function fakeSource(name: string, size = 10): ByteSource {
  return {
    name,
    size,
    async read(offset, length) {
      const start = Math.min(offset, size);
      const end = Math.min(size, start + length);
      return new Uint8Array(Math.max(0, end - start));
    },
  };
}

describe('batch scan', () => {
  it('isolates failures, keeps input order and sorts top findings by severity', async () => {
    const analyzer = async (name: string): Promise<BatchAnalysisLike> => {
      if (name === 'bad.apk') throw new Error('broken zip');
      if (name === 'a.apk') {
        return analysis('dangerous', 70, [
          { severity: 'low', title: 'low item' },
          { severity: 'critical', title: 'critical item' },
          { severity: 'medium', title: 'medium item' },
          { severity: 'high', title: 'high item' },
        ]);
      }
      return analysis('clean', 0, []);
    };
    const inputs = [
      { name: 'a.apk', source: fakeSource('a.apk', 120) },
      { name: 'bad.apk', source: fakeSource('bad.apk', 30) },
      { name: 'c.apk', source: fakeSource('c.apk', 240) },
    ];
    const events: string[] = [];
    const results = await runBatchScan(inputs, {
      concurrency: 2,
      topLimit: 2,
      analyzer,
      onProgress: (p) => events.push(`${p.index}/${p.total}:${p.currentName}:${p.completed}`),
    });
    expect(results.map((r) => r.name)).toEqual(['a.apk', 'bad.apk', 'c.apk']);
    expect(results[0].status).toBe('ok');
    expect(results[0].riskScore).toBe(70);
    expect(results[0].findingCount).toBe(4);
    expect(results[0].topFindings).toEqual([
      { severity: 'critical', title: 'critical item' },
      { severity: 'high', title: 'high item' },
    ]);
    expect(results[1].status).toBe('error');
    expect(results[1].error).toContain('broken zip');
    expect(results[1].topFindings).toEqual([]);
    expect(results[1].size).toBe(30);
    expect(results[2].status).toBe('ok');
    expect(results[2].verdict).toBe('clean');
    expect(events.length).toBeGreaterThanOrEqual(6);
    expect(events[0]).toMatch(/^1\/3:a\.apk:0$/);
  });

  it('stops starting new files when cancelled', async () => {
    let cancel = false;
    const analyzer = async (): Promise<BatchAnalysisLike> => {
      cancel = true;
      return analysis('low', 3);
    };
    const inputs = [
      { name: 'one.apk', source: fakeSource('one.apk') },
      { name: 'two.apk', source: fakeSource('two.apk') },
      { name: 'three.apk', source: fakeSource('three.apk') },
    ];
    const results = await runBatchScan(inputs, {
      concurrency: 1,
      shouldCancel: () => cancel,
      analyzer,
    });
    expect(results.map((r) => r.name)).toEqual(['one.apk']);
  });

  it('uses the real analyzer and memorySource and keeps going when one file fails', async () => {
    const valid = memorySource('note.txt', new TextEncoder().encode('hello world'));
    const invalid = memorySource('broken.elf', new Uint8Array([0x7f, 0x45, 0x4c, 0x46]));
    const direct = await runBatchScan([
      { name: 'note.txt', source: valid },
      { name: 'broken.elf', source: invalid },
    ]);
    expect(direct).toHaveLength(2);
    expect(direct[0].status).toBe('ok');
    expect(direct[0].findingCount).toBe(0);
    expect(direct[0].verdict).toBe('clean');
    expect(direct[0].size).toBe(11);
    expect(direct[1].name).toBe('broken.elf');
    expect(direct[1].status).toBe('ok');
    expect(Array.isArray(direct[1].topFindings)).toBe(true);
    expect(direct[1].formatLabel).toBeTruthy();

    const wrapped = async (name: string, source: ByteSource): Promise<BatchAnalysisLike> => {
      const project = await analyzeSource(name, source);
      if (name === 'broken.elf') throw new Error('simulated analyzer failure');
      return project;
    };
    const results = await runBatchScan([
      { name: 'note.txt', source: valid },
      { name: 'broken.elf', source: invalid },
    ], { analyzer: wrapped });
    expect(results).toHaveLength(2);
    expect(results[0].status).toBe('ok');
    expect(results[1].status).toBe('error');
    expect(results[1].error).toContain('simulated analyzer failure');
  });
});

function sampleResults(): BatchItemResult[] {
  return [
    { name: 'clean.apk', size: 2048, formatLabel: 'APK', verdict: 'clean', riskScore: 0, findingCount: 0, topFindings: [], status: 'ok', durationMs: 12 },
    {
      name: 'evil & <bad>.apk', size: 4096, formatLabel: 'APK', verdict: 'dangerous', riskScore: 80, findingCount: 2,
      topFindings: [
        { severity: 'critical', title: 'Critical <thing>' },
        { severity: 'high', title: 'High thing' },
      ],
      status: 'ok', durationMs: 30,
    },
    { name: 'broken.apk', size: 64, topFindings: [], status: 'error', error: 'bad <script>input</script>', durationMs: 1 },
  ];
}

describe('batch report', () => {
  it('builds a deterministic English Markdown report sorted by risk with errors listed', () => {
    const md = buildBatchReport(sampleResults(), 'markdown', { locale: 'en', generatedAt: GENERATED, appVersion: VERSION });
    expect(md).toContain('# SmaliAtlas batch scan report');
    expect(md).toContain('## Summary');
    expect(md).toContain('## Results');
    expect(md).toContain('## Errors');
    expect(md).toContain('**Files:** 3');
    expect(md).toContain('**Succeeded:** 2');
    expect(md).toContain('**Failed:** 1');
    expect(md).toContain('**Highest risk:** 80/100');
    expect(md).toContain('**Average risk:** 40/100');
    expect(md).toContain('| File | Format | Verdict | Risk | Findings | Status |');
    expect(md.indexOf('evil & <bad>.apk')).toBeLessThan(md.indexOf('clean.apk'));
    expect(md).toContain('### evil & <bad>.apk');
    expect(md).toContain('- [CRITICAL] Critical <thing>');
    expect(md).toContain('`broken.apk`: bad <script>input</script>');
    expect(md).not.toContain('undefined');
    expect(buildBatchReport(sampleResults(), 'markdown', { locale: 'en', generatedAt: GENERATED, appVersion: VERSION })).toBe(md);
    const tr = buildBatchReport(sampleResults(), 'markdown', { locale: 'tr', generatedAt: GENERATED, appVersion: VERSION });
    expect(tr).toContain('## Özet');
    expect(tr).toContain('## Sonuçlar');
    expect(tr).toContain('## Hatalar');
  });

  it('builds structured JSON with totals, sorted items and errors', () => {
    interface BatchJson {
      schema: string;
      meta: { title: string; generatedAt: string; appVersion: string; locale: string };
      totals: { files: number; ok: number; error: number; riskMax: number; riskAverage: number; verdicts: Record<string, number> };
      items: { name: string; status: string; riskScore?: number }[];
      errors: { name: string; error: string }[];
    }
    const opts = { locale: 'en' as const, generatedAt: GENERATED, appVersion: VERSION };
    const json = buildBatchReport(sampleResults(), 'json', opts);
    const parsed = JSON.parse(json) as BatchJson;
    expect(parsed.schema).toBe('smaliatlas-batch-report/1');
    expect(parsed.meta.generatedAt).toBe('2026-12-23T12:00:00.000Z');
    expect(parsed.meta.appVersion).toBe(VERSION);
    expect(parsed.totals).toEqual({ files: 3, ok: 2, error: 1, riskMax: 80, riskAverage: 40, verdicts: { dangerous: 1, clean: 1 } });
    expect(parsed.items.map((item) => item.name)).toEqual(['evil & <bad>.apk', 'clean.apk', 'broken.apk']);
    expect(parsed.errors).toEqual([{ name: 'broken.apk', error: 'bad <script>input</script>' }]);
    expect(buildBatchReport(sampleResults(), 'json', opts)).toBe(json);
    const tr = JSON.parse(buildBatchReport([], 'json', { locale: 'tr', generatedAt: GENERATED, appVersion: VERSION })) as BatchJson;
    expect(tr.meta.title).toBe('SmaliAtlas toplu tarama raporu');
    expect(tr.totals).toEqual({ files: 0, ok: 0, error: 0, riskMax: 0, riskAverage: 0, verdicts: {} });
  });

  it('builds a self-contained HTML report and escapes every dynamic value', () => {
    const html = buildBatchReport(sampleResults(), 'html', { locale: 'en', generatedAt: GENERATED, appVersion: VERSION });
    expect(html.startsWith('<!doctype html>')).toBe(true);
    expect(html).toContain('<html lang="en">');
    expect(html).toContain('<style>');
    expect(html).toContain('SmaliAtlas batch scan report');
    expect(html).toContain('class="batch-status error"');
    expect(html.toLowerCase()).not.toContain('<script');
    expect(html).not.toContain('<bad>');
    expect(html).toContain('evil &amp; &lt;bad&gt;.apk');
    expect(html).toContain('Critical &lt;thing&gt;');
    expect(html).toContain('bad &lt;script&gt;input&lt;/script&gt;');
    const empty = buildBatchReport([], 'html', { locale: 'en', generatedAt: GENERATED, appVersion: VERSION });
    expect(empty).toContain('No results.');
    expect(empty).toContain('No errors.');
    expect(empty.toLowerCase()).not.toContain('<script');
  });

  it('makes safe batch report file names', () => {
    expect(batchReportFileName('markdown')).toBe('smaliatlas-batch.report.md');
    expect(batchReportFileName('json')).toBe('smaliatlas-batch.report.json');
    expect(batchReportFileName('html')).toBe('smaliatlas-batch.report.html');
  });
});
