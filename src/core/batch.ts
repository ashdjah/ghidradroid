/**
 * Batch scanning: runs the existing offline analyzer on several files,
 * collects one bounded summary per file and builds a combined report.
 * One bad file never stops the other files. No network, no new dependency.
 */

import { analyzeSource, formatBytes } from './analyze';
import type { ByteSource } from './source';
import { reportFileName } from './report';
import { formatNumber, getLocale, translate, type Locale, type MessageKey, type MessageVars } from '../i18n/locale';

export type BatchFormat = 'markdown' | 'json' | 'html';

export interface BatchFindingLike {
  severity: string;
  title: string;
}

/** Minimal part of an analyzed project that batch scanning needs. */
export interface BatchAnalysisLike {
  formatLabel?: string;
  scan: {
    verdict: string;
    riskScore: number;
    findings: readonly BatchFindingLike[];
  };
}

export type BatchAnalyzer = (name: string, source: ByteSource) => Promise<BatchAnalysisLike>;

export interface BatchInput {
  name: string;
  source: ByteSource;
}

export interface BatchFindingSummary {
  severity: string;
  title: string;
}

export interface BatchItemResult {
  name: string;
  size: number;
  formatLabel?: string;
  verdict?: string;
  riskScore?: number;
  findingCount?: number;
  topFindings: BatchFindingSummary[];
  status: 'ok' | 'error';
  error?: string;
  durationMs: number;
}

export interface BatchProgress {
  /** 1-based position of the file that started. */
  index: number;
  total: number;
  /** Files finished so far. */
  completed: number;
  currentName: string;
}

export interface BatchOptions {
  concurrency?: number;
  topLimit?: number;
  shouldCancel?: () => boolean;
  onProgress?: (progress: BatchProgress) => void;
  analyzer?: BatchAnalyzer;
}

export interface BatchReportOptions {
  locale?: Locale;
  generatedAt?: number;
  appVersion?: string;
  title?: string;
}

export interface BatchTotals {
  files: number;
  ok: number;
  error: number;
  riskMax: number;
  riskAverage: number;
  verdicts: Record<string, number>;
}

export interface BatchReportData {
  schema: 'smaliatlas-batch-report/1';
  meta: {
    title: string;
    generatedAt: string;
    appVersion: string;
    locale: Locale;
  };
  totals: BatchTotals;
  items: BatchItemResult[];
  errors: { name: string; error: string }[];
}

const SEVERITY_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const MAX_CONCURRENCY = 8;
const MAX_NAME_CHARS = 300;
const MAX_ERROR_CHARS = 500;

function severityRank(severity: string): number {
  return SEVERITY_ORDER[severity] ?? 5;
}

function safeSize(source: ByteSource): number {
  return Number.isFinite(source.size) && source.size >= 0 ? source.size : 0;
}

function errorText(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  const clipped = message.length > MAX_ERROR_CHARS ? `${message.slice(0, MAX_ERROR_CHARS)}…` : message;
  return clipped || 'Unknown error';
}

function clipName(name: string): string {
  return name.length > MAX_NAME_CHARS ? `${name.slice(0, MAX_NAME_CHARS)}…` : name;
}

/**
 * Scans every input and returns one result per processed file in input order.
 * A failing file becomes an error item; the scan continues with the next file.
 * When `shouldCancel` becomes true, no new files start and only processed
 * results are returned.
 */
export async function runBatchScan(inputs: readonly BatchInput[], options: BatchOptions = {}): Promise<BatchItemResult[]> {
  const concurrencyRaw = Math.floor(options.concurrency ?? 1);
  const concurrency = Math.max(1, Math.min(MAX_CONCURRENCY, Number.isFinite(concurrencyRaw) ? concurrencyRaw : 1));
  const topRaw = Math.floor(options.topLimit ?? 3);
  const topLimit = Math.max(0, Math.min(10, Number.isFinite(topRaw) ? topRaw : 3));
  const analyzer: BatchAnalyzer = options.analyzer ?? ((name, source) => analyzeSource(name, source));
  const shouldCancel = (): boolean => options.shouldCancel?.() === true;
  const results: (BatchItemResult | undefined)[] = new Array(inputs.length);
  let nextIndex = 0;
  let completed = 0;

  const worker = async (): Promise<void> => {
    while (!shouldCancel()) {
      const index = nextIndex;
      nextIndex += 1;
      if (index >= inputs.length) return;
      const input = inputs[index];
      const started = Date.now();
      options.onProgress?.({ index: index + 1, total: inputs.length, completed, currentName: input.name });
      let item: BatchItemResult;
      try {
        const analysis = await analyzer(input.name, input.source);
        const sorted = analysis.scan.findings
          .map((finding, order) => ({ finding, order }))
          .sort((a, b) => severityRank(a.finding.severity) - severityRank(b.finding.severity) || a.order - b.order)
          .map((entry) => entry.finding);
        item = {
          name: clipName(input.name),
          size: safeSize(input.source),
          ...(analysis.formatLabel ? { formatLabel: analysis.formatLabel } : {}),
          verdict: analysis.scan.verdict,
          riskScore: analysis.scan.riskScore,
          findingCount: analysis.scan.findings.length,
          topFindings: sorted.slice(0, topLimit).map((finding) => ({ severity: finding.severity, title: finding.title })),
          status: 'ok',
          durationMs: Math.max(0, Date.now() - started),
        };
      } catch (error) {
        item = {
          name: clipName(input.name),
          size: safeSize(input.source),
          topFindings: [],
          status: 'error',
          error: errorText(error),
          durationMs: Math.max(0, Date.now() - started),
        };
      }
      results[index] = item;
      completed += 1;
      options.onProgress?.({ index: index + 1, total: inputs.length, completed, currentName: input.name });
    }
  };

  const workerCount = Math.min(concurrency, Math.max(1, inputs.length));
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results.filter((item): item is BatchItemResult => item !== undefined);
}

function isoTime(ms: number): string {
  const date = new Date(Number.isFinite(ms) ? ms : Date.now());
  return Number.isNaN(date.getTime()) ? new Date(0).toISOString() : date.toISOString();
}

function defaultAppVersion(): string {
  return typeof __APP_VERSION__ === 'string' && __APP_VERSION__.length > 0 ? __APP_VERSION__ : 'unknown';
}

function sortedItems(results: readonly BatchItemResult[]): BatchItemResult[] {
  return [...results].sort((a, b) => {
    if (a.status !== b.status) return a.status === 'ok' ? -1 : 1;
    if (a.status === 'ok') {
      const riskA = a.riskScore ?? -1;
      const riskB = b.riskScore ?? -1;
      if (riskA !== riskB) return riskB - riskA;
    }
    return a.name.localeCompare(b.name, 'en');
  });
}

function buildBatchData(results: readonly BatchItemResult[], options: BatchReportOptions): BatchReportData {
  const locale = options.locale ?? getLocale();
  const generatedAt = options.generatedAt ?? Date.now();
  const appVersion = options.appVersion?.trim() || defaultAppVersion();
  const items = sortedItems(results);
  const okItems = items.filter((item) => item.status === 'ok');
  const errorItems = items.filter((item) => item.status === 'error');
  const risks = okItems.map((item) => item.riskScore ?? 0);
  const riskSum = risks.reduce((sum, value) => sum + value, 0);
  const verdicts: Record<string, number> = {};
  for (const item of okItems) {
    if (!item.verdict) continue;
    verdicts[item.verdict] = (verdicts[item.verdict] ?? 0) + 1;
  }
  return {
    schema: 'smaliatlas-batch-report/1',
    meta: {
      title: options.title?.trim() || translate(locale, 'batch.doc.title'),
      generatedAt: isoTime(generatedAt),
      appVersion,
      locale,
    },
    totals: {
      files: items.length,
      ok: okItems.length,
      error: errorItems.length,
      riskMax: risks.length > 0 ? Math.max(...risks) : 0,
      riskAverage: risks.length > 0 ? Math.round(riskSum / risks.length) : 0,
      verdicts,
    },
    items,
    errors: errorItems.map((item) => ({ name: item.name, error: item.error ?? '' })),
  };
}

type Label = (key: MessageKey, vars?: MessageVars) => string;

function fmtNumber(value: number, locale: Locale): string {
  return formatNumber(value, locale);
}

function markdownCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function markdownCode(text: string): string {
  return `\`${text.replace(/`/g, "'").replace(/\r?\n/g, ' ')}\``;
}

function verdictText(data: BatchReportData): string {
  const entries = Object.entries(data.totals.verdicts);
  if (entries.length === 0) return '—';
  return entries.map(([verdict, count]) => `${verdict} ${fmtNumber(count, data.meta.locale)}`).join(' · ');
}

function buildMarkdown(data: BatchReportData): string {
  const locale = data.meta.locale;
  const L: Label = (key, vars) => translate(locale, key, vars);
  const n = (value: number): string => fmtNumber(value, locale);
  const out: string[] = [];
  const blank = (): void => { if (out.length > 0 && out[out.length - 1] !== '') out.push(''); };
  const line = (text = ''): void => { out.push(text); };
  const section = (key: MessageKey): void => { blank(); line(`## ${L(key)}`); line(); };

  line(`# ${data.meta.title}`);
  line();
  line(`_${data.meta.generatedAt} · SmaliAtlas ${data.meta.appVersion}_`);

  section('batch.sec.summary');
  line(`- **${L('batch.field.files')}:** ${n(data.totals.files)}`);
  line(`- **${L('batch.field.ok')}:** ${n(data.totals.ok)}`);
  line(`- **${L('batch.field.error')}:** ${n(data.totals.error)}`);
  line(`- **${L('batch.field.maxRisk')}:** ${n(data.totals.riskMax)}/100`);
  line(`- **${L('batch.field.averageRisk')}:** ${n(data.totals.riskAverage)}/100`);
  line(`- **${L('batch.field.verdicts')}:** ${verdictText(data)}`);
  line();
  line(`_${L('batch.disclaimer')}_`);

  section('batch.sec.results');
  if (data.items.length === 0) {
    line(L('batch.noResults'));
  } else {
    line(`| ${L('batch.col.file')} | ${L('batch.col.format')} | ${L('batch.col.verdict')} | ${L('batch.col.risk')} | ${L('batch.col.findings')} | ${L('batch.col.status')} |`);
    line('| --- | --- | --- | --- | --- | --- |');
    for (const item of data.items) {
      const status = item.status === 'ok' ? L('batch.status.ok') : L('batch.status.error');
      const format = item.formatLabel ?? L('batch.notScanned');
      const verdict = item.verdict ?? L('batch.notScanned');
      const risk = item.riskScore === undefined ? L('batch.notScanned') : `${n(item.riskScore)}/100`;
      const findings = item.findingCount === undefined ? L('batch.notScanned') : n(item.findingCount);
      line(`| ${markdownCell(item.name)} | ${markdownCell(format)} | ${markdownCell(verdict)} | ${risk} | ${findings} | ${status} |`);
    }
    blank();
    for (const item of data.items) {
      if (item.status !== 'ok' || item.topFindings.length === 0) continue;
      line(`### ${item.name}`);
      line();
      for (const finding of item.topFindings) {
        line(`- [${finding.severity.toUpperCase()}] ${markdownCell(finding.title)}`);
      }
      line();
    }
  }

  section('batch.sec.errors');
  if (data.errors.length === 0) {
    line(L('batch.noErrors'));
  } else {
    for (const item of data.errors) {
      line(`- ${markdownCode(item.name)}: ${markdownCell(item.error || L('batch.status.error'))}`);
    }
  }

  return `${out.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd()}\n`;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildHtml(data: BatchReportData): string {
  const locale = data.meta.locale;
  const L: Label = (key, vars) => translate(locale, key, vars);
  const n = (value: number): string => fmtNumber(value, locale);
  const esc = escapeHtml;
  const rows = data.items.map((item) => {
    const ok = item.status === 'ok';
    const status = ok ? L('batch.status.ok') : L('batch.status.error');
    const risk = item.riskScore === undefined ? L('batch.notScanned') : `${n(item.riskScore)}/100`;
    const findings = item.findingCount === undefined ? L('batch.notScanned') : n(item.findingCount);
    const top = item.topFindings.length > 0
      ? `<div class="sub">${esc(L('batch.topFindings'))}: ${item.topFindings.map((f) => `[${esc(f.severity.toUpperCase())}] ${esc(f.title)}`).join(' · ')}</div>`
      : '';
    return `<tr class="batch-row ${ok ? 'ok' : 'error'}">
      <td><strong>${esc(item.name)}</strong>${top}${ok ? '' : `<div class="batch-error-text">${esc(item.error ?? '')}</div>`}</td>
      <td>${esc(item.formatLabel ?? L('batch.notScanned'))}</td>
      <td>${esc(item.verdict ?? L('batch.notScanned'))}</td>
      <td>${esc(risk)}</td>
      <td>${esc(findings)}</td>
      <td><span class="batch-status ${ok ? 'ok' : 'error'}">${esc(status)}</span></td>
    </tr>`;
  }).join('');
  const table = data.items.length === 0
    ? `<p class="muted">${esc(L('batch.noResults'))}</p>`
    : `<div class="table-wrap"><table><thead><tr>
        <th>${esc(L('batch.col.file'))}</th><th>${esc(L('batch.col.format'))}</th><th>${esc(L('batch.col.verdict'))}</th>
        <th>${esc(L('batch.col.risk'))}</th><th>${esc(L('batch.col.findings'))}</th><th>${esc(L('batch.col.status'))}</th>
      </tr></thead><tbody>${rows}</tbody></table></div>`;
  const errors = data.errors.length === 0
    ? `<p class="muted">${esc(L('batch.noErrors'))}</p>`
    : `<ul>${data.errors.map((item) => `<li><code>${esc(item.name)}</code>: ${esc(item.error || L('batch.status.error'))}</li>`).join('')}</ul>`;
  const style = `
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; padding: 28px 18px 48px; background: #0b0b0b; color: #e9e9e9; font: 14px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 980px; margin: 0 auto; }
h1 { margin: 0 0 4px; font-size: 24px; letter-spacing: -0.02em; }
h2 { margin: 0 0 12px; font-size: 15px; color: #6fb0ff; }
.meta { margin: 0 0 16px; color: #8f8f8f; font-size: 11.5px; }
.card { margin: 0 0 14px; padding: 16px 18px; background: #1a1a1a; border: 1px solid #333; border-radius: 14px; }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; margin-bottom: 12px; }
.stat { padding: 10px 12px; background: #141414; border: 1px solid #2d2d2d; border-radius: 10px; }
.stat b { display: block; font-size: 20px; }
.stat span { color: #a9a9a9; font-size: 11.5px; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; min-width: 680px; }
th, td { padding: 8px 10px; text-align: left; vertical-align: top; border-top: 1px solid #2a2a2a; overflow-wrap: anywhere; }
th { color: #a9a9a9; font-size: 11.5px; font-weight: 600; border-top: none; }
.sub { margin-top: 3px; color: #9a9a9a; font-size: 11.5px; }
.batch-error-text { margin-top: 3px; color: #ff8a84; font-size: 11.5px; }
.batch-status { display: inline-block; padding: 2px 7px; border-radius: 6px; font-size: 10.5px; font-weight: 700; }
.batch-status.ok { color: #9be7bb; background: rgba(76, 175, 122, 0.18); }
.batch-status.error { color: #ff8a84; background: rgba(255, 93, 87, 0.15); }
code { padding: 1px 4px; background: #262626; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; overflow-wrap: anywhere; }
ul { margin: 6px 0; padding-left: 20px; }
li { margin: 2px 0; overflow-wrap: anywhere; }
.muted { color: #9a9a9a; }
.notice { margin: 10px 0 0; padding: 8px 10px; color: #cfe3ff; background: rgba(39, 122, 247, 0.14); border: 1px solid rgba(39, 122, 247, 0.4); border-radius: 9px; font-size: 12px; }
footer { margin-top: 18px; color: #777; font-size: 11px; text-align: center; }
@media print {
  body { background: #fff; color: #111; padding: 0; }
  .card, .stat { background: #fff; border-color: #ccc; break-inside: avoid; }
  h2 { color: #0b4fa8; }
  code { background: #f0f0f0; color: #111; }
  .meta, .sub, th, .muted, footer { color: #444; }
  .notice { color: #111; background: #eef4ff; }
}
`;
  return `<!doctype html>
<html lang="${esc(locale)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(data.meta.title)}</title>
<style>${style}</style>
</head>
<body>
<main>
<header>
<h1>${esc(data.meta.title)}</h1>
<p class="meta">${esc(data.meta.generatedAt)} · SmaliAtlas ${esc(data.meta.appVersion)}</p>
</header>
<section class="card">
<h2>${esc(L('batch.sec.summary'))}</h2>
<div class="stats">
  <div class="stat"><b>${esc(n(data.totals.files))}</b><span>${esc(L('batch.field.files'))}</span></div>
  <div class="stat"><b>${esc(n(data.totals.ok))}</b><span>${esc(L('batch.field.ok'))}</span></div>
  <div class="stat"><b>${esc(n(data.totals.error))}</b><span>${esc(L('batch.field.error'))}</span></div>
  <div class="stat"><b>${esc(n(data.totals.riskMax))}/100</b><span>${esc(L('batch.field.maxRisk'))}</span></div>
  <div class="stat"><b>${esc(n(data.totals.riskAverage))}/100</b><span>${esc(L('batch.field.averageRisk'))}</span></div>
  <div class="stat"><b>${esc(verdictText(data))}</b><span>${esc(L('batch.field.verdicts'))}</span></div>
</div>
<p class="notice">${esc(L('batch.disclaimer'))}</p>
</section>
<section class="card">
<h2>${esc(L('batch.sec.results'))}</h2>
${table}
</section>
<section class="card">
<h2>${esc(L('batch.sec.errors'))}</h2>
${errors}
</section>
<footer>${esc(data.meta.generatedAt)} · SmaliAtlas ${esc(data.meta.appVersion)}</footer>
</main>
</body>
</html>
`;
}

/** Builds a combined Markdown, JSON or standalone HTML report for batch results. */
export function buildBatchReport(
  results: readonly BatchItemResult[],
  format: BatchFormat,
  localeOrOptions: Locale | BatchReportOptions = {},
): string {
  const options: BatchReportOptions = typeof localeOrOptions === 'string' ? { locale: localeOrOptions } : localeOrOptions;
  const data = buildBatchData(results, options);
  if (format === 'json') return `${JSON.stringify(data, null, 2)}\n`;
  if (format === 'html') return buildHtml(data);
  return buildMarkdown(data);
}

/** Safe file name for a combined batch report. */
export function batchReportFileName(format: BatchFormat): string {
  return reportFileName('smaliatlas-batch', format);
}

/** Formats a result size for UI rows. */
export function formatBatchSize(size: number): string {
  return formatBytes(size);
}
