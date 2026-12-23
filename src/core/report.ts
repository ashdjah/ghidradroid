/**
 * Analysis report export: turns a Project into a bounded, self-contained
 * Markdown, JSON or HTML report. No network, no scripts in HTML, and all
 * dynamic text in HTML is escaped.
 */

import { formatBytes, type Project } from './analyze';
import type { ThreatReason } from './decoder';
import { formatNumber, getLocale, translate, type Locale, type MessageKey, type MessageVars } from '../i18n/locale';
import { decoderChain, decoderLabel, decoderNote, decoderReason } from '../i18n/decoder-text';

export type ReportFormat = 'markdown' | 'json' | 'html';

export interface ReportOptions {
  locale?: Locale;
  generatedAt?: number;
  appVersion?: string;
  title?: string;
  note?: string;
}

const MAX_FINDINGS = 200;
const MAX_EVIDENCE = 20;
const MAX_DECODER_ITEMS = 100;
const MAX_COMPONENTS = 500;
const MAX_PERMISSIONS = 500;
const MAX_NATIVE_LIBS = 400;
const MAX_WARNINGS = 100;
const MAX_VALUE_CHARS = 1500;
const MAX_NOTE_CHARS = 8000;

interface ReportSplit {
  name: string;
  role: string;
  size: number;
  dexCount: number;
  nativeLibs: number;
  packageName: string;
}

interface ReportComponent {
  kind: string;
  name: string;
  exported: boolean | null;
  enabled: boolean | null;
  launcher: boolean;
  intentActions: string[];
}

interface ReportFinding {
  title: string;
  severity: string;
  category: string;
  detail: string;
  evidence: string[];
  evidenceTotal: number;
}

interface ReportDecoderItem {
  kind: string;
  source: string;
  method: string;
  algorithm: string;
  chain: string[];
  key: string;
  value: string;
  matchedHash: string;
  severity: string;
  suspicious: boolean;
  reason: ThreatReason | null;
  indicators: string[];
}

interface ReportData {
  schema: 'smaliatlas-report/1';
  meta: {
    title: string;
    fileName: string;
    formatLabel: string;
    generatedAt: string;
    appVersion: string;
    locale: Locale;
  };
  file: {
    name: string;
    formatLabel: string;
    format: string;
    size: number;
    sizeText: string;
    arch: string;
    classes: number;
    methods: number;
    strings: number;
    dexFiles: number;
    durationMs: number;
    analyzedAt: string;
  };
  manifest: {
    packageName: string;
    appLabel: string;
    versionName: string;
    versionCode: number | null;
    compileSdk: string;
    minSdk: number | null;
    targetSdk: number | null;
    debuggable: boolean | null;
    allowBackup: boolean | null;
    usesCleartextTraffic: boolean | null;
    mainActivity: string;
    features: string[];
    usesLibraries: string[];
  } | null;
  permissions: string[];
  components: ReportComponent[];
  scan: {
    verdict: string;
    riskScore: number;
    stats: { critical: number; high: number; medium: number; low: number; info: number; total: number };
    scanned: { dexes: number; methodRefs: number; strings: number; nativeLibs: number };
    findings: ReportFinding[];
    findingsTotal: number;
    notes: string[];
  };
  decoder: {
    detected: string[];
    decodedCount: number;
    unresolvedCount: number;
    threatCount: number;
    hashCount: number;
    matchedHashCount: number;
    examinedStrings: number;
    examinedBytes: number;
    notes: string[];
    items: ReportDecoderItem[];
    itemsTotal: number;
  } | null;
  splits: ReportSplit[];
  nativeLibs: { path: string; abi: string; name: string; size: number }[];
  elf: {
    typeLabel: string;
    machineLabel: string;
    bits: number;
    endian: string;
    entry: string;
    functions: number;
    exportedFunctions: number;
    imports: number;
    needed: string[];
    nx: boolean | null;
    canary: boolean;
    relro: string;
    pie: boolean | null;
    stripped: boolean;
  } | null;
  annotation: { title: string; note: string };
  warnings: string[];
  truncation: {
    findings: boolean;
    decoderItems: boolean;
    components: boolean;
    permissions: boolean;
    nativeLibs: boolean;
    warnings: boolean;
  };
}

function clip(value: string, max: number): string {
  if (value.length <= max) return value;
  return `${value.slice(0, max)}…`;
}

function readSplits(project: Project): ReportSplit[] {
  const splits = project.apk?.splits;
  if (!Array.isArray(splits)) return [];
  return splits.map((s) => ({
    name: s.name,
    role: s.role,
    size: s.size,
    dexCount: s.dexCount,
    nativeLibs: s.nativeLibCount,
    packageName: s.packageName ?? '',
  }));
}

function defaultAppVersion(): string {
  return typeof __APP_VERSION__ === 'string' && __APP_VERSION__.length > 0 ? __APP_VERSION__ : 'unknown';
}

function isoTime(ms: number): string {
  const date = new Date(Number.isFinite(ms) ? ms : Date.now());
  return Number.isNaN(date.getTime()) ? new Date(0).toISOString() : date.toISOString();
}

function buildReportData(project: Project, options: ReportOptions, locale: Locale, generatedAt: number, appVersion: string): ReportData {
  const manifest = project.manifest;
  const permissionsAll = manifest?.permissions ?? [];
  const componentsAll = manifest?.components ?? [];
  const nativeLibsAll = project.apk?.nativeLibs ?? [];
  const scanFindingsAll = project.scan.findings;
  const decoder = project.decode;
  const decoderItemsAll = decoder?.items ?? [];
  const warningsAll = project.warnings;

  const findings: ReportFinding[] = scanFindingsAll.slice(0, MAX_FINDINGS).map((f) => ({
    title: f.title,
    severity: f.severity,
    category: f.category,
    detail: f.detail,
    evidence: f.evidence.slice(0, MAX_EVIDENCE),
    evidenceTotal: f.evidenceTotal ?? f.evidence.length,
  }));

  const decoderItems: ReportDecoderItem[] = decoderItemsAll.slice(0, MAX_DECODER_ITEMS).map((item) => ({
    kind: item.kind,
    source: item.source,
    method: item.method ?? '',
    algorithm: item.algorithm,
    chain: [...item.chain],
    key: clip(item.key ?? '', MAX_VALUE_CHARS),
    value: clip(item.value ?? '', MAX_VALUE_CHARS),
    matchedHash: clip(item.matchedHash ?? '', MAX_VALUE_CHARS),
    severity: item.severity,
    suspicious: item.suspicious,
    reason: item.reason,
    indicators: item.indicators.slice(0, 10),
  }));

  return {
    schema: 'smaliatlas-report/1',
    meta: {
      title: options.title?.trim() || translate(locale, 'report.doc.title'),
      fileName: project.name,
      formatLabel: project.formatLabel,
      generatedAt: isoTime(generatedAt),
      appVersion,
      locale,
    },
    file: {
      name: project.name,
      formatLabel: project.formatLabel,
      format: project.format,
      size: project.size,
      sizeText: formatBytes(project.size),
      arch: project.arch,
      classes: project.classes.length,
      methods: project.methods.size,
      strings: project.strings.length,
      dexFiles: project.dexes.length,
      durationMs: project.durationMs,
      analyzedAt: isoTime(project.analyzedAt),
    },
    manifest: manifest ? {
      packageName: manifest.packageName ?? '',
      appLabel: manifest.appLabel ?? '',
      versionName: manifest.versionName ?? '',
      versionCode: manifest.versionCode ?? null,
      compileSdk: manifest.compileSdk ?? '',
      minSdk: manifest.minSdk ?? null,
      targetSdk: manifest.targetSdk ?? null,
      debuggable: manifest.debuggable ?? null,
      allowBackup: manifest.allowBackup ?? null,
      usesCleartextTraffic: manifest.usesCleartextTraffic ?? null,
      mainActivity: manifest.mainActivity ?? '',
      features: [...manifest.features],
      usesLibraries: [...manifest.usesLibraries],
    } : null,
    permissions: permissionsAll.slice(0, MAX_PERMISSIONS),
    components: componentsAll.slice(0, MAX_COMPONENTS).map((c) => ({
      kind: c.kind,
      name: c.name,
      exported: c.exported,
      enabled: c.enabled,
      launcher: c.isLauncher,
      intentActions: [...c.intentActions],
    })),
    scan: {
      verdict: project.scan.verdict,
      riskScore: project.scan.riskScore,
      stats: { ...project.scan.stats },
      scanned: { ...project.scan.scanned },
      findings,
      findingsTotal: scanFindingsAll.length,
      notes: project.scan.notes.slice(0, 20),
    },
    decoder: decoder ? {
      detected: [...decoder.detected],
      decodedCount: decoder.decodedCount,
      unresolvedCount: decoder.unresolvedCount,
      threatCount: decoder.threatCount,
      hashCount: decoder.hashCount,
      matchedHashCount: decoder.matchedHashCount,
      examinedStrings: decoder.examinedStrings,
      examinedBytes: decoder.examinedBytes,
      notes: decoder.notes.slice(0, 20),
      items: decoderItems,
      itemsTotal: decoderItemsAll.length,
    } : null,
    splits: readSplits(project),
    nativeLibs: nativeLibsAll.slice(0, MAX_NATIVE_LIBS).map((l) => ({ path: l.path, abi: l.abi, name: l.name, size: l.size })),
    elf: project.elf ? {
      typeLabel: project.elf.typeLabel,
      machineLabel: project.elf.machineLabel,
      bits: project.elf.bits,
      endian: project.elf.endian,
      entry: `0x${project.elf.entry.toString(16)}`,
      functions: project.elf.functions.length,
      exportedFunctions: project.elf.functions.filter((f) => f.exported).length,
      imports: project.elf.imports.length,
      needed: [...project.elf.needed],
      nx: project.elf.security.nx,
      canary: project.elf.security.canary,
      relro: project.elf.security.relro,
      pie: project.elf.security.pie,
      stripped: project.elf.security.stripped,
    } : null,
    annotation: {
      title: clip((options.title ?? '').trim(), 240),
      note: clip((options.note ?? '').trim(), MAX_NOTE_CHARS),
    },
    warnings: warningsAll.slice(0, MAX_WARNINGS),
    truncation: {
      findings: scanFindingsAll.length > MAX_FINDINGS,
      decoderItems: decoderItemsAll.length > MAX_DECODER_ITEMS,
      components: componentsAll.length > MAX_COMPONENTS,
      permissions: permissionsAll.length > MAX_PERMISSIONS,
      nativeLibs: nativeLibsAll.length > MAX_NATIVE_LIBS,
      warnings: warningsAll.length > MAX_WARNINGS,
    },
  };
}

type Label = (key: MessageKey, vars?: MessageVars) => string;

function tri(value: boolean | null | undefined, label: Label): string {
  if (value === null || value === undefined) return label('report.value.unknown');
  return value ? label('report.value.yes') : label('report.value.no');
}

function fmtNumber(value: number, locale: Locale): string {
  return formatNumber(value, locale);
}

function markdownCode(text: string): string {
  const cleaned = text.replace(/`/g, "'").replace(/\r?\n/g, ' ');
  return `\`${cleaned}\``;
}

function markdownCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function buildMarkdown(data: ReportData): string {
  const locale = data.meta.locale;
  const L: Label = (key, vars) => translate(locale, key, vars);
  const n = (value: number): string => fmtNumber(value, locale);
  const out: string[] = [];
  const blank = (): void => { if (out.length > 0 && out[out.length - 1] !== '') out.push(''); };
  const line = (text = ''): void => { out.push(text); };
  const bullet = (label: string, value: string): void => { line(`- **${label}:** ${value}`); };
  const section = (key: MessageKey): void => { blank(); line(`## ${L(key)}`); line(); };

  line(`# ${data.meta.title} — ${data.file.name}`);
  line();
  line(`_${data.meta.formatLabel} · ${data.file.sizeText} · ${data.meta.generatedAt}_`);
  line();
  bullet(L('report.field.generatedAt'), data.meta.generatedAt);
  bullet(L('report.field.appVersion'), data.meta.appVersion);

  section('report.sec.overview');
  bullet(L('report.field.fileName'), markdownCode(data.file.name));
  bullet(L('report.field.format'), data.file.formatLabel);
  bullet(L('report.field.size'), `${data.file.sizeText} (${n(data.file.size)} B)`);
  bullet(L('report.field.arch'), data.file.arch);
  bullet(L('report.field.classes'), n(data.file.classes));
  bullet(L('report.field.methods'), n(data.file.methods));
  bullet(L('report.field.strings'), n(data.file.strings));
  bullet(L('report.field.dexFiles'), n(data.file.dexFiles));
  bullet(L('report.field.duration'), `${n(data.file.durationMs)} ms`);
  if (data.warnings.length === 0) {
    bullet(L('report.field.warnings'), L('report.warnings.empty'));
  }

  if (data.manifest) {
    const m = data.manifest;
    section('report.sec.manifest');
    bullet(L('report.field.package'), markdownCode(m.packageName || '—'));
    bullet(L('report.field.appLabel'), m.appLabel || '—');
    bullet(L('report.field.versionName'), m.versionName || '—');
    bullet(L('report.field.versionCode'), m.versionCode === null ? '—' : n(m.versionCode));
    bullet(L('report.field.compileSdk'), m.compileSdk || '—');
    bullet(L('report.field.minSdk'), m.minSdk === null ? '—' : n(m.minSdk));
    bullet(L('report.field.targetSdk'), m.targetSdk === null ? '—' : n(m.targetSdk));
    bullet(L('report.field.debuggable'), tri(m.debuggable, L));
    bullet(L('report.field.allowBackup'), tri(m.allowBackup, L));
    bullet(L('report.field.cleartext'), tri(m.usesCleartextTraffic, L));
    if (m.mainActivity) bullet(L('report.field.mainActivity'), markdownCode(m.mainActivity));
    if (m.features.length > 0) bullet(L('report.field.features'), m.features.map(markdownCode).join(', '));
    if (m.usesLibraries.length > 0) bullet(L('report.field.usesLibraries'), m.usesLibraries.map(markdownCode).join(', '));

    section('report.sec.permissions');
    if (data.permissions.length === 0) {
      line(L('report.value.none'));
    } else {
      for (const p of data.permissions) line(`- ${markdownCode(p)}`);
      if (data.truncation.permissions) {
        blank();
        line(`_${L('report.truncated', { shown: n(data.permissions.length), total: `${n(data.permissions.length)}+` })}_`);
      }
    }

    section('report.sec.components');
    if (data.components.length === 0) {
      line(L('report.components.empty'));
    } else {
      for (const c of data.components) {
        const flags = [
          c.kind,
          `${L('report.field.exported')}: ${tri(c.exported, L)}`,
          ...(c.launcher ? [L('report.field.launcher')] : []),
          ...(c.enabled === false ? [`${L('report.field.enabled')}: ${L('report.value.no')}`] : []),
        ];
        line(`- ${markdownCode(c.name)} — ${flags.join(' · ')}`);
        if (c.intentActions.length > 0) {
          line(`  - ${L('report.field.actions')}: ${c.intentActions.map(markdownCode).join(', ')}`);
        }
      }
      if (data.truncation.components) {
        blank();
        line(`_${L('report.truncated', { shown: n(data.components.length), total: `${n(data.components.length)}+` })}_`);
      }
    }
  } else {
    section('report.sec.permissions');
    line(L('report.value.none'));
  }

  section('report.sec.scan');
  bullet(L('report.field.verdict'), `${data.scan.verdict} · ${L('report.field.riskScore')}: ${n(data.scan.riskScore)}/100`);
  bullet(L('report.field.findings'), n(data.scan.findingsTotal));
  bullet(
    L('report.field.scanned'),
    L('report.scan.scanned', {
      dexes: n(data.scan.scanned.dexes),
      methods: n(data.scan.scanned.methodRefs),
      strings: n(data.scan.scanned.strings),
      libs: n(data.scan.scanned.nativeLibs),
    }),
  );
  line();
  line(`_${L('report.scan.disclaimer')}_`);
  line();
  line(L('report.scan.stats', {
    critical: n(data.scan.stats.critical),
    high: n(data.scan.stats.high),
    medium: n(data.scan.stats.medium),
    low: n(data.scan.stats.low),
    info: n(data.scan.stats.info),
  }));
  blank();
  if (data.scan.findings.length === 0) {
    line(L('report.scan.noFindings'));
  } else {
    for (const f of data.scan.findings) {
      line(`### [${f.severity.toUpperCase()}] ${f.title}`);
      line();
      bullet(L('report.field.category'), f.category);
      bullet(L('report.field.detail'), markdownCell(f.detail));
      if (f.evidence.length > 0) {
        bullet(L('report.field.evidence'), n(f.evidenceTotal));
        for (const e of f.evidence) line(`  - ${markdownCode(e)}`);
      }
      line();
    }
    if (data.truncation.findings) {
      line(`_${L('report.truncated', { shown: n(data.scan.findings.length), total: n(data.scan.findingsTotal) })}_`);
      line();
    }
  }
  if (data.scan.notes.length > 0) {
    for (const note of data.scan.notes) line(`- ${markdownCell(note)}`);
    blank();
  }

  if (data.decoder) {
    const d = data.decoder;
    section('report.sec.decoder');
    const detected = d.detected.length > 0
      ? d.detected.map((id) => decoderLabel(locale, id)).join(', ')
      : L('report.value.none');
    line(`- ${L('report.decoder.detected', { list: detected })}`);
    line(`- ${L('report.decoder.counts', {
      decoded: n(d.decodedCount),
      unresolved: n(d.unresolvedCount),
      threats: n(d.threatCount),
      hashes: n(d.hashCount),
    })}`);
    line(`- ${L('report.decoder.examined', { strings: n(d.examinedStrings), bytes: n(d.examinedBytes) })}`);
    for (const code of d.notes) line(`- ${markdownCell(decoderNote(locale, code))}`);
    line();
    if (d.items.length === 0) {
      line(L('report.decoder.empty'));
    } else {
      for (const item of d.items) {
        const label = decoderLabel(locale, item.algorithm);
        line(`### ${item.suspicious ? '[!] ' : ''}${label} · ${item.kind}`);
        line();
        bullet(L('report.field.scheme'), decoderChain(locale, item.chain));
        bullet(L('report.field.source'), item.method ? `${item.source} · ${markdownCode(item.method)}` : item.source);
        if (item.key) bullet(L('report.field.key'), markdownCode(item.key));
        if (item.value) bullet(L('report.field.value'), markdownCode(item.value));
        if (item.matchedHash) bullet(L('report.field.matchedHash'), markdownCode(item.matchedHash));
        if (item.reason) bullet(L('report.field.reason'), decoderReason(locale, item.reason));
        if (item.indicators.length > 0) bullet(L('report.field.indicators'), item.indicators.map(markdownCode).join(', '));
        line();
      }
      if (data.truncation.decoderItems) {
        line(`_${L('report.truncated', { shown: n(d.items.length), total: n(d.itemsTotal) })}_`);
        line();
      }
    }
  }

  if (data.splits.length > 0) {
    section('report.sec.splits');
    for (const s of data.splits) {
      const parts = [
        s.role || '—',
        formatBytes(s.size),
        `${n(s.dexCount)} DEX`,
        `${n(s.nativeLibs)} ${L('report.sec.nativeLibs')}`,
      ];
      line(`- ${markdownCode(s.name)} — ${parts.join(' · ')}`);
    }
  }

  if (data.nativeLibs.length > 0) {
    section('report.sec.nativeLibs');
    for (const lib of data.nativeLibs) {
      line(`- ${markdownCode(lib.path)} — ${lib.abi} · ${formatBytes(lib.size)}`);
    }
    if (data.truncation.nativeLibs) {
      blank();
      line(`_${L('report.truncated', { shown: n(data.nativeLibs.length), total: `${n(data.nativeLibs.length)}+` })}_`);
    }
  }

  if (data.elf) {
    const e = data.elf;
    section('report.sec.elf');
    bullet(L('report.field.type'), e.typeLabel);
    bullet(L('report.field.machine'), `${e.machineLabel} · ${n(e.bits)}-bit`);
    bullet(L('report.field.endian'), e.endian);
    bullet(L('report.field.entry'), markdownCode(e.entry));
    bullet(L('report.field.imports'), n(e.imports));
    bullet(L('report.field.exports'), n(e.exportedFunctions));
    bullet(L('report.field.nx'), tri(e.nx, L));
    bullet(L('report.field.canary'), tri(e.canary, L));
    bullet(L('report.field.relro'), e.relro);
    bullet(L('report.field.pie'), tri(e.pie, L));
  }

  if (data.warnings.length > 0) {
    section('report.sec.warnings');
    for (const w of data.warnings) line(`- ${markdownCell(w)}`);
    if (data.truncation.warnings) {
      blank();
      line(`_${L('report.truncated', { shown: n(data.warnings.length), total: `${n(data.warnings.length)}+` })}_`);
    }
  }

  if (data.annotation.title || data.annotation.note) {
    section('report.sec.notes');
    if (data.annotation.title) line(`**${L('report.annotation.title')}:** ${markdownCell(data.annotation.title)}`);
    if (data.annotation.note) {
      line();
      line(`**${L('report.annotation.note')}:**`);
      line();
      for (const l of data.annotation.note.split(/\r?\n/)) line(l);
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

function buildHtml(data: ReportData): string {
  const locale = data.meta.locale;
  const L: Label = (key, vars) => translate(locale, key, vars);
  const n = (value: number): string => fmtNumber(value, locale);
  const esc = escapeHtml;
  const tr = (label: string, valueHtml: string): string => `<tr><th>${esc(label)}</th><td>${valueHtml}</td></tr>`;
  const facts = (rows: string[]): string => `<table class="facts">${rows.join('')}</table>`;
  const list = (items: string[], mono = false): string => (
    items.length === 0 ? '' : `<ul${mono ? ' class="mono"' : ''}>${items.map((i) => `<li>${i}</li>`).join('')}</ul>`
  );
  const code = (text: string): string => `<code>${esc(text)}</code>`;
  const card = (title: string, body: string): string => `<section class="card"><h2>${esc(title)}</h2>${body}</section>`;
  const none = `<p class="muted">${esc(L('report.value.none'))}</p>`;
  const truncated = (shown: number, total: number | string): string => (
    `<p class="muted small">${esc(L('report.truncated', { shown: n(shown), total: typeof total === 'number' ? n(total) : total }))}</p>`
  );

  const sections: string[] = [];

  sections.push(card(L('report.sec.overview'), facts([
    tr(L('report.field.fileName'), code(data.file.name)),
    tr(L('report.field.format'), esc(data.file.formatLabel)),
    tr(L('report.field.size'), `${esc(data.file.sizeText)} (${esc(n(data.file.size))} B)`),
    tr(L('report.field.arch'), esc(data.file.arch)),
    tr(L('report.field.classes'), esc(n(data.file.classes))),
    tr(L('report.field.methods'), esc(n(data.file.methods))),
    tr(L('report.field.strings'), esc(n(data.file.strings))),
    tr(L('report.field.dexFiles'), esc(n(data.file.dexFiles))),
    tr(L('report.field.duration'), `${esc(n(data.file.durationMs))} ms`),
    tr(L('report.field.generatedAt'), esc(data.meta.generatedAt)),
    tr(L('report.field.appVersion'), esc(data.meta.appVersion)),
  ])));

  if (data.manifest) {
    const m = data.manifest;
    sections.push(card(L('report.sec.manifest'), facts([
      tr(L('report.field.package'), code(m.packageName || '—')),
      tr(L('report.field.appLabel'), esc(m.appLabel || '—')),
      tr(L('report.field.versionName'), esc(m.versionName || '—')),
      tr(L('report.field.versionCode'), esc(m.versionCode === null ? '—' : n(m.versionCode))),
      tr(L('report.field.compileSdk'), esc(m.compileSdk || '—')),
      tr(L('report.field.minSdk'), esc(m.minSdk === null ? '—' : n(m.minSdk))),
      tr(L('report.field.targetSdk'), esc(m.targetSdk === null ? '—' : n(m.targetSdk))),
      tr(L('report.field.debuggable'), esc(tri(m.debuggable, L))),
      tr(L('report.field.allowBackup'), esc(tri(m.allowBackup, L))),
      tr(L('report.field.cleartext'), esc(tri(m.usesCleartextTraffic, L))),
      ...(m.mainActivity ? [tr(L('report.field.mainActivity'), code(m.mainActivity))] : []),
      ...(m.features.length > 0 ? [tr(L('report.field.features'), m.features.map(code).join(', '))] : []),
      ...(m.usesLibraries.length > 0 ? [tr(L('report.field.usesLibraries'), m.usesLibraries.map(code).join(', '))] : []),
    ])));

    const permBody = data.permissions.length === 0
      ? none
      : `${list(data.permissions.map(code), true)}${data.truncation.permissions ? truncated(data.permissions.length, `${n(data.permissions.length)}+`) : ''}`;
    sections.push(card(L('report.sec.permissions'), permBody));

    const compBody = data.components.length === 0
      ? `<p class="muted">${esc(L('report.components.empty'))}</p>`
      : `${data.components.map((c) => {
        const meta = [
          c.kind,
          `${L('report.field.exported')}: ${tri(c.exported, L)}`,
          ...(c.launcher ? [L('report.field.launcher')] : []),
          ...(c.enabled === false ? [`${L('report.field.enabled')}: ${L('report.value.no')}`] : []),
        ].join(' · ');
        const actions = c.intentActions.length > 0
          ? `<div class="sub">${esc(L('report.field.actions'))}: ${c.intentActions.map(code).join(', ')}</div>`
          : '';
        return `<div class="item"><div>${code(c.name)} <span class="muted small">— ${esc(meta)}</span></div>${actions}</div>`;
      }).join('')}${data.truncation.components ? truncated(data.components.length, `${n(data.components.length)}+`) : ''}`;
    sections.push(card(L('report.sec.components'), compBody));
  } else {
    sections.push(card(L('report.sec.permissions'), none));
  }

  const findingHtml = data.scan.findings.length === 0
    ? `<p class="muted">${esc(L('report.scan.noFindings'))}</p>`
    : data.scan.findings.map((f) => `
      <article class="finding sev-${esc(f.severity)}">
        <h3><span class="badge">${esc(f.severity.toUpperCase())}</span> ${esc(f.title)}</h3>
        <p class="small muted">${esc(L('report.field.category'))}: ${esc(f.category)}</p>
        <p>${esc(f.detail)}</p>
        ${f.evidence.length > 0
    ? `<details><summary>${esc(L('report.field.evidence'))} (${esc(n(f.evidenceTotal))})</summary><ul class="mono">${f.evidence.map((e) => `<li>${esc(e)}</li>`).join('')}</ul></details>`
    : ''}
      </article>`).join('');
  const scanBody = `${facts([
    tr(L('report.field.verdict'), `${esc(data.scan.verdict)} · ${esc(L('report.field.riskScore'))}: ${esc(n(data.scan.riskScore))}/100`),
    tr(L('report.field.findings'), `${esc(n(data.scan.findingsTotal))} · ${esc(L('report.scan.stats', {
      critical: n(data.scan.stats.critical),
      high: n(data.scan.stats.high),
      medium: n(data.scan.stats.medium),
      low: n(data.scan.stats.low),
      info: n(data.scan.stats.info),
    }))}`),
    tr(L('report.field.scanned'), esc(L('report.scan.scanned', {
      dexes: n(data.scan.scanned.dexes),
      methods: n(data.scan.scanned.methodRefs),
      strings: n(data.scan.scanned.strings),
      libs: n(data.scan.scanned.nativeLibs),
    }))),
  ])}<p class="notice">${esc(L('report.scan.disclaimer'))}</p>${findingHtml}${data.truncation.findings ? truncated(data.scan.findings.length, data.scan.findingsTotal) : ''}${data.scan.notes.length > 0 ? list(data.scan.notes.map(esc), false) : ''}`;
  sections.push(card(L('report.sec.scan'), scanBody));

  if (data.decoder) {
    const d = data.decoder;
    const detected = d.detected.length > 0 ? d.detected.map((id) => decoderLabel(locale, id)).join(', ') : L('report.value.none');
    const itemsHtml = d.items.length === 0
      ? `<p class="muted">${esc(L('report.decoder.empty'))}</p>`
      : d.items.map((item) => {
        const rows = [
          tr(L('report.field.scheme'), esc(decoderChain(locale, item.chain))),
          tr(L('report.field.source'), esc(item.source) + (item.method ? ` · ${code(item.method)}` : '')),
          ...(item.key ? [tr(L('report.field.key'), code(item.key))] : []),
          ...(item.value ? [tr(L('report.field.value'), code(item.value))] : []),
          ...(item.matchedHash ? [tr(L('report.field.matchedHash'), code(item.matchedHash))] : []),
          ...(item.reason ? [tr(L('report.field.reason'), esc(decoderReason(locale, item.reason)))] : []),
          ...(item.indicators.length > 0 ? [tr(L('report.field.indicators'), item.indicators.map(code).join(', '))] : []),
        ];
        return `<article class="finding${item.suspicious ? ' suspicious' : ''}"><h3>${item.suspicious ? '[!] ' : ''}${esc(decoderLabel(locale, item.algorithm))} · ${esc(item.kind)}</h3>${facts(rows)}</article>`;
      }).join('');
    const decBody = `<p>${esc(L('report.decoder.detected', { list: detected }))}</p>
      <p>${esc(L('report.decoder.counts', {
        decoded: n(d.decodedCount),
        unresolved: n(d.unresolvedCount),
        threats: n(d.threatCount),
        hashes: n(d.hashCount),
      }))}</p>
      <p>${esc(L('report.decoder.examined', { strings: n(d.examinedStrings), bytes: n(d.examinedBytes) }))}</p>
      ${d.notes.length > 0 ? list(d.notes.map((note) => esc(decoderNote(locale, note))), false) : ''}${itemsHtml}${data.truncation.decoderItems ? truncated(d.items.length, d.itemsTotal) : ''}`;
    sections.push(card(L('report.sec.decoder'), decBody));
  }

  if (data.splits.length > 0) {
    const items = data.splits.map((s) => {
      const parts = [s.role || '—', formatBytes(s.size), `${n(s.dexCount)} DEX`, `${n(s.nativeLibs)} ${L('report.sec.nativeLibs')}`];
      return `${code(s.name)} — ${esc(parts.join(' · '))}`;
    });
    sections.push(card(L('report.sec.splits'), list(items)));
  }

  if (data.nativeLibs.length > 0) {
    const items = data.nativeLibs.map((lib) => `${code(lib.path)} — ${esc(`${lib.abi} · ${formatBytes(lib.size)}`)}`);
    sections.push(card(L('report.sec.nativeLibs'), `${list(items)}${data.truncation.nativeLibs ? truncated(data.nativeLibs.length, `${n(data.nativeLibs.length)}+`) : ''}`));
  }

  if (data.elf) {
    const e = data.elf;
    sections.push(card(L('report.sec.elf'), facts([
      tr(L('report.field.type'), esc(e.typeLabel)),
      tr(L('report.field.machine'), esc(`${e.machineLabel} · ${n(e.bits)}-bit`)),
      tr(L('report.field.endian'), esc(e.endian)),
      tr(L('report.field.entry'), code(e.entry)),
      tr(L('report.field.imports'), esc(n(e.imports))),
      tr(L('report.field.exports'), esc(n(e.exportedFunctions))),
      tr(L('report.field.nx'), esc(tri(e.nx, L))),
      tr(L('report.field.canary'), esc(tri(e.canary, L))),
      tr(L('report.field.relro'), esc(e.relro)),
      tr(L('report.field.pie'), esc(tri(e.pie, L))),
    ])));
  }

  if (data.warnings.length > 0) {
    sections.push(card(L('report.sec.warnings'), `${list(data.warnings.map(esc))}${data.truncation.warnings ? truncated(data.warnings.length, `${n(data.warnings.length)}+`) : ''}`));
  }

  if (data.annotation.title || data.annotation.note) {
    const body = `${data.annotation.title ? `<p><strong>${esc(L('report.annotation.title'))}:</strong> ${esc(data.annotation.title)}</p>` : ''}${data.annotation.note ? `<pre class="note">${esc(data.annotation.note)}</pre>` : ''}`;
    sections.push(card(L('report.sec.notes'), body));
  }

  const style = `
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; padding: 28px 18px 48px; background: #0b0b0b; color: #e9e9e9; font: 14px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 920px; margin: 0 auto; }
header { margin-bottom: 18px; }
h1 { margin: 0 0 4px; font-size: 24px; letter-spacing: -0.02em; }
h2 { margin: 0 0 12px; font-size: 15px; color: #6fb0ff; letter-spacing: 0.01em; }
h3 { margin: 0 0 6px; font-size: 13.5px; }
.subtitle { margin: 0; color: #a9a9a9; font-size: 12.5px; }
.meta { margin: 4px 0 0; color: #8f8f8f; font-size: 11.5px; }
.card { margin: 0 0 14px; padding: 16px 18px; background: #1a1a1a; border: 1px solid #333; border-radius: 14px; }
.facts { width: 100%; border-collapse: collapse; }
.facts th { width: 34%; padding: 4px 10px 4px 0; text-align: left; vertical-align: top; font-weight: 600; color: #a9a9a9; font-size: 12px; }
.facts td { padding: 4px 0; vertical-align: top; overflow-wrap: anywhere; }
code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
code { padding: 1px 4px; background: #262626; border-radius: 4px; overflow-wrap: anywhere; }
ul { margin: 6px 0; padding-left: 20px; }
li { margin: 2px 0; overflow-wrap: anywhere; }
.muted { color: #9a9a9a; }
.small { font-size: 11.5px; }
.notice { margin: 10px 0; padding: 8px 10px; color: #cfe3ff; background: rgba(39, 122, 247, 0.14); border: 1px solid rgba(39, 122, 247, 0.4); border-radius: 9px; font-size: 12px; }
.finding { margin: 12px 0 0; padding: 11px 12px; background: #141414; border: 1px solid #2d2d2d; border-left: 3px solid #555; border-radius: 10px; }
.finding.sev-critical { border-left-color: #ff5d57; }
.finding.sev-high { border-left-color: #ff8a5c; }
.finding.sev-medium { border-left-color: #e8c25a; }
.finding.sev-low { border-left-color: #5daaff; }
.finding.suspicious { border-left-color: #ff5d57; }
.finding p { margin: 4px 0; overflow-wrap: anywhere; }
.badge { display: inline-block; padding: 1px 6px; font-size: 10px; font-weight: 700; letter-spacing: 0.04em; color: #0b0b0b; background: #a9a9a9; border-radius: 5px; }
.sev-critical .badge { background: #ff5d57; }
.sev-high .badge { background: #ff8a5c; }
.sev-medium .badge { background: #e8c25a; }
.sev-low .badge { background: #5daaff; }
details { margin-top: 6px; }
summary { cursor: pointer; color: #a9a9a9; font-size: 12px; }
.item { padding: 6px 0; border-top: 1px solid #2a2a2a; overflow-wrap: anywhere; }
.item:first-of-type { border-top: none; }
.sub { margin-top: 2px; color: #a9a9a9; font-size: 11.5px; }
pre.note { margin: 6px 0 0; padding: 10px 12px; white-space: pre-wrap; overflow-wrap: anywhere; font: inherit; background: #141414; border: 1px solid #2d2d2d; border-radius: 9px; }
footer { margin-top: 18px; color: #777; font-size: 11px; text-align: center; }
@media print {
  body { background: #fff; color: #111; padding: 0; }
  .card, .finding { background: #fff; border-color: #ccc; break-inside: avoid; }
  h2 { color: #0b4fa8; }
  code { background: #f0f0f0; color: #111; }
  .muted, .subtitle, .meta, .facts th, .sub, footer { color: #444; }
  .notice { color: #111; background: #eef4ff; }
}
`;

  const html = `<!doctype html>
<html lang="${esc(locale)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(`${data.meta.title} — ${data.file.name}`)}</title>
<style>${style}</style>
</head>
<body>
<main>
<header>
<h1>${esc(data.meta.title)} — ${esc(data.file.name)}</h1>
<p class="subtitle">${esc(data.file.formatLabel)} · ${esc(data.file.sizeText)}</p>
<p class="meta">${esc(L('report.html.subtitle'))} · ${esc(data.meta.generatedAt)} · SmaliAtlas ${esc(data.meta.appVersion)}</p>
</header>
${sections.join('\n')}
<footer>${esc(data.meta.generatedAt)} · SmaliAtlas ${esc(data.meta.appVersion)}</footer>
</main>
</body>
</html>
`;
  return html;
}

/** Builds a bounded analysis report for a project in Markdown, JSON or standalone HTML. */
export function buildAnalysisReport(project: Project, format: ReportFormat, options: ReportOptions = {}): string {
  const locale = options.locale ?? getLocale();
  const generatedAt = options.generatedAt ?? Date.now();
  const appVersion = options.appVersion?.trim() || defaultAppVersion();
  const data = buildReportData(project, options, locale, generatedAt, appVersion);
  if (format === 'json') return `${JSON.stringify(data, null, 2)}\n`;
  if (format === 'html') return buildHtml(data);
  return buildMarkdown(data);
}

/** Safe file name for a project report, for example `demo.apk.report.md`. */
export function reportFileName(projectName: string, format: ReportFormat): string {
  const ext = format === 'markdown' ? 'md' : format;
  const cleaned = projectName
    .replace(/[^A-Za-z0-9._-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 60);
  const base = cleaned.length > 0 ? cleaned : 'report';
  return `${base}.report.${ext}`;
}
