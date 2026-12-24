/**
 * Builds a bounded, readable snapshot of the SmaliAtlas analysis outputs for
 * the BYOK AI chat. Everything here comes from already parsed project data;
 * no network, file or DOM access happens in this module.
 */

import { formatBytes, type Project } from './analyze';
import type { FileAnnotation } from './annotations';
import type { ApkSigningInfo } from './certificate';
import { buildMethodListing } from './dex';
import { decompileMethod } from './decompiler';
import { summarizeElfFunction } from './elf-summary';
import { summarizeMethod } from './method-summary';
import { buildPermissionEvidence } from './permission-evidence';
import type { ElfRelocationReport } from './relocs';
import type { ResourceTableReport } from './resource-table';
import type { Locale } from '../i18n/locale';

export const MAX_AI_CONTEXT_CHARS = 64_000;
/** Larger budget for the focused AI view on the Code tab so the selected code fits. */
export const AI_CODE_INSIGHT_MAX_CHARS = 96_000;

export interface AiContextOptions {
  locale?: Locale;
  view?: string;
  selectedKey?: string | null;
  annotation?: FileAnnotation;
  maxChars?: number;
  /** Lazily loaded signing data; `null` means loading was attempted and failed. */
  signing?: ApkSigningInfo | null;
  /** Lazily loaded resource table; `null` means loading was attempted and failed. */
  resources?: ResourceTableReport | null;
  /** ELF relocation table for native projects; `null` means unavailable. */
  relocations?: ElfRelocationReport | null;
  /** Disassembly of the selected ELF function, when available. */
  elfDisasm?: string;
  /** Pseudo-code of the selected ELF function, when available. */
  elfPseudo?: string;
}

interface ContextSection {
  title: string;
  body: string;
  minBody: number;
  maxBody: number;
}

function oneLine(text: string, max: number): string {
  const clean = text.replace(/\s+/g, ' ').trim();
  return clean.length > max ? `${clean.slice(0, Math.max(0, max - 1))}…` : clean;
}

function block(text: string, max: number): string {
  const clean = text.replace(/\r/g, '');
  return clean.length > max ? `${clean.slice(0, Math.max(0, max - 1))}\n…` : clean;
}

function tri(value: boolean | null | undefined): string {
  return value === null || value === undefined ? 'unknown' : value ? 'yes' : 'no';
}

function selectedMethodSection(project: Project, key: string, locale: Locale): { body: string; min: number; max: number } | null {
  const info = project.methods.get(key);
  if (!info) return null;
  const dex = project.dexes.find((d) => d.index === info.dexIndex) ?? project.dexes[0];
  if (!dex) return null;
  const decomp = decompileMethod(dex, info.method);
  const listing = buildMethodListing(dex, info.method);
  const lines: string[] = [
    `ref: ${info.ref}`,
    `class: ${info.className}`,
    `label: ${info.label}`,
    `signature: ${oneLine(decomp.signature, 400)}`,
  ];
  if (info.hasCode) {
    const summary = summarizeMethod(dex, info.method, decomp, project.xrefs.byFrom.get(info.key) ?? []);
    lines.push(
      '',
      '### Heuristic method summary ("What it does")',
      `kind: ${summary.kind}`,
      `categories: ${summary.categories.join(', ') || 'none'}`,
      `return: ${summary.returnType}; return points: ${summary.returnPoints}; branches: ${summary.branches}; loops: ${summary.loops}; switches: ${summary.switches}; throws: ${summary.throws}; handlers: ${summary.handlers}`,
    );
    if (summary.signals.length > 0) {
      lines.push('signals:');
      for (const signal of summary.signals.slice(0, 16)) {
        const evidence = signal.evidence.slice(0, 5).map((item) => oneLine(item, 140)).join('; ');
        lines.push(`- [${signal.severity}] ${signal.title[locale]}: ${oneLine(signal.detail[locale], 500)}${evidence ? ` | evidence: ${evidence}` : ''}`);
      }
      if (summary.signals.length > 16) lines.push(`- (+${summary.signals.length - 16} more signals)`);
    }
    if (summary.chains.length > 0) {
      lines.push('behavior chains:');
      for (const chain of summary.chains.slice(0, 8)) {
        const steps = chain.steps.map((step) => {
          const evidence = step.evidence.slice(0, 3).map((item) => oneLine(item, 100)).join('; ');
          return `${step.kind}: ${step.label[locale]}${evidence ? ` [${evidence}]` : ''}`;
        }).join(' -> ');
        lines.push(`- [${chain.severity}] ${chain.title[locale]}: ${steps}`);
      }
    }
    if (summary.apiCalls.length > 0) {
      lines.push(`api calls: ${summary.apiCalls.slice(0, 18).map((call) => `${call.label} ×${call.count}`).join(', ')}`);
    }
    if (summary.projectCalls.length > 0) {
      lines.push(`project calls: ${summary.projectCalls.slice(0, 12).map((call) => `${call.label} ×${call.count}`).join(', ')}`);
    }
    if (summary.fields.length > 0) {
      lines.push(`fields: ${summary.fields.slice(0, 16).map((field) => `${field.label} ×${field.count}`).join(', ')}`);
    }
    if (summary.params.length > 0) {
      lines.push(`params: ${summary.params.map((param) => `${param.type} ${param.name}${param.used ? '' : ' (unused)'}`).join(', ')}`);
    }
    if (summary.literals.length > 0) {
      lines.push(`literals: ${summary.literals.slice(0, 12).map((literal) => `"${oneLine(literal, 120)}"`).join(', ')}`);
    }
  }
  const decompiled = [decomp.signature, ...decomp.lines.map((line) => `${'  '.repeat(line.depth)}${line.text}`)].join('\n');
  lines.push('', '### Pseudo-Java (heuristic decompiler)', '```', block(decompiled, 20_000), '```');
  const smali = [...listing.header, ...listing.lines.map((line) => line.text), ...listing.footer].join('\n');
  lines.push('', '### Smali listing (bounded)', '```', block(smali, 10_000), '```');
  return { body: lines.join('\n'), min: 600, max: 30_000 };
}

function selectedElfSection(
  project: Project,
  key: string,
  locale: Locale,
  disasm: string | undefined,
  pseudo: string | undefined,
): { body: string; min: number; max: number } | null {
  const fn = project.elf?.functionByKey.get(key);
  if (!fn) return null;
  const summary = summarizeElfFunction(project, fn);
  const callers = (project.xrefs.byTarget.get(fn.key) ?? []).filter((xref) => xref.kind === 'call');
  const callees = (project.xrefs.byFrom.get(fn.key) ?? []).filter((xref) => xref.kind === 'call');
  const lines: string[] = [
    `name: ${fn.name || `sub_${fn.addr.toString(16)}`}`,
    `address: 0x${fn.addr.toString(16)}; size: ${fn.size} B; section: ${fn.section ?? 'unknown'}; exported: ${tri(fn.exported)}`,
    `callers: ${callers.length}; callees: ${callees.length}`,
    `callees: ${summary.facts.callees.join(', ') || 'none'}`,
    `dangerous/import hints: ${summary.facts.imports.join(', ') || 'none'}`,
    `strings in range: ${summary.facts.strings.map((value) => `"${oneLine(value, 120)}"`).join(', ') || 'none'}`,
  ];
  if (summary.facts.jni) lines.push(`JNI: ${summary.facts.jni.className}.${summary.facts.jni.methodName}`);
  if (summary.signals.length > 0) {
    lines.push('ELF summary signals:');
    for (const signal of summary.signals.slice(0, 10)) {
      const evidence = signal.evidence.slice(0, 4).map((item) => oneLine(item, 120)).join('; ');
      lines.push(`- [${signal.severity}] ${signal.title[locale]}: ${oneLine(signal.detail[locale], 450)}${evidence ? ` | evidence: ${evidence}` : ''}`);
    }
  }
  if (disasm) lines.push('', '### Disassembly (bounded)', '```', block(disasm, 12_000), '```');
  if (pseudo) lines.push('', '### Pseudo-code (bounded)', '```', block(pseudo, 6_000), '```');
  return { body: lines.join('\n'), min: 600, max: 22_000 };
}

/**
 * Joins sections so that every section keeps its header and a fair share of the
 * budget even when earlier sections are very long. The result never exceeds
 * `maxChars`.
 */
function finalizeContext(header: string, sections: ContextSection[], maxChars: number): string {
  const full = [header, ...sections.map((section) => `${section.title}\n${section.body}`)].join('\n\n');
  if (full.length <= maxChars) return full;

  const note = `[Context truncated: some sections were shortened to fit the ${maxChars}-character budget. Call the read-only tools (search_code, list_classes, list_class_methods, read_method, read_elf_function, search_strings, get_findings, get_decoder_items, get_components) to get the missing detail from local files. If the needed detail is not in the tool results either, say so plainly.]`;
  const target = Math.max(0, maxChars - note.length - 2);
  const fixed = header.length
    + 2 * sections.length
    + sections.reduce((sum, section) => sum + section.title.length + 1, 0);
  const available = Math.max(0, target - fixed);
  const desired = sections.map((section) => Math.min(section.body.length, section.maxBody));
  const mins = sections.map((section) => Math.min(section.body.length, section.minBody));
  const sumDesired = desired.reduce((a, b) => a + b, 0);
  const sumMin = mins.reduce((a, b) => a + b, 0);

  let budgets: number[];
  if (sumDesired <= available) {
    budgets = desired;
  } else if (sumMin >= available) {
    budgets = mins.map((value) => (available > 0 && sumMin > 0 ? Math.floor((value * available) / sumMin) : 0));
  } else {
    const extra = available - sumMin;
    const weights = desired.map((value, index) => Math.max(0, value - mins[index]));
    const totalWeight = weights.reduce((a, b) => a + b, 0);
    budgets = weights.map((weight, index) => mins[index] + (totalWeight > 0 ? Math.floor((extra * weight) / totalWeight) : 0));
  }

  const parts = sections.map((section, index) => {
    const budget = budgets[index];
    if (budget >= section.body.length) return `${section.title}\n${section.body}`;
    if (budget <= 1) return section.title;
    const clipped = `${section.body.slice(0, budget - 1).trimEnd()}…`;
    return `${section.title}\n${clipped}`;
  });
  const out = [header, ...parts].join('\n\n');
  return `${out.slice(0, target).trimEnd()}\n\n${note}`;
}

/** Builds the full analysis context text sent as the system prompt for each question. */
export function buildAiContext(project: Project, options: AiContextOptions = {}): string {
  const locale = options.locale ?? 'tr';
  const maxChars = Math.max(2_000, options.maxChars ?? MAX_AI_CONTEXT_CHARS);
  const sections: ContextSection[] = [];
  const addSection = (title: string, lines: string[], minBody: number, maxBody: number): void => {
    const body = lines.join('\n').trim();
    if (body.length > 0) sections.push({ title, body, minBody, maxBody });
  };

  const header = [
    '=== SMALIATLAS ANALYSIS CONTEXT ===',
    `app: SmaliAtlas; locale: ${locale}; current view: ${options.view ?? 'unknown'}`,
    `file: ${project.name}; format: ${project.formatLabel} (${project.format}); size: ${formatBytes(project.size)} (${project.size} B); arch: ${project.arch}`,
    `counts: classes=${project.classes.length}; methods=${project.methods.size}; strings=${project.strings.length}; dex files=${project.dexes.length}; duration=${project.durationMs} ms`,
    'tools available (read-only, local): search_code, list_classes, list_class_methods, read_method, read_elf_function, search_strings, get_findings, get_decoder_items, get_components',
  ].join('\n');

  const fileLines: string[] = [];
  if (project.warnings.length > 0) {
    fileLines.push(`warnings (${project.warnings.length}): ${project.warnings.slice(0, 12).map((warning) => oneLine(warning, 220)).join('; ')}`);
  }
  if (options.annotation && (options.annotation.title.trim() || options.annotation.note.trim())) {
    fileLines.push(`user annotation: title="${oneLine(options.annotation.title, 180)}"; note="${oneLine(options.annotation.note, 900)}"`);
  }
  addSection('## File notes and warnings', fileLines, 80, 2200);

  const selectedKey = options.selectedKey ?? null;
  if (selectedKey) {
    const method = selectedMethodSection(project, selectedKey, locale);
    if (method) {
      sections.push({ title: '## Selected method (Code tab)', body: method.body, minBody: method.min, maxBody: method.max });
    } else {
      const fn = selectedElfSection(project, selectedKey, locale, options.elfDisasm, options.elfPseudo);
      if (fn) sections.push({ title: '## Selected ELF function (Code tab)', body: fn.body, minBody: fn.min, maxBody: fn.max });
    }
  }

  const manifest = project.manifest;
  if (manifest) {
    const lines: string[] = [
      `package: ${manifest.packageName ?? '—'}; label: ${manifest.appLabel ?? '—'}; versionName: ${manifest.versionName ?? '—'}; versionCode: ${manifest.versionCode ?? '—'}`,
      `SDK: min=${manifest.minSdk ?? '—'}; target=${manifest.targetSdk ?? '—'}; compile=${manifest.compileSdk ?? '—'}; debuggable=${tri(manifest.debuggable)}; allowBackup=${tri(manifest.allowBackup)}; cleartext=${tri(manifest.usesCleartextTraffic)}`,
    ];
    if (manifest.mainActivity) lines.push(`mainActivity: ${manifest.mainActivity}`);
    if (manifest.permissions.length > 0) lines.push(`permissions (${manifest.permissions.length}): ${manifest.permissions.join(', ')}`);
    if (manifest.features.length > 0) lines.push(`features: ${manifest.features.join(', ')}`);
    if (manifest.usesLibraries.length > 0) lines.push(`libraries: ${manifest.usesLibraries.join(', ')}`);
    const components = manifest.components;
    if (components.length > 0) {
      lines.push(`components (${components.length}):`);
      for (const component of components.slice(0, 250)) {
        const meta = [
          `kind=${component.kind}`,
          `exported=${tri(component.exported)}`,
          `enabled=${tri(component.enabled)}`,
          ...(component.isLauncher ? ['launcher=yes'] : []),
          ...(component.intentActions.length > 0 ? [`actions=${component.intentActions.join('|')}`] : []),
        ];
        lines.push(`- ${component.name} (${meta.join(', ')})`);
      }
      if (components.length > 250) lines.push(`- (+${components.length - 250} more components; use get_components with offset)`);
    }
    const audit = manifest.lineFindings ?? [];
    if (audit.length > 0) {
      lines.push(`manifest line audit (${audit.length}):`);
      for (const finding of audit.slice(0, 120)) {
        lines.push(`- line ${finding.line} [${finding.severity}] rule=${finding.rule}: ${oneLine(finding.subject, 240)}`);
      }
    }
    addSection('## Manifest and components', lines, 140, 9_000);

    if (manifest.permissions.length > 0 && project.xrefs.all.length > 0) {
      const evidence = buildPermissionEvidence(manifest.permissions, project.xrefs, 2);
      if (evidence.length > 0) {
        const evLines = [
          'Heuristic API/caller hints only; "not-found" is not proof that the permission is unused.',
          ...evidence.slice(0, 80).map((item) => {
            const hits = item.hits.map((hit) => `${hit.api[locale]} <- ${hit.callers.map((caller) => oneLine(caller.label, 110)).join(', ')}`).join(' | ');
            return `- ${item.permission} (${item.status}, callers=${item.totalCallers}): ${hits || 'no direct API hit'}`;
          }),
        ];
        addSection('## Permission evidence', evLines, 70, 5_000);
      }
    }
  }

  const scan = project.scan;
  const score = scan.score;
  const scanLines: string[] = [
    `verdict: ${scan.verdict}; riskScore: ${scan.riskScore}/${score.cap}; raw=${score.raw}; cap=${score.cap}; capped=${score.capped}; thresholds: suspicious=${score.verdictThresholds.suspicious}, dangerous=${score.verdictThresholds.dangerous}`,
    `stats: critical=${scan.stats.critical}; high=${scan.stats.high}; medium=${scan.stats.medium}; low=${scan.stats.low}; info=${scan.stats.info}; total=${scan.stats.total}`,
    `scanned: dexes=${scan.scanned.dexes}; methodRefs=${scan.scanned.methodRefs}; strings=${scan.scanned.strings}; nativeLibs=${scan.scanned.nativeLibs}`,
  ];
  if (scan.notes.length > 0) scanLines.push(`notes: ${scan.notes.slice(0, 12).map((note) => oneLine(note, 240)).join('; ')}`);
  if (scan.findings.length === 0) {
    scanLines.push('findings: none');
  } else {
    scanLines.push(`findings (${scan.findings.length}):`);
    for (const finding of scan.findings.slice(0, 300)) {
      const evidenceTotal = finding.evidenceTotal ?? finding.evidence.length;
      const evidence = finding.evidence.slice(0, 12).map((item) => oneLine(item, 260)).join('; ');
      scanLines.push(`- [${finding.severity}] ${finding.title} (${finding.category}): ${oneLine(finding.detail, 1_600)}${evidence ? ` | evidence (${evidenceTotal} total, ${finding.evidence.length} listed): ${evidence}` : ''}`);
    }
    if (scan.findings.length > 300) scanLines.push(`- (+${scan.findings.length - 300} more findings omitted; use get_findings with offset and limit)`);
  }
  addSection('## Scan (heuristic malware-indicator scan)', scanLines, 3_000, 18_000);

  const decode = project.decode;
  const decodeLines: string[] = [];
  if (!decode) {
    decodeLines.push('no decoder report for this file');
  } else {
    decodeLines.push(`detected: ${decode.detected.join(', ') || 'none'}; examinedStrings=${decode.examinedStrings}; examinedBytes=${decode.examinedBytes}; decoded=${decode.decodedCount}; unresolved=${decode.unresolvedCount}; threats=${decode.threatCount}; hashes=${decode.hashCount}; matchedHashes=${decode.matchedHashCount}`);
    if (decode.notes.length > 0) decodeLines.push(`notes: ${decode.notes.slice(0, 12).map((note) => oneLine(note, 240)).join('; ')}`);
    if (decode.items.length === 0) {
      decodeLines.push('items: none');
    } else {
      decodeLines.push(`items (${decode.items.length}):`);
      for (const item of decode.items.slice(0, 200)) {
        const parts = [`[${item.kind}]`, `algorithm=${item.algorithm}`, `chain=${item.chain.join('>') || 'none'}`, `source=${oneLine(item.source, 240)}`];
        if (item.method) parts.push(`method=${oneLine(item.method, 280)}`);
        if (item.key) parts.push(`key="${oneLine(item.key, 240)}"`);
        if (item.value) parts.push(`value="${oneLine(item.value, 1_200)}"`);
        if (item.matchedHash) parts.push(`matchedHash="${oneLine(item.matchedHash, 600)}"`);
        parts.push(`severity=${item.severity}`, `suspicious=${tri(item.suspicious)}`);
        if (item.reason) parts.push(`reason=${item.reason}`);
        if (item.indicators.length > 0) parts.push(`indicators=${item.indicators.slice(0, 6).map((value) => oneLine(value, 180)).join('; ')}`);
        decodeLines.push(`- ${parts.join(' | ')}`);
      }
      if (decode.items.length > 200) decodeLines.push(`- (+${decode.items.length - 200} more decoder items omitted; use get_decoder_items with offset and limit)`);
    }
  }
  addSection('## Decoder', decodeLines, 2_000, 12_000);

  const apk = project.apk;
  if (apk) {
    const lines: string[] = [
      `entries: ${apk.entries.length}; dex: ${apk.dexNames.join(', ') || 'none'}; totalUncompressed: ${formatBytes(apk.totalUncompressed)}`,
    ];
    if (apk.splits && apk.splits.length > 0) {
      lines.push(`splits (${apk.splits.length}, base=${apk.splitBaseName ?? '—'}):`);
      for (const split of apk.splits) {
        lines.push(`- ${split.name}: role=${split.role}; size=${formatBytes(split.size)}; dex=${split.dexCount}; native=${split.nativeLibCount}; package=${split.packageName}`);
      }
    }
    const libs = apk.nativeLibs;
    if (libs.length > 0) {
      lines.push(`native libraries (${libs.length}):`);
      for (const lib of libs.slice(0, 150)) lines.push(`- ${lib.path} (${lib.abi}, ${formatBytes(lib.size)})`);
      if (libs.length > 150) lines.push(`- (+${libs.length - 150} more native libraries)`);
    }
    if (project.archive && project.archive.entries.length > 0) {
      const files = project.archive.entries.filter((entry) => !entry.isDirectory);
      const encrypted = files.filter((entry) => entry.encrypted).length;
      lines.push(`archive entries: ${project.archive.entries.length} total, ${files.length} files, encrypted=${encrypted}`);
      lines.push(`archive sample: ${files.slice(0, 120).map((entry) => `${entry.name} (${entry.originalSize} B${entry.encrypted ? ', encrypted' : ''})`).join('; ')}${files.length > 120 ? `; (+${files.length - 120} more)` : ''}`);
    }
    addSection('## APK contents', lines, 70, 4_000);
  }

  const elf = project.elf;
  if (elf) {
    const lines: string[] = [
      `type: ${elf.typeLabel}; machine: ${elf.machineLabel}; bits: ${elf.bits}; endian: ${elf.endian}; entry: 0x${elf.entry.toString(16)}`,
      `security: nx=${tri(elf.security.nx)}; canary=${tri(elf.security.canary)}; relro=${elf.security.relro}; pie=${tri(elf.security.pie)}; stripped=${tri(elf.security.stripped)}; fortify=${tri(elf.security.fortify)}`,
      `functions: ${elf.functions.length} (exported=${elf.functions.filter((fn) => fn.exported).length}); imports: ${elf.imports.length}; dataSymbols: ${elf.dataSymbols.length}; sections: ${elf.sections.length}`,
    ];
    if (elf.soname) lines.push(`soname: ${elf.soname}`);
    if (elf.needed.length > 0) lines.push(`needed: ${elf.needed.join(', ')}`);
    if (elf.imports.length > 0) {
      const names = elf.imports.slice(0, 200).map((item) => item.name);
      lines.push(`imports (bounded): ${names.join(', ')}${elf.imports.length > 200 ? ` (+${elf.imports.length - 200} more)` : ''}`);
    }
    if (elf.functions.length > 0) {
      lines.push('functions (bounded):');
      for (const fn of elf.functions.slice(0, 150)) {
        lines.push(`- ${fn.name || `sub_${fn.addr.toString(16)}`} @0x${fn.addr.toString(16)} size=${fn.size} exported=${tri(fn.exported)}${fn.section ? ` section=${fn.section}` : ''}`);
      }
      if (elf.functions.length > 150) lines.push(`- (+${elf.functions.length - 150} more functions)`);
    }
    addSection('## ELF', lines, 90, 5_000);
  }

  if (options.relocations !== undefined) {
    const report = options.relocations;
    const lines: string[] = [];
    if (!report) {
      lines.push('relocation report not available');
    } else {
      lines.push(`total=${report.total}; shown=${report.relocations.length}; truncated=${report.truncated}`);
      if (report.warnings.length > 0) lines.push(`warnings: ${report.warnings.slice(0, 6).map((warning) => oneLine(warning, 180)).join('; ')}`);
      for (const relocation of report.relocations.slice(0, 150)) {
        lines.push(`- ${relocation.section} offset=0x${relocation.offset.toString(16)}${relocation.vaddr !== null ? ` vaddr=0x${relocation.vaddr.toString(16)}` : ''} type=${relocation.typeName} symbol=${relocation.symbol ?? '—'}${relocation.addend !== null ? ` addend=${relocation.addend}` : ''}`);
      }
      if (report.relocations.length > 150) lines.push(`- (+${report.relocations.length - 150} more shown relocations omitted)`);
    }
    addSection('## ELF relocations', lines, 60, 3_500);
  }

  if (options.signing !== undefined) {
    const signing = options.signing;
    const lines: string[] = [];
    if (!signing) {
      lines.push('signing certificate report not available');
    } else {
      lines.push(`schemes: ${signing.schemes.join(', ') || 'none'}; signers: ${signing.signerCount}; certificates: ${signing.certificates.length}`);
      for (const cert of signing.certificates.slice(0, 20)) {
        lines.push(`- [${cert.scheme}] subject=${oneLine(cert.subject ?? '—', 160)}; issuer=${oneLine(cert.issuer ?? '—', 160)}; validity=${cert.notBefore ?? '?'}..${cert.notAfter ?? '?'}; key=${cert.key ?? '—'}; serial=${cert.serial ?? '—'}; sha256=${cert.sha256}`);
      }
      if (signing.warnings.length > 0) lines.push(`warnings: ${signing.warnings.slice(0, 6).map((warning) => oneLine(warning, 180)).join('; ')}`);
    }
    addSection('## Signing certificates', lines, 60, 2_600);
  }

  if (options.resources !== undefined) {
    const resources = options.resources;
    const lines: string[] = [];
    if (!resources) {
      lines.push('resource table report not available');
    } else {
      lines.push(`packages: ${resources.packages.map((pkg) => `${pkg.name} (${pkg.types.length} types, ${pkg.configCount} configs)`).join(', ') || 'none'}; entries: ${resources.entries.length}/${resources.totalEntries}; truncated=${resources.truncated}`);
      for (const entry of resources.entries.slice(0, 100)) {
        lines.push(`- ${entry.type}/${entry.name} [${entry.kind}${entry.config ? `, ${entry.config}` : ''}] = ${oneLine(entry.value, 180)}`);
      }
      if (resources.entries.length > 100) lines.push(`- (+${resources.entries.length - 100} more entries omitted)`);
      if (resources.warnings.length > 0) lines.push(`warnings: ${resources.warnings.slice(0, 6).map((warning) => oneLine(warning, 180)).join('; ')}`);
    }
    addSection('## Resource table', lines, 60, 3_000);
  }

  const classNames = project.classes.slice(0, 200).map((group) => group.cls.name);
  if (classNames.length > 0) {
    addSection('## Classes (bounded)', [classNames.join(', ') + (project.classes.length > 200 ? ` (+${project.classes.length - 200} more; use list_classes)` : '')], 40, 3_000);
  }

  const stringSample: string[] = [];
  for (const item of project.strings) {
    if (stringSample.length >= 80) break;
    if (item.xrefs <= 0 || item.text.length < 8 || item.text.length > 300) continue;
    if (/^[A-Za-z0-9+/=]{60,}$/.test(item.text)) continue;
    stringSample.push(`- [${item.source} xrefs=${item.xrefs}] ${oneLine(item.text, 220)}`);
  }
  if (stringSample.length > 0) addSection('## Strings sample (bounded)', stringSample, 50, 3_500);

  return finalizeContext(header, sections, maxChars);
}
