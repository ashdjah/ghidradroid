/**
 * Read-only local tools for the BYOK AI chat. They let the model inspect the
 * already parsed project: search classes, methods and strings, read full
 * method/ELF code, and page through every scan finding and decoder item.
 * No network, file or DOM access happens here; the model only sees the text
 * returned by these functions when it asks for it.
 */

import { disassembleElfFunction, type ClassGroup, type MethodInfo, type Project } from './analyze';
import type { FileAnnotation } from './annotations';
import type { ArchKey } from './capstone';
import type { ApkSigningInfo } from './certificate';
import { buildMethodListing } from './dex';
import { decompileMethod } from './decompiler';
import { buildElfCfg, elfPseudoCode } from './elf-cfg';
import type { ElfFunction } from './elf';
import { summarizeElfFunction } from './elf-summary';
import { summarizeMethod } from './method-summary';
import type { ElfRelocationReport } from './relocs';
import type { ResourceTableReport } from './resource-table';
import type { Locale } from '../i18n/locale';
import type { OpenRouterTool } from './ai-client';

export const AI_TOOL_MAX_RESULT_CHARS = 14_000;
export const AI_TOOL_DEFAULT_PAGE = 12;
const AI_TOOL_MAX_PAGE = 60;

export interface AiToolEnv {
  project: Project;
  locale: Locale;
  annotation?: FileAnnotation;
  signing?: ApkSigningInfo | null;
  resources?: ResourceTableReport | null;
  relocations?: ElfRelocationReport | null;
}

export interface ElfCodeResult {
  disasm: string;
  pseudo: string;
}

/** Disassembles and builds the CFG pseudo-code for one ELF function. */
export async function loadElfCode(project: Project, fn: ElfFunction): Promise<ElfCodeResult | null> {
  const elf = project.elf;
  if (!elf) return null;
  try {
    const lines = await disassembleElfFunction(project.bytes, elf, fn);
    const arch: ArchKey = fn.thumb ? 'thumb' : (elf.arch ?? 'x86-64');
    const blocks = buildElfCfg(lines, arch, 2000);
    const pseudo = elfPseudoCode(fn.name || `sub_${fn.addr.toString(16)}`, blocks).join('\n');
    const disasm = lines.map((line) =>
      `${line.address.toString(16).padStart(4, '0')}  ${line.mnemonic} ${line.opStr}${line.comment ? ` ; ${line.comment}` : ''}`,
    ).join('\n');
    return { disasm, pseudo };
  } catch {
    return null;
  }
}

const TOOL_DEFINITIONS: OpenRouterTool[] = [
  {
    type: 'function',
    function: {
      name: 'search_code',
      description: 'Search the file for classes, methods, ELF functions and strings whose name or text contains the query. Returns references you can pass to list_class_methods, read_method or read_elf_function. Use this first when the context does not name the code you need.',
      parameters: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'Text to find, for example a class name, method name, API name or URL fragment.' },
          limit: { type: 'integer', description: 'Maximum matches per group (1-40, default 12).' },
        },
        required: ['query'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'list_classes',
      description: 'List classes in the file with method/field counts, optionally filtered by a name fragment. Use offset/limit to page through all classes.',
      parameters: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'Optional class name filter (package, simple name or descriptor fragment).' },
          offset: { type: 'integer', description: 'Zero-based index of the first class to return (default 0).' },
          limit: { type: 'integer', description: 'Number of classes to return (1-60, default 30).' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'list_class_methods',
      description: 'Show the fields and methods of a class. Accepts an exact descriptor, dotted name or simple name, or a unique name fragment. Method entries include the ref/key to pass to read_method.',
      parameters: {
        type: 'object',
        properties: {
          class: { type: 'string', description: 'Class descriptor, dotted name or name fragment.' },
        },
        required: ['class'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'read_method',
      description: 'Read the full pseudo-Java decompilation and Smali listing of one DEX method. Accepts an exact method ref/key from search_code or list_class_methods, a label such as Class.method(args), or a unique fragment. Long methods are paged with offset/limit.',
      parameters: {
        type: 'object',
        properties: {
          method: { type: 'string', description: 'Method ref/key, label or name fragment.' },
          format: { type: 'string', enum: ['both', 'pseudo', 'smali'], description: 'Which code forms to return (default both).' },
          offset: { type: 'integer', description: 'Character offset in the returned code block (default 0).' },
          limit: { type: 'integer', description: 'Characters of code to return (200-14000, default 12000).' },
        },
        required: ['method'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'read_elf_function',
      description: 'Read one ELF function: heuristic summary, disassembly and CFG pseudo-code. Accepts a function name, address (0x...), key, or unique name fragment.',
      parameters: {
        type: 'object',
        properties: {
          function: { type: 'string', description: 'Function name, address, key or name fragment.' },
          offset: { type: 'integer', description: 'Character offset in the returned code block (default 0).' },
          limit: { type: 'integer', description: 'Characters of code to return (200-14000, default 12000).' },
        },
        required: ['function'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'search_strings',
      description: 'Search strings in the DEX/ELF/raw file (for example URLs, API names, commands, keys) and list the methods that reference them.',
      parameters: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'Text fragment to search for (case-insensitive).' },
          offset: { type: 'integer', description: 'Zero-based index of the first match to return (default 0).' },
          limit: { type: 'integer', description: 'Number of matches to return (1-60, default 20).' },
        },
        required: ['query'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'get_findings',
      description: 'Return the scan findings with full details and evidence, optionally filtered by severity and paged with offset/limit. Use this when the context shortened or omitted findings.',
      parameters: {
        type: 'object',
        properties: {
          severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'], description: 'Optional severity filter.' },
          offset: { type: 'integer', description: 'Zero-based index of the first finding (default 0).' },
          limit: { type: 'integer', description: 'Number of findings to return (1-40, default 12).' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'get_decoder_items',
      description: 'Return decoder results with full source, value, key, algorithm and threat reason, optionally filtered by kind or text and paged with offset/limit.',
      parameters: {
        type: 'object',
        properties: {
          kind: { type: 'string', enum: ['decoded', 'hash', 'encrypted'], description: 'Optional item kind filter.' },
          query: { type: 'string', description: 'Optional text filter over source, value, key and indicators.' },
          offset: { type: 'integer', description: 'Zero-based index of the first item (default 0).' },
          limit: { type: 'integer', description: 'Number of items to return (1-40, default 12).' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'get_components',
      description: 'List manifest components (activities, services, receivers, providers) with exported/enabled flags and intent actions, optionally filtered and paged.',
      parameters: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'Optional component name filter.' },
          offset: { type: 'integer', description: 'Zero-based index of the first component (default 0).' },
          limit: { type: 'integer', description: 'Number of components to return (1-60, default 20).' },
        },
      },
    },
  },
];

/** Tool schemas sent to OpenRouter with each tool-enabled request. */
export const AI_TOOLS: readonly OpenRouterTool[] = TOOL_DEFINITIONS;

function oneLine(text: string, max: number): string {
  const clean = text.replace(/\s+/g, ' ').trim();
  return clean.length > max ? `${clean.slice(0, Math.max(0, max - 1))}…` : clean;
}

function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, Math.max(0, max - 1))}…` : text;
}

function argString(args: Record<string, unknown>, key: string): string {
  const value = args[key];
  return typeof value === 'string' ? value.trim() : '';
}

function argInt(args: Record<string, unknown>, key: string, fallback: number, min: number, max: number): number {
  const value = args[key];
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.floor(value)));
}

function pageHeader(total: number, offset: number, limit: number): string {
  const end = Math.min(total, offset + limit);
  return `total=${total}; showing=${offset < total ? `${offset + 1}-${end}` : 'none'}; offset=${offset}; limit=${limit}${end < total ? `; nextOffset=${end}` : ''}`;
}

function sliceWindow(text: string, offset: number, limit: number): string {
  const start = Math.min(text.length, Math.max(0, offset));
  const end = Math.min(text.length, start + limit);
  const part = text.slice(start, end);
  const next = end < text.length ? `\n[showing chars ${start}-${end} of ${text.length}; nextOffset=${end}; call again with offset=${end} for more]` : '';
  return `${part}${next}`;
}

function findClasses(project: Project, query: string): { exact: ClassGroup[]; partial: ClassGroup[] } {
  const q = query.trim().toLowerCase();
  const isDescriptor = q.startsWith('l') && (q.includes('/') || q.endsWith(';'));
  const qDotted = (isDescriptor ? q.slice(1).replace(/;$/, '') : q).replace(/\//g, '.');
  const exact: ClassGroup[] = [];
  const partial: ClassGroup[] = [];
  for (const group of project.classes) {
    const cls = group.cls;
    const descriptor = cls.descriptor.toLowerCase();
    const dotted = cls.name.toLowerCase();
    const simple = cls.simpleName.toLowerCase();
    const descriptors = [descriptor, dotted, dotted.replace(/\$/g, '.')];
    if (q.length > 0 && (descriptors.includes(q) || dotted === qDotted || simple === qDotted)) {
      exact.push(group);
    } else if (q.length > 0 && (descriptor.includes(q) || dotted.includes(qDotted) || simple.includes(q))) {
      partial.push(group);
    }
  }
  return { exact, partial };
}

function formatClassMembers(group: ClassGroup): string {
  const cls = group.cls;
  const fields = [...cls.staticFields, ...cls.instanceFields];
  const lines: string[] = [
    `class: ${cls.name} (${cls.descriptor})`,
    `dex: ${group.dexName}; methods: ${group.methods.length}; fields: ${fields.length}${cls.superClass ? `; super: ${cls.superClass}` : ''}`,
  ];
  if (cls.sourceFile) lines.push(`sourceFile: ${cls.sourceFile}`);
  if (fields.length > 0) {
    lines.push('fields:');
    for (const field of fields.slice(0, 120)) {
      lines.push(`- ${field.isStatic ? 'static ' : ''}${field.name}: ${field.type} (${field.ref})`);
    }
    if (fields.length > 120) lines.push(`- (+${fields.length - 120} more fields)`);
  }
  if (group.methods.length > 0) {
    lines.push('methods:');
    for (const method of group.methods.slice(0, 200)) {
      const flags = [method.isStatic ? 'static' : '', method.isConstructor ? 'constructor' : ''].filter(Boolean).join(' ');
      lines.push(`- ${method.ref} | label=${method.label} | ${flags || 'instance'} | code=${method.hasCode ? 'yes' : 'no'} | args=${method.argCount} | returns=${method.returnType}`);
    }
    if (group.methods.length > 200) lines.push(`- (+${group.methods.length - 200} more methods)`);
  }
  return lines.join('\n');
}

function resolveMethod(project: Project, query: string): { info?: MethodInfo; matches?: string[] } {
  const q = query.trim();
  if (!q) return { matches: [] };
  const direct = project.methods.get(q);
  if (direct) return { info: direct };
  const lower = q.toLowerCase();
  const lowerDotted = lower.replace(/\//g, '.');
  const exact: MethodInfo[] = [];
  const partial: MethodInfo[] = [];
  for (const info of project.methods.values()) {
    const label = info.label.toLowerCase();
    const ref = info.ref.toLowerCase();
    const dottedRef = ref.replace(/\//g, '.');
    if (label === lower || ref === lower || dottedRef === lowerDotted || label === lowerDotted) {
      exact.push(info);
    } else if (label.includes(lower) || label.includes(lowerDotted) || ref.includes(lower) || dottedRef.includes(lowerDotted)) {
      partial.push(info);
    }
    if (exact.length > 1) break;
  }
  if (exact.length === 1) return { info: exact[0] };
  const pool = exact.length > 1 ? exact : partial;
  if (pool.length === 0) return { matches: [] };
  return { matches: pool.slice(0, 15).map((info) => `${info.ref} | ${info.label}`) };
}

function resolveElfFunction(elf: NonNullable<Project['elf']>, query: string): { fn?: ElfFunction; matches?: string[] } {
  const q = query.trim();
  if (!q) return { matches: [] };
  const direct = elf.functionByKey.get(q);
  if (direct) return { fn: direct };
  const lower = q.toLowerCase();
  const hex = /^(?:0x)?([0-9a-f]+)$/i.exec(q);
  if (hex) {
    const addr = parseInt(hex[1], 16);
    const byAddr = elf.functionByAddr.get(addr) ?? elf.functionByAddr.get(addr & ~1);
    if (byAddr) return { fn: byAddr };
  }
  const exact: ElfFunction[] = [];
  const partial: ElfFunction[] = [];
  for (const fn of elf.functions) {
    const name = (fn.name || `sub_${fn.addr.toString(16)}`).toLowerCase();
    if (name === lower || fn.key.toLowerCase() === lower) exact.push(fn);
    else if (name.includes(lower) || `sub_${fn.addr.toString(16)}` === lower) partial.push(fn);
    if (exact.length > 1) break;
  }
  if (exact.length === 1) return { fn: exact[0] };
  const pool = exact.length > 1 ? exact : partial;
  if (pool.length === 0) return { matches: [] };
  return { matches: pool.slice(0, 15).map((fn) => `${fn.name || `sub_${fn.addr.toString(16)}`} @0x${fn.addr.toString(16)} (${fn.key})`) };
}

function stringCallers(project: Project, text: string, max: number): string[] {
  const uses = project.xrefs.stringUses.get(text) ?? [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const use of uses) {
    if (seen.has(use.fromKey)) continue;
    seen.add(use.fromKey);
    out.push(use.fromLabel);
    if (out.length >= max) break;
  }
  return out;
}

function toolError(message: string): string {
  return `Error: ${message}`;
}

async function toolSearchCode(project: Project, args: Record<string, unknown>): Promise<string> {
  const query = argString(args, 'query');
  if (!query) return toolError('query is required');
  const limit = argInt(args, 'limit', 12, 1, 40);
  const lower = query.toLowerCase();
  const dotted = lower.replace(/\//g, '.');
  const lines: string[] = [`Search query: ${clip(query, 200)}`];

  const classes: string[] = [];
  for (const group of project.classes) {
    const cls = group.cls;
    if (cls.descriptor.toLowerCase().includes(lower) || cls.name.toLowerCase().includes(dotted) || cls.simpleName.toLowerCase().includes(lower)) {
      classes.push(`${cls.descriptor} | ${cls.name} | methods=${group.methods.length} | fields=${cls.staticFields.length + cls.instanceFields.length}`);
      if (classes.length >= limit) break;
    }
  }
  lines.push(`classes (showing up to ${limit} of matches):`);
  lines.push(...(classes.length > 0 ? classes.map((item) => `- ${item}`) : ['- none']));

  const methods: string[] = [];
  let methodHits = 0;
  for (const info of project.methods.values()) {
    if (info.label.toLowerCase().includes(lower) || info.label.toLowerCase().includes(dotted) || info.ref.toLowerCase().includes(lower) || info.ref.toLowerCase().replace(/\//g, '.').includes(dotted)) {
      methodHits++;
      if (methods.length < limit * 2) {
        methods.push(`${info.ref} | ${info.label} | class=${info.className} | code=${info.hasCode ? 'yes' : 'no'}`);
      }
    }
  }
  lines.push(`methods (showing ${methods.length}${methodHits > methods.length ? ` of at least ${methodHits}` : ''}; call list_class_methods or read_method with a ref):`);
  lines.push(...(methods.length > 0 ? methods.map((item) => `- ${item}`) : ['- none']));

  const strings: string[] = [];
  let stringHits = 0;
  for (const item of project.strings) {
    if (!item.text.toLowerCase().includes(lower)) continue;
    stringHits++;
    if (strings.length >= limit * 2) continue;
    const callers = stringCallers(project, item.text, 4);
    strings.push(`- "${clip(oneLine(item.text, 300), 300)}" | xrefs=${item.xrefs}${item.source ? ` | source=${item.source}` : ''}${callers.length > 0 ? ` | callers=${callers.join(', ')}` : ''}`);
  }
  lines.push(`strings (showing ${strings.length}${stringHits > strings.length ? ` of at least ${stringHits}` : ''}; use search_strings to page):`);
  lines.push(...(strings.length > 0 ? strings : ['- none']));

  if (project.elf) {
    const fns: string[] = [];
    let fnHits = 0;
    for (const fn of project.elf.functions) {
      const name = fn.name || `sub_${fn.addr.toString(16)}`;
      if (name.toLowerCase().includes(lower) || fn.key.toLowerCase() === lower) {
        fnHits++;
        if (fns.length < limit) fns.push(`${name} @0x${fn.addr.toString(16)} | key=${fn.key} | size=${fn.size} | exported=${fn.exported ? 'yes' : 'no'}`);
      }
    }
    lines.push(`ELF functions (showing ${fns.length}${fnHits > fns.length ? ` of ${fnHits}` : ''}):`);
    lines.push(...(fns.length > 0 ? fns.map((item) => `- ${item}`) : ['- none']));
  }
  return lines.join('\n');
}

function toolListClasses(project: Project, args: Record<string, unknown>): string {
  const query = argString(args, 'query').toLowerCase();
  const offset = argInt(args, 'offset', 0, 0, 10_000_000);
  const limit = argInt(args, 'limit', 30, 1, AI_TOOL_MAX_PAGE);
  const filtered = query
    ? project.classes.filter((group) => {
      const cls = group.cls;
      const dotted = query.replace(/\//g, '.');
      return cls.descriptor.toLowerCase().includes(query) || cls.name.toLowerCase().includes(dotted) || cls.simpleName.toLowerCase().includes(query);
    })
    : project.classes;
  const page = filtered.slice(offset, offset + limit);
  const lines = [
    `classes: ${pageHeader(filtered.length, offset, limit)}${query ? `; query=${clip(query, 120)}` : ''}`,
    ...page.map((group) => `- ${group.cls.descriptor} | ${group.cls.name} | dex=${group.dexName} | methods=${group.methods.length} | fields=${group.cls.staticFields.length + group.cls.instanceFields.length}`),
  ];
  if (page.length === 0) lines.push('- none');
  return lines.join('\n');
}

function toolListClassMethods(project: Project, args: Record<string, unknown>): string {
  const query = argString(args, 'class');
  if (!query) return toolError('class is required');
  const { exact, partial } = findClasses(project, query);
  const chosen = exact.length > 0 ? exact : partial;
  if (chosen.length === 0) {
    return `No class matched "${clip(query, 160)}". Use search_code or list_classes to find a class name.`;
  }
  if (chosen.length > 3 && exact.length === 0) {
    return [
      `Class name fragment "${clip(query, 160)}" matched ${chosen.length} classes. Use a longer fragment or a descriptor:`,
      ...chosen.slice(0, 20).map((group) => `- ${group.cls.descriptor} | ${group.cls.name}`),
    ].join('\n');
  }
  const picked = chosen.slice(0, exact.length > 0 ? 3 : 3);
  return picked.map(formatClassMembers).join('\n\n');
}

function toolReadMethod(project: Project, args: Record<string, unknown>, locale: Locale): string {
  const query = argString(args, 'method');
  if (!query) return toolError('method is required');
  const resolved = resolveMethod(project, query);
  if (!resolved.info) {
    if (resolved.matches && resolved.matches.length > 1) {
      return [`Multiple methods matched "${clip(query, 160)}". Pass one of these refs to read_method:`, ...resolved.matches.map((item) => `- ${item}`)].join('\n');
    }
    return `No method matched "${clip(query, 160)}". Use search_code or list_class_methods to find a method ref.`;
  }
  const info = resolved.info;
  const dex = project.dexes.find((d) => d.index === info.dexIndex) ?? project.dexes[0];
  if (!dex) return toolError('DEX data is not available for this method');
  const format = argString(args, 'format');
  const offset = argInt(args, 'offset', 0, 0, 10_000_000);
  const limit = argInt(args, 'limit', 12_000, 200, AI_TOOL_MAX_RESULT_CHARS);
  const decomp = decompileMethod(dex, info.method);
  const meta: string[] = [
    `method: ${info.ref}`,
    `label: ${info.label}; class: ${info.className}; dex: ${info.dexName}; code=${info.hasCode ? 'yes' : 'no'}`,
    `signature: ${oneLine(decomp.signature, 600)}`,
  ];
  if (!info.hasCode) {
    meta.push('This method has no Dalvik code (abstract or native).');
    return meta.join('\n');
  }
  const summary = summarizeMethod(dex, info.method, decomp, project.xrefs.byFrom.get(info.key) ?? []);
  meta.push(`heuristic summary: kind=${summary.kind}; categories=${summary.categories.join(', ') || 'none'}; signals=${summary.signals.length}`);
  for (const signal of summary.signals.slice(0, 8)) {
    meta.push(`- [${signal.severity}] ${oneLine(signal.title[locale], 220)}: ${oneLine(signal.detail[locale], 500)}`);
  }
  if (summary.apiCalls.length > 0) {
    meta.push(`api calls: ${summary.apiCalls.slice(0, 16).map((call) => `${call.label} ×${call.count}`).join(', ')}`);
  }
  if (summary.projectCalls.length > 0) {
    meta.push(`project calls: ${summary.projectCalls.slice(0, 12).map((call) => `${call.label} ×${call.count}`).join(', ')}`);
  }
  if (summary.literals.length > 0) {
    meta.push(`literals: ${summary.literals.slice(0, 12).map((literal) => `"${oneLine(literal, 140)}"`).join(', ')}`);
  }
  const usePseudo = format !== 'smali';
  const useSmali = format !== 'pseudo';
  const bodyParts: string[] = [];
  if (usePseudo) {
    const pseudo = [decomp.signature, ...decomp.lines.map((line) => `${'  '.repeat(line.depth)}${line.text}`)].join('\n');
    bodyParts.push(`### Pseudo-Java (heuristic decompiler)\n\`\`\`\n${pseudo}\n\`\`\``);
  }
  if (useSmali) {
    const listing = buildMethodListing(dex, info.method);
    const smali = [...listing.header, ...listing.lines.map((line) => line.text), ...listing.footer].join('\n');
    bodyParts.push(`### Smali listing\n\`\`\`\n${smali}\n\`\`\``);
  }
  const body = bodyParts.join('\n\n');
  return `${meta.join('\n')}\n\n${sliceWindow(body, offset, limit)}`;
}

async function toolReadElfFunction(env: AiToolEnv, args: Record<string, unknown>): Promise<string> {
  const project = env.project;
  const elf = project.elf;
  if (!elf) return 'This file is not an ELF binary.';
  const query = argString(args, 'function');
  if (!query) return toolError('function is required');
  const resolved = resolveElfFunction(elf, query);
  if (!resolved.fn) {
    if (resolved.matches && resolved.matches.length > 1) {
      return [`Multiple ELF functions matched "${clip(query, 160)}". Pass one of these keys to read_elf_function:`, ...resolved.matches.map((item) => `- ${item}`)].join('\n');
    }
    return `No ELF function matched "${clip(query, 160)}". Use search_code to find a function name.`;
  }
  const fn = resolved.fn;
  const summary = summarizeElfFunction(project, fn);
  const offset = argInt(args, 'offset', 0, 0, 10_000_000);
  const limit = argInt(args, 'limit', 12_000, 200, AI_TOOL_MAX_RESULT_CHARS);
  const meta: string[] = [
    `function: ${fn.name || `sub_${fn.addr.toString(16)}`} (${fn.key})`,
    `address: 0x${fn.addr.toString(16)}; size: ${fn.size} B; section: ${fn.section ?? 'unknown'}; exported=${fn.exported ? 'yes' : 'no'}`,
    `callees: ${summary.facts.callees.join(', ') || 'none'}`,
    `strings in range: ${summary.facts.strings.map((value) => `"${oneLine(value, 160)}"`).join(', ') || 'none'}`,
  ];
  for (const signal of summary.signals.slice(0, 8)) {
    meta.push(`- [${signal.severity}] ${oneLine(signal.title[env.locale], 220)}`);
  }
  const code = await loadElfCode(project, fn);
  if (!code) return `${meta.join('\n')}\n\nCode could not be decoded for this function.`;
  const body = `### Disassembly\n\`\`\`\n${code.disasm}\n\`\`\`\n\n### Pseudo-code\n\`\`\`\n${code.pseudo}\n\`\`\``;
  return `${meta.join('\n')}\n\n${sliceWindow(body, offset, limit)}`;
}

function toolSearchStrings(env: AiToolEnv, args: Record<string, unknown>): string {
  const project = env.project;
  const query = argString(args, 'query');
  if (!query) return toolError('query is required');
  const lower = query.toLowerCase();
  const offset = argInt(args, 'offset', 0, 0, 10_000_000);
  const limit = argInt(args, 'limit', 20, 1, AI_TOOL_MAX_PAGE);
  const matches: Project['strings'] = [];
  for (const item of project.strings) {
    if (item.text.toLowerCase().includes(lower)) matches.push(item);
  }
  const page = matches.slice(offset, offset + limit);
  const lines: string[] = [
    `strings matching "${clip(query, 160)}": ${pageHeader(matches.length, offset, limit)}`,
  ];
  for (const item of page) {
    const callers = stringCallers(project, item.text, 5);
    lines.push(`- text="${oneLine(item.text, 500)}" | xrefs=${item.xrefs}; source=${item.source}${item.section ? `; section=${item.section}` : ''}${callers.length > 0 ? `; callers=${callers.join(', ')}` : ''}`);
  }
  if (page.length === 0) lines.push('- none');
  return lines.join('\n');
}

function toolGetFindings(project: Project, args: Record<string, unknown>): string {
  const severity = argString(args, 'severity');
  const offset = argInt(args, 'offset', 0, 0, 10_000_000);
  const limit = argInt(args, 'limit', 12, 1, 40);
  const all = project.scan.findings;
  const filtered = severity ? all.filter((finding) => finding.severity === severity) : all;
  const page = filtered.slice(offset, offset + limit);
  const lines: string[] = [
    `scan findings: ${pageHeader(filtered.length, offset, limit)}${severity ? `; severity=${severity}` : ''}; verdict=${project.scan.verdict}; riskScore=${project.scan.riskScore}/${project.scan.score.cap}`,
    'Heuristic indicators only; this is not a definitive malware verdict.',
  ];
  for (const finding of page) {
    const evidenceTotal = finding.evidenceTotal ?? finding.evidence.length;
    lines.push(`- [${finding.severity}] ${finding.title} (id=${finding.id}; category=${finding.category})`);
    lines.push(`  detail: ${finding.detail}`);
    if (finding.evidence.length > 0) {
      lines.push(`  evidence (${evidenceTotal} total, ${finding.evidence.length} listed):`);
      for (const item of finding.evidence) lines.push(`  - ${oneLine(item, 900)}`);
    }
  }
  if (page.length === 0) lines.push('- none');
  return lines.join('\n');
}

function toolGetDecoderItems(env: AiToolEnv, args: Record<string, unknown>): string {
  const project = env.project;
  const decode = project.decode;
  if (!decode) return 'No decoder report for this file.';
  const kind = argString(args, 'kind');
  const query = argString(args, 'query').toLowerCase();
  const offset = argInt(args, 'offset', 0, 0, 10_000_000);
  const limit = argInt(args, 'limit', 12, 1, 40);
  const filtered = decode.items.filter((item) => {
    if (kind && item.kind !== kind) return false;
    if (!query) return true;
    const haystack = [item.source, item.value ?? '', item.key ?? '', item.matchedHash ?? '', ...item.indicators, item.algorithm, item.method ?? ''].join('\n').toLowerCase();
    return haystack.includes(query);
  });
  const page = filtered.slice(offset, offset + limit);
  const lines: string[] = [
    `decoder items: ${pageHeader(filtered.length, offset, limit)}${kind ? `; kind=${kind}` : ''}${query ? `; query=${clip(query, 120)}` : ''}; detected=${decode.detected.join(', ') || 'none'}; decoded=${decode.decodedCount}; threats=${decode.threatCount}; hashes=${decode.matchedHashCount}`,
  ];
  for (const item of page) {
    const parts = [`[${item.kind}]`, `algorithm=${item.algorithm}`, `chain=${item.chain.join('>') || 'none'}`, `source="${oneLine(item.source, 400)}"`];
    if (item.method) parts.push(`method=${oneLine(item.method, 300)}`);
    if (item.key) parts.push(`key="${oneLine(item.key, 300)}"`);
    if (item.value) parts.push(`value="${oneLine(item.value, 1200)}"`);
    if (item.matchedHash) parts.push(`matchedHash="${oneLine(item.matchedHash, 300)}"`);
    parts.push(`severity=${item.severity}`, `suspicious=${item.suspicious ? 'yes' : 'no'}`);
    if (item.reason) parts.push(`reason=${item.reason}`);
    if (item.indicators.length > 0) parts.push(`indicators=${item.indicators.map((value) => oneLine(value, 180)).join('; ')}`);
    lines.push(`- ${parts.join(' | ')}`);
  }
  if (page.length === 0) lines.push('- none');
  return lines.join('\n');
}

function toolGetComponents(project: Project, args: Record<string, unknown>): string {
  const components = project.manifest?.components ?? [];
  if (components.length === 0) return 'No manifest components are available for this file.';
  const query = argString(args, 'query').toLowerCase();
  const offset = argInt(args, 'offset', 0, 0, 10_000_000);
  const limit = argInt(args, 'limit', 20, 1, AI_TOOL_MAX_PAGE);
  const filtered = query
    ? components.filter((component) => component.name.toLowerCase().includes(query) || component.kind.toLowerCase().includes(query))
    : components;
  const page = filtered.slice(offset, offset + limit);
  const lines: string[] = [
    `components: ${pageHeader(filtered.length, offset, limit)}${query ? `; query=${clip(query, 120)}` : ''}`,
  ];
  for (const component of page) {
    const meta = [
      `kind=${component.kind}`,
      `exported=${component.exported === null || component.exported === undefined ? 'unknown' : component.exported ? 'yes' : 'no'}`,
      `enabled=${component.enabled === null || component.enabled === undefined ? 'unknown' : component.enabled ? 'yes' : 'no'}`,
    ];
    if (component.isLauncher) meta.push('launcher=yes');
    if (component.intentActions.length > 0) meta.push(`actions=${component.intentActions.join('|')}`);
    lines.push(`- ${component.name} (${meta.join(', ')})`);
  }
  if (page.length === 0) lines.push('- none');
  return lines.join('\n');
}

function parseArgs(raw: unknown): Record<string, unknown> {
  if (raw === undefined || raw === null || raw === '') return {};
  if (typeof raw === 'string') {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('arguments must be a JSON object');
    return parsed as Record<string, unknown>;
  }
  if (typeof raw === 'object' && !Array.isArray(raw)) return raw as Record<string, unknown>;
  throw new Error('arguments must be a JSON object');
}

/** Executes one read-only tool call and returns text for the model. */
export async function executeAiTool(env: AiToolEnv, name: string, args: unknown): Promise<string> {
  let parsed: Record<string, unknown>;
  try {
    parsed = parseArgs(args);
  } catch (error) {
    return toolError(`invalid arguments: ${(error as Error).message}`);
  }
  let output: string;
  try {
    switch (name) {
      case 'search_code': output = await toolSearchCode(env.project, parsed); break;
      case 'list_classes': output = toolListClasses(env.project, parsed); break;
      case 'list_class_methods': output = toolListClassMethods(env.project, parsed); break;
      case 'read_method': output = toolReadMethod(env.project, parsed, env.locale); break;
      case 'read_elf_function': output = await toolReadElfFunction(env, parsed); break;
      case 'search_strings': output = toolSearchStrings(env, parsed); break;
      case 'get_findings': output = toolGetFindings(env.project, parsed); break;
      case 'get_decoder_items': output = toolGetDecoderItems(env, parsed); break;
      case 'get_components': output = toolGetComponents(env.project, parsed); break;
      default: return toolError(`unknown tool "${name}"`);
    }
  } catch (error) {
    return toolError(`tool "${name}" failed: ${(error as Error).message}`);
  }
  return clip(output, AI_TOOL_MAX_RESULT_CHARS + 1_000);
}
