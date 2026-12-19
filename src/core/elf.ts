/** ELF32/ELF64 parser: sections, symbols, dynamic info, hardening flags, functions. */

import type { ArchKey } from './capstone';

export interface ElfSection {
  index: number;
  name: string;
  type: number;
  flags: number;
  addr: number;
  offset: number;
  size: number;
  link: number;
  info: number;
  addralign: number;
  entsize: number;
}

export interface ElfSegment {
  type: number;
  flags: number;
  offset: number;
  vaddr: number;
  filesz: number;
  memsz: number;
  align: number;
}

export interface ElfFunction {
  key: string;
  addr: number;
  end: number;
  size: number;
  name: string;
  exported: boolean;
  source: 'symtab' | 'dynsym' | 'both';
  thumb?: boolean;
  section?: string;
}

export interface ElfImport {
  name: string;
  kind: 'func' | 'object' | 'unknown';
}

export interface ElfDataSymbol {
  name: string;
  value: number;
  size: number;
}

export interface ElfSecurity {
  nx: boolean | null;
  canary: boolean;
  relro: 'full' | 'partial' | 'none' | 'unknown';
  pie: boolean | null;
  stripped: boolean;
  fortify: boolean;
}

export interface ElfInfo {
  bits: 32 | 64;
  endian: 'little' | 'big';
  type: number;
  typeLabel: string;
  machine: number;
  machineLabel: string;
  arch: ArchKey | null;
  entry: number;
  sections: ElfSection[];
  segments: ElfSegment[];
  functions: ElfFunction[];
  functionByKey: Map<string, ElfFunction>;
  functionByAddr: Map<number, ElfFunction>;
  imports: ElfImport[];
  dataSymbols: ElfDataSymbol[];
  needed: string[];
  soname?: string;
  security: ElfSecurity;
  hasSymtab: boolean;
  hasDynsym: boolean;
  warnings: string[];
}

const MACHINE_NAMES: Record<number, string> = {
  3: 'x86', 8: 'MIPS', 20: 'PowerPC', 21: 'PowerPC64', 40: 'ARM', 62: 'x86-64', 183: 'AArch64', 243: 'RISC-V',
};

const SHT_NOBITS = 8;
const SHT_SYMTAB = 2;
const SHT_DYNSYM = 11;
const SHT_DYNAMIC = 6;

export function elfArch(machine: number, bits: 32 | 64, thumb = false): ArchKey | null {
  if (machine === 62) return 'x86-64';
  if (machine === 3) return 'x86';
  if (machine === 183) return 'arm64';
  if (machine === 40) return thumb ? 'thumb' : 'arm';
  if (machine === 243) return bits === 64 ? 'riscv64' : 'riscv32';
  if (machine === 8) return bits === 64 ? 'mips64' : 'mips32';
  return null;
}

function readCString(u8: Uint8Array, off: number, max = 1024): string {
  if (off < 0 || off >= u8.length) return '';
  let end = off;
  const limit = Math.min(u8.length, off + max);
  while (end < limit && u8[end] !== 0) end++;
  let s = '';
  for (let i = off; i < end; i++) s += String.fromCharCode(u8[i]);
  return s;
}

export function parseElf(bytes: Uint8Array): ElfInfo {
  const info: ElfInfo = {
    bits: 64, endian: 'little', type: 0, typeLabel: 'unknown', machine: 0, machineLabel: 'unknown', arch: null,
    entry: 0, sections: [], segments: [], functions: [], functionByKey: new Map(), functionByAddr: new Map(),
    imports: [], dataSymbols: [], needed: [], security: { nx: null, canary: false, relro: 'unknown', pie: null, stripped: true, fortify: false },
    hasSymtab: false, hasDynsym: false, warnings: [],
  };
  if (bytes.length < 52 || bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) {
    info.warnings.push('Not an ELF file');
    return info;
  }
  const bits: 32 | 64 = bytes[4] === 2 ? 64 : 32;
  const le = bytes[5] !== 2;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const u8 = (o: number) => (o >= 0 && o < bytes.length ? bytes[o] : 0);
  const u16 = (o: number) => (o + 2 <= bytes.length ? dv.getUint16(o, le) : 0);
  const u32 = (o: number) => (o + 4 <= bytes.length ? dv.getUint32(o, le) : 0);
  const u64 = (o: number) => {
    if (o + 8 > bytes.length) return 0;
    const lo = dv.getUint32(o + (le ? 0 : 4), le);
    const hi = dv.getUint32(o + (le ? 4 : 0), le);
    return hi * 0x100000000 + lo;
  };
  const uN = (o: number) => (bits === 64 ? u64(o) : u32(o));

  info.bits = bits;
  info.endian = le ? 'little' : 'big';
  info.type = u16(16);
  info.machine = u16(18);
  info.entry = uN(24);
  info.machineLabel = MACHINE_NAMES[info.machine] ?? `machine ${info.machine}`;
  info.arch = elfArch(info.machine, bits);

  let phoff: number, shoff: number, phentsize: number, phnum: number, shentsize: number, shnum: number, shstrndx: number;
  if (bits === 64) {
    phoff = u64(32); shoff = u64(40);
    phentsize = u16(54); phnum = u16(56); shentsize = u16(58); shnum = u16(60); shstrndx = u16(62);
  } else {
    phoff = u32(28); shoff = u32(32);
    phentsize = u16(42); phnum = u16(44); shentsize = u16(46); shnum = u16(48); shstrndx = u16(50);
  }
  if (shnum === 0 && shoff > 0) {
    // Extended numbering: real count is in section 0's sh_size.
    shnum = bits === 64 ? u64(shoff + 32) : u32(shoff + 20);
  }

  for (let i = 0; i < phnum; i++) {
    const p = phoff + i * phentsize;
    if (p + phentsize > bytes.length || phentsize === 0) break;
    if (bits === 64) {
      info.segments.push({
        type: u32(p), flags: u32(p + 4), offset: u64(p + 8), vaddr: u64(p + 16),
        filesz: u64(p + 32), memsz: u64(p + 40), align: u64(p + 48),
      });
    } else {
      info.segments.push({
        type: u32(p), offset: u32(p + 4), vaddr: u32(p + 8), filesz: u32(p + 16),
        memsz: u32(p + 20), flags: u32(p + 24), align: u32(p + 28),
      });
    }
  }

  const rawSections: ElfSection[] = [];
  for (let i = 0; i < shnum; i++) {
    const s = shoff + i * shentsize;
    if (shentsize === 0 || s + shentsize > bytes.length) break;
    let sec: ElfSection;
    if (bits === 64) {
      sec = {
        index: i, name: '', type: u32(s + 4), flags: u64(s + 8), addr: u64(s + 16), offset: u64(s + 24),
        size: u64(s + 32), link: u32(s + 40), info: u32(s + 44), addralign: u64(s + 48), entsize: u64(s + 56),
      };
    } else {
      sec = {
        index: i, name: '', type: u32(s + 4), flags: u32(s + 8), addr: u32(s + 12), offset: u32(s + 16),
        size: u32(s + 20), link: u32(s + 24), info: u32(s + 28), addralign: u32(s + 32), entsize: u32(s + 36),
      };
    }
    rawSections.push(sec);
  }
  if (shstrndx < rawSections.length) {
    const strSec = rawSections[shstrndx];
    const strBytes = bytes.subarray(strSec.offset, Math.min(bytes.length, strSec.offset + strSec.size));
    for (const sec of rawSections) {
      sec.name = readCString(strBytes, u32(shoff + sec.index * shentsize), 256);
    }
  }
  info.sections = rawSections;

  const sectionName = (idx: number): string => (idx < rawSections.length ? rawSections[idx].name : '');

  interface Sym { name: string; value: number; size: number; type: number; bind: number; shndx: number; }
  const parseSyms = (sec: ElfSection): Sym[] => {
    const out: Sym[] = [];
    const entsize = sec.entsize || (bits === 64 ? 24 : 16);
    if (!sec.offset || !sec.size || sec.offset + sec.size > bytes.length) return out;
    const strSec = sec.link < rawSections.length ? rawSections[sec.link] : null;
    if (!strSec) return out;
    const strBytes = bytes.subarray(strSec.offset, Math.min(bytes.length, strSec.offset + strSec.size));
    const count = Math.floor(sec.size / entsize);
    for (let i = 0; i < count; i++) {
      const s = sec.offset + i * entsize;
      if (bits === 64) {
        const stName = u32(s);
        const stInfo = u8(s + 4);
        const shndx = u16(s + 6);
        out.push({ name: readCString(strBytes, stName, 512), value: u64(s + 8), size: u64(s + 16), type: stInfo & 0xf, bind: stInfo >> 4, shndx });
      } else {
        const stName = u32(s);
        const stValue = u32(s + 4);
        const stSize = u32(s + 8);
        const stInfo = u8(s + 12);
        const shndx = u16(s + 14);
        out.push({ name: readCString(strBytes, stName, 512), value: stValue, size: stSize, type: stInfo & 0xf, bind: stInfo >> 4, shndx });
      }
    }
    return out;
  };

  const symtabSec = rawSections.find((s) => s.type === SHT_SYMTAB);
  const dynsymSec = rawSections.find((s) => s.type === SHT_DYNSYM);
  info.hasSymtab = !!symtabSec;
  info.hasDynsym = !!dynsymSec;
  const symtab = symtabSec ? parseSyms(symtabSec) : [];
  const dynsyms = dynsymSec ? parseSyms(dynsymSec) : [];

  const isArm = info.machine === 40;
  const isMapping = (name: string) => /^\$[admtx]/.test(name);
  const isDefined = (shndx: number) => shndx !== 0 && shndx < 0xff00;

  const fnMap = new Map<number, ElfFunction>();
  const addFunction = (sym: Sym, fromDyn: boolean) => {
    const name = sym.name;
    if (!name || isMapping(name)) return;
    if (!isDefined(sym.shndx)) return;
    let addr = sym.value;
    if (addr === 0) return;
    let thumb = false;
    if (isArm && (sym.type === 2 || sym.type === 10) && (addr & 1)) {
      thumb = true;
      addr &= ~1;
    }
    const secName = sectionName(sym.shndx);
    const existing = fnMap.get(addr);
    if (existing) {
      if (fromDyn) existing.exported = true;
      if (existing.source !== 'symtab' && existing.source !== 'both') {
        existing.name = name;
        existing.source = 'both';
      }
      if (sym.size && sym.size > existing.size) existing.size = sym.size;
      return;
    }
    fnMap.set(addr, {
      key: `elf:0x${addr.toString(16)}`, addr, end: addr + sym.size, size: sym.size, name,
      exported: fromDyn, source: fromDyn ? 'dynsym' : 'symtab', thumb: thumb || undefined, section: secName || undefined,
    });
  };
  for (const s of symtab) {
    if (s.type === 2 || s.type === 10) addFunction(s, false);
  }
  for (const s of dynsyms) {
    if (s.type === 2 || s.type === 10) addFunction(s, true);
  }

  const functions = [...fnMap.values()].filter((f) => f.section !== undefined).sort((a, b) => a.addr - b.addr);
  for (let i = 0; i < functions.length; i++) {
    const f = functions[i];
    const next = functions[i + 1];
    let end = f.addr + (f.size > 0 ? f.size : 0);
    if (f.size <= 0 || end <= f.addr) {
      if (next && next.addr - f.addr <= 0x10000) end = next.addr;
      else {
        const sec = rawSections.find((s) => s.addr <= f.addr && f.addr < s.addr + s.size && s.flags & 0x4);
        end = Math.min(sec ? sec.addr + sec.size : f.addr + 128, f.addr + 4096);
      }
    }
    if (next && end > next.addr) end = next.addr;
    const maxEnd = f.addr + 0x20000;
    if (end > maxEnd) end = maxEnd;
    f.end = end;
    f.size = Math.max(0, end - f.addr);
  }
  info.functions = functions;
  for (const f of functions) {
    info.functionByKey.set(f.key, f);
    if (!info.functionByAddr.has(f.addr)) info.functionByAddr.set(f.addr, f);
  }

  const importMap = new Map<string, ElfImport>();
  for (const s of dynsyms) {
    if (s.shndx !== 0 || !s.name || isMapping(s.name)) continue;
    if (s.type === 2) importMap.set(s.name, { name: s.name, kind: 'func' });
    else if (s.type === 1) { if (!importMap.has(s.name)) importMap.set(s.name, { name: s.name, kind: 'object' }); }
    else if (!importMap.has(s.name)) importMap.set(s.name, { name: s.name, kind: 'unknown' });
  }
  for (const s of symtab) {
    if (s.shndx !== 0 || !s.name || isMapping(s.name)) continue;
    if (!importMap.has(s.name)) importMap.set(s.name, { name: s.name, kind: s.type === 2 ? 'func' : s.type === 1 ? 'object' : 'unknown' });
  }
  info.imports = [...importMap.values()].sort((a, b) => a.name.localeCompare(b.name));

  const dataMap = new Map<number, ElfDataSymbol>();
  for (const s of [...symtab, ...dynsyms]) {
    if (s.type === 1 && isDefined(s.shndx) && s.value && s.name && !isMapping(s.name) && !dataMap.has(s.value)) {
      dataMap.set(s.value, { name: s.name, value: s.value, size: s.size });
    }
  }
  info.dataSymbols = [...dataMap.values()];

  let bindNow = false;
  let flags1 = 0;
  let hasInterp = false;
  for (const seg of info.segments) if (seg.type === 3) hasInterp = true;
  const dynSec = rawSections.find((s) => s.type === SHT_DYNAMIC);
  if (dynSec && dynSec.offset + dynSec.size <= bytes.length) {
    const strSec = dynSec.link < rawSections.length ? rawSections[dynSec.link] : null;
    const strBytes = strSec ? bytes.subarray(strSec.offset, Math.min(bytes.length, strSec.offset + strSec.size)) : new Uint8Array();
    const ent = dynSec.entsize || (bits === 64 ? 16 : 8);
    const count = Math.floor(dynSec.size / ent);
    for (let i = 0; i < count; i++) {
      const d = dynSec.offset + i * ent;
      const tag = bits === 64 ? u64(d) : u32(d);
      const val = bits === 64 ? u64(d + 8) : u32(d + 4);
      if (tag === 0) break;
      if (tag === 1) { const lib = readCString(strBytes, val, 256); if (lib) info.needed.push(lib); }
      else if (tag === 14) info.soname = readCString(strBytes, val, 256);
      else if (tag === 30) { if (val & 8) bindNow = true; }
      else if (tag === 0x6ffffffb) { flags1 = val; if (val & 1) bindNow = true; }
    }
  }

  const stackSeg = info.segments.find((s) => s.type === 0x6474e551);
  const relroSeg = info.segments.find((s) => s.type === 0x6474e552);
  const allNames = new Set([...info.imports.map((i) => i.name), ...symtab.map((s) => s.name), ...dynsyms.map((s) => s.name)]);
  const canary = allNames.has('__stack_chk_fail') || allNames.has('__stack_chk_guard');
  const fortify = [...allNames].some((n) => /_chk$/.test(n));
  const relro: ElfSecurity['relro'] = !relroSeg ? 'none' : bindNow ? 'full' : 'partial';
  const nx = stackSeg ? !(stackSeg.flags & 1) : null;
  let pie: boolean | null = null;
  if (info.type === 2) pie = false;
  else if (info.type === 3) pie = (flags1 & 0x08000000) !== 0 || (hasInterp && !info.soname?.includes('.so')) || null;
  info.typeLabel = info.type === 3
    ? (pie === true ? 'ET_DYN (PIE executable)' : 'ET_DYN (shared object)')
    : info.type === 2 ? 'ET_EXEC (executable)' : info.type === 1 ? 'ET_REL (relocatable)' : `e_type ${info.type}`;
  info.security = { nx, canary, relro, pie, stripped: functions.length === 0, fortify };
  return info;
}

export function elfSectionForVaddr(elf: ElfInfo, vaddr: number): ElfSection | undefined {
  return elf.sections.find((s) => s.addr !== 0 && vaddr >= s.addr && vaddr < s.addr + s.size);
}

export function elfVaddrToOffset(elf: ElfInfo, vaddr: number): number | undefined {
  const sec = elf.sections.find((s) => s.addr !== 0 && s.type !== SHT_NOBITS && vaddr >= s.addr && vaddr < s.addr + s.size);
  if (sec) return sec.offset + (vaddr - sec.addr);
  for (const p of elf.segments) {
    if (vaddr >= p.vaddr && vaddr < p.vaddr + p.filesz) return p.offset + (vaddr - p.vaddr);
  }
  return undefined;
}

export function elfOffsetToVaddr(elf: ElfInfo, offset: number): number | undefined {
  const sec = elf.sections.find((s) => s.addr !== 0 && s.type !== SHT_NOBITS && s.offset !== 0 && offset >= s.offset && offset < s.offset + s.size);
  if (sec) return sec.addr + (offset - sec.offset);
  for (const p of elf.segments) {
    if (offset >= p.offset && offset < p.offset + p.filesz) return p.vaddr + (offset - p.offset);
  }
  return undefined;
}

/** Code bytes for a function, plus the arch/mode needed to disassemble it. */
export function elfFunctionCode(bytes: Uint8Array, elf: ElfInfo, fn: ElfFunction): { code: Uint8Array; arch: ArchKey; address: number } | null {
  const arch = elfArch(elf.machine, elf.bits, !!fn.thumb);
  if (!arch) return null;
  let off = elfVaddrToOffset(elf, fn.addr);
  if (off === undefined) return null;
  // Guard: if the symbol points into an executable section, clamp to that section's file bounds.
  const sec = elfSectionForVaddr(elf, fn.addr);
  let len = fn.size;
  if (sec) {
    const secEndOff = Math.min(bytes.length, sec.offset + sec.size);
    len = Math.min(len, Math.max(0, secEndOff - off));
  } else {
    len = Math.min(len, bytes.length - off);
  }
  len = Math.min(len, 0x20000);
  if (len <= 0) return null;
  return { code: bytes.subarray(off, off + len), arch, address: fn.addr };
}

export function readAsciiAtOffset(bytes: Uint8Array, offset: number, maxLen = 96): string | null {
  if (offset < 0 || offset >= bytes.length) return null;
  let end = offset;
  const limit = Math.min(bytes.length, offset + maxLen);
  while (end < limit) {
    const b = bytes[end];
    if (b === 0) break;
    if (b < 0x20 || b > 0x7e) return null;
    end++;
  }
  if (end === offset) return null;
  let s = '';
  for (let i = offset; i < end; i++) s += String.fromCharCode(bytes[i]);
  return s;
}
