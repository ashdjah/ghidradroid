/**
 * ELF relocation table reader (.rela.dyn, .rela.plt, .rel.dyn, .rel.plt and
 * other SHT_RELA / SHT_REL sections). Pure TypeScript over parsed ElfInfo +
 * raw bytes; bounds-checked and bounded so malformed files never throw.
 */

import type { ElfInfo, ElfSection } from './elf';

export interface ElfRelocation {
  /** Relocation section name, for example `.rela.dyn`. */
  section: string;
  /** Raw r_offset value (a virtual address in ET_DYN / ET_EXEC files). */
  offset: number;
  /** Virtual address of the relocated slot, or null when r_offset is 0. */
  vaddr: number | null;
  type: number;
  typeName: string;
  symbolIndex: number;
  symbol: string | null;
  addend: number | null;
  isRela: boolean;
}

export interface ElfRelocationReport {
  relocations: ElfRelocation[];
  /** Total relocation entries in all sections, including entries over the cap. */
  total: number;
  truncated: boolean;
  warnings: string[];
}

type TypeNames = Record<number, string>;

const X86_64_TYPES: TypeNames = {
  0: 'NONE', 1: '64', 2: 'PC32', 3: 'GOT32', 4: 'PLT32', 5: 'COPY', 6: 'GLOB_DAT', 7: 'JUMP_SLOT',
  8: 'RELATIVE', 9: 'GOTPCREL', 10: '32', 11: '32S', 16: 'DTPMOD64', 17: 'DTPOFF64', 18: 'TPOFF64',
  37: 'IRELATIVE',
};

const AARCH64_TYPES: TypeNames = {
  1024: 'ABS64', 1025: 'ABS32', 1026: 'COPY', 1027: 'GLOB_DAT', 1028: 'JUMP_SLOT', 1029: 'RELATIVE',
  1031: 'ADR_PREL_PG_HI21', 1032: 'ADD_ABS_LO12_NC', 1033: 'LDST8_ABS_LO12_NC', 1034: 'LDST16_ABS_LO12_NC',
  1035: 'LDST32_ABS_LO12_NC', 1036: 'LDST64_ABS_LO12_NC', 1039: 'TLS_DTPMOD', 1040: 'TLS_DTPREL',
  1041: 'TLS_TPREL', 1042: 'TLSDESC', 1178: 'IRELATIVE',
};

const ARM_TYPES: TypeNames = {
  0: 'NONE', 2: 'ABS32', 3: 'REL32', 20: 'COPY', 21: 'GLOB_DAT', 22: 'JUMP_SLOT', 23: 'RELATIVE',
  24: 'GOTOFF32', 25: 'BASE_PREL', 26: 'GOT_BREL', 27: 'PLT32', 28: 'CALL', 42: 'PREL31', 43: 'IRELATIVE',
};

const X86_TYPES: TypeNames = {
  0: 'NONE', 1: '32', 2: 'PC32', 5: 'COPY', 6: 'GLOB_DAT', 7: 'JUMP_SLOT', 8: 'RELATIVE', 10: '32S',
  42: 'IRELATIVE',
};

const RISCV_TYPES: TypeNames = {
  0: 'NONE', 1: '32', 2: '64', 3: 'RELATIVE', 4: 'COPY', 5: 'JUMP_SLOT', 6: 'TLS_DTPMOD32',
  7: 'TLS_DTPMOD64', 8: 'TLS_DTPREL32', 9: 'TLS_DTPREL64', 10: 'TLS_TPREL32', 11: 'TLS_TPREL64',
  12: 'BRANCH', 13: 'JAL', 16: 'CALL', 17: 'CALL_PLT', 51: 'RELAX', 58: 'IRELATIVE',
};

const MIPS_TYPES: TypeNames = {
  0: 'NONE', 1: '16', 2: '32', 3: 'REL32', 4: '26', 5: 'HI16', 6: 'LO16', 7: 'GPREL16', 8: 'LITERAL',
  9: 'GOT16', 10: 'PC16', 11: 'CALL16', 12: 'GPREL32', 51: 'GLOB_DAT', 126: 'COPY', 127: 'JUMP_SLOT',
};

interface TypeTable {
  prefix: string;
  names: TypeNames;
}

function typeTable(machine: number): TypeTable | null {
  switch (machine) {
    case 62: return { prefix: 'R_X86_64_', names: X86_64_TYPES };
    case 183: return { prefix: 'R_AARCH64_', names: AARCH64_TYPES };
    case 40: return { prefix: 'R_ARM_', names: ARM_TYPES };
    case 3: return { prefix: 'R_386_', names: X86_TYPES };
    case 243: return { prefix: 'R_RISCV_', names: RISCV_TYPES };
    case 8: return { prefix: 'R_MIPS_', names: MIPS_TYPES };
    default: return null;
  }
}

/** Human-readable relocation type name for the given ELF machine and type. */
export function relocationTypeName(machine: number, type: number): string {
  const table = typeTable(machine);
  if (table) return `${table.prefix}${table.names[type] ?? String(type)}`;
  return `R_${machine}_${type}`;
}

const SHT_SYMTAB = 2;
const SHT_RELA = 4;
const SHT_REL = 9;
const SHT_DYNSYM = 11;
const MAX_SYMBOL_NAME = 512;

interface Plan {
  section: ElfSection;
  entrySize: number;
  count: number;
  isRela: boolean;
}

interface SymTabCache {
  names: string[];
}

function readCString(bytes: Uint8Array, start: number, end: number, max: number): string {
  let s = '';
  const limit = Math.min(end, bytes.length, start + max);
  for (let i = start; i < limit; i++) {
    const b = bytes[i];
    if (b === 0) break;
    s += String.fromCharCode(b);
  }
  return s;
}

function buildSymbolNames(bytes: Uint8Array, elf: ElfInfo, symSec: ElfSection, warnings: string[]): string[] {
  const bits = elf.bits;
  const le = elf.endian !== 'big';
  const minEntry = bits === 64 ? 24 : 16;
  const entrySize = symSec.entsize >= minEntry && symSec.entsize % minEntry === 0 ? symSec.entsize : minEntry;
  if (symSec.offset < 0 || symSec.offset >= bytes.length || symSec.size <= 0) {
    return [];
  }
  const symEnd = Math.min(bytes.length, symSec.offset + symSec.size);
  if (symSec.offset + symSec.size > bytes.length) {
    warnings.push(`Symbol table for ${symSec.name || `section ${symSec.index}`} extends past the end of the file`);
  }
  const count = Math.floor((symEnd - symSec.offset) / entrySize);
  if (count <= 0) return [];
  const strSec = elf.sections[symSec.link];
  if (!strSec || strSec.offset < 0 || strSec.offset >= bytes.length || strSec.size <= 0) return [];
  const strEnd = Math.min(bytes.length, strSec.offset + strSec.size);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const names: string[] = new Array<string>(Math.min(count, 1_000_000)).fill('');
  for (let i = 0; i < names.length; i++) {
    const entry = symSec.offset + i * entrySize;
    if (entry + 4 > symEnd) break;
    const stName = dv.getUint32(entry, le);
    if (stName === 0) continue;
    const strStart = strSec.offset + stName;
    if (strStart >= strEnd) continue;
    names[i] = readCString(bytes, strStart, strEnd, MAX_SYMBOL_NAME);
  }
  return names;
}

/**
 * Parses every SHT_RELA / SHT_REL section of an ELF file. Symbol names are
 * resolved through the section's linked symbol and string tables. Output is
 * capped at `maxEntries`; malformed sections are skipped with a warning.
 */
export function parseElfRelocations(bytes: Uint8Array, elf: ElfInfo, maxEntries = 100000): ElfRelocationReport {
  const warnings: string[] = [];
  const relocations: ElfRelocation[] = [];
  const cap = Number.isFinite(maxEntries) ? Math.max(0, Math.floor(maxEntries)) : 0;
  const bits = elf.bits;
  const le = elf.endian !== 'big';
  const is64 = bits === 64;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // First pass: validate each relocation section and collect entry counts.
  const plans: Plan[] = [];
  let total = 0;
  for (const sec of elf.sections) {
    if (sec.type !== SHT_RELA && sec.type !== SHT_REL) continue;
    const isRela = sec.type === SHT_RELA;
    const minSize = is64 ? (isRela ? 24 : 16) : (isRela ? 12 : 8);
    let entrySize = minSize;
    if (sec.entsize > 0) {
      if (sec.entsize >= minSize && sec.entsize % minSize === 0) entrySize = sec.entsize;
      else warnings.push(`Section ${sec.name || `section ${sec.index}`} has an invalid entry size (${sec.entsize}); using ${minSize}`);
    }
    if (sec.size === 0) continue;
    if (!Number.isFinite(sec.offset) || !Number.isFinite(sec.size) || sec.offset < 0 || sec.offset >= bytes.length) {
      warnings.push(`Skipped relocation section ${sec.name || `section ${sec.index}`}: offset is outside the file`);
      continue;
    }
    const end = Math.min(bytes.length, sec.offset + sec.size);
    if (sec.offset + sec.size > bytes.length) {
      warnings.push(`Relocation section ${sec.name || `section ${sec.index}`} extends past the end of the file; reading the available bytes`);
    }
    const count = Math.floor((end - sec.offset) / entrySize);
    if (count <= 0) {
      warnings.push(`Skipped relocation section ${sec.name || `section ${sec.index}`}: no complete entries fit in the file`);
      continue;
    }
    if (total + count > Number.MAX_SAFE_INTEGER) {
      warnings.push('Relocation entry count is too large; remaining sections were skipped');
      break;
    }
    total += count;
    plans.push({ section: sec, entrySize, count, isRela });
  }

  const symCache = new Map<number, SymTabCache | null>();
  const symbolNamesFor = (link: number): string[] | null => {
    if (symCache.has(link)) return symCache.get(link)?.names ?? null;
    const symSec = elf.sections[link];
    if (!symSec || (symSec.type !== SHT_SYMTAB && symSec.type !== SHT_DYNSYM)) {
      symCache.set(link, null);
      if (!symSec) warnings.push(`Relocation section links to missing symbol table ${link}`);
      return null;
    }
    const names = buildSymbolNames(bytes, elf, symSec, warnings);
    symCache.set(link, { names });
    return names;
  };

  for (const plan of plans) {
    if (relocations.length >= cap) break;
    const { section: sec, entrySize, isRela } = plan;
    const names = symbolNamesFor(sec.link);
    const end = Math.min(bytes.length, sec.offset + sec.size);
    const count = Math.min(plan.count, Math.floor((end - sec.offset) / entrySize));
    for (let i = 0; i < count && relocations.length < cap; i++) {
      const off = sec.offset + i * entrySize;
      let rOffset: number;
      let rInfo: bigint;
      let addend: number | null = null;
      try {
        if (is64) {
          rOffset = Number(dv.getBigUint64(off, le));
          rInfo = dv.getBigUint64(off + 8, le);
          if (isRela) addend = Number(dv.getBigInt64(off + 16, le));
        } else {
          rOffset = dv.getUint32(off, le);
          rInfo = BigInt(dv.getUint32(off + 4, le));
          if (isRela) addend = dv.getInt32(off + 8, le);
        }
      } catch {
        warnings.push(`Stopped reading ${sec.name || `section ${sec.index}`}: a relocation entry is truncated`);
        break;
      }
      let type: number;
      let symIndex: number;
      if (is64) {
        type = Number(rInfo & 0xffffffffn);
        symIndex = Number(rInfo >> 32n);
      } else {
        type = Number(rInfo & 0xffn);
        symIndex = Number(rInfo >> 8n);
      }
      const symbol = symIndex > 0 && names && symIndex < names.length && names[symIndex]
        ? names[symIndex]
        : null;
      relocations.push({
        section: sec.name || `section ${sec.index}`,
        offset: rOffset,
        vaddr: rOffset !== 0 ? rOffset : null,
        type,
        typeName: relocationTypeName(elf.machine, type),
        symbolIndex: symIndex,
        symbol,
        addend,
        isRela,
      });
    }
  }

  const truncated = total > cap;
  if (truncated) {
    warnings.push(`Relocation list truncated: showing ${relocations.length} of ${total} entries`);
  }
  return { relocations, total, truncated, warnings };
}
