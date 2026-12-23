import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { parseElf, type ElfInfo } from '../src/core/elf';
import { parseElfRelocations, relocationTypeName } from '../src/core/relocs';

function demoElf(): { bytes: Uint8Array; elf: ElfInfo } {
  const bytes = new Uint8Array(fs.readFileSync('samples/libdemo.so'));
  return { bytes, elf: parseElf(bytes) };
}

function fakeRelocSection(overrides: Partial<ElfInfo['sections'][number]> = {}): ElfInfo['sections'][number] {
  return {
    index: 1, name: '.rela.bad', type: 4, flags: 0, addr: 0, offset: 0, size: 24,
    link: 0, info: 0, addralign: 8, entsize: 24, ...overrides,
  };
}

describe('ELF relocation table browser', () => {
  it('parses .rela.dyn entries and resolves symbols in the demo library', () => {
    const { bytes, elf } = demoElf();
    const report = parseElfRelocations(bytes, elf);
    expect(report.truncated).toBe(false);
    expect(report.total).toBeGreaterThan(0);
    expect(report.relocations.length).toBe(report.total);
    const sections = new Set(report.relocations.map((r) => r.section));
    expect(sections.has('.rela.dyn')).toBe(true);

    const relative = report.relocations.find((r) => r.typeName === 'R_X86_64_RELATIVE');
    expect(relative).toBeDefined();
    expect(relative?.type).toBe(8);
    expect(relative?.isRela).toBe(true);
    expect(relative?.symbol).toBeNull();
    expect(relative?.symbolIndex).toBe(0);
    expect(typeof relative?.addend).toBe('number');
    expect(relative?.vaddr).toBe(relative?.offset);

    const named = report.relocations.find((r) => r.typeName === 'R_X86_64_GLOB_DAT' && r.symbol);
    expect(named).toBeDefined();
    expect(named?.type).toBe(6);
    expect(named?.symbol?.length).toBeGreaterThan(0);
    expect(named?.symbolIndex).toBeGreaterThan(0);
    expect(named?.addend).toBe(0);
    expect(report.relocations.every((r) => r.vaddr === (r.offset !== 0 ? r.offset : null))).toBe(true);
  });

  it('caps the list at maxEntries and reports the full total', () => {
    const { bytes, elf } = demoElf();
    const full = parseElfRelocations(bytes, elf);
    const capped = parseElfRelocations(bytes, elf, 2);
    expect(capped.relocations).toHaveLength(2);
    expect(capped.total).toBe(full.total);
    expect(capped.truncated).toBe(true);
    expect(capped.warnings.some((w) => w.includes('truncated'))).toBe(true);
    expect(parseElfRelocations(bytes, elf, 0).relocations).toHaveLength(0);
  });

  it('skips out-of-bounds relocation sections with a warning instead of throwing', () => {
    const { elf } = demoElf();
    const bytes = new Uint8Array(64);
    const bogus: ElfInfo = { ...elf, sections: [fakeRelocSection({ offset: 1000, size: 4096 })] };
    const report = parseElfRelocations(bytes, bogus);
    expect(report.relocations).toEqual([]);
    expect(report.total).toBe(0);
    expect(report.warnings.length).toBeGreaterThan(0);

    const partial: ElfInfo = { ...elf, sections: [fakeRelocSection({ offset: 0, size: 24 })] };
    const partialReport = parseElfRelocations(new Uint8Array(16), partial);
    expect(partialReport.relocations).toEqual([]);
    expect(partialReport.warnings.length).toBeGreaterThan(0);
  });

  it('accepts an invalid entry size by falling back to the standard size', () => {
    const bytes = new Uint8Array(48);
    const elf: ElfInfo = {
      ...parseElf(new Uint8Array(0)),
      bits: 64,
      endian: 'little',
      machine: 62,
      sections: [fakeRelocSection({ offset: 0, size: 48, entsize: 5, link: 9 })],
    };
    const report = parseElfRelocations(bytes, elf);
    expect(report.relocations).toHaveLength(2);
    expect(report.relocations.every((r) => r.typeName === 'R_X86_64_NONE')).toBe(true);
    expect(report.warnings.some((w) => w.includes('invalid entry size'))).toBe(true);
  });

  it('names relocation types per machine and falls back to generic names', () => {
    expect(relocationTypeName(62, 8)).toBe('R_X86_64_RELATIVE');
    expect(relocationTypeName(62, 7)).toBe('R_X86_64_JUMP_SLOT');
    expect(relocationTypeName(62, 99)).toBe('R_X86_64_99');
    expect(relocationTypeName(183, 1029)).toBe('R_AARCH64_RELATIVE');
    expect(relocationTypeName(183, 1178)).toBe('R_AARCH64_IRELATIVE');
    expect(relocationTypeName(183, 9999)).toBe('R_AARCH64_9999');
    expect(relocationTypeName(40, 23)).toBe('R_ARM_RELATIVE');
    expect(relocationTypeName(3, 1)).toBe('R_386_32');
    expect(relocationTypeName(243, 3)).toBe('R_RISCV_RELATIVE');
    expect(relocationTypeName(8, 127)).toBe('R_MIPS_JUMP_SLOT');
    expect(relocationTypeName(999, 4)).toBe('R_999_4');
  });
});
