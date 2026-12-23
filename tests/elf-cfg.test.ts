import { describe, expect, it } from 'vitest';
import { buildElfCfg, elfPseudoCode, type ElfCfgInsn } from '../src/core/elf-cfg';

function insn(address: number, mnemonic: string, opStr = '', size = 4, comment?: string): ElfCfgInsn {
  return comment === undefined ? { address, size, mnemonic, opStr } : { address, size, mnemonic, opStr, comment };
}

describe('ELF CFG builder', () => {
  it('returns no blocks for empty input', () => {
    expect(buildElfCfg([], 'x86-64')).toEqual([]);
    expect(buildElfCfg([insn(0x1000, 'ret')], 'x86-64', 0)).toEqual([]);
  });

  it('builds an x86-64 loop with a conditional branch, call and return', () => {
    const code: ElfCfgInsn[] = [
      insn(0x1000, 'push', 'rbp', 1),
      insn(0x1001, 'mov', 'rbp, rsp', 3),
      insn(0x1004, 'test', 'edi, edi', 2),
      insn(0x1006, 'je', '0x1016', 2),
      insn(0x1008, 'call', '0x1040', 5),
      insn(0x100d, 'nop', '', 1),
      insn(0x100e, 'add', 'eax, 1', 3),
      insn(0x1011, 'jmp', '0x1004', 2),
      insn(0x1016, 'ret', '', 1),
    ];
    const blocks = buildElfCfg(code, 'x86-64');

    expect(blocks.map((b) => b.addr)).toEqual([0x1000, 0x1004, 0x1008, 0x1016]);
    expect(blocks.map((b) => b.termKind)).toEqual(['fall', 'cond', 'jump', 'return']);
    expect(blocks.map((b) => b.endAddr)).toEqual([0x1004, 0x1008, 0x1013, 0x1017]);

    // cond: target first, fallthrough second
    expect(blocks[1].succ).toEqual([3, 2]);
    expect(blocks[1].branchTarget).toBe('L_1016');
    expect(blocks[2].succ).toEqual([1]);
    expect(blocks[2].branchTarget).toBe('L_1004');
    expect(blocks[3].succ).toEqual([]);
    expect(blocks[0].succ).toEqual([1]);

    expect(blocks.map((b) => b.preds)).toEqual([[], [0, 2], [1], [1]]);
  });

  it('handles indirect x86 branches without edges', () => {
    const blocks = buildElfCfg([
      insn(0x2000, 'jmp', 'qword ptr [rip + 0x2f9a]', 6),
      insn(0x2006, 'nop', '', 1),
      insn(0x2007, 'ret', '', 1),
    ], 'x86-64');
    // The indirect jump is still a terminator: the following instruction starts a new block.
    expect(blocks.map((b) => b.addr)).toEqual([0x2000, 0x2006]);
    expect(blocks[0].termKind).toBe('jump');
    expect(blocks[0].branchTarget).toBeUndefined();
    expect(blocks[0].succ).toEqual([]);
  });

  it('classifies arm64 cbz, bl, b and ret', () => {
    const blocks = buildElfCfg([
      insn(0x2000, 'stp', 'x29, x30, [sp, #-16]!'),
      insn(0x2004, 'cbz', 'x0, #0x2014'),
      insn(0x2008, 'bl', '#0x3000'),
      insn(0x200c, 'b', '#0x2018'),
      insn(0x2010, 'mov', 'w0, #1'),
      insn(0x2014, 'ret', ''),
      insn(0x2018, 'ret', ''),
    ], 'arm64');
    expect(blocks.map((b) => b.addr)).toEqual([0x2000, 0x2008, 0x2010, 0x2014, 0x2018]);
    expect(blocks.map((b) => b.termKind)).toEqual(['cond', 'jump', 'fall', 'return', 'return']);
    expect(blocks[0].succ).toEqual([3, 1]);
    expect(blocks[0].branchTarget).toBe('L_2014');
    expect(blocks[1].succ).toEqual([4]);
    expect(blocks[1].branchTarget).toBe('L_2018');
    expect(blocks[2].succ).toEqual([3]);
    expect(blocks[3].preds).toEqual([0, 2]);
  });

  it('classifies arm/thumb returns and conditional branches', () => {
    const arm = buildElfCfg([
      insn(0x8000, 'cmp', 'r0, #0'),
      insn(0x8004, 'bne', '0x8010', 4, '; skip'),
      insn(0x8008, 'pop', '{r4, pc}', 2),
      insn(0x8010, 'bx', 'lr', 2),
    ], 'arm');
    expect(arm.map((b) => b.termKind)).toEqual(['cond', 'return', 'return']);
    expect(arm[0].branchTarget).toBe('L_8010');
    expect(arm[0].succ).toEqual([2, 1]);

    const thumb = buildElfCfg([
      insn(0x9000, 'cbz', 'r0, #0x9008', 2),
      insn(0x9002, 'bl', '#0x9100', 4),
      insn(0x9006, 'b', '#0x900a', 2),
      insn(0x9008, 'bx', 'lr', 2),
      insn(0x900a, 'bx', 'lr', 2),
    ], 'thumb');
    expect(thumb.map((b) => b.termKind)).toEqual(['cond', 'jump', 'return', 'return']);
  });

  it('classifies riscv and mips calls, jumps and returns', () => {
    const rv = buildElfCfg([
      insn(0x10000, 'beq', 'a0, a1, 0x10010', 4),
      insn(0x10004, 'jal', 'ra, 0x20000', 4),
      insn(0x10008, 'j', '0x10000', 4),
      insn(0x10010, 'ret', '', 4),
      insn(0x10014, 'jr', 'ra', 4),
    ], 'riscv64');
    expect(rv.map((b) => b.termKind)).toEqual(['cond', 'jump', 'return', 'return']);
    expect(rv[0].branchTarget).toBe('L_10010');
    expect(rv[0].succ).toEqual([2, 1]);

    const mips = buildElfCfg([
      insn(0x400000, 'beq', '$t0, $t1, 0x400010', 4),
      insn(0x400004, 'jal', '0x400100', 4),
      insn(0x400008, 'b', '0x400000', 4),
      insn(0x400010, 'jr', '$ra', 4),
      insn(0x400014, 'jr', '$t9', 4),
    ], 'mips32');
    expect(mips.map((b) => b.termKind)).toEqual(['cond', 'jump', 'return', 'jump']);
    expect(mips[0].succ).toEqual([2, 1]);

    const rvJump = buildElfCfg([insn(0x100, 'jal', '0x104', 4), insn(0x104, 'ret', '', 4)], 'riscv32');
    expect(rvJump.map((b) => b.termKind)).toEqual(['jump', 'return']);
    expect(rvJump[0].succ).toEqual([1]);
    // Calls are not terminators: the call and the return stay in one block.
    const rvCall = buildElfCfg([
      insn(0x100, 'jal', 'ra, 0x200', 4), insn(0x104, 'nop', '', 4), insn(0x108, 'ret', '', 4),
    ], 'riscv32');
    expect(rvCall).toHaveLength(1);
    expect(rvCall[0].insns).toHaveLength(3);
    const rvJalr = buildElfCfg([insn(0x100, 'jalr', 'ra, 0x10(t0)', 4), insn(0x104, 'ret', '', 4)], 'riscv32');
    expect(rvJalr).toHaveLength(1);
    expect(rvJalr[0].termKind).toBe('return');
  });

  it('respects the maxBlocks cap', () => {
    // Every instruction is the target of the previous jump, so each starts a block.
    const chain: ElfCfgInsn[] = [];
    for (let i = 0; i < 9; i++) chain.push(insn(0x1000 + i * 4, 'jmp', `0x${(0x1000 + (i + 1) * 4).toString(16)}`));
    chain.push(insn(0x1024, 'ret'));
    const capped = buildElfCfg(chain, 'x86-64', 3);
    expect(capped).toHaveLength(3);
    expect(capped.map((b) => b.addr)).toEqual([0x1000, 0x1004, 0x1008]);
    // The target of the last kept jump points at a dropped block, so it has no successor.
    expect(capped[2].succ).toEqual([]);
    expect(buildElfCfg(chain, 'x86-64').length).toBeGreaterThan(3);
  });
});

describe('ELF pseudo-code', () => {
  it('renders labels, conditions, calls, gotos and returns', () => {
    const blocks = buildElfCfg([
      insn(0x1000, 'push', 'rbp', 1),
      insn(0x1001, 'test', 'edi, edi', 2),
      insn(0x1003, 'je', '0x1012', 2),
      insn(0x1005, 'call', '0x1040', 5, '; helper'),
      insn(0x100a, 'jmp', '0x1001', 2),
      insn(0x1012, 'ret', '', 1),
    ], 'x86-64');
    const text = elfPseudoCode('demo_fn', blocks);
    expect(text[0]).toBe('demo_fn:');
    expect(text).toContain('L_1000:');
    expect(text).toContain('L_1012:');
    expect(text).toContain('  call sub_1040;');
    expect(text).toContain('  if (je 0x1012) goto L_1012;');
    expect(text).toContain('  goto L_1001;');
    expect(text).toContain('  return;');
    expect(text.every((l) => typeof l === 'string')).toBe(true);
  });

  it('uses symbol comments for calls and handles empty or nameless functions', () => {
    const blocks = buildElfCfg([
      insn(0x2000, 'bl', '', 4, '; puts@plt'),
      insn(0x2004, 'ret', '', 4),
    ], 'arm64');
    const text = elfPseudoCode('  ', blocks);
    expect(text[0]).toBe('sub_0:');
    expect(text).toContain('  call puts@plt;');
    expect(text).toContain('  return;');

    expect(elfPseudoCode('empty', [])).toEqual(['empty:']);
  });

  it('caps the pseudo-code line count', () => {
    const many: ElfCfgInsn[] = [];
    for (let i = 0; i < 400; i++) many.push(insn(0x3000 + i * 4, 'call', `0x${(0x5000 + i * 4).toString(16)}`, 4));
    const blocks = buildElfCfg(many, 'x86-64');
    const text = elfPseudoCode('big', blocks);
    expect(text.length).toBeLessThanOrEqual(200);
  });
});
