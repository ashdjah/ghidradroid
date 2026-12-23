/**
 * Basic-block CFG and heuristic pseudo-code for native ELF functions.
 *
 * Pure functions over the annotated disassembly of one function. Branch
 * targets are recovered from direct numeric operands; indirect branches keep
 * no edge. Everything is bounded and malformed input never throws.
 */

import type { ArchKey } from './capstone';

/** Structural subset of AnnotatedInsn; annotated disassembly rows are assignable. */
export interface ElfCfgInsn {
  address: number;
  size: number;
  mnemonic: string;
  opStr: string;
  comment?: string;
}

export type ElfCfgTermKind = 'return' | 'jump' | 'cond' | 'fall' | 'exit';

export interface ElfCfgBlock {
  addr: number;
  endAddr: number;
  insns: ElfCfgInsn[];
  /** Successor block indexes into the returned array. */
  succ: number[];
  /** Predecessor block indexes into the returned array. */
  preds: number[];
  termKind: ElfCfgTermKind;
  /** Label of a direct branch target, for example `L_401000`. */
  branchTarget?: string;
}

type InsnKind = 'call' | 'jump' | 'cond' | 'return' | 'none';

interface Classified {
  kind: InsnKind;
  target?: number;
}

type ArchFamily = 'x86' | 'arm64' | 'arm' | 'riscv' | 'mips';

const X86_RET = new Set(['ret', 'retq', 'retn', 'retf', 'lret', 'iret', 'iretd', 'iretq']);
const X86_JUMP = new Set(['jmp', 'jmpq', 'jmpf', 'ljmp']);
const X86_CALL = new Set(['call', 'callq', 'callf', 'lcall']);

const ARM_COND = /^b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)$/;
const ARM_COND_SUFFIX = /^b\.[a-z]{2}$/;
const ARM_CALL = new Set(['bl', 'blx']);

const RISCV_COND = new Set([
  'beq', 'bne', 'blt', 'bge', 'bltu', 'bgeu',
  'beqz', 'bnez', 'blez', 'bgez', 'bltz', 'bgtz',
  'bgt', 'ble', 'bgtu', 'bleu',
]);

const MIPS_COND = new Set([
  'beq', 'bne', 'beqz', 'bnez', 'blez', 'bgtz', 'bltz', 'bgez',
  'bgtzl', 'blezl', 'bltzl', 'bgezl', 'bltzal', 'bgezal',
  'bc1t', 'bc1f', 'bc1tl', 'bc1fl',
]);
const MIPS_CALL = new Set(['jal', 'jalr', 'jalx']);

/** Mnemonics that are calls on any supported architecture. */
const CALL_MNEMONICS = new Set([
  'call', 'callq', 'callf', 'lcall', 'bl', 'blx', 'blr', 'jal', 'jalr', 'jalx',
]);

function familyOf(arch: ArchKey): ArchFamily {
  if (arch === 'x86' || arch === 'x86-64') return 'x86';
  if (arch === 'arm64') return 'arm64';
  if (arch === 'arm' || arch === 'thumb') return 'arm';
  if (arch === 'riscv32' || arch === 'riscv64') return 'riscv';
  return 'mips';
}

/**
 * Parses a direct branch target from the last operand of a branch
 * instruction. Memory operands and register operands give undefined.
 */
function parseBranchTarget(opStr: string): number | undefined {
  const trimmed = opStr.trim();
  if (!trimmed || trimmed.includes('[') || trimmed.includes('(')) return undefined;
  const parts = trimmed.split(',').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) return undefined;
  let last = parts[parts.length - 1].replace(/\s*<[^>]*>$/, '');
  if (last.startsWith('#')) last = last.slice(1);
  const match = /^(0x[0-9a-fA-F]+|\d+)$/.exec(last);
  if (!match) return undefined;
  const value = match[1].startsWith('0x') || match[1].startsWith('0X')
    ? parseInt(match[1].slice(2), 16)
    : parseInt(match[1], 10);
  return Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

function classifyX86(mn: string, op: string): Classified {
  if (X86_RET.has(mn)) return { kind: 'return' };
  if (X86_CALL.has(mn)) return { kind: 'call' };
  if (X86_JUMP.has(mn)) {
    const target = parseBranchTarget(op);
    return target === undefined ? { kind: 'jump' } : { kind: 'jump', target };
  }
  if (mn.startsWith('j') || mn.startsWith('loop')) {
    const target = parseBranchTarget(op);
    return target === undefined ? { kind: 'cond' } : { kind: 'cond', target };
  }
  return { kind: 'none' };
}

function classifyArm64(mn: string, op: string): Classified {
  if (mn === 'ret' || mn === 'retaa' || mn === 'retab' || mn === 'eret') return { kind: 'return' };
  if (mn === 'bl' || mn === 'blr' || mn === 'blraa' || mn === 'blraaz' || mn === 'blrab') return { kind: 'call' };
  if (mn === 'br' || mn === 'braa' || mn === 'braaz' || mn === 'brab') return { kind: 'jump' };
  if (mn === 'b') {
    const target = parseBranchTarget(op);
    return target === undefined ? { kind: 'jump' } : { kind: 'jump', target };
  }
  if (mn.startsWith('b.') || mn === 'cbz' || mn === 'cbnz' || mn === 'tbz' || mn === 'tbnz') {
    const target = parseBranchTarget(op);
    return target === undefined ? { kind: 'cond' } : { kind: 'cond', target };
  }
  return { kind: 'none' };
}

function classifyArm(mn: string, op: string): Classified {
  if (mn === 'bx' && op.replace(/\s+/g, ' ').trim() === 'lr') return { kind: 'return' };
  if (mn === 'mov' && /^pc\s*,\s*lr$/.test(op.replace(/\s+/g, ' ').trim())) return { kind: 'return' };
  if ((mn === 'pop' || mn === 'pop.w' || mn === 'ldmia' || mn === 'ldm') && /\bpc\b/.test(op)) return { kind: 'return' };
  if (ARM_CALL.has(mn)) return { kind: 'call' };
  if (mn === 'bx') return { kind: 'jump' };
  if (mn === 'b' || mn === 'b.w' || mn === 'b.n') {
    const target = parseBranchTarget(op);
    return target === undefined ? { kind: 'jump' } : { kind: 'jump', target };
  }
  if (ARM_COND.test(mn) || ARM_COND_SUFFIX.test(mn) || mn === 'cbz' || mn === 'cbnz') {
    const target = parseBranchTarget(op);
    return target === undefined ? { kind: 'cond' } : { kind: 'cond', target };
  }
  return { kind: 'none' };
}

function firstOperand(op: string): string {
  return (op.split(',')[0] ?? '').trim().toLowerCase();
}

function classifyRiscv(mnRaw: string, op: string): Classified {
  const mn = mnRaw.startsWith('c.') ? mnRaw.slice(2) : mnRaw;
  if (mn === 'ret') return { kind: 'return' };
  if (mn === 'jr') {
    const reg = firstOperand(op);
    if (reg === 'ra' || reg === 'x1') return { kind: 'return' };
    return { kind: 'jump' };
  }
  if (mn === 'call') return { kind: 'call' };
  if (mn === 'jal') {
    const first = firstOperand(op);
    if (!op.includes(',')) {
      const target = parseBranchTarget(op);
      return target === undefined ? { kind: 'jump' } : { kind: 'jump', target };
    }
    if (first === 'zero' || first === 'x0') {
      const target = parseBranchTarget(op);
      return target === undefined ? { kind: 'jump' } : { kind: 'jump', target };
    }
    return { kind: 'call' };
  }
  if (mn === 'jalr') {
    const first = firstOperand(op);
    if (first === 'zero' || first === 'x0') return { kind: 'jump' };
    return { kind: 'call' };
  }
  if (mn === 'j' || mn === 'tail') {
    const target = parseBranchTarget(op);
    return target === undefined ? { kind: 'jump' } : { kind: 'jump', target };
  }
  if (RISCV_COND.has(mn)) {
    const target = parseBranchTarget(op);
    return target === undefined ? { kind: 'cond' } : { kind: 'cond', target };
  }
  return { kind: 'none' };
}

function classifyMips(mn: string, op: string): Classified {
  if (mn === 'jr') {
    const reg = firstOperand(op);
    if (reg === '$ra' || reg === 'ra') return { kind: 'return' };
    return { kind: 'jump' };
  }
  if (MIPS_CALL.has(mn)) return { kind: 'call' };
  if (mn === 'j' || mn === 'b') {
    const target = parseBranchTarget(op);
    return target === undefined ? { kind: 'jump' } : { kind: 'jump', target };
  }
  if (MIPS_COND.has(mn)) {
    const target = parseBranchTarget(op);
    return target === undefined ? { kind: 'cond' } : { kind: 'cond', target };
  }
  return { kind: 'none' };
}

function classify(insn: ElfCfgInsn, arch: ArchKey): Classified {
  const mn = insn.mnemonic.trim().toLowerCase();
  const op = insn.opStr.trim();
  if (!mn) return { kind: 'none' };
  switch (familyOf(arch)) {
    case 'x86': return classifyX86(mn, op);
    case 'arm64': return classifyArm64(mn, op);
    case 'arm': return classifyArm(mn, op);
    case 'riscv': return classifyRiscv(mn, op);
    case 'mips': return classifyMips(mn, op);
  }
}

function blockLabel(addr: number): string {
  return `L_${addr.toString(16)}`;
}

/**
 * Splits a disassembled function into basic blocks and wires successors and
 * predecessors. Leaders are the entry, direct branch targets that land on an
 * instruction, and instructions after a jump, conditional branch or return.
 */
export function buildElfCfg(insns: ElfCfgInsn[], arch: ArchKey, maxBlocks = 2000): ElfCfgBlock[] {
  const n = insns.length;
  if (n === 0 || maxBlocks < 1) return [];

  const decoded: Classified[] = insns.map((insn) => classify(insn, arch));
  const addressToIndex = new Map<number, number>();
  for (let i = 0; i < n; i++) {
    if (!addressToIndex.has(insns[i].address)) addressToIndex.set(insns[i].address, i);
  }

  const leaders = new Set<number>([0]);
  for (let i = 0; i < n; i++) {
    const kind = decoded[i].kind;
    if (kind === 'jump' || kind === 'cond') {
      const target = decoded[i].target;
      if (target !== undefined) {
        const targetIndex = addressToIndex.get(target);
        if (targetIndex !== undefined) leaders.add(targetIndex);
      }
    }
    if (kind === 'jump' || kind === 'cond' || kind === 'return') {
      if (i + 1 < n) leaders.add(i + 1);
    }
  }

  const sorted = [...leaders].sort((a, b) => a - b);
  const kept = sorted.slice(0, maxBlocks);
  const startToBlock = new Map<number, number>();
  const addrToBlock = new Map<number, number>();

  const blocks: ElfCfgBlock[] = kept.map((start, blockIndex) => {
    const end = sorted[blockIndex + 1] ?? n;
    const slice = insns.slice(start, end);
    const last = slice[slice.length - 1];
    const lastClass = decoded[end - 1];
    const hasNextBlock = sorted[blockIndex + 1] !== undefined;
    let termKind: ElfCfgTermKind;
    if (lastClass.kind === 'jump' || lastClass.kind === 'cond' || lastClass.kind === 'return') {
      termKind = lastClass.kind;
    } else {
      termKind = hasNextBlock ? 'fall' : 'exit';
    }
    const block: ElfCfgBlock = {
      addr: slice[0].address,
      endAddr: last.address + Math.max(0, last.size),
      insns: slice,
      succ: [],
      preds: [],
      termKind,
    };
    if ((lastClass.kind === 'jump' || lastClass.kind === 'cond') && lastClass.target !== undefined) {
      block.branchTarget = blockLabel(lastClass.target);
    }
    startToBlock.set(start, blockIndex);
    if (!addrToBlock.has(slice[0].address)) addrToBlock.set(slice[0].address, blockIndex);
    return block;
  });

  blocks.forEach((block, blockIndex) => {
    const end = sorted[blockIndex + 1] ?? n;
    const lastClass = decoded[end - 1];
    const succ: number[] = [];
    const addSucc = (idx: number | undefined) => {
      if (idx !== undefined && idx !== blockIndex && !succ.includes(idx) && blocks[idx] !== undefined) succ.push(idx);
    };
    if (lastClass.kind === 'jump') {
      if (lastClass.target !== undefined) addSucc(addrToBlock.get(lastClass.target));
    } else if (lastClass.kind === 'cond') {
      if (lastClass.target !== undefined) addSucc(addrToBlock.get(lastClass.target));
      addSucc(startToBlock.get(end));
    } else if (lastClass.kind === 'none') {
      addSucc(startToBlock.get(end));
    }
    block.succ = succ;
  });

  for (let i = 0; i < blocks.length; i++) {
    for (const s of blocks[i].succ) {
      if (s !== i && blocks[s]) blocks[s].preds.push(i);
    }
  }
  return blocks;
}

const MAX_PSEUDO_LINES = 200;

function describeCallTarget(insn: ElfCfgInsn): string {
  const target = parseBranchTarget(insn.opStr);
  if (target !== undefined) return `sub_${target.toString(16)}`;
  const comment = (insn.comment ?? '').replace(/^;\s*/, '').trim();
  if (comment) {
    // Strip a trailing "(via GOT)"-like detail for a cleaner call line.
    const cut = comment.search(/\s+\(via /);
    return cut > 0 ? comment.slice(0, cut) : comment;
  }
  const op = insn.opStr.trim();
  return op || '?';
}

function isCallInsn(insn: ElfCfgInsn): boolean {
  const mn = insn.mnemonic.trim().toLowerCase();
  const normalized = mn.startsWith('c.') ? mn.slice(2) : mn;
  return CALL_MNEMONICS.has(normalized);
}

/**
 * Heuristic pseudo-code from a CFG: block labels, conditional and unconditional
 * gotos, call lines, return lines and branch comments. Deterministic and capped
 * at 200 lines.
 */
export function elfPseudoCode(fnName: string, blocks: ElfCfgBlock[]): string[] {
  const name = fnName.trim() || 'sub_0';
  const lines: string[] = [`${name}:`];
  const push = (line: string) => {
    if (lines.length < MAX_PSEUDO_LINES) lines.push(line);
  };
  const isTerminator = (block: ElfCfgBlock): boolean =>
    (block.termKind === 'jump' || block.termKind === 'cond' || block.termKind === 'return') && block.insns.length > 0;

  for (const block of blocks) {
    if (lines.length >= MAX_PSEUDO_LINES) break;
    push(`${blockLabel(block.addr)}:`);
    const body = isTerminator(block) ? block.insns.slice(0, -1) : block.insns;
    for (const insn of body) {
      if (lines.length >= MAX_PSEUDO_LINES) break;
      if (isCallInsn(insn)) {
        push(`  call ${describeCallTarget(insn)};`);
        continue;
      }
      const comment = (insn.comment ?? '').trim();
      if (comment) push(`  // ${comment.replace(/^;\s*/, '')}`);
    }
    if (lines.length >= MAX_PSEUDO_LINES) break;
    if (block.termKind === 'return') {
      push('  return;');
    } else if (block.termKind === 'cond') {
      const last = block.insns[block.insns.length - 1];
      const cond = `${last.mnemonic}${last.opStr ? ` ${last.opStr}` : ''}`.trim();
      const target = block.branchTarget ?? '?';
      push(`  if (${cond}) goto ${target};`);
    } else if (block.termKind === 'jump') {
      const last = block.insns[block.insns.length - 1];
      const target = block.branchTarget ?? (last.opStr.trim() ? `${last.mnemonic} ${last.opStr.trim()}` : '?');
      push(`  goto ${target};`);
    }
  }
  return lines;
}
