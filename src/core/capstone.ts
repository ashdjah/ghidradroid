/** Capstone (WebAssembly) disassembly wrapper. Capstone is BSD-3-Clause licensed. */

import MCapstone, {
  type CapstoneHandle, type CapstoneInstance, type CapstoneInsn,
} from '@alexaltea/capstone-js';
import wasmBase64 from 'virtual:capstone-wasm';
import { base64ToBytes } from './bytes';

export type ArchKey =
  | 'arm64' | 'arm' | 'thumb' | 'x86' | 'x86-64'
  | 'riscv32' | 'riscv64' | 'mips32' | 'mips64';

interface DisasmInsn {
  address: number;
  size: number;
  bytes: Uint8Array;
  mnemonic: string;
  opStr: string;
}

let capstonePromise: Promise<CapstoneInstance> | null = null;

function loadCapstone(): Promise<CapstoneInstance> {
  if (!capstonePromise) {
    const wasmBinary = base64ToBytes(wasmBase64);
    capstonePromise = MCapstone({ wasmBinary });
  }
  return capstonePromise;
}

function archMode(cs: CapstoneInstance, arch: ArchKey): [number, number] | null {
  switch (arch) {
    case 'x86-64': return [cs.ARCH_X86, cs.MODE_64];
    case 'x86': return [cs.ARCH_X86, cs.MODE_32];
    case 'arm64': return [cs.ARCH_ARM64, cs.MODE_ARM];
    case 'arm': return [cs.ARCH_ARM, cs.MODE_ARM];
    case 'thumb': return [cs.ARCH_ARM, cs.MODE_THUMB];
    case 'riscv32': return [cs.ARCH_RISCV, cs.MODE_RISCV32];
    case 'riscv64': return [cs.ARCH_RISCV, cs.MODE_RISCV64];
    case 'mips32': return [cs.ARCH_MIPS, cs.MODE_MIPS32];
    case 'mips64': return [cs.ARCH_MIPS, cs.MODE_MIPS64];
    default: return null;
  }
}

/** Disassemble a buffer at a virtual address. Stops at the first invalid instruction. */
export async function disasm(bytes: Uint8Array, address: number, arch: ArchKey, maxInsns = 4000): Promise<DisasmInsn[]> {
  if (bytes.length === 0) return [];
  const cs = await loadCapstone();
  const cfg = archMode(cs, arch);
  if (!cfg) return [];
  let decoder: CapstoneHandle | null = null;
  try {
    decoder = new cs.Capstone(cfg[0], cfg[1]);
    const raw: CapstoneInsn[] = decoder.disasm(bytes, BigInt(address));
    const out: DisasmInsn[] = [];
    for (const insn of raw) {
      if (out.length >= maxInsns) break;
      out.push({
        address: Number(insn.address),
        size: insn.size,
        bytes: insn.bytes ? new Uint8Array(insn.bytes) : new Uint8Array(),
        mnemonic: insn.mnemonic.trim(),
        opStr: insn.op_str.trim(),
      });
    }
    return out;
  } catch {
    return [];
  } finally {
    try { decoder?.close(); } catch { /* ignore */ }
  }
}
