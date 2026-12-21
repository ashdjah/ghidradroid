/// <reference types="vite/client" />

declare const __APP_VERSION__: string;

declare module 'virtual:capstone-wasm' {
  const base64: string;
  export default base64;
}

declare module 'virtual:demo-samples' {
  export const demoApkBase64: string;
  export const demoSoBase64: string;
}

declare module '@alexaltea/capstone-js' {
  export interface CapstoneInsn {
    address: bigint | number;
    size: number;
    bytes?: Uint8Array;
    mnemonic: string;
    op_str: string;
  }
  export interface CapstoneHandle {
    disasm(buffer: ArrayLike<number> | Uint8Array, address: bigint | number): CapstoneInsn[];
    close(): void;
  }
  export interface CapstoneInstance {
    Capstone: new (arch: number, mode: number) => CapstoneHandle;
    ARCH_X86: number;
    ARCH_ARM: number;
    ARCH_ARM64: number;
    ARCH_MIPS: number;
    ARCH_RISCV: number;
    MODE_64: number;
    MODE_32: number;
    MODE_ARM: number;
    MODE_THUMB: number;
    MODE_RISCV32: number;
    MODE_RISCV64: number;
    MODE_MIPS32: number;
    MODE_MIPS64: number;
  }
  const MCapstone: (options?: { wasmBinary?: Uint8Array }) => Promise<CapstoneInstance>;
  export default MCapstone;
}
