/** Low-level byte helpers shared by the DEX, APK, AXML and ELF parsers. */

export class Reader {
  readonly u8: Uint8Array;
  readonly view: DataView;
  pos: number;

  constructor(u8: Uint8Array, pos = 0) {
    this.u8 = u8;
    this.view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    this.pos = pos;
  }

  get length(): number {
    return this.u8.length;
  }

  get remaining(): number {
    return this.u8.length - this.pos;
  }

  seek(p: number): this {
    this.pos = p;
    return this;
  }

  u8At(p: number): number {
    return this.u8[p] ?? 0;
  }

  u16At(p: number): number {
    return p + 2 <= this.u8.length ? this.view.getUint16(p, true) : 0;
  }

  i16At(p: number): number {
    return p + 2 <= this.u8.length ? this.view.getInt16(p, true) : 0;
  }

  u32At(p: number): number {
    return p + 4 <= this.u8.length ? this.view.getUint32(p, true) : 0;
  }

  i32At(p: number): number {
    return p + 4 <= this.u8.length ? this.view.getInt32(p, true) : 0;
  }

  u64At(p: number): bigint {
    return this.view.getBigUint64(p, true);
  }

  readU8(): number {
    return this.u8[this.pos++] ?? 0;
  }

  readU16(): number {
    const v = this.u16At(this.pos);
    this.pos += 2;
    return v;
  }

  readU32(): number {
    const v = this.u32At(this.pos);
    this.pos += 4;
    return v;
  }

  readI32(): number {
    const v = this.i32At(this.pos);
    this.pos += 4;
    return v;
  }

  readBytes(n: number): Uint8Array {
    const out = this.u8.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  readAscii(n: number): string {
    const s = ascii(this.u8, this.pos, n);
    this.pos += n;
    return s;
  }

  readUleb(): number {
    let result = 0;
    let shift = 0;
    for (let i = 0; i < 5; i++) {
      const b = this.readU8();
      result |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) break;
      shift += 7;
    }
    return result >>> 0;
  }

  readSleb(): number {
    let result = 0;
    let shift = 0;
    let b = 0;
    for (let i = 0; i < 5; i++) {
      b = this.readU8();
      result |= (b & 0x7f) << shift;
      shift += 7;
      if ((b & 0x80) === 0) break;
    }
    if (shift < 32 && (b & 0x40) !== 0) result |= -(1 << shift);
    return result | 0;
  }

  /** uleb128p1: 0 means \"no index\" (-1), otherwise value - 1. */
  readUlebp1(): number {
    const v = this.readUleb();
    return v === 0xffffffff ? -1 : v - 1;
  }
}

export function ascii(u8: Uint8Array, start: number, len: number): string {
  let out = '';
  const end = Math.min(u8.length, start + len);
  for (let i = start; i < end; i++) {
    const c = u8[i];
    out += c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : '.';
  }
  return out;
}

export function decodeMutf8At(u8: Uint8Array, start: number): { value: string; end: number } {
  const r = new Reader(u8, start);
  r.readUleb(); // utf16 size (not needed for decoding)
  let p = r.pos;
  const units: number[] = [];
  while (p < u8.length) {
    const a = u8[p++];
    if (a === 0) break;
    if (a < 0x80) {
      units.push(a);
    } else if ((a & 0xe0) === 0xc0) {
      const b = (u8[p++] ?? 0) & 0x3f;
      units.push(((a & 0x1f) << 6) | b);
    } else if ((a & 0xf0) === 0xe0) {
      const b = (u8[p++] ?? 0) & 0x3f;
      const c = (u8[p++] ?? 0) & 0x3f;
      units.push(((a & 0x0f) << 12) | (b << 6) | c);
    } else {
      units.push(0xfffd);
    }
  }
  let value = '';
  for (let i = 0; i < units.length; i += 4096) {
    value += String.fromCharCode(...units.slice(i, i + 4096));
  }
  return { value, end: p };
}

export function hexNum(n: number | bigint, pad = 0): string {
  if (typeof n === 'bigint') return (n < 0n ? -n : n).toString(16).padStart(pad, '0');
  const abs = n < 0 ? -n : n;
  return Math.trunc(abs).toString(16).padStart(pad, '0');
}

export function signedHex(n: number): string {
  return n < 0 ? '-0x' + (-n).toString(16) : '0x' + n.toString(16);
}

export function signedHexLong(n: bigint): string {
  return (n < 0n ? '-0x' + (-n).toString(16) : '0x' + n.toString(16)) + 'L';
}

/** 8-digit hex address, e.g. 0x00001234. */
export function addrHex(n: number | bigint): string {
  const v = typeof n === 'bigint' ? (n < 0n ? -n : n) : n < 0 ? -n : n;
  return '0x' + v.toString(16).padStart(8, '0');
}

/** Escape a string for Smali / Java double-quoted literals. */
export function escapeString(s: string): string {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x5c) out += '\\\\';
    else if (c === 0x22) out += '\\\"';
    else if (c === 0x0a) out += '\\\\n';
    else if (c === 0x0d) out += '\\\\r';
    else if (c === 0x09) out += '\\\\t';
    else if (c < 0x20 || c === 0x7f) out += '\\\\u' + c.toString(16).padStart(4, '0');
    else out += s[i];
  }
  return out;
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64.replace(/\\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
