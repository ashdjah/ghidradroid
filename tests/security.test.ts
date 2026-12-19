import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { unzipSync, zipSync } from 'fflate';
import { parseDex } from '../src/core/dex';
import { inspectApk } from '../src/core/apk';
import { parseStringPool } from '../src/core/axml';

const demoDex = unzipSync(new Uint8Array(fs.readFileSync('samples/demo.apk')))['classes.dex'];

function patchU32(bytes: Uint8Array, off: number, value: number): void {
  bytes[off] = value & 0xff;
  bytes[off + 1] = (value >>> 8) & 0xff;
  bytes[off + 2] = (value >>> 16) & 0xff;
  bytes[off + 3] = (value >>> 24) & 0xff;
}

function writeU32(bytes: number[], off: number, value: number): void {
  bytes[off] = value & 0xff;
  bytes[off + 1] = (value >>> 8) & 0xff;
  bytes[off + 2] = (value >>> 16) & 0xff;
  bytes[off + 3] = (value >>> 24) & 0xff;
}

function findAscii(bytes: Uint8Array, text: string, from = 0): number {
  const pat = Array.from(text, (c) => c.charCodeAt(0));
  outer: for (let i = from; i + pat.length <= bytes.length; i++) {
    for (let k = 0; k < pat.length; k++) if (bytes[i + k] !== pat[k]) continue outer;
    return i;
  }
  return -1;
}

describe('malformed input limits', () => {
  it('rejects DEX index tables that point outside the file', () => {
    const evil = demoDex.slice(0, 112);
    const dv = new DataView(evil.buffer);
    dv.setUint32(56, 0x7fffffff, true);
    dv.setUint32(60, 112, true);
    expect(() => parseDex(evil)).toThrow(/string_ids table is out of range/);
  });

  it('skips a deflate entry whose declared size exceeds the cap', () => {
    // fflate rejects extreme deflate ratios itself, so give the entry a large
    // compressed size and declare 128 MiB + 1 uncompressed bytes.
    const bomb = zipSync({
      'classes.dex': [new Uint8Array(1024).fill(65), { level: 6 }],
      'pad.bin': [new Uint8Array(131072), { level: 0 }],
    });
    const central = findAscii(bomb, 'PK\x01\x02');
    expect(central).toBeGreaterThanOrEqual(0);
    patchU32(bomb, central + 20, 131072);
    patchU32(bomb, central + 24, 128 * 1024 * 1024 + 1);
    const apk = inspectApk(bomb, 'bomb.apk');
    expect(apk.warnings.some((w) => w.includes('Skipped oversized entry: classes.dex'))).toBe(true);
    expect(apk.dexes.length).toBe(0);
  });

  it('clamps AXML string pools to the bytes that exist', () => {
    const pool = new Array<number>(32).fill(0);
    pool[0] = 0x01;
    pool[1] = 0x00;
    pool[2] = 28;
    pool[3] = 0;
    writeU32(pool, 4, 32);
    writeU32(pool, 8, 1_000_000);
    writeU32(pool, 20, 32);
    expect(parseStringPool(new Uint8Array(pool), 0).length).toBe(1);
  });
});
