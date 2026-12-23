import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { parseApkSigning, parseApkSigningFromSource } from '../src/core/certificate';

const demo = new Uint8Array(fs.readFileSync('samples/demo.apk'));

function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function u32(value: number): Uint8Array {
  return new Uint8Array([value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, (value >>> 24) & 0xff]);
}

function u16(value: number): Uint8Array {
  return new Uint8Array([value & 0xff, (value >>> 8) & 0xff]);
}

function u64(value: number): Uint8Array {
  return concat(u32(value >>> 0), u32(Math.floor(value / 4294967296)));
}

function lp(data: Uint8Array): Uint8Array {
  return concat(u32(data.length), data);
}

function ascii(text: string): Uint8Array {
  return Uint8Array.from(text, (c) => c.charCodeAt(0));
}

/** Builds a minimal file with a synthetic APK Signing Block v2 entry and an EOCD. */
function buildV2Apk(certDer: Uint8Array, corruptPairLength = false): Uint8Array {
  const digest = new Uint8Array(32).fill(0xab);
  const signedData = concat(lp(lp(digest)), lp(lp(certDer)), lp(new Uint8Array(0)));
  const signature = new Uint8Array(64).fill(0x11);
  const signer = concat(lp(signedData), lp(lp(signature)), lp(new Uint8Array(0)));
  const v2Value = lp(lp(signer));
  const pair = concat(u64(4 + v2Value.length), u32(0x7109871a), v2Value);
  if (corruptPairLength) {
    // Pair length claims to be far larger than the block.
    const broken = pair.slice();
    broken.set(u64(0x7fffff), 0);
    const brokenTail = broken.subarray(8);
    const blockSize = brokenTail.length + 24;
    const block = concat(u64(blockSize), brokenTail, u64(blockSize), ascii('APK Sig Block 42'));
    return buildFileWithBlock(block);
  }
  const blockSize = pair.length + 24;
  const block = concat(u64(blockSize), pair, u64(blockSize), ascii('APK Sig Block 42'));
  return buildFileWithBlock(block);
}

function buildFileWithBlock(block: Uint8Array): Uint8Array {
  const prefix = ascii('fake-apk-payload');
  const centralDirOffset = prefix.length + block.length;
  const eocd = concat(u32(0x06054b50), new Uint8Array(8), u32(0), u32(centralDirOffset), u16(0));
  return concat(prefix, block, eocd);
}

describe('APK signing certificates', () => {
  it('reads the v1, v2 and v3 signer certificate of the demo APK', () => {
    const info = parseApkSigning(demo);
    expect(info.warnings).toEqual([]);
    expect(info.schemes).toEqual(['v1', 'v2', 'v3']);
    expect(info.signerCount).toBe(1);
    for (const scheme of ['v1', 'v2', 'v3'] as const) {
      const cert = info.certificates.find((c) => c.scheme === scheme);
      expect(cert, `missing ${scheme} certificate`).toBeDefined();
      expect(cert!.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(cert!.sha256).toBe(sha256Hex(cert!.der));
      expect(cert!.subject).toContain('Android Debug');
      expect(cert!.issuer).toContain('Android Debug');
      expect(cert!.key).toBe('RSA 2048-bit');
      expect(cert!.notBefore).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      expect(cert!.notAfter).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      expect(cert!.serial).toMatch(/^0x[0-9a-f]+$/);
    }
    const v1 = info.certificates.find((c) => c.scheme === 'v1');
    expect(v1!.file).toMatch(/^META-INF\/.+\.RSA$/i);
    expect(info.certificates.find((c) => c.scheme === 'v2')!.file).toBeUndefined();
    // The same signer certificate is used by all three schemes.
    const hashes = new Set(info.certificates.map((c) => c.sha256));
    expect(hashes.size).toBe(1);
  });

  it('streams the same result through parseApkSigningFromSource', async () => {
    const reads: { offset: number; length: number }[] = [];
    const reader = {
      size: demo.length,
      read: async (offset: number, length: number) => {
        reads.push({ offset, length });
        return demo.slice(offset, offset + length);
      },
    };
    const streamed = await parseApkSigningFromSource(reader);
    const direct = parseApkSigning(demo);
    expect(streamed.schemes).toEqual(direct.schemes);
    expect(streamed.signerCount).toBe(direct.signerCount);
    expect(streamed.warnings).toEqual([]);
    expect(streamed.certificates.map((c) => `${c.scheme}:${c.sha256}`))
      .toEqual(direct.certificates.map((c) => `${c.scheme}:${c.sha256}`));
    // The file is read in several bounded pieces and never past its end.
    expect(reads.length).toBeGreaterThan(2);
    expect(reads.some((r) => r.offset > 0)).toBe(true);
    expect(reads.every((r) => r.offset >= 0 && r.offset + r.length <= demo.length)).toBe(true);
  });

  it('extracts a certificate from a synthetic v2 signing block', () => {
    const certDer = parseApkSigning(demo).certificates.find((c) => c.scheme === 'v2')!.der;
    const fake = buildV2Apk(certDer);
    const info = parseApkSigning(fake);
    expect(info.warnings).toEqual([]);
    expect(info.schemes).toEqual(['v2']);
    expect(info.signerCount).toBe(1);
    expect(info.certificates).toHaveLength(1);
    expect(info.certificates[0].sha256).toBe(sha256Hex(certDer));
    expect(info.certificates[0].subject).toContain('Android Debug');
    expect(info.certificates[0].key).toBe('RSA 2048-bit');
  });

  it('reports a malformed signing block entry as a warning instead of throwing', () => {
    const certDer = parseApkSigning(demo).certificates.find((c) => c.scheme === 'v2')!.der;
    const info = parseApkSigning(buildV2Apk(certDer, true));
    expect(info.certificates).toEqual([]);
    expect(info.schemes).toEqual([]);
    expect(info.warnings.length).toBeGreaterThan(0);
  });

  it('returns empty results for empty, garbage and truncated input', () => {
    const empty = parseApkSigning(new Uint8Array(0));
    expect(empty).toEqual({ schemes: [], certificates: [], signerCount: 0, warnings: expect.any(Array) });
    expect(empty.certificates).toEqual([]);

    const garbage = new Uint8Array(512);
    for (let i = 0; i < garbage.length; i++) garbage[i] = (i * 37 + 11) & 0xff;
    const garbageInfo = parseApkSigning(garbage);
    expect(garbageInfo.certificates).toEqual([]);
    expect(garbageInfo.schemes).toEqual([]);

    for (const cut of [10, 100, 1000, demo.length - 100, demo.length - 1]) {
      expect(() => parseApkSigning(demo.subarray(0, cut))).not.toThrow();
    }
    const truncated = parseApkSigning(demo.subarray(0, demo.length - 100));
    expect(truncated.certificates).toEqual([]);
  });

  it('handles a fake signing block whose inner lengths are corrupt', () => {
    const certDer = parseApkSigning(demo).certificates.find((c) => c.scheme === 'v2')!.der;
    const valid = buildV2Apk(certDer);
    // Corrupt the first length inside the v2 value (the signers sequence length).
    const broken = valid.slice();
    for (let i = 0; i + 4 <= broken.length; i++) {
      if (broken[i] === 0x1a && broken[i + 1] === 0x87 && broken[i + 2] === 0x09 && broken[i + 3] === 0x71) {
        broken.set(u32(0x00ffffff), i + 4);
        break;
      }
    }
    const info = parseApkSigning(broken);
    expect(info.certificates).toEqual([]);
    expect(info.warnings.length).toBeGreaterThan(0);
  });
});
