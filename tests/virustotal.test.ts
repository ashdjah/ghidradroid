import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { memorySource } from '../src/core/source';
import {
  Sha256Hasher, VIRUSTOTAL_UPLOAD_URL, isAllowedVirusTotalUrl, sha256SourceHex, virustotalFileUrl,
} from '../src/core/virustotal';

function nodeSha256(data: Uint8Array): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

describe('VirusTotal URLs', () => {
  const hash = 'a'.repeat(64);

  it('builds file report URLs only from lowercase 64-character hex hashes', () => {
    expect(virustotalFileUrl(hash)).toBe(`https://www.virustotal.com/gui/file/${hash}`);
    expect(virustotalFileUrl(hash.toUpperCase())).toBeNull();
    expect(virustotalFileUrl('abc')).toBeNull();
    expect(virustotalFileUrl(`${hash}0`)).toBeNull();
    expect(virustotalFileUrl(`${hash.slice(0, 63)}g`)).toBeNull();
  });

  it('allows only the upload page and exact file report URLs', () => {
    expect(isAllowedVirusTotalUrl(VIRUSTOTAL_UPLOAD_URL)).toBe(true);
    expect(isAllowedVirusTotalUrl(`https://www.virustotal.com/gui/file/${hash}`)).toBe(true);
    expect(isAllowedVirusTotalUrl(`https://www.virustotal.com/gui/file/${hash}/detection`)).toBe(false);
    expect(isAllowedVirusTotalUrl(`https://www.virustotal.com/gui/file/${hash}?x=1`)).toBe(false);
    expect(isAllowedVirusTotalUrl(`https://www.virustotal.com/gui/file/${hash.toUpperCase()}`)).toBe(false);
    expect(isAllowedVirusTotalUrl('https://www.virustotal.com/gui/home/search')).toBe(false);
    expect(isAllowedVirusTotalUrl('https://www.virustotal.com/gui/home/upload?x=1')).toBe(false);
    expect(isAllowedVirusTotalUrl('http://www.virustotal.com/gui/home/upload')).toBe(false);
    expect(isAllowedVirusTotalUrl('https://virustotal.com/gui/home/upload')).toBe(false);
    expect(isAllowedVirusTotalUrl('https://evil.example/www.virustotal.com/gui/home/upload')).toBe(false);
    expect(isAllowedVirusTotalUrl('https://www.virustotal.com.evil.example/gui/home/upload')).toBe(false);
  });

  it('matches the Kotlin openExternal allowlist in MainActivity', () => {
    const kotlin = fs.readFileSync('android/app/src/main/java/com/ghidradroid/app/MainActivity.kt', 'utf8');
    expect(kotlin).toContain('private val ALLOWED_VIRUSTOTAL_PATH = Regex("^/gui/(home/upload|file/[0-9a-f]{64})$")');
    expect(kotlin).toContain('"www.virustotal.com" -> ALLOWED_VIRUSTOTAL_PATH.matches(path)');
  });
});

describe('streaming SHA-256', () => {
  it('hashes empty input and the standard abc vector', async () => {
    expect(await sha256SourceHex(memorySource('empty.bin', new Uint8Array(0)))).toBe(nodeSha256(new Uint8Array(0)));
    const abc = new TextEncoder().encode('abc');
    expect(await sha256SourceHex(memorySource('abc.txt', abc))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  it('hashes block-boundary lengths and multi-chunk data with short reads', async () => {
    for (const length of [55, 56, 63, 64, 65, 119, 120, 128]) {
      const data = Uint8Array.from({ length }, (_, i) => (i * 31 + 7) & 0xff);
      expect(await sha256SourceHex(memorySource('x.bin', data)), `length ${length}`).toBe(nodeSha256(data));
    }

    const data = Uint8Array.from({ length: 300 * 1024 + 13 }, (_, i) => (i * 17 + 3) & 0xff);
    // Returns short, irregular pieces to exercise the streaming loop.
    const source = {
      name: 'big.bin',
      size: data.length,
      async read(offset: number, length: number): Promise<Uint8Array> {
        const take = Math.min(7919, length, data.length - offset);
        return data.slice(offset, offset + take);
      },
    };
    const progress: [number, number][] = [];
    const hex = await sha256SourceHex(source, (done, total) => progress.push([done, total]));
    expect(hex).toBe(nodeSha256(data));
    expect(hex.length).toBe(64);
    expect(progress.at(-1)).toEqual([data.length, data.length]);
    expect(progress.every(([done, total]) => done <= total)).toBe(true);
  });

  it('rejects a source that ends before its declared size', async () => {
    let calls = 0;
    const source = {
      name: 'short.bin',
      size: 100,
      async read(): Promise<Uint8Array> {
        calls++;
        return calls === 1 ? new Uint8Array(10) : new Uint8Array(0);
      },
    };
    await expect(sha256SourceHex(source)).rejects.toThrow(/declared size/);
    const truncated = {
      name: 'cut.bin',
      size: 100,
      read(offset: number): Promise<Uint8Array> {
        return Promise.resolve(offset === 0 ? new Uint8Array(50) : new Uint8Array(0));
      },
    };
    await expect(sha256SourceHex(truncated)).rejects.toThrow(/declared size/);
  });

  it('handles incremental updates split at arbitrary boundaries', () => {
    const data = Uint8Array.from({ length: 2000 }, (_, i) => (i * 13 + 5) & 0xff);
    const hasher = new Sha256Hasher();
    for (let i = 0; i < data.length; i += 37) hasher.update(data.subarray(i, Math.min(data.length, i + 37)));
    expect(hasher.digestHex()).toBe(nodeSha256(data));
  });
});
