import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { unzipSync, zipSync } from 'fflate';
import { analyzeBytes, analyzeSource } from '../src/core/analyze';
import { inspectApkStreaming } from '../src/core/apk';
import type { ZipArchive, ZipEntry } from '../src/core/zip';
import { memorySource, READ_CHUNK, type AnalysisProgress, type ByteSource } from '../src/core/source';
import { getLocale, setLocale } from '../src/i18n/locale';

interface LimitedSource {
  source: ByteSource;
  stats: { maxRequested: number; maxReturned: number };
}

/** Wraps bytes in a ByteSource that returns at most `maxPerRead` bytes per call. */
function limitedSource(name: string, bytes: Uint8Array, maxPerRead: number): LimitedSource {
  const stats = { maxRequested: 0, maxReturned: 0 };
  const source: ByteSource = {
    name,
    size: bytes.length,
    async read(offset: number, length: number): Promise<Uint8Array> {
      stats.maxRequested = Math.max(stats.maxRequested, length);
      const start = Math.min(bytes.length, Math.max(0, Math.floor(offset)));
      const want = Math.max(0, Math.min(Math.floor(length), maxPerRead));
      const end = Math.min(bytes.length, start + want);
      const out = bytes.slice(start, end);
      stats.maxReturned = Math.max(stats.maxReturned, out.length);
      return out;
    },
  };
  return { source, stats };
}

function assertMonotonicProgress(progress: AnalysisProgress[]): void {
  expect(progress.length).toBeGreaterThan(2);
  expect(progress[0].percent).toBeGreaterThanOrEqual(0);
  expect(progress[progress.length - 1].percent).toBe(100);
  for (let i = 0; i < progress.length; i++) {
    const p = progress[i];
    expect(Number.isFinite(p.percent)).toBe(true);
    expect(p.percent).toBeGreaterThanOrEqual(0);
    expect(p.percent).toBeLessThanOrEqual(100);
    expect(p.label.length).toBeGreaterThan(0);
    if (i > 0) expect(p.percent).toBeGreaterThanOrEqual(progress[i - 1].percent);
  }
}

const demoBytes = new Uint8Array(fs.readFileSync('samples/demo.apk'));

describe('streaming APK analysis', () => {
  it('analyzes demo.apk through a chunk-limited ByteSource with real progress', async () => {
    const baseline = await analyzeBytes('demo.apk', demoBytes);
    expect(baseline.format).toBe('apk');
    expect(baseline.bytes.length).toBe(0);
    expect(baseline.readRange).toBeTypeOf('function');

    const { source, stats } = limitedSource('demo.apk', demoBytes, 64 * 1024);
    const progress: AnalysisProgress[] = [];
    const project = await analyzeSource('demo.apk', source, (p) => progress.push(p));

    expect(project.format).toBe('apk');
    expect(project.formatLabel).toBe('Android APK');
    expect(project.size).toBe(demoBytes.length);
    expect(project.bytes.length).toBe(0);
    expect(project.manifest?.packageName).toBe('com.smaliatlas.demo');
    expect(project.manifest?.appLabel).toBe('Demo Vault');
    expect(project.methods.size).toBe(23);
    expect(project.methods.size).toBe(baseline.methods.size);
    expect(project.classes.length).toBe(baseline.classes.length);
    expect(project.strings.length).toBe(baseline.strings.length);
    expect(project.apk?.dexes.length).toBe(1);
    expect(project.warnings.some((w) => w.includes('Skipped oversized'))).toBe(false);

    const head = await project.readRange!(0, 16);
    expect(head.length).toBe(16);
    expect(Array.from(head.subarray(0, 4))).toEqual([0x50, 0x4b, 0x03, 0x04]);

    assertMonotonicProgress(progress);
    expect(progress[0].label).toBe('Dosya okunuyor');
    expect(progress[progress.length - 1].label).toBe('Tamamlandı');
    expect(stats.maxReturned).toBeLessThanOrEqual(64 * 1024);
    expect(stats.maxRequested).toBeLessThanOrEqual(READ_CHUNK);
  });

  it('does not read a 64 MiB stored asset inside a >60 MiB APK', async () => {
    const demoFiles = unzipSync(demoBytes);
    const big = new Uint8Array(64 * 1024 * 1024);
    const bigApk = zipSync({
      'AndroidManifest.xml': [demoFiles['AndroidManifest.xml'], { level: 6 }],
      'resources.arsc': [demoFiles['resources.arsc'], { level: 6 }],
      'classes.dex': [demoFiles['classes.dex'], { level: 6 }],
      'assets/big.bin': [big, { level: 0 }],
    });
    expect(bigApk.length).toBeGreaterThan(60 * 1024 * 1024);

    // The huge asset sits at the front of the archive; if the reader ever
    // loaded it, these reads would show up in the stats or in memory.
    const { source, stats } = limitedSource('big.apk', bigApk, 64 * 1024);
    const progress: AnalysisProgress[] = [];
    const project = await analyzeSource('big.apk', source, (p) => progress.push(p));

    expect(project.format).toBe('apk');
    expect(project.size).toBe(bigApk.length);
    expect(project.bytes.length).toBe(0);
    expect(project.apk?.entries.some((e) => e.name === 'assets/big.bin')).toBe(true);
    expect(project.apk?.nativeLibs.length).toBe(0);
    expect(project.methods.size).toBe(23);
    expect(project.manifest?.packageName).toBe('com.smaliatlas.demo');
    expect(project.cards.find((c) => /^64\.\d+ MB$/.test(c.value))?.value).toMatch(/64\.\d+ MB/);

    const head = await project.readRange!(0, 8);
    expect(Array.from(head.subarray(0, 4))).toEqual([0x50, 0x4b, 0x03, 0x04]);

    assertMonotonicProgress(progress);
    expect(stats.maxReturned).toBeLessThanOrEqual(64 * 1024);
    expect(stats.maxRequested).toBeLessThanOrEqual(READ_CHUNK);
  });

  it('keeps every entry and finds the manifest in an APK with more than 20,000 ZIP entries', async () => {
    const demoFiles = unzipSync(demoBytes);
    const files: Record<string, Uint8Array> = {};
    for (let i = 0; i < 20_010; i++) {
      files[`filler/f${i.toString().padStart(5, '0')}.dat`] = new Uint8Array(1);
    }
    // Appended last so they sit beyond the old 20,000-entry cutoff in the central directory.
    files['AndroidManifest.xml'] = demoFiles['AndroidManifest.xml'];
    files['classes.dex'] = demoFiles['classes.dex'];
    const apk = zipSync(files);
    const project = await analyzeSource('many-entries.apk', memorySource('many-entries.apk', apk));

    expect(project.format).toBe('apk');
    expect(project.apk?.entries.length).toBe(20_012);
    expect(project.apk?.entries.some((e) => e.name === 'AndroidManifest.xml')).toBe(true);
    expect(project.manifest?.packageName).toBe('com.smaliatlas.demo');
    expect(project.manifest?.versionName).toBe('2.4.1');
    expect(project.manifest?.versionCode).toBe(7);
    expect(project.apk?.dexes.length).toBe(1);
    expect(project.warnings.some((w) => /truncat|20000|incomplete/i.test(w))).toBe(false);
  });

  it('reads DEX files past 192 MiB in total and reports only the 512 MiB cap', async () => {
    const zipHead = new Uint8Array([0x50, 0x4b, 0x03, 0x04]);
    const names = ['classes.dex', 'classes2.dex', 'classes3.dex', 'classes4.dex', 'classes5.dex', 'classes6.dex'];
    const entries: ZipEntry[] = names.map((name) => ({
      name, method: 0, flags: 0, crc32: 0, compressedSize: 1024,
      originalSize: 100 * 1024 * 1024, localHeaderOffset: 0, isDirectory: false, encrypted: false,
    }));
    const archive = {
      entries,
      truncated: false,
      totalEntries: entries.length,
      entry: (name: string) => entries.find((e) => e.name === name),
      readEntry: async (): Promise<Uint8Array> => new Uint8Array(16),
    } as unknown as ZipArchive;

    const apk = await inspectApkStreaming(memorySource('huge.apk', zipHead), 'huge.apk', { archive });

    // Five entries (500 MiB of declared DEX) are read/parsed; only the sixth hits the new cap.
    expect(apk.warnings.filter((w) => w.endsWith('DEX file is too small')).length).toBe(5);
    expect(apk.warnings.some((w) => w.includes('Total DEX size limit (512.00 MB) exceeded; skipped 1 DEX file(s)'))).toBe(true);
  });

  it('skips a streaming DEX entry whose declared size exceeds the cap', async () => {
    const demoFiles = unzipSync(demoBytes);
    const apk = zipSync({
      'AndroidManifest.xml': [demoFiles['AndroidManifest.xml'], { level: 6 }],
      'classes.dex': [new Uint8Array(1024).fill(65), { level: 6 }],
      'pad.bin': [new Uint8Array(131072), { level: 0 }],
    });
    // Locate the central directory entry for classes.dex and patch its
    // uncompressed size to 128 MiB + 1.
    const sig = [0x50, 0x4b, 0x01, 0x02];
    let central = -1;
    for (let i = 0; i <= apk.length - 4; i++) {
      if (apk[i] === sig[0] && apk[i + 1] === sig[1] && apk[i + 2] === sig[2] && apk[i + 3] === sig[3]) {
        const nameLen = apk[i + 28] | (apk[i + 29] << 8);
        const name = String.fromCharCode(...apk.subarray(i + 46, i + 46 + nameLen));
        if (name === 'classes.dex') { central = i; break; }
      }
    }
    expect(central).toBeGreaterThanOrEqual(0);
    const huge = 128 * 1024 * 1024 + 1;
    apk[central + 24] = huge & 0xff;
    apk[central + 25] = (huge >>> 8) & 0xff;
    apk[central + 26] = (huge >>> 16) & 0xff;
    apk[central + 27] = (huge >>> 24) & 0xff;

    const { source } = limitedSource('bomb.apk', apk, 64 * 1024);
    const project = await analyzeSource('bomb.apk', source);
    expect(project.format).toBe('apk');
    expect(project.apk?.dexes.length).toBe(0);
    expect(project.warnings.some((w) => w.includes('Skipped oversized entry: classes.dex'))).toBe(true);
  });
});

describe('raw fallback size card', () => {
  it('updates the localized size card in Turkish when raw reading fails', async () => {
    const previous = getLocale();
    setLocale('tr');
    try {
      const source: ByteSource = {
        name: 'data.bin',
        size: 12345,
        async read(): Promise<Uint8Array> {
          throw new Error('read failed');
        },
      };
      const project = await analyzeSource('data.bin', source);
      expect(project.format).toBe('raw');
      expect(project.size).toBe(12345);
      const sizeCard = project.cards.find((card) => card.label === 'Boyut');
      expect(sizeCard).toBeDefined();
      expect(sizeCard!.hint).toContain('12.345');
      expect(sizeCard!.hint).toContain('önizleme');
      expect(sizeCard!.value).not.toBe('0 B');
      expect(project.warnings.length).toBeGreaterThan(0);
    } finally {
      setLocale(previous);
    }
  });
});
