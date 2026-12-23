import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { strToU8, unzipSync, zipSync } from 'fflate';
import { analyzeBytes } from '../src/core/analyze';
import { openZip } from '../src/core/zip';
import { memorySource } from '../src/core/source';

const demoBytes = new Uint8Array(fs.readFileSync('samples/demo.apk'));
const demoZip = unzipSync(demoBytes);

function makeSplit(): Uint8Array {
  const manifest = demoZip['AndroidManifest.xml'];
  const resources = demoZip['resources.arsc'];
  const dex = demoZip['classes.dex'];
  return zipSync({
    'AndroidManifest.xml': manifest,
    'resources.arsc': resources,
    'lib/arm64-v8a/libdemo.so': new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]),
    'classes2.dex': dex,
  });
}

describe('split APK containers', () => {
  it('keeps plain APKs unchanged', async () => {
    const project = await analyzeBytes('demo.apk', demoBytes);
    expect(project.format).toBe('apk');
    expect(project.formatLabel).toBe('Android APK');
    expect(project.apk?.splits).toBeUndefined();
    expect(project.apk?.splitBaseName).toBeUndefined();
    expect(project.manifest?.packageName).toBe('com.smaliatlas.demo');
  });

  it('analyzes an .apks container with base and config split', async () => {
    const outer = zipSync({
      'base.apk': demoBytes,
      'split_config.arm64_v8a.apk': makeSplit(),
    });
    const project = await analyzeBytes('sample.apks', outer);
    expect(project.format).toBe('apk');
    expect(project.formatLabel).toBe('Split APK · 2');
    expect(project.manifest?.packageName).toBe('com.smaliatlas.demo');
    expect(project.apk?.splitBaseName).toBe('base.apk');

    const splits = project.apk?.splits ?? [];
    expect(splits.map((s) => [s.name, s.role])).toEqual([
      ['base.apk', 'base'],
      ['split_config.arm64_v8a.apk', 'config'],
    ]);
    expect(splits[0].packageName).toBe('com.smaliatlas.demo');
    expect(splits[1].dexCount).toBe(1);
    expect(splits[1].nativeLibCount).toBe(1);

    const dexes = project.apk?.dexes ?? [];
    expect(dexes.map((d) => d.name)).toEqual([
      'base.apk:classes.dex',
      'split_config.arm64_v8a.apk:classes2.dex',
    ]);
    expect(new Set(dexes.map((d) => d.index)).size).toBe(2);
    expect(project.apk?.nativeLibs.map((l) => l.path)).toContain('split_config.arm64_v8a.apk!/lib/arm64-v8a/libdemo.so');
    expect(project.apk?.nativeLibs.find((l) => l.name === 'libdemo.so')?.abi).toBe('arm64-v8a');
    expect(project.apk?.entries.map((e) => e.name)).toContain('split_config.arm64_v8a.apk!/lib/arm64-v8a/libdemo.so');
    expect(project.classes.length).toBeGreaterThan(0);
    expect(project.methods.size).toBeGreaterThan(0);
    expect(project.scan.findings.length).toBeGreaterThanOrEqual(0);
    expect(project.decode).toBeDefined();
    expect(project.warnings.some((w) => w.includes('No classes*.dex found'))).toBe(false);
    expect(project.cards.some((c) => (c.hint ?? '').includes('base.apk'))).toBe(true);

    const resources = await project.loadResources?.();
    expect(resources).toBeDefined();
    expect(resources?.warnings).not.toContain('resources.arsc is missing');
    expect(typeof resources?.totalEntries).toBe('number');
    const signing = await project.loadSigning?.();
    expect(signing).toBeDefined();
    expect(Array.isArray(signing?.certificates)).toBe(true);
  });

  it('analyzes an .xapk container that includes manifest.json', async () => {
    const outer = zipSync({
      'manifest.json': strToU8(JSON.stringify({ package_name: 'com.smaliatlas.demo', split_apks: ['base.apk', 'split_config.tr.apk'] })),
      'base.apk': demoBytes,
      'split_config.tr.apk': makeSplit(),
    });
    const project = await analyzeBytes('sample.xapk', outer);
    expect(project.format).toBe('apk');
    expect(project.formatLabel).toBe('Split APK · 2');
    expect(project.manifest?.packageName).toBe('com.smaliatlas.demo');
    expect(project.apk?.splits?.map((s) => s.name)).toEqual(['base.apk', 'split_config.tr.apk']);
    expect(project.apk?.splits?.[1].role).toBe('config');
  });

  it('skips bundletool standalones and marks base-* splits as config', async () => {
    const outer = zipSync({
      'splits/base-master.apk': demoBytes,
      'splits/base-arm64_v8a.apk': makeSplit(),
      'standalones/standalone-arm64_v8a.apk': makeSplit(),
    });
    const project = await analyzeBytes('bundle.apks', outer);
    expect(project.apk?.splitBaseName).toBe('splits/base-master.apk');
    expect(project.apk?.splits?.map((s) => [s.name, s.role])).toEqual([
      ['splits/base-master.apk', 'base'],
      ['splits/base-arm64_v8a.apk', 'config'],
    ]);
    expect(project.apk?.nativeLibs.map((l) => l.path)).toEqual([
      'splits/base-arm64_v8a.apk!/lib/arm64-v8a/libdemo.so',
    ]);
  });

  it('finds the base APK when it is not named base.apk', async () => {
    const outer = zipSync({
      'app.apk': demoBytes,
      'split_arm64.apk': makeSplit(),
    });
    const project = await analyzeBytes('alt.apks', outer);
    expect(project.apk?.splitBaseName).toBe('app.apk');
    expect(project.apk?.splits?.map((s) => [s.name, s.role])).toEqual([
      ['app.apk', 'base'],
      ['split_arm64.apk', 'feature'],
    ]);
  });

  it('reads large splits lazily for stored and deflated outer entries without size warnings', async () => {
    const asset = new Uint8Array(5 * 1024 * 1024);
    for (let i = 0; i < asset.length; i++) asset[i] = (i * 31 + 7) & 0xff;
    const largeSplit = zipSync({
      'AndroidManifest.xml': demoZip['AndroidManifest.xml'],
      'assets/pack.bin': asset,
    }, { level: 0 });
    for (const level of [0, 6] as const) {
      const outer = zipSync({
        'base.apk': demoBytes,
        'config.arm64_v8a.apk': largeSplit,
      }, { level });
      const project = await analyzeBytes(`large-${level}.apks`, outer);
      expect(project.formatLabel).toBe('Split APK · 2');
      expect(project.apk?.splits?.map((s) => [s.name, s.role])).toEqual([
        ['base.apk', 'base'],
        ['config.arm64_v8a.apk', 'config'],
      ]);
      const entry = project.apk?.entries.find((e) => e.name === 'config.arm64_v8a.apk!/assets/pack.bin');
      expect(entry?.originalSize).toBe(asset.length);
      expect(project.warnings.some((w) => w.includes('oversized split') || w.includes('total size limit'))).toBe(false);
      const outerArchive = await openZip(memorySource(`outer-${level}.apks`, outer));
      const innerEntry = outerArchive.entry('config.arm64_v8a.apk');
      if (!innerEntry) throw new Error('inner split entry missing');
      const innerArchive = await openZip(await outerArchive.entrySource(innerEntry));
      const assetEntry = innerArchive.entry('assets/pack.bin');
      if (!assetEntry) throw new Error('inner asset entry missing');
      const assetSource = await innerArchive.entrySource(assetEntry);
      expect(assetSource.size).toBe(asset.length);
      for (const offset of [asset.length - 1024, 0, Math.floor(asset.length / 2)]) {
        const slice = await assetSource.read(offset, 512);
        expect(slice).toEqual(asset.slice(offset, offset + 512));
      }
    }
  });
});
