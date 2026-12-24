import { describe, expect, it } from 'vitest';
import { strToU8, zipSync } from 'fflate';
import {
  buildArchivePreview, buildArchiveTree, decodeTextPreview, formatHexPreview, normalizeArchivePath,
  previewKindForEntry, readArchivePreview,
} from '../src/core/archive-browser';
import { openZip } from '../src/core/zip';
import { memorySource } from '../src/core/source';

describe('archive browser helpers', () => {
  it('normalizes paths and builds a sorted directory tree with aggregated sizes', () => {
    expect(normalizeArchivePath('/assets//config/app.json')).toBe('assets/config/app.json');
    const tree = buildArchiveTree([
      { name: 'lib/arm64-v8a/libx.so', originalSize: 200, compressedSize: 120 },
      { name: 'assets/hello.txt', originalSize: 10, compressedSize: 8 },
      { name: 'assets/', originalSize: 0, compressedSize: 0, isDirectory: true },
      { name: 'classes.dex', originalSize: 50, compressedSize: 30 },
    ]);
    expect(tree.map((n) => n.name)).toEqual(['assets', 'lib', 'classes.dex']);
    const assets = tree[0];
    expect(assets.kind).toBe('dir');
    expect(assets.fileCount).toBe(1);
    expect(assets.children?.[0].path).toBe('assets/hello.txt');
    expect(assets.size).toBe(10);
    const lib = tree.find((n) => n.name === 'lib');
    expect(lib?.fileCount).toBe(1);
    expect(lib?.children?.[0].kind).toBe('dir');
  });

  it('selects preview mode from entry names', () => {
    expect(previewKindForEntry('assets/config.json')).toBe('text');
    expect(previewKindForEntry('AndroidManifest.xml')).toBe('text');
    expect(previewKindForEntry('lib/arm64-v8a/libx.so')).toBe('hex');
    expect(previewKindForEntry('classes.dex')).toBe('hex');
    expect(previewKindForEntry('unknown.blob')).toBe('auto');
  });

  it('formats hex rows and detects text', () => {
    const hex = formatHexPreview(new Uint8Array([0x41, 0x42, 0x00, 0xff]));
    expect(hex).toBe('00000000  41 42 00 ff                                      |AB..|');
    expect(decodeTextPreview(strToU8('hello world\n'))).toBe('hello world\n');
    expect(decodeTextPreview(new Uint8Array([0, 1, 2, 3, 4, 5]))).toBeNull();
    const preview = buildArchivePreview('data.txt', strToU8('merhaba'), 100);
    expect(preview.mode).toBe('text');
    expect(preview.text).toBe('merhaba');
    expect(preview.truncated).toBe(true);
    const binary = buildArchivePreview('x.bin', new Uint8Array([0, 1, 2, 0xff]), 4);
    expect(binary.mode).toBe('hex');
  });

  it('reads a bounded preview lazily from a ZIP archive', async () => {
    const zipped = zipSync({
      'assets/hello.txt': strToU8('hello archive\n'),
      'lib/arm64-v8a/libx.so': new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7]),
      'empty.txt': new Uint8Array(0),
    });
    const archive = await openZip(memorySource('bundle.zip', zipped));
    const text = await readArchivePreview(archive, 'assets/hello.txt', 16);
    expect(text.mode).toBe('text');
    expect(text.text).toBe('hello archive\n');
    expect(text.size).toBe(14);
    expect(text.bytesRead).toBe(14);
    expect(text.truncated).toBe(false);
    const binary = await readArchivePreview(archive, 'lib/arm64-v8a/libx.so', 4);
    expect(binary.mode).toBe('hex');
    expect(binary.bytesRead).toBe(4);
    expect(binary.truncated).toBe(true);
    expect(binary.hex).toContain('00 01 02 03');
    await expect(readArchivePreview(archive, 'missing.txt')).rejects.toThrow('Entry not found');
  });
});
