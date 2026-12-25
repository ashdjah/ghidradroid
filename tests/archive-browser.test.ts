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

  it('keeps UTF-8 text previews when a read cut splits a multi-byte character', () => {
    const text = `${'a'.repeat(8191)}ğson`;
    const bytes = strToU8(text);
    const cut = bytes.subarray(0, 8192);
    expect(decodeTextPreview(cut)).toBe('a'.repeat(8191));
    const preview = buildArchivePreview('notlar.txt', cut, bytes.length);
    expect(preview.mode).toBe('text');
    expect(preview.text).toBe('a'.repeat(8191));
    expect(preview.text).not.toContain('\ufffd');
    expect(preview.truncated).toBe(true);
    const euro = strToU8('x€y');
    expect(decodeTextPreview(euro.subarray(0, 3))).toBe('x');
    const emoji = strToU8('ok 😀');
    expect(decodeTextPreview(emoji.subarray(0, 4))).toBe('ok ');
    expect(decodeTextPreview(new Uint8Array([0x41, 0xff, 0x42]))).toBeNull();
    expect(decodeTextPreview(new Uint8Array([0x41, 0xef, 0xbf, 0xbd]))).toBeNull();
    expect(decodeTextPreview(new Uint8Array([0x41, 0xf8]))).toBeNull();
    expect(decodeTextPreview(new Uint8Array([0x41, 0xc0]))).toBeNull();
  });

  it('rejects a ZIP entry when its data does not match the stored CRC32', async () => {
    const zipped = zipSync({ 'assets/data.txt': [strToU8('hello zip'), { level: 0 }] });
    const archive = await openZip(memorySource('crc.zip', zipped));
    const entry = archive.entry('assets/data.txt');
    expect(entry).toBeDefined();
    expect(await archive.readEntry(entry!)).toEqual(strToU8('hello zip'));
    const corrupt = zipped.slice();
    const nameLen = corrupt[entry!.localHeaderOffset + 26] | (corrupt[entry!.localHeaderOffset + 27] << 8);
    const extraLen = corrupt[entry!.localHeaderOffset + 28] | (corrupt[entry!.localHeaderOffset + 29] << 8);
    corrupt[entry!.localHeaderOffset + 30 + nameLen + extraLen] ^= 0x01;
    const broken = await openZip(memorySource('crc.zip', corrupt));
    await expect(broken.readEntry(broken.entry('assets/data.txt')!)).rejects.toThrow('ZIP CRC mismatch');

    const deflated = zipSync({ 'assets/note.txt': strToU8('deflated archive payload '.repeat(8)) });
    let central = -1;
    for (let i = 0; i <= deflated.length - 4; i++) {
      if (deflated[i] === 0x50 && deflated[i + 1] === 0x4b && deflated[i + 2] === 0x01 && deflated[i + 3] === 0x02) {
        central = i;
        break;
      }
    }
    expect(central).toBeGreaterThanOrEqual(0);
    const badCrc = deflated.slice();
    badCrc[central + 16] ^= 0x01;
    const badArchive = await openZip(memorySource('crc.zip', badCrc));
    await expect(badArchive.readEntry(badArchive.entry('assets/note.txt')!)).rejects.toThrow('ZIP CRC mismatch');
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
