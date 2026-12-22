/**
 * Streaming ZIP reader over a ByteSource.
 * Only the end-of-central-directory record, the central directory and the
 * requested entries are read; entries are inflated one at a time.
 */

import { inflateSync } from 'fflate';
import { READ_CHUNK, readExactAt, type ByteSource } from './source';

const SIG_EOCD = 0x06054b50;
const SIG_ZIP64_LOCATOR = 0x07064b50;
const SIG_ZIP64_EOCD = 0x06064b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_LOCAL = 0x04034b50;
const MAX_TAIL = 65_557;
const MAX_ENTRY_BYTES = 128 * 1024 * 1024;
const MAX_COMPRESSED_BYTES = 128 * 1024 * 1024;
const DEFAULT_MAX_DIR_BYTES = 64 * 1024 * 1024;

export class ZipError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ZipError';
  }
}

export interface ZipEntry {
  name: string;
  method: number;
  flags: number;
  crc32: number;
  compressedSize: number;
  originalSize: number;
  localHeaderOffset: number;
  isDirectory: boolean;
  encrypted: boolean;
}

export interface OpenZipOptions {
  /** Optional entry cap; unlimited by default so large APKs keep every entry. */
  maxEntries?: number;
  maxDirectoryBytes?: number;
  onDirectoryProgress?: (done: number, total: number) => void;
}

export interface ReadEntryOptions {
  maxBytes?: number;
  onProgress?: (done: number, total: number) => void;
}

function u16(b: Uint8Array, off: number): number {
  return off + 2 <= b.length ? b[off] | (b[off + 1] << 8) : 0;
}

function u32(b: Uint8Array, off: number): number {
  return off + 4 <= b.length
    ? (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0
    : 0;
}

function u64(b: Uint8Array, off: number): number {
  if (off + 8 > b.length) return 0;
  const lo = u32(b, off);
  const hi = u32(b, off + 4);
  return hi * 0x1_0000_0000 + lo;
}

function decodeName(bytes: Uint8Array): string {
  try {
    return new TextDecoder('utf-8').decode(bytes);
  } catch {
    let out = '';
    for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
    return out;
  }
}

function readZip64Extra(
  extra: Uint8Array,
  sizes: { originalSize: number; compressedSize: number; localHeaderOffset: number; diskStart: number },
): void {
  let p = 0;
  while (p + 4 <= extra.length) {
    const id = u16(extra, p);
    const len = u16(extra, p + 2);
    const start = p + 4;
    const end = start + len;
    if (end > extra.length) break;
    if (id === 0x0001) {
      let q = start;
      if (sizes.originalSize === 0xffffffff && q + 8 <= end) { sizes.originalSize = u64(extra, q); q += 8; }
      if (sizes.compressedSize === 0xffffffff && q + 8 <= end) { sizes.compressedSize = u64(extra, q); q += 8; }
      if (sizes.localHeaderOffset === 0xffffffff && q + 8 <= end) { sizes.localHeaderOffset = u64(extra, q); q += 8; }
      if (sizes.diskStart === 0xffff && q + 4 <= end) { sizes.diskStart = u32(extra, q); }
      return;
    }
    p = end;
  }
}

interface EocdInfo {
  totalEntries: number;
  cdSize: number;
  cdOffset: number;
}

async function locateCentralDirectory(source: ByteSource): Promise<EocdInfo> {
  if (source.size < 22) throw new ZipError('File is too small to be a ZIP archive');
  const tailLen = Math.min(source.size, MAX_TAIL);
  const tailStart = source.size - tailLen;
  const tail = await readExactAt(source, tailStart, tailLen);
  if (tail.length !== tailLen) throw new ZipError('Could not read the ZIP tail');

  let found = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (u32(tail, i) !== SIG_EOCD) continue;
    const commentLen = u16(tail, i + 20);
    if (i + 22 + commentLen === tail.length) { found = i; break; }
    if (found < 0 && i + 22 + commentLen <= tail.length) found = i;
  }
  if (found < 0) throw new ZipError('End of central directory record not found');

  const eocdAbs = tailStart + found;
  let totalEntries = u16(tail, found + 10);
  let cdSize = u32(tail, found + 12);
  let cdOffset = u32(tail, found + 16);

  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    const locAbs = eocdAbs - 20;
    if (locAbs < 0) throw new ZipError('ZIP64 locator is missing');
    const loc = await readExactAt(source, locAbs, 20);
    if (loc.length !== 20 || u32(loc, 0) !== SIG_ZIP64_LOCATOR) throw new ZipError('ZIP64 locator is invalid');
    const z64Off = u64(loc, 8);
    if (!Number.isSafeInteger(z64Off) || z64Off < 0 || z64Off + 56 > source.size) {
      throw new ZipError('ZIP64 end of central directory offset is invalid');
    }
    const z64 = await readExactAt(source, z64Off, 56);
    if (z64.length !== 56 || u32(z64, 0) !== SIG_ZIP64_EOCD) throw new ZipError('ZIP64 record is invalid');
    const total64 = u64(z64, 32);
    const cdSize64 = u64(z64, 40);
    const cdOffset64 = u64(z64, 48);
    if (![total64, cdSize64, cdOffset64].every((n) => Number.isSafeInteger(n) && n >= 0)) {
      throw new ZipError('ZIP64 values are out of range');
    }
    totalEntries = total64;
    cdSize = cdSize64;
    cdOffset = cdOffset64;
  }

  if (cdOffset + cdSize > source.size) throw new ZipError('ZIP central directory is outside the file');
  return { totalEntries, cdSize, cdOffset };
}

export class ZipArchive {
  readonly entries: ZipEntry[];
  readonly truncated: boolean;
  readonly totalEntries: number;
  private readonly source: ByteSource;
  private readonly byName: Map<string, ZipEntry>;

  constructor(source: ByteSource, entries: ZipEntry[], truncated: boolean, totalEntries: number) {
    this.source = source;
    this.entries = entries;
    this.truncated = truncated;
    this.totalEntries = totalEntries;
    this.byName = new Map();
    for (const e of entries) {
      if (!this.byName.has(e.name)) this.byName.set(e.name, e);
    }
  }

  entry(name: string): ZipEntry | undefined {
    return this.byName.get(name);
  }

  async readEntry(entry: ZipEntry, opts?: ReadEntryOptions): Promise<Uint8Array> {
    if (entry.isDirectory) return new Uint8Array(0);
    if (entry.encrypted) throw new ZipError(`Encrypted ZIP entry is not supported: ${entry.name}`);
    if (entry.method !== 0 && entry.method !== 8) {
      throw new ZipError(`Unsupported ZIP compression method ${entry.method}: ${entry.name}`);
    }
    const maxBytes = opts?.maxBytes ?? MAX_ENTRY_BYTES;
    if (entry.originalSize > maxBytes) {
      throw new ZipError(`Entry is too large: ${entry.name} (${entry.originalSize} bytes)`);
    }
    if (entry.compressedSize < 0 || entry.compressedSize > MAX_COMPRESSED_BYTES) {
      throw new ZipError(`Compressed entry is too large: ${entry.name} (${entry.compressedSize} bytes)`);
    }
    const localOffset = entry.localHeaderOffset;
    if (localOffset < 0 || localOffset + 30 > this.source.size) {
      throw new ZipError(`Local header is outside the file: ${entry.name}`);
    }
    const lh = await readExactAt(this.source, localOffset, 30);
    if (lh.length !== 30 || u32(lh, 0) !== SIG_LOCAL) {
      throw new ZipError(`Invalid local file header: ${entry.name}`);
    }
    const nameLen = u16(lh, 26);
    const extraLen = u16(lh, 28);
    const dataStart = localOffset + 30 + nameLen + extraLen;
    if (dataStart + entry.compressedSize > this.source.size
      || (entry.method === 0 && dataStart + entry.originalSize > this.source.size)) {
      throw new ZipError(`Entry data is outside the file: ${entry.name}`);
    }
    const total = entry.method === 8 ? entry.compressedSize : entry.originalSize;
    const onProgress = opts?.onProgress;
    onProgress?.(0, total);

    if (entry.method === 0) {
      if (entry.originalSize === 0) return new Uint8Array(0);
      const data = await readExactAt(this.source, dataStart, entry.originalSize, onProgress);
      if (data.length !== entry.originalSize) throw new ZipError(`Unexpected end of ZIP data: ${entry.name}`);
      return data;
    }

    // Deflate: gather the compressed bytes in READ_CHUNK pieces, then inflate
    // into a preallocated output buffer (avoids holding a second copy).
    if (entry.compressedSize === 0) {
      if (entry.originalSize === 0) return new Uint8Array(0);
      throw new ZipError(`Empty compressed stream for ${entry.name}`);
    }
    const compressed = await readExactAt(this.source, dataStart, entry.compressedSize, onProgress);
    if (compressed.length !== entry.compressedSize) throw new ZipError(`Unexpected end of ZIP data: ${entry.name}`);
    const out = new Uint8Array(entry.originalSize);
    try {
      if (out.length === 0) {
        inflateSync(compressed, { out });
        return out;
      }
      const result = inflateSync(compressed, { out });
      return result;
    } catch (e) {
      throw new ZipError(`ZIP inflate failed for ${entry.name}: ${(e as Error).message}`);
    }
  }
}

export async function openZip(source: ByteSource, options: OpenZipOptions = {}): Promise<ZipArchive> {
  const maxEntries = options.maxEntries ?? Number.POSITIVE_INFINITY;
  const maxDirBytes = options.maxDirectoryBytes ?? DEFAULT_MAX_DIR_BYTES;
  const eocd = await locateCentralDirectory(source);
  if (eocd.cdSize > maxDirBytes) {
    throw new ZipError(`ZIP central directory is too large (${eocd.cdSize} bytes)`);
  }
  if (eocd.cdSize === 0) {
    return new ZipArchive(source, [], eocd.totalEntries > 0, eocd.totalEntries);
  }
  const cd = await readExactAt(source, eocd.cdOffset, eocd.cdSize, options.onDirectoryProgress, READ_CHUNK);
  if (cd.length !== eocd.cdSize) throw new ZipError('ZIP central directory is truncated');

  const entries: ZipEntry[] = [];
  let pos = 0;
  let truncated = false;
  while (pos + 46 <= cd.length) {
    if (entries.length >= maxEntries) {
      truncated = true;
      break;
    }
    if (u32(cd, pos) !== SIG_CENTRAL) throw new ZipError(`Invalid central directory entry at ${pos}`);
    const flags = u16(cd, pos + 8);
    const method = u16(cd, pos + 10);
    const crc32 = u32(cd, pos + 16);
    const sizes = {
      originalSize: u32(cd, pos + 24),
      compressedSize: u32(cd, pos + 20),
      localHeaderOffset: u32(cd, pos + 42),
      diskStart: u16(cd, pos + 34),
    };
    const nameLen = u16(cd, pos + 28);
    const extraLen = u16(cd, pos + 30);
    const commentLen = u16(cd, pos + 32);
    const nameStart = pos + 46;
    const extraStart = nameStart + nameLen;
    const next = extraStart + extraLen + commentLen;
    if (next > cd.length) throw new ZipError('ZIP central directory entry is truncated');
    const name = decodeName(cd.subarray(nameStart, extraStart));
    if (
      sizes.originalSize === 0xffffffff || sizes.compressedSize === 0xffffffff
      || sizes.localHeaderOffset === 0xffffffff || sizes.diskStart === 0xffff
    ) {
      readZip64Extra(cd.subarray(extraStart, extraStart + extraLen), sizes);
    }
    if (sizes.diskStart !== 0) throw new ZipError(`Multi-disk ZIP archives are not supported: ${name}`);
    if (![sizes.originalSize, sizes.compressedSize, sizes.localHeaderOffset].every((n) => Number.isSafeInteger(n) && n >= 0)) {
      throw new ZipError(`ZIP entry sizes are out of range: ${name}`);
    }
    entries.push({
      name,
      method,
      flags,
      crc32,
      compressedSize: sizes.compressedSize,
      originalSize: sizes.originalSize,
      localHeaderOffset: sizes.localHeaderOffset,
      isDirectory: name.endsWith('/'),
      encrypted: (flags & 0x1) !== 0,
    });
    pos = next;
    if (entries.length >= maxEntries && pos < cd.length) {
      truncated = true;
      break;
    }
  }
  if (entries.length < eocd.totalEntries) truncated = true;
  return new ZipArchive(source, entries, truncated, Math.max(eocd.totalEntries, entries.length));
}
