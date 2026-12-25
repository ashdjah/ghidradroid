/**
 * Streaming ZIP reader over a ByteSource.
 * Only the end-of-central-directory record, the central directory and the
 * requested entries are read; entries are inflated one at a time.
 */

import { Inflate, inflateSync } from 'fflate';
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
const INFLATE_INPUT_CHUNK = 16 * 1024;
const ENTRY_CACHE_BYTES = 4 * 1024 * 1024;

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

let crcTable: Uint32Array | null = null;

/** Standard CRC-32 (IEEE 802.3) used by ZIP entries. */
function crc32(bytes: Uint8Array): number {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) crc = crcTable[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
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

  private async entryDataStart(entry: ZipEntry): Promise<number> {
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
    return localOffset + 30 + nameLen + extraLen;
  }

  /**
   * Opens a random-access ByteSource for an entry's uncompressed bytes without
   * loading the whole entry into memory. Stored entries map reads directly to
   * the underlying source; deflated entries are inflated lazily in chunks.
   */
  async entrySource(entry: ZipEntry): Promise<ByteSource> {
    if (entry.isDirectory) throw new ZipError(`Cannot read directory entry: ${entry.name}`);
    if (entry.encrypted) throw new ZipError(`Encrypted ZIP entry is not supported: ${entry.name}`);
    if (entry.method !== 0 && entry.method !== 8) {
      throw new ZipError(`Unsupported ZIP compression method ${entry.method}: ${entry.name}`);
    }
    if (entry.originalSize < 0 || entry.compressedSize < 0) {
      throw new ZipError(`ZIP entry sizes are out of range: ${entry.name}`);
    }
    const dataStart = await this.entryDataStart(entry);
    if (entry.method === 0) {
      if (dataStart + entry.originalSize > this.source.size) {
        throw new ZipError(`Entry data is outside the file: ${entry.name}`);
      }
      return new EntryByteSource(this.source, entry.name, dataStart, entry.originalSize, entry.originalSize, false);
    }
    if (entry.compressedSize === 0 && entry.originalSize > 0) {
      throw new ZipError(`Empty compressed stream for ${entry.name}`);
    }
    if (dataStart + entry.compressedSize > this.source.size) {
      throw new ZipError(`Entry data is outside the file: ${entry.name}`);
    }
    return new EntryByteSource(this.source, entry.name, dataStart, entry.compressedSize, entry.originalSize, true);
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
    const dataStart = await this.entryDataStart(entry);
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
      if (crc32(data) !== entry.crc32) throw new ZipError(`ZIP CRC mismatch: ${entry.name}`);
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
    let result: Uint8Array;
    try {
      result = inflateSync(compressed, { out });
    } catch (e) {
      throw new ZipError(`ZIP inflate failed for ${entry.name}: ${(e as Error).message}`);
    }
    if (out.length === 0) return out;
    if (result.length !== entry.originalSize) throw new ZipError(`ZIP size mismatch: ${entry.name}`);
    if (crc32(result) !== entry.crc32) throw new ZipError(`ZIP CRC mismatch: ${entry.name}`);
    return result;
  }
}

class EntryByteSource implements ByteSource {
  readonly name: string;
  readonly size: number;
  private readonly outer: ByteSource;
  private readonly dataStart: number;
  private readonly compressedSize: number;
  private readonly deflated: boolean;
  private readonly cache: Uint8Array;
  private cacheStart = 0;
  private cacheLen = 0;
  private inflater: Inflate | null = null;
  private compressedPos = 0;
  private produced = 0;
  private ended = false;
  private failure: ZipError | null = null;
  private collectOut: Uint8Array | null = null;
  private collectBase = 0;
  private collectStart = 0;
  private collectEnd = 0;

  constructor(
    outer: ByteSource,
    name: string,
    dataStart: number,
    compressedSize: number,
    size: number,
    deflated: boolean,
  ) {
    this.outer = outer;
    this.name = name;
    this.dataStart = dataStart;
    this.compressedSize = compressedSize;
    this.size = size;
    this.deflated = deflated;
    this.cache = deflated && size > 0 ? new Uint8Array(Math.min(ENTRY_CACHE_BYTES, size)) : new Uint8Array(0);
  }

  async read(offset: number, length: number): Promise<Uint8Array> {
    const start = Math.max(0, Math.min(this.size, Math.floor(offset)));
    const want = Math.max(0, Math.min(Math.floor(length), this.size - start));
    if (want === 0) return new Uint8Array(0);
    if (!this.deflated) {
      const data = await readExactAt(this.outer, this.dataStart + start, want);
      if (data.length !== want) throw new ZipError(`Unexpected end of ZIP data: ${this.name}`);
      return data;
    }
    if (this.failure) throw this.failure;
    const end = start + want;
    const out = new Uint8Array(want);
    let filled = 0;
    if (this.cacheLen > 0 && start >= this.cacheStart && start < this.cacheStart + this.cacheLen) {
      const avail = Math.min(want, this.cacheStart + this.cacheLen - start);
      out.set(this.cache.subarray(start - this.cacheStart, start - this.cacheStart + avail), 0);
      filled = avail;
      if (filled === want) return out;
    }
    if (this.inflater === null || this.ended || start + filled < this.produced) {
      this.resetDeflate();
    }
    this.collectOut = out;
    this.collectBase = start;
    this.collectStart = start + filled;
    this.collectEnd = end;
    try {
      await this.advanceTo(end);
    } finally {
      this.collectOut = null;
    }
    if (this.failure) throw this.failure;
    if (this.produced < end) throw new ZipError(`Unexpected end of ZIP data: ${this.name}`);
    return out;
  }

  private resetDeflate(): void {
    this.inflater = new Inflate((chunk: Uint8Array) => this.handleOutput(chunk));
    this.compressedPos = 0;
    this.produced = 0;
    this.ended = false;
    this.cacheStart = 0;
    this.cacheLen = 0;
  }

  private async advanceTo(targetEnd: number): Promise<void> {
    while (!this.ended && this.produced < targetEnd) {
      const remaining = this.compressedSize - this.compressedPos;
      if (remaining <= 0) {
        this.ended = true;
        break;
      }
      const readSize = Math.min(READ_CHUNK, remaining);
      const part = await readExactAt(this.outer, this.dataStart + this.compressedPos, readSize);
      if (part.length !== readSize) throw new ZipError(`Unexpected end of ZIP data: ${this.name}`);
      this.compressedPos += readSize;
      const atStreamEnd = this.compressedPos >= this.compressedSize;
      for (let off = 0; off < part.length; off += INFLATE_INPUT_CHUNK) {
        const piece = part.subarray(off, Math.min(part.length, off + INFLATE_INPUT_CHUNK));
        const final = atStreamEnd && off + INFLATE_INPUT_CHUNK >= part.length;
        try {
          this.inflater!.push(piece, final);
        } catch (e) {
          const message = e instanceof Error ? e.message : String(e);
          const error = e instanceof ZipError ? e : new ZipError(`ZIP inflate failed for ${this.name}: ${message}`);
          this.failure = error;
          throw error;
        }
        if (final) this.ended = true;
      }
    }
  }

  private handleOutput(chunk: Uint8Array): void {
    if (chunk.length === 0) return;
    const absStart = this.produced;
    const absEnd = absStart + chunk.length;
    if (absEnd > this.size) throw new ZipError(`Entry data is larger than declared: ${this.name}`);
    this.produced = absEnd;
    this.appendCache(absStart, chunk);
    const out = this.collectOut;
    if (out) {
      const from = Math.max(absStart, this.collectStart);
      const to = Math.min(absEnd, this.collectEnd);
      if (to > from) out.set(chunk.subarray(from - absStart, to - absStart), from - this.collectBase);
    }
  }

  private appendCache(absStart: number, chunk: Uint8Array): void {
    const capacity = this.cache.length;
    if (capacity === 0) return;
    if (chunk.length >= capacity) {
      this.cache.set(chunk.subarray(chunk.length - capacity));
      this.cacheStart = absStart + chunk.length - capacity;
      this.cacheLen = capacity;
      return;
    }
    const overflow = this.cacheLen + chunk.length - capacity;
    if (overflow > 0) {
      this.cache.copyWithin(0, overflow, this.cacheLen);
      this.cacheLen -= overflow;
      this.cacheStart += overflow;
    }
    if (this.cacheLen === 0) this.cacheStart = absStart;
    this.cache.set(chunk, this.cacheLen);
    this.cacheLen += chunk.length;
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
