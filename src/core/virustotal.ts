/**
 * VirusTotal shortcut helpers: a streaming SHA-256 over a ByteSource and the
 * only VirusTotal URLs the app hands to the system browser.
 *
 * The app never uploads file data. The hash link opens a VirusTotal file
 * report; the upload link opens VirusTotal's upload page, where the user
 * chooses the file again.
 */

import { READ_CHUNK, type ByteSource } from './source';

export const VIRUSTOTAL_UPLOAD_URL = 'https://www.virustotal.com/gui/home/upload';
const VIRUSTOTAL_FILE_PREFIX = 'https://www.virustotal.com/gui/file/';
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/** VirusTotal file report URL for a lowercase hex SHA-256, or null. */
export function virustotalFileUrl(sha256Hex: string): string | null {
  return SHA256_HEX_RE.test(sha256Hex) ? `${VIRUSTOTAL_FILE_PREFIX}${sha256Hex}` : null;
}

/** Only the upload page and exact SHA-256 report URLs are allowed. */
export function isAllowedVirusTotalUrl(url: string): boolean {
  if (url === VIRUSTOTAL_UPLOAD_URL) return true;
  if (!url.startsWith(VIRUSTOTAL_FILE_PREFIX)) return false;
  return SHA256_HEX_RE.test(url.slice(VIRUSTOTAL_FILE_PREFIX.length));
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Incremental SHA-256 for data that does not fit in one buffer. */
export class Sha256Hasher {
  private readonly h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  private readonly w = new Uint32Array(64);
  private readonly block = new Uint8Array(64);
  private blockLen = 0;
  private totalBytes = 0;

  update(data: Uint8Array): void {
    let pos = 0;
    this.totalBytes += data.length;
    if (this.blockLen > 0) {
      const take = Math.min(64 - this.blockLen, data.length);
      this.block.set(data.subarray(0, take), this.blockLen);
      this.blockLen += take;
      pos += take;
      if (this.blockLen === 64) {
        this.compress(this.block, 0);
        this.blockLen = 0;
      }
    }
    while (pos + 64 <= data.length) {
      this.compress(data, pos);
      pos += 64;
    }
    if (pos < data.length) {
      this.block.set(data.subarray(pos), 0);
      this.blockLen = data.length - pos;
    }
  }

  /** Finalizes the digest and returns lowercase hex; call once. */
  digestHex(): string {
    const bits = this.totalBytes * 8;
    const hi = Math.floor(bits / 0x100000000) >>> 0;
    const lo = bits >>> 0;
    const padLen = this.blockLen < 56 ? 56 - this.blockLen : 120 - this.blockLen;
    const pad = new Uint8Array(padLen + 8);
    pad[0] = 0x80;
    pad[padLen] = (hi >>> 24) & 0xff;
    pad[padLen + 1] = (hi >>> 16) & 0xff;
    pad[padLen + 2] = (hi >>> 8) & 0xff;
    pad[padLen + 3] = hi & 0xff;
    pad[padLen + 4] = (lo >>> 24) & 0xff;
    pad[padLen + 5] = (lo >>> 16) & 0xff;
    pad[padLen + 6] = (lo >>> 8) & 0xff;
    pad[padLen + 7] = lo & 0xff;
    this.update(pad);
    let out = '';
    for (let i = 0; i < 8; i++) out += (this.h[i] >>> 0).toString(16).padStart(8, '0');
    return out;
  }

  private compress(data: Uint8Array, offset: number): void {
    const w = this.w;
    for (let i = 0; i < 16; i++) {
      const p = offset + i * 4;
      w[i] = ((data[p] << 24) | (data[p + 1] << 16) | (data[p + 2] << 8) | data[p + 3]) | 0;
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    const h = this.h;
    let a = h[0] | 0;
    let b = h[1] | 0;
    let c = h[2] | 0;
    let d = h[3] | 0;
    let e = h[4] | 0;
    let f = h[5] | 0;
    let g = h[6] | 0;
    let hh = h[7] | 0;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + S1 + ch + SHA256_K[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) | 0;
      hh = g;
      g = f;
      f = e;
      e = (d + temp1) | 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) | 0;
    }
    h[0] = (h[0] + a) | 0;
    h[1] = (h[1] + b) | 0;
    h[2] = (h[2] + c) | 0;
    h[3] = (h[3] + d) | 0;
    h[4] = (h[4] + e) | 0;
    h[5] = (h[5] + f) | 0;
    h[6] = (h[6] + g) | 0;
    h[7] = (h[7] + hh) | 0;
  }
}

/**
 * Streams the whole source and returns its lowercase hex SHA-256.
 * Throws when the source ends before its declared size so a partial hash is
 * never shown or searched.
 */
export async function sha256SourceHex(
  source: ByteSource,
  onProgress?: (done: number, total: number) => void,
): Promise<string> {
  const hasher = new Sha256Hasher();
  let offset = 0;
  while (offset < source.size) {
    const chunk = await source.read(offset, READ_CHUNK);
    if (chunk.length === 0) throw new Error('Source ended before its declared size');
    const remaining = source.size - offset;
    const take = Math.min(chunk.length, remaining);
    hasher.update(take === chunk.length ? chunk : chunk.subarray(0, take));
    offset += take;
    onProgress?.(offset, source.size);
  }
  return hasher.digestHex();
}
