/**
 * Pure TypeScript byte, encoding, hash and cipher helpers for the decoder.
 * No third-party libraries: the WebView build must stay offline and single-file.
 * AES (ECB/CBC/CTR), RC4, XOR, MD5, SHA-1 and SHA-256 are implemented here and
 * verified against Node's crypto module in tests/decoder.test.ts.
 */

export type AesMode = 'ECB' | 'CBC' | 'CTR';

export function utf8Encode(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function utf8Decode(bytes: Uint8Array, fatal = false): string | null {
  try {
    return new TextDecoder('utf-8', { fatal }).decode(bytes);
  } catch {
    return null;
  }
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

/** Strict hex decoder; an optional 0x prefix is accepted. */
export function hexToBytes(text: string): Uint8Array | null {
  const s = text.startsWith('0x') || text.startsWith('0X') ? text.slice(2) : text;
  if (s.length === 0 || s.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(s)) return null;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_CHARS.length; i++) B64_LOOKUP[B64_CHARS.charCodeAt(i)] = i;

/** Strict base64 decoder (standard or URL-safe alphabet, padding required). */
export function base64ToBytes(text: string, urlSafe = false): Uint8Array | null {
  if (text.length === 0 || text.length % 4 !== 0) return null;
  let s = text;
  if (urlSafe) {
    if (!/^[A-Za-z0-9_-]+={0,2}$/.test(s)) return null;
    s = s.replace(/-/g, '+').replace(/_/g, '/');
  } else if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) {
    return null;
  }
  const pad = s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0;
  for (let i = s.length - pad; i < s.length; i++) if (s[i] !== '=') return null;
  const bodyLen = s.length - pad;
  const out = new Uint8Array((s.length / 4) * 3 - pad);
  let o = 0;
  for (let i = 0; i < s.length; i += 4) {
    const c0 = B64_LOOKUP[s.charCodeAt(i)];
    const c1 = B64_LOOKUP[s.charCodeAt(i + 1)];
    const c2 = s[i + 2] === '=' ? 0 : B64_LOOKUP[s.charCodeAt(i + 2)];
    const c3 = s[i + 3] === '=' ? 0 : B64_LOOKUP[s.charCodeAt(i + 3)];
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) return null;
    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    if (o < out.length) out[o++] = (triple >> 16) & 0xff;
    if (o < out.length) out[o++] = (triple >> 8) & 0xff;
    if (o < out.length) out[o++] = triple & 0xff;
  }
  // Unused padding bits must be zero, and '=' may only appear in the last block.
  if (pad > 0 && bodyLen % 4 !== 0 && bodyLen % 4 !== 4 - pad) return null;
  return out;
}

export function xorBytes(data: Uint8Array, key: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  if (key.length === 0) return out;
  for (let i = 0; i < data.length; i++) out[i] = data[i] ^ key[i % key.length];
  return out;
}

/** RC4 (ARC4) stream cipher. */
export function rc4(data: Uint8Array, key: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  if (key.length === 0) return out;
  const s = new Uint8Array(256);
  for (let i = 0; i < 256; i++) s[i] = i;
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + s[i] + key[i % key.length]) & 0xff;
    const tmp = s[i]; s[i] = s[j]; s[j] = tmp;
  }
  let a = 0;
  j = 0;
  for (let k = 0; k < data.length; k++) {
    a = (a + 1) & 0xff;
    j = (j + s[a]) & 0xff;
    const tmp = s[a]; s[a] = s[j]; s[j] = tmp;
    out[k] = data[k] ^ s[(s[a] + s[j]) & 0xff];
  }
  return out;
}

export function shannonEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c > 0) {
      const p = c / bytes.length;
      h -= p * Math.log2(p);
    }
  }
  return h;
}

/** True when bytes decode as UTF-8 and contain no control characters other than tab/newline. */
export function isLikelyText(bytes: Uint8Array): boolean {
  if (bytes.length === 0 || bytes.length > 1_000_000) return false;
  if (!utf8Decode(bytes, true)) return false;
  const text = utf8Decode(bytes) ?? '';
  let bad = 0;
  let total = 0;
  for (const ch of text) {
    total++;
    const cp = ch.codePointAt(0) ?? 0;
    if (cp === 9 || cp === 10 || cp === 13) continue;
    if (cp < 0x20 || cp === 0x7f || (cp >= 0x80 && cp < 0xa0)) bad++;
  }
  return total >= 2 && bad === 0;
}

const TEXT_CHAR = /[\p{L}\p{N}\p{P}\p{Zs}\t\r\n]/u;
const ASCII_LETTER = /[A-Za-z]/;
const KNOWN_TOKENS = /\b(?:http|https|android|system|java|class|public|private|return|void|true|false|null|key|secret|password|admin|root|exec|bin|sh|su|com|app|data|file|name|value|test|activity|service|manifest|permission|internet|update|version|error|result|content|package|main|string|dex|apk|load|lib|so|runtime|process|sms|device|accessibility|url|api|token|server|host|port|debug|encrypt|decrypt|aes|cipher|base64|xor|rc4|cmd|command|shell|read|write|open|send|get|set|new|the|and|for|with|this|that|from)\b/gi;

/**
 * Quality estimate for candidate plaintext, -1 when the bytes are not text.
 * Typical readable sentences score above 1.2; random printable noise scores lower.
 */
export function textQuality(bytes: Uint8Array): number {
  if (!isLikelyText(bytes)) return -1;
  const text = utf8Decode(bytes) ?? '';
  const chars = Array.from(text);
  if (chars.length < 2) return -1;
  let score = 0;
  let letters = 0;
  let vowels = 0;
  let upper = 0;
  let digits = 0;
  let spaces = 0;
  let symbols = 0;
  let nonText = 0;
  for (const ch of chars) {
    const cp = ch.codePointAt(0) ?? 0;
    const isAsciiLetter = ASCII_LETTER.test(ch);
    if (isAsciiLetter || (cp > 0x7f && /\p{L}/u.test(ch))) {
      score += 2;
      letters++;
      if (/[aeiouAEIOU]/.test(ch)) vowels++;
      if (/[A-Z]/.test(ch)) upper++;
    } else if (/[0-9]/.test(ch)) { score += 1.3; digits++; }
    else if (ch === ' ' || ch === '\n' || ch === '\t' || ch === '\r') { score += 1.5; if (ch === ' ') spaces++; }
    else if (/[.,:;!?'"()[\]{}<>/\\\-_@#$%^&*+=~|%]/.test(ch)) { score += 1.0; symbols++; }
    else if (TEXT_CHAR.test(ch)) { score += 1.2; }
    else { score += 0.1; nonText++; }
  }
  let q = score / chars.length; // 0.1 .. 2.0
  const words = text.match(/[A-Za-z]{2,}/g);
  const avgWord = words && words.length ? words.reduce((n, w) => n + w.length, 0) / words.length : 0;
  if (avgWord >= 2.5) q += 0.15;
  if (words && words.length >= 2) q += 0.1;
  if (spaces > 0 && spaces / chars.length <= 0.35) q += 0.1;
  const letterRatio = letters / chars.length;
  if (letterRatio >= 0.45) q += 0.15;
  if (letterRatio === 0 && spaces === 0) q -= 0.4;
  const tokenHits = text.match(KNOWN_TOKENS);
  if (tokenHits) q += Math.min(0.5, tokenHits.length * 0.15);
  const symbolRatio = (symbols + nonText) / chars.length;
  if (symbolRatio > 0.45) q -= 0.5;
  if (nonText > 0) q -= 0.4;
  // Readable ASCII text should not contain runs of unrelated symbols or digits only.
  if (/^[0-9\s.,:/-]+$/.test(text)) q -= 0.3;
  // Natural language has vowels in a balanced share and mostly lower-case letters.
  if (letters >= 3) {
    const vowelRatio = vowels / letters;
    if (vowelRatio >= 0.28 && vowelRatio <= 0.52) q += 0.2;
    else if (vowelRatio < 0.18 || vowelRatio > 0.65) q -= 0.6;
    const upperRatio = upper / letters;
    if (upperRatio > 0.45) q -= 0.35;
    const letterTokens = text.match(/[A-Za-z]{2,}/g) ?? [];
    const vowelFree = letterTokens.filter((w) => w.length >= 3 && !/[aeiouAEIOU]/.test(w)).length;
    if (vowelFree > 0) q -= Math.min(0.9, vowelFree * 0.45);
    const naturalWords = letterTokens.filter((w) => /^[a-z]+$/.test(w) && /[aeiou]/.test(w)).length;
    if (naturalWords > 0) q += Math.min(0.3, naturalWords * 0.08);
  }
  const digitRatio = digits / chars.length;
  if (digitRatio > 0.3) q -= 0.3;
  if (spaces === 0 && text.length >= 12 && symbols <= 1) q -= 0.15;
  // Unbroken tokens that mix digits and symbols are usually binary noise.
  if (spaces === 0 && digits > 0 && symbols > 0 && !/https?:\/\//i.test(text)) q -= 0.4;
  // Unnatural consonant or vowel runs inside letter tokens indicate gibberish.
  const clusters = (text.match(/[A-Za-z]{3,}/g) ?? []).filter(
    (w) => /[aeiouAEIOU]/.test(w) && (/[bcdfghjklmnpqrstvwxyz]{4,}/i.test(w) || /[aeiou]{4,}/i.test(w)),
  );
  if (clusters.length > 0) q -= Math.min(0.6, clusters.length * 0.3);
  return q;
}

/* ------------------------------------------------------------------ */
/* MD5                                                                 */
/* ------------------------------------------------------------------ */

const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0);

function padMessage(input: Uint8Array, littleEndianLength: boolean): Uint8Array {
  const len = input.length;
  const total = ((len + 8) >> 6) * 64 + 64;
  const buf = new Uint8Array(total);
  buf.set(input);
  buf[len] = 0x80;
  const bits = BigInt(len) * 8n;
  for (let i = 0; i < 8; i++) {
    const shift = BigInt(littleEndianLength ? i * 8 : 56 - i * 8);
    buf[total - 8 + i] = Number((bits >> shift) & 0xffn);
  }
  return buf;
}

export function md5(input: Uint8Array): Uint8Array {
  const buf = padMessage(input, true);
  const m = new Uint32Array(16);
  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;
  for (let off = 0; off < buf.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      const p = off + i * 4;
      m[i] = (buf[p] | (buf[p + 1] << 8) | (buf[p + 2] << 16) | (buf[p + 3] << 24)) >>> 0;
    }
    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;
    for (let i = 0; i < 64; i++) {
      let f = 0;
      let g = 0;
      if (i < 16) { f = (b & c) | (~b & d); g = i; }
      else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
      else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
      else { f = c ^ (b | ~d); g = (7 * i) % 16; }
      const sum = (f + a + MD5_K[i] + m[g]) | 0;
      const s = MD5_S[i];
      const rotated = ((sum << s) | (sum >>> (32 - s))) | 0;
      a = d;
      d = c;
      c = b;
      b = (b + rotated) | 0;
    }
    a0 = (a0 + a) | 0;
    b0 = (b0 + b) | 0;
    c0 = (c0 + c) | 0;
    d0 = (d0 + d) | 0;
  }
  const out = new Uint8Array(16);
  const words = [a0, b0, c0, d0];
  for (let i = 0; i < 4; i++) {
    out[i * 4] = words[i] & 0xff;
    out[i * 4 + 1] = (words[i] >>> 8) & 0xff;
    out[i * 4 + 2] = (words[i] >>> 16) & 0xff;
    out[i * 4 + 3] = (words[i] >>> 24) & 0xff;
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* SHA-1                                                               */
/* ------------------------------------------------------------------ */

function rotl32(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) | 0;
}

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) | 0;
}

export function sha1(input: Uint8Array): Uint8Array {
  const buf = padMessage(input, false);
  const w = new Uint32Array(80);
  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;
  for (let off = 0; off < buf.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      const p = off + i * 4;
      w[i] = ((buf[p] << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]) | 0;
    }
    for (let i = 16; i < 80; i++) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    for (let i = 0; i < 80; i++) {
      let f = 0;
      let k = 0;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const temp = (rotl32(a, 5) + f + e + k + w[i]) | 0;
      e = d;
      d = c;
      c = rotl32(b, 30);
      b = a;
      a = temp;
    }
    h0 = (h0 + a) | 0;
    h1 = (h1 + b) | 0;
    h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0;
  }
  const out = new Uint8Array(20);
  const words = [h0, h1, h2, h3, h4];
  for (let i = 0; i < 5; i++) {
    out[i * 4] = (words[i] >>> 24) & 0xff;
    out[i * 4 + 1] = (words[i] >>> 16) & 0xff;
    out[i * 4 + 2] = (words[i] >>> 8) & 0xff;
    out[i * 4 + 3] = words[i] & 0xff;
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* SHA-256                                                             */
/* ------------------------------------------------------------------ */

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

export function sha256(input: Uint8Array): Uint8Array {
  const buf = padMessage(input, false);
  const w = new Uint32Array(64);
  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  for (let off = 0; off < buf.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      const p = off + i * 4;
      w[i] = ((buf[p] << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]) | 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) | 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) | 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) | 0;
    }
    h0 = (h0 + a) | 0;
    h1 = (h1 + b) | 0;
    h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0;
    h5 = (h5 + f) | 0;
    h6 = (h6 + g) | 0;
    h7 = (h7 + h) | 0;
  }
  const out = new Uint8Array(32);
  const words = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) {
    out[i * 4] = (words[i] >>> 24) & 0xff;
    out[i * 4 + 1] = (words[i] >>> 16) & 0xff;
    out[i * 4 + 2] = (words[i] >>> 8) & 0xff;
    out[i * 4 + 3] = words[i] & 0xff;
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* AES (FIPS-197) with ECB, CBC and CTR modes                          */
/* ------------------------------------------------------------------ */

function gfMul(a: number, b: number): number {
  let p = 0;
  let x = a & 0xff;
  let y = b & 0xff;
  for (let i = 0; i < 8; i++) {
    if (y & 1) p ^= x;
    const hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi) x ^= 0x1b;
    y >>= 1;
  }
  return p;
}

function rotl8(x: number, n: number): number {
  return ((x << n) | (x >>> (8 - n))) & 0xff;
}

const AES_SBOX = new Uint8Array(256);
const AES_INV_SBOX = new Uint8Array(256);
for (let a = 0; a < 256; a++) {
  // Multiplicative inverse in GF(2^8) via a^254, then the affine transform.
  let inv = 0;
  if (a !== 0) {
    let r = 1;
    let base = a;
    let exp = 254;
    while (exp > 0) {
      if (exp & 1) r = gfMul(r, base);
      base = gfMul(base, base);
      exp >>= 1;
    }
    inv = r;
  }
  const s = (inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63) & 0xff;
  AES_SBOX[a] = s;
  AES_INV_SBOX[s] = a;
}

const AES_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d];

const scheduleCache = new Map<string, Uint8Array>();

function expandKey(key: Uint8Array): { rounds: Uint8Array; nr: number } | null {
  if (key.length !== 16 && key.length !== 24 && key.length !== 32) return null;
  const cacheKey = bytesToHex(key);
  const cached = scheduleCache.get(cacheKey);
  const nk = key.length / 4;
  const nr = nk + 6;
  let expanded = cached;
  if (!expanded) {
    const w = new Uint32Array(4 * (nr + 1));
    for (let i = 0; i < nk; i++) {
      w[i] = ((key[i * 4] << 24) | (key[i * 4 + 1] << 16) | (key[i * 4 + 2] << 8) | key[i * 4 + 3]) | 0;
    }
    for (let i = nk; i < w.length; i++) {
      let temp = w[i - 1];
      if (i % nk === 0) {
        const b0 = AES_SBOX[(temp >>> 16) & 0xff];
        const b1 = AES_SBOX[(temp >>> 8) & 0xff];
        const b2 = AES_SBOX[temp & 0xff];
        const b3 = AES_SBOX[(temp >>> 24) & 0xff];
        const rcon = AES_RCON[(i / nk) - 1] ?? 0;
        temp = ((b0 ^ rcon) << 24) | (b1 << 16) | (b2 << 8) | b3;
      } else if (nk > 6 && i % nk === 4) {
        temp = (AES_SBOX[(temp >>> 24) & 0xff] << 24) | (AES_SBOX[(temp >>> 16) & 0xff] << 16)
          | (AES_SBOX[(temp >>> 8) & 0xff] << 8) | AES_SBOX[temp & 0xff];
      }
      w[i] = (w[i - nk] ^ temp) | 0;
    }
    const bytes = new Uint8Array((nr + 1) * 16);
    for (let i = 0; i < w.length; i++) {
      bytes[i * 4] = (w[i] >>> 24) & 0xff;
      bytes[i * 4 + 1] = (w[i] >>> 16) & 0xff;
      bytes[i * 4 + 2] = (w[i] >>> 8) & 0xff;
      bytes[i * 4 + 3] = w[i] & 0xff;
    }
    if (scheduleCache.size < 512) scheduleCache.set(cacheKey, bytes);
    expanded = bytes;
  }
  return { rounds: expanded, nr };
}

function addRoundKey(state: Uint8Array, rk: Uint8Array, round: number): void {
  const base = round * 16;
  for (let i = 0; i < 16; i++) state[i] ^= rk[base + i];
}

function shiftRows(state: Uint8Array): void {
  const copy = state.slice();
  for (let r = 1; r < 4; r++) {
    for (let c = 0; c < 4; c++) state[4 * c + r] = copy[4 * ((c + r) % 4) + r];
  }
}

function invShiftRows(state: Uint8Array): void {
  const copy = state.slice();
  for (let r = 1; r < 4; r++) {
    for (let c = 0; c < 4; c++) state[4 * c + r] = copy[4 * ((c - r + 4) % 4) + r];
  }
}

function mixColumns(state: Uint8Array): void {
  for (let c = 0; c < 4; c++) {
    const i = 4 * c;
    const a0 = state[i];
    const a1 = state[i + 1];
    const a2 = state[i + 2];
    const a3 = state[i + 3];
    state[i] = gfMul(a0, 2) ^ gfMul(a1, 3) ^ a2 ^ a3;
    state[i + 1] = a0 ^ gfMul(a1, 2) ^ gfMul(a2, 3) ^ a3;
    state[i + 2] = a0 ^ a1 ^ gfMul(a2, 2) ^ gfMul(a3, 3);
    state[i + 3] = gfMul(a0, 3) ^ a1 ^ a2 ^ gfMul(a3, 2);
  }
}

function invMixColumns(state: Uint8Array): void {
  for (let c = 0; c < 4; c++) {
    const i = 4 * c;
    const a0 = state[i];
    const a1 = state[i + 1];
    const a2 = state[i + 2];
    const a3 = state[i + 3];
    state[i] = gfMul(a0, 14) ^ gfMul(a1, 11) ^ gfMul(a2, 13) ^ gfMul(a3, 9);
    state[i + 1] = gfMul(a0, 9) ^ gfMul(a1, 14) ^ gfMul(a2, 11) ^ gfMul(a3, 13);
    state[i + 2] = gfMul(a0, 13) ^ gfMul(a1, 9) ^ gfMul(a2, 14) ^ gfMul(a3, 11);
    state[i + 3] = gfMul(a0, 11) ^ gfMul(a1, 13) ^ gfMul(a2, 9) ^ gfMul(a3, 14);
  }
}

function encryptBlockWith(key: Uint8Array, block: Uint8Array): Uint8Array | null {
  if (block.length !== 16) return null;
  const keyInfo = expandKey(key);
  if (!keyInfo) return null;
  const { rounds, nr } = keyInfo;
  const state = block.slice();
  addRoundKey(state, rounds, 0);
  for (let round = 1; round <= nr; round++) {
    for (let i = 0; i < 16; i++) state[i] = AES_SBOX[state[i]];
    shiftRows(state);
    if (round < nr) mixColumns(state);
    addRoundKey(state, rounds, round);
  }
  return state;
}

function decryptBlockWith(key: Uint8Array, block: Uint8Array): Uint8Array | null {
  if (block.length !== 16) return null;
  const keyInfo = expandKey(key);
  if (!keyInfo) return null;
  const { rounds, nr } = keyInfo;
  const state = block.slice();
  addRoundKey(state, rounds, nr);
  for (let round = nr - 1; round >= 1; round--) {
    invShiftRows(state);
    for (let i = 0; i < 16; i++) state[i] = AES_INV_SBOX[state[i]];
    addRoundKey(state, rounds, round);
    invMixColumns(state);
  }
  invShiftRows(state);
  for (let i = 0; i < 16; i++) state[i] = AES_INV_SBOX[state[i]];
  addRoundKey(state, rounds, 0);
  return state;
}

export function aesEncryptBlock(key: Uint8Array, block: Uint8Array): Uint8Array | null {
  return encryptBlockWith(key, block);
}

export function aesDecryptBlock(key: Uint8Array, block: Uint8Array): Uint8Array | null {
  return decryptBlockWith(key, block);
}

export function pkcs7Unpad(data: Uint8Array): Uint8Array | null {
  if (data.length === 0 || data.length % 16 !== 0) return null;
  const pad = data[data.length - 1];
  if (pad < 1 || pad > 16) return null;
  for (let i = data.length - pad; i < data.length; i++) if (data[i] !== pad) return null;
  return data.slice(0, data.length - pad);
}

/** Decrypts AES in ECB, CBC (PKCS#7 or no padding) or CTR mode. Returns null when unsupported. */
export function aesDecrypt(key: Uint8Array, mode: AesMode, data: Uint8Array, iv?: Uint8Array): Uint8Array | null {
  if (key.length !== 16 && key.length !== 24 && key.length !== 32) return null;
  if (data.length === 0) return null;
  if (mode === 'ECB' || mode === 'CBC') {
    if (data.length % 16 !== 0) return null;
    const out = new Uint8Array(data.length);
    let prev = mode === 'CBC' ? (iv && iv.length === 16 ? iv : new Uint8Array(16)) : new Uint8Array(16);
    for (let off = 0; off < data.length; off += 16) {
      const block = decryptBlockWith(key, data.subarray(off, off + 16));
      if (!block) return null;
      if (mode === 'CBC') {
        for (let i = 0; i < 16; i++) out[off + i] = block[i] ^ prev[i];
        prev = data.subarray(off, off + 16);
      } else {
        out.set(block, off);
      }
    }
    return out;
  }
  // CTR: 16-byte initial counter block, big-endian increment, any data length.
  const counter = iv && iv.length === 16 ? iv.slice() : new Uint8Array(16);
  const out = new Uint8Array(data.length);
  for (let off = 0; off < data.length; off += 16) {
    const stream = encryptBlockWith(key, counter);
    if (!stream) return null;
    const len = Math.min(16, data.length - off);
    for (let i = 0; i < len; i++) out[off + i] = data[off + i] ^ stream[i];
    for (let i = 15; i >= 0; i--) {
      counter[i] = (counter[i] + 1) & 0xff;
      if (counter[i] !== 0) break;
    }
  }
  return out;
}
