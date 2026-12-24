/**
 * DEX/Dalvik secret decoder for SmaliAtlas.
 *
 * The decoder first identifies which encryption / encoding schemes a file
 * refers to (cipher strings, crypto APIs, hash names), then tries to recover
 * hidden values from the DEX string pool and from `fill-array-data` byte
 * arrays embedded in method bytecode. It is not limited to AES: Base64,
 * Base64URL, custom-alphabet Base64, hex, URL encoding, ROT13, ROT47, reversed
 * text, single-byte, keyed and recovered multi-byte XOR, RC4, ChaCha20, AES
 * (ECB/CBC/CTR/GCM, 128/192/256) and MD5/SHA-1/SHA-256 hash matching are
 * covered. Everything runs offline in the WebView.
 */

import { getMethodCode, type DexFile } from './dex';
import {
  aesDecrypt, aesGcmDecrypt, base64CustomDecode, base64ToBytes, chacha20, hexToBytes,
  isCustomBase64Alphabet, isLikelyText, md5, pkcs7Unpad, rc4, sha1, sha256,
  shannonEntropy, textQuality, utf8Decode, utf8Encode, xorBytes, xorRecover,
} from './decoder-crypto';
import { decodeDerStructure, type DerDecoded } from './decoder-der';

export type DecoderSeverity = 'high' | 'medium' | 'low' | 'info';
export type ThreatReason = 'url' | 'command' | 'root' | 'dynamic-code' | 'sms' | 'accessibility' | 'device-id' | 'private-key';

export interface Classification {
  suspicious: boolean;
  severity: DecoderSeverity;
  reason: ThreatReason | null;
  indicators: string[];
}

export interface DecodedItem {
  id: string;
  kind: 'decoded' | 'hash' | 'encrypted';
  container: 'string' | 'bytes';
  source: string;
  method?: string;
  /** Canonical id of the final cipher/encoding step, see decoder-text.ts. */
  algorithm: string;
  /** Canonical steps in order, for example ['hex', 'xor-single']. */
  chain: string[];
  key?: string;
  /** Decoded plaintext (decoded items) or hash digest (hash items). */
  value?: string;
  /** Plaintext that produced the hash for matched hash items. */
  matchedHash?: string;
  severity: DecoderSeverity;
  suspicious: boolean;
  reason: ThreatReason | null;
  indicators: string[];
}

export interface DecoderReport {
  examinedStrings: number;
  examinedBytes: number;
  /** Canonical ids of detected schemes, for example 'aes-cbc', 'rc4', 'base64'. */
  detected: string[];
  items: DecodedItem[];
  decodedCount: number;
  unresolvedCount: number;
  threatCount: number;
  hashCount: number;
  matchedHashCount: number;
  /** Canonical note codes, see decoder-text.ts. */
  notes: string[];
}

export interface DecodeProgress {
  phase: 'detect' | 'decode' | 'done';
  detected: string[];
  done: number;
  total: number;
  decoded: number;
  threats: number;
  unresolved: number;
}

export interface DecodeDexInput {
  dexes: readonly DexFile[];
  strings: readonly { text: string }[];
  packageName?: string;
  appLabel?: string;
  fileName?: string;
}

const MAX_STRINGS_INSPECTED = 200_000;
const MAX_TEXT_CANDIDATES = 240;
const MAX_HASH_CANDIDATES = 80;
const MAX_BLOB_CANDIDATES = 200;
const MAX_DECODE_METHODS = 4_000;
const MAX_DECODE_UNITS = 4_000_000;
const MAX_UNRESOLVED = 25;
const MAX_DECODED_ITEMS = 120;
const MAX_HASH_CRACK_STRINGS = 320;
const MAX_WEAK_STRINGS = 8_000;
const GLOBAL_KEY_TEXTS = 36;
const BLOB_KEY_TEXTS = 28;
const MAX_AES_KEYS = 96;

const THREAT_RULES: { reason: ThreatReason; severity: DecoderSeverity; pattern: RegExp }[] = [
  {
    reason: 'root', severity: 'high',
    pattern: /\/system\/(?:x?bin)\/su\b|\b(?:magisk|frida-server|frida-agent|xposedbridge|ld_preload)\b|\bchmod\s+777\b|\bpm\s+(?:install|grant)\b|\bappops\s+set\b|\bsu\s+-c\b/i,
  },
  {
    reason: 'command', severity: 'high',
    pattern: /Runtime\.getRuntime\(\)\.exec|ProcessBuilder\s*\(|\b(?:sh|bash)\s+-c\b|\b(?:curl|wget)\s+https?:\/\/|\bexec\s*\(/i,
  },
  { reason: 'dynamic-code', severity: 'high', pattern: /\b(?:DexClassLoader|InMemoryDexClassLoader|PathClassLoader|loadDex|loadClass)\b/ },
  { reason: 'sms', severity: 'high', pattern: /\b(?:SmsManager|sendTextMessage|sendMultipartTextMessage|sendDataMessage)\b/ },
  { reason: 'accessibility', severity: 'high', pattern: /\b(?:AccessibilityService|AccessibilityNodeInfo|BIND_ACCESSIBILITY_SERVICE|performGlobalAction)\b/ },
  {
    reason: 'url', severity: 'high',
    pattern: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/?#]|$)|https?:\/\/[^\s"'<>]+\.onion(?:[/?#:]|$)/i,
  },
  { reason: 'device-id', severity: 'medium', pattern: /\b(?:getDeviceId|getImei|getMeid|getSubscriberId|getSimSerialNumber|getLine1Number|TelephonyManager)\b/ },
  { reason: 'url', severity: 'medium', pattern: /https?:\/\/[^\s"'<>\\]+/i },
];

/** Classifies decoded plaintext as a possible threat indicator using local heuristics. */
export function classifyPlaintext(text: string): Classification {
  for (const rule of THREAT_RULES) {
    const match = rule.pattern.exec(text);
    if (!match) continue;
    const indicator = match[0].trim().slice(0, 80);
    return { suspicious: true, severity: rule.severity, reason: rule.reason, indicators: indicator ? [indicator] : [] };
  }
  return { suspicious: false, severity: 'low', reason: null, indicators: [] };
}

const HASH_TYPES: { len: number; type: 'md5' | 'sha1' | 'sha256' | 'sha512'; algorithm: string }[] = [
  { len: 32, type: 'md5', algorithm: 'hash-md5' },
  { len: 40, type: 'sha1', algorithm: 'hash-sha1' },
  { len: 64, type: 'sha256', algorithm: 'hash-sha256' },
  { len: 128, type: 'sha512', algorithm: 'hash-sha512' },
];

function hashKind(text: string): { type: 'md5' | 'sha1' | 'sha256' | 'sha512'; algorithm: string } | null {
  if (text.length > 128 || !/^[0-9a-fA-F]+$/.test(text)) return null;
  const hit = HASH_TYPES.find((h) => h.len === text.length);
  return hit ? { type: hit.type, algorithm: hit.algorithm } : null;
}

/** Shape match for unpadded Base64URL digests (Java Base64.URL_SAFE | NO_PADDING). */
function base64HashKind(text: string): { type: 'md5' | 'sha1' | 'sha256' | 'sha512'; algorithm: string } | null {
  if (text.length % 4 === 0 || !/^[A-Za-z0-9_-]+$/.test(text)) return null;
  const pad = (4 - (text.length % 4)) % 4;
  const bytes = base64ToBytes(text + '='.repeat(pad), true);
  if (!bytes) return null;
  const hit = HASH_TYPES.find((h) => h.len === bytes.length);
  return hit ? { type: hit.type, algorithm: hit.algorithm } : null;
}

/* ------------------------------------------------------------------ */
/* Cipher / encoding hint detection                                    */
/* ------------------------------------------------------------------ */

function detectHintIds(text: string, add: (id: string) => void): void {
  if (text.length === 0 || text.length > 160) return;
  if (!/AES|DES|RC4|ARC4|ARCFOUR|Blowfish|ChaCha|RSA|PBKDF2|Base64|MD5|SHA|XOR/i.test(text)) return;
  const modeRe = /\bAES\/(CBC|ECB|CTR|GCM|CFB|OFB)\/[A-Za-z0-9]+/g;
  let modeHit = false;
  let m: RegExpExecArray | null;
  while ((m = modeRe.exec(text))) {
    add(`aes-${m[1].toLowerCase()}`);
    modeHit = true;
  }
  if (/\bAES\b/.test(text) && !modeHit && !/AES\//.test(text)) add('aes');
  if (/\b(?:DESede|TripleDES|3DES)\b/.test(text)) add('3des');
  if (/\bDES\b/.test(text) && !text.includes('DESede')) add('des');
  if (/\b(?:RC4|ARC4|ARCFOUR)\b/i.test(text)) add('rc4');
  if (/\bBlowfish\b/i.test(text)) add('blowfish');
  if (/\bChaCha20(?:-Poly1305)?\b/i.test(text)) add('chacha20');
  if (/\bRSA\b/.test(text)) add('rsa');
  if (/\bPBKDF2/i.test(text)) add('pbkdf2');
  if (/Base64/.test(text)) add('base64');
  if (/\bMD5\b/i.test(text)) add('md5');
  if (/\bSHA-?1\b/i.test(text)) add('sha1');
  if (/\bSHA-?256\b/i.test(text)) add('sha256');
  if (/\bSHA-?512\b/i.test(text)) add('sha512');
  if (/\bXOR\b/.test(text)) add('xor');
}

const KEY_WORD_RE = /(?:key|secret|pass(?:word)?|salt|token|aes|cipher|encrypt|decrypt|nonce|(?:^|_)iv(?:_|$))/i;
const KEY_SHAPE_RE = /^[A-Za-z0-9_!@#$%^&*+.-]{1,64}$/;

/* ------------------------------------------------------------------ */
/* Key candidates                                                      */
/* ------------------------------------------------------------------ */

const BUILTIN_KEYS = [
  'key', 'secret', 'password', 'pass', '123456', '1234567890', 'admin', 'root', 'aes',
  'smaliatlas', 'android', 'default', 'test', '1234', 'qwerty', 'abcdef', 'mykey',
  'encrypt', 'decrypt', 'decode', 'secretkey', 'aeskey', 'iv',
];

interface RawKey { text: string; bytes: Uint8Array }
interface AesKey { label: string; bytes: Uint8Array }

interface KeySet {
  rawKeys: RawKey[];
  aesKeys: AesKey[];
}

function shortKey(text: string): string {
  return text.length > 28 ? `${text.slice(0, 28)}…` : text;
}

function buildKeySet(texts: readonly string[], maxTexts: number): KeySet {
  const rawKeys: RawKey[] = [];
  const aesKeys: AesKey[] = [];
  const rawSeen = new Set<string>();
  const aesSeen = new Set<string>();
  let used = 0;
  for (const text of texts) {
    if (used >= maxTexts) break;
    if (!text || text.length > 128) continue;
    const raw = utf8Encode(text);
    if (raw.length === 0 || raw.length > 64) continue;
    used++;
    const hexRaw = BufferHex(raw);
    if (!rawSeen.has(hexRaw) && rawKeys.length < 48) {
      rawSeen.add(hexRaw);
      rawKeys.push({ text, bytes: raw });
    }
    const variants: { label: string; bytes: Uint8Array }[] = [];
    if (raw.length === 16 || raw.length === 24 || raw.length === 32) {
      variants.push({ label: `raw("${shortKey(text)}")`, bytes: raw });
    }
    variants.push({ label: `md5("${shortKey(text)}")`, bytes: md5(raw) });
    const s256 = sha256(raw);
    variants.push({ label: `sha256("${shortKey(text)}")`, bytes: s256 });
    variants.push({ label: `sha256-128("${shortKey(text)}")`, bytes: s256.slice(0, 16) });
    if (raw.length < 16) {
      const padded = new Uint8Array(16);
      padded.set(raw);
      variants.push({ label: `pad("${shortKey(text)}")`, bytes: padded });
    }
    for (const v of variants) {
      if (aesKeys.length >= MAX_AES_KEYS) break;
      const h = BufferHex(v.bytes);
      if (aesSeen.has(h)) continue;
      aesSeen.add(h);
      aesKeys.push(v);
    }
  }
  return { rawKeys, aesKeys };
}

function BufferHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function mergeKeySets(primary: KeySet, secondary: KeySet): KeySet {
  const rawKeys: RawKey[] = [];
  const aesKeys: AesKey[] = [];
  const rawSeen = new Set<string>();
  const aesSeen = new Set<string>();
  for (const source of [primary, secondary]) {
    for (const k of source.rawKeys) {
      if (rawKeys.length >= 56) break;
      const h = BufferHex(k.bytes);
      if (rawSeen.has(h)) continue;
      rawSeen.add(h);
      rawKeys.push(k);
    }
    for (const k of source.aesKeys) {
      if (aesKeys.length >= MAX_AES_KEYS) break;
      const h = BufferHex(k.bytes);
      if (aesSeen.has(h)) continue;
      aesSeen.add(h);
      aesKeys.push(k);
    }
  }
  return { rawKeys, aesKeys };
}

/* ------------------------------------------------------------------ */
/* Byte helpers                                                        */
/* ------------------------------------------------------------------ */

function zeroTrimmed(bytes: Uint8Array): Uint8Array | null {
  let end = bytes.length;
  while (end > 0 && bytes[end - 1] === 0) end--;
  if (end === 0 || end === bytes.length) return null;
  return bytes.slice(0, end);
}

function preview(text: string, max = 110): string {
  const clean = text.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

function rot13(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 65 && c <= 90) out += String.fromCharCode(65 + ((c - 65 + 13) % 26));
    else if (c >= 97 && c <= 122) out += String.fromCharCode(97 + ((c - 97 + 13) % 26));
    else out += text[i];
  }
  return out;
}

function rot47(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 33 && c <= 126) out += String.fromCharCode(33 + ((c - 33 + 47) % 94));
    else out += text[i];
  }
  return out;
}

function reversed(text: string): string {
  return Array.from(text).reverse().join('');
}

/**
 * DEX pools are full of enum names, resource keys and CamelCase symbols whose
 * length happens to be a multiple of four. Base64-decoding them yields noise
 * that looks like undecoded ciphertext, so skip identifier-shaped strings.
 */
function looksLikeIdentifier(text: string): boolean {
  if (/^[A-Za-z]+$/.test(text)) return true;
  // SCREAMING_SNAKE_CASE and lower_snake_case identifiers, but not mixed-case
  // Base64URL payloads that happen to contain an underscore.
  if (/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(text)) return true;
  if (/^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/.test(text)) return true;
  if (/^[A-Za-z][a-z]+(?:[A-Z][a-z0-9]*)+$/.test(text)) return true;
  // Hyphenated names such as "Microsoft-Windows-International-Core".
  return /^[A-Z]?[a-z0-9]+(?:-[A-Z]?[a-z0-9]+)+$/.test(text);
}

const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

/* ------------------------------------------------------------------ */
/* Cipher attempts                                                     */
/* ------------------------------------------------------------------ */

interface CipherHit {
  algorithm: string;
  key: string;
  text: string;
  quality: number;
  cls: Classification;
}

/** Strict readability check for cipher output that has no threat indicator. */
function plausibleCipherText(text: string, q: number): boolean {
  if (q < 1.5) return false;
  const tokens = text.trim().split(/\s+/);
  if (tokens.length >= 2) {
    const wordy = tokens.filter((t) => {
      const core = t.replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, '');
      return /^[A-Za-z]{2,}$/.test(core) && /[aeiouAEIOU]/.test(core);
    }).length;
    const letterRatio = (text.match(/[A-Za-z]/g)?.length ?? 0) / text.length;
    return letterRatio >= 0.5 && (wordy >= 2 || q >= 2.2);
  }
  // A single unbroken token is only accepted when it looks like a word or identifier.
  return /^[A-Za-z0-9_.@:/-]+$/.test(text) && q >= 1.8;
}

function tryCiphers(bytes: Uint8Array, keys: KeySet, allowAes: boolean): CipherHit | null {
  if (bytes.length < 3) return null;
  const inputQ = textQuality(bytes);
  if (inputQ >= 1.35) return null;
  let best: CipherHit | null = null;
  let early = false;

  const consider = (algorithm: string, key: string, out: Uint8Array, padded: boolean): void => {
    if (early) return;
    const variants: Uint8Array[] = [];
    if (padded) {
      const un = pkcs7Unpad(out);
      if (un) {
        variants.push(un);
      } else {
        const zero = zeroTrimmed(out);
        if (zero) variants.push(zero);
        variants.push(out);
      }
    } else {
      variants.push(out);
    }
    for (const v of variants) {
      if (v.length < 2 || v.length > 65_536) continue;
      const q = textQuality(v);
      if (q < 0) continue;
      const text = utf8Decode(v) ?? '';
      const cls = classifyPlaintext(text);
      let ok: boolean;
      if (cls.suspicious) {
        ok = true;
      } else {
        if (!plausibleCipherText(text, q)) continue;
        ok = inputQ >= 0 ? q >= 1.35 && q >= inputQ + 0.25 : q >= 1.5;
      }
      if (!ok) continue;
      const adjusted = q + (cls.suspicious ? 0.6 : 0);
      const hit: CipherHit = { algorithm, key, text, quality: adjusted, cls };
      if (!best || hit.quality > best.quality) {
        best = hit;
        if (cls.suspicious) early = true;
      }
    }
  };

  // 1. Single-byte XOR: quick ASCII plausibility filter, then full evaluation.
  if (bytes.length >= 4 && bytes.length <= 8192) {
    const out = new Uint8Array(bytes.length);
    for (let k = 1; k < 256; k++) {
      let printable = 0;
      let letters = 0;
      let vowels = 0;
      let hasSpace = false;
      for (let i = 0; i < bytes.length; i++) {
        const b = bytes[i] ^ k;
        out[i] = b;
        if (b >= 0x20 && b <= 0x7e) {
          printable++;
          const isLetter = (b >= 65 && b <= 90) || (b >= 97 && b <= 122);
          if (isLetter) {
            letters++;
            const lower = b | 0x20;
            if (lower === 0x61 || lower === 0x65 || lower === 0x69 || lower === 0x6f || lower === 0x75) vowels++;
          }
          if (b === 32) hasSpace = true;
        }
      }
      if (printable / bytes.length < 0.97 || letters < 2) continue;
      if (!hasSpace && vowels === 0) {
        // URLs and commands can be vowel-free; keep them only when they hit a threat rule.
        if (!classifyPlaintext(String.fromCharCode(...out)).suspicious) continue;
      }
      consider('xor-single', `0x${k.toString(16).padStart(2, '0')}`, out.slice(), false);
      if (early) break;
    }
    if (early && best) return best;
  }

  // 2. Repeating-key XOR.
  for (const k of keys.rawKeys) {
    if (k.bytes.length < 2 || k.bytes.length > bytes.length) continue;
    consider('xor-key', shortKey(k.text), xorBytes(bytes, k.bytes), false);
    if (early) break;
  }
  if (early && best) return best;

  // 2b. Multi-byte XOR with a recovered 2..8 byte key (skip already-printable input).
  let printableBytes = 0;
  for (const b of bytes) if (b >= 0x20 && b <= 0x7e) printableBytes++;
  if (bytes.length >= 8 && bytes.length <= 512 && !early && printableBytes / bytes.length < 0.95) {
    const recovered = xorRecover(bytes);
    if (recovered) {
      consider('xor-multi', `recovered("${shortKey(recovered.keyText)}")`, recovered.plaintext, false);
      if (early && best) return best;
    }
  }

  // 3. RC4.
  for (const k of keys.rawKeys) {
    if (k.bytes.length > 64) continue;
    consider('rc4', shortKey(k.text), rc4(bytes, k.bytes), false);
    if (early) break;
  }
  if (early && best) return best;

  // 3b. ChaCha20 with a 32-byte key (raw or SHA-256 of a key literal) and zero nonce.
  if (allowAes && bytes.length >= 4 && bytes.length <= 16_384) {
    const zeroNonce = new Uint8Array(12);
    for (const k of keys.rawKeys) {
      if (k.bytes.length > 64) continue;
      const variants: { label: string; key: Uint8Array }[] = [{ label: `sha256("${shortKey(k.text)}")`, key: sha256(k.bytes) }];
      if (k.bytes.length === 32) variants.push({ label: `raw("${shortKey(k.text)}")`, key: k.bytes });
      for (const v of variants) {
        const out = chacha20(v.key, zeroNonce, bytes);
        if (out) consider('chacha20', v.label, out, false);
        if (early) break;
      }
      if (early) break;
    }
    if (early && best) return best;
  }

  // 4. AES: ECB, CBC with zero IV, CBC with a 16-byte prefix IV and CTR with zero IV.
  if (allowAes && bytes.length >= 16 && bytes.length <= 16_384 && bytes.length % 16 === 0) {
    const zeroIv = new Uint8Array(16);
    for (const k of keys.aesKeys) {
      const bits = k.bytes.length * 8;

      const ecb = aesDecrypt(k.bytes, 'ECB', bytes);
      if (ecb) consider(`aes-${bits}-ecb`, k.label, ecb, true);
      if (early) break;

      const cbc = aesDecrypt(k.bytes, 'CBC', bytes, zeroIv);
      if (cbc) consider(`aes-${bits}-cbc`, k.label, cbc, true);
      if (early) break;

      if (bytes.length >= 32) {
        const iv = bytes.subarray(0, 16);
        const body = bytes.subarray(16);
        const prefixed = aesDecrypt(k.bytes, 'CBC', body, iv);
        if (prefixed) consider(`aes-${bits}-cbc`, `${k.label} · IV=prefix`, prefixed, true);
        if (early) break;
      }

      const ctr = aesDecrypt(k.bytes, 'CTR', bytes, zeroIv);
      if (ctr) consider(`aes-${bits}-ctr`, k.label, ctr, false);
      if (early) break;
    }
    if (early && best) return best;
  }

  // 5. AES-GCM: ciphertext || 16-byte tag; nonce is zero, a 12-byte literal or a 12-byte prefix.
  if (allowAes && bytes.length >= 16 && bytes.length <= 16_384) {
    const zeroNonce = new Uint8Array(12);
    const nonces: { label: string; bytes: Uint8Array }[] = [{ label: 'zero', bytes: zeroNonce }];
    for (const n of keys.rawKeys) {
      if (n.bytes.length !== 12 || nonces.length >= 8) continue;
      nonces.push({ label: `"${shortKey(n.text)}"`, bytes: n.bytes });
    }
    for (const k of keys.aesKeys) {
      const bits = k.bytes.length * 8;
      for (const n of nonces) {
        const out = aesGcmDecrypt(k.bytes, n.bytes, bytes);
        if (out) consider(`aes-${bits}-gcm`, `${k.label} · nonce=${n.label}`, out, false);
        if (early) break;
      }
      if (early) break;
      if (bytes.length >= 28) {
        const prefixed = aesGcmDecrypt(k.bytes, bytes.subarray(0, 12), bytes.subarray(12));
        if (prefixed) consider(`aes-${bits}-gcm`, `${k.label} · nonce=prefix`, prefixed, false);
        if (early) break;
      }
    }
  }
  return best;
}

/* ------------------------------------------------------------------ */
/* Weak encoding layers                                                */
/* ------------------------------------------------------------------ */

interface UnwrappedText { chain: string[]; text: string }

function unwrapEncodedText(text: string, chain: string[], depth: number): UnwrappedText | null {
  if (depth >= 3) return null;
  const trimmed = text.trim();
  if (trimmed.length < 8 || trimmed.length > 4096) return null;
  if (/(?:%[0-9a-fA-F]{2}){2,}/.test(trimmed) && /^[\x20-\x7e]+$/.test(trimmed)) {
    try {
      const decoded = decodeURIComponent(trimmed);
      if (decoded !== trimmed) {
        const deeper = unwrapEncodedText(decoded, [...chain, 'url'], depth + 1);
        return deeper ?? { chain: [...chain, 'url'], text: decoded };
      }
    } catch {
      // Not valid percent-encoding; fall through.
    }
  }
  let bytes: Uint8Array | null = null;
  let nextChain: string[] = [];
  if (trimmed.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(trimmed)) {
    bytes = hexToBytes(trimmed);
    nextChain = [...chain, 'hex'];
  } else if (trimmed.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
    bytes = base64ToBytes(trimmed);
    nextChain = [...chain, 'base64'];
  } else if (trimmed.length % 4 === 0 && /^[A-Za-z0-9_-]+={0,2}$/.test(trimmed) && /[_-]/.test(trimmed)) {
    bytes = base64ToBytes(trimmed, true);
    nextChain = [...chain, 'base64url'];
  }
  if (!bytes || bytes.length === 0) return null;
  if (!isLikelyText(bytes)) return null;
  const decoded = utf8Decode(bytes) ?? '';
  if (!decoded || decoded === text) return null;
  const deeper = unwrapEncodedText(decoded, nextChain, depth + 1);
  return deeper ?? { chain: nextChain, text: decoded };
}

function readablePlaintext(text: string): boolean {
  const bytes = utf8Encode(text);
  const q = textQuality(bytes);
  if (q < 0) return false;
  if (classifyPlaintext(text).suspicious) return true;
  return q >= 1.3;
}

/* ------------------------------------------------------------------ */
/* Main decoder                                                        */
/* ------------------------------------------------------------------ */

interface TextCandidate {
  text: string;
  kind: 'hex' | 'base64' | 'base64url' | 'base64-custom' | 'url' | 'entropy' | 'rot13' | 'rot47' | 'reverse';
  priority: number;
  alphabet?: string;
}

interface BlobCandidate {
  bytes: Uint8Array;
  method: string;
  keys: string[];
}

interface BlobState {
  dexes: readonly DexFile[];
  strings: readonly { text: string }[];
  packageName?: string;
  appLabel?: string;
  fileName?: string;
}

function yieldToUi(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

/**
 * Scans DEX strings and method byte arrays, identifies the schemes in use and
 * tries to decrypt hidden values. Progress includes the live number of decoded
 * values and threat indicators so the loading screen can show them.
 */
export async function decodeDexSecrets(input: DecodeDexInput, onProgress?: (p: DecodeProgress) => void): Promise<DecoderReport> {
  const state: BlobState = input;
  const detected: string[] = [];
  const detectedSet = new Set<string>();
  const addDetected = (id: string): void => {
    if (!id || detectedSet.has(id)) return;
    detectedSet.add(id);
    detected.push(id);
  };
  const addFromText = (text: string): void => detectHintIds(text, addDetected);

  const textCandidates: TextCandidate[] = [];
  const candidateSet = new Set<string>();
  const hashCandidates: { value: string; type: 'md5' | 'sha1' | 'sha256' | 'sha512'; algorithm: string }[] = [];
  const hashSet = new Set<string>();
  const hintKeys: string[] = [];
  const hintKeySet = new Set<string>();
  const hashPlainCandidates: string[] = [];
  const hashPlainSet = new Set<string>();
  let truncated = false;
  let weakChecks = 0;

  const pushTextCandidate = (text: string, kind: TextCandidate['kind'], priority: number, alphabet?: string): void => {
    const key = `${kind}:${text}`;
    if (candidateSet.has(key)) return;
    if (textCandidates.length >= MAX_TEXT_CANDIDATES * 3) {
      truncated = true;
      return;
    }
    candidateSet.add(key);
    textCandidates.push({ text, kind, priority, ...(alphabet ? { alphabet } : {}) });
  };
  const customAlphabets: string[] = [];

  const pushHashPlain = (text: string): void => {
    if (text.length < 1 || text.length > 32 || hashPlainSet.has(text)) return;
    if (hashPlainCandidates.length >= MAX_HASH_CRACK_STRINGS) return;
    if (!/^[\x20-\x7e]+$/.test(text)) return;
    hashPlainSet.add(text);
    hashPlainCandidates.push(text);
  };

  // ---- 1. Scan DEX API tables for algorithm hints. ----
  for (const dex of state.dexes) {
    for (const t of dex.types) {
      if (t === 'Ljavax/crypto/Cipher;') addDetected('cipher');
      else if (t === 'Landroid/util/Base64;' || t === 'Ljava/util/Base64;') addDetected('base64');
      else if (t === 'Ljava/security/MessageDigest;') addDetected('messagedigest');
    }
    for (const ref of dex.methodRefs) {
      if (ref.classType === 'Ljavax/crypto/Cipher;') addDetected('cipher');
      else if (ref.classType === 'Landroid/util/Base64;' || ref.classType === 'Ljava/util/Base64;') addDetected('base64');
      else if (ref.classType === 'Ljava/security/MessageDigest;') addDetected('messagedigest');
    }
  }

  // ---- 2. Scan the string pool: hints, hashes, encoded/high-entropy candidates, key material. ----
  const strings = state.strings;
  const stringLimit = Math.min(strings.length, MAX_STRINGS_INSPECTED);
  if (strings.length > stringLimit) truncated = true;
  for (let i = 0; i < stringLimit; i++) {
    const text = strings[i].text;
    if (!text) continue;
    addFromText(text);
    const len = text.length;
    if (len >= 1 && len <= 32 && hashPlainCandidates.length < MAX_HASH_CRACK_STRINGS) {
      if (/^[A-Za-z0-9_!@#$%^&*+=.-]+$/.test(text) && !hashKind(text)) pushHashPlain(text);
    }
    if (len === 64 && isCustomBase64Alphabet(text)) {
      if (!customAlphabets.includes(text) && customAlphabets.length < 8) {
        customAlphabets.push(text);
        addDetected('base64-custom');
      }
      continue;
    }
    const hk = hashKind(text);
    if (hk) {
      const lower = text.toLowerCase();
      if (!hashSet.has(lower) && hashCandidates.length < MAX_HASH_CANDIDATES) {
        hashSet.add(lower);
        hashCandidates.push({ value: text, type: hk.type, algorithm: hk.algorithm });
        addDetected(hk.type);
      }
      continue;
    }
    if (len < 4 || len > 4096) continue;
    if (len <= 64 && KEY_SHAPE_RE.test(text) && KEY_WORD_RE.test(text) && !/^https?:/i.test(text)) {
      if (!hintKeySet.has(text) && hintKeys.length < 12) {
        hintKeySet.add(text);
        hintKeys.push(text);
      }
    }
    // Hex-encoded values.
    const hexBody = /^0x/i.test(text) ? text.slice(2) : text;
    if (hexBody.length >= 8 && hexBody.length <= 4096 && hexBody.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hexBody)) {
      pushTextCandidate(text, 'hex', hexBody.length >= 16 ? 4 : 2);
      continue;
    }
    // Base64 / Base64URL values.
    if (looksLikeIdentifier(text) || UUID_RE.test(text) || text.startsWith(B64_ALPHABET)) continue;
    if (len >= 8 && len <= 4096 && len % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(text)) {
      const mixed = /[0-9+/=]/.test(text) || len >= 16;
      pushTextCandidate(text, 'base64', mixed ? 3 : 1);
      continue;
    }
    if (len >= 8 && len <= 4096 && len % 4 === 0 && /^[A-Za-z0-9_-]+={0,2}$/.test(text) && /[_-]/.test(text)) {
      pushTextCandidate(text, 'base64url', 3);
      continue;
    }
    // URL-encoded values.
    if (len <= 2048 && /(?:%[0-9a-fA-F]{2}){2,}/.test(text)) {
      pushTextCandidate(text, 'url', 3);
      continue;
    }
    // Printable high-entropy tokens (possible XOR/RC4/AES ciphertext stored as text).
    if (len >= 12 && len <= 1024 && /^[\x21-\x7e]+$/.test(text) && !/^https?:\/\//i.test(text) && !/[{}[\]]/.test(text)) {
      const bytes = utf8Encode(text);
      const entropy = shannonEntropy(bytes);
      if (entropy >= 4.75 && textQuality(bytes) < 1.25 && /[0-9]|[^A-Za-z0-9]/.test(text)) {
        pushTextCandidate(text, 'entropy', 2);
        continue;
      }
    }
    // Weak obfuscation (ROT13 / ROT47 / reversed) is only kept when it reveals a threat indicator.
    if (len >= 8 && len <= 200 && /^[\x21-\x7e]+$/.test(text) && !/^https?:\/\//i.test(text) && weakChecks < MAX_WEAK_STRINGS) {
      weakChecks++;
      if (!classifyPlaintext(text).suspicious) {
        const r13 = rot13(text);
        if (classifyPlaintext(r13).suspicious) pushTextCandidate(text, 'rot13', 5);
        const r47 = rot47(text);
        if (r47 !== text && classifyPlaintext(r47).suspicious) pushTextCandidate(text, 'rot47', 5);
        const rev = reversed(text);
        if (rev !== text && classifyPlaintext(rev).suspicious) pushTextCandidate(text, 'reverse', 5);
      }
    }
  }
  // Custom-alphabet Base64: values whose characters all belong to a collected 64-char alphabet.
  if (customAlphabets.length > 0) {
    let customAdded = 0;
    for (let i = 0; i < stringLimit && customAdded < 40; i++) {
      const text = strings[i].text;
      if (!text || text.length < 8 || text.length > 4096 || text.length % 4 !== 0) continue;
      if (customAlphabets.includes(text) || /^https?:/i.test(text) || looksLikeIdentifier(text) || UUID_RE.test(text)) continue;
      const alphabet = customAlphabets.find((a) => [...text].every((ch) => ch === '=' || a.includes(ch)));
      if (!alphabet) continue;
      pushTextCandidate(text, 'base64-custom', 3, alphabet);
      customAdded++;
    }
  }
  textCandidates.sort((a, b) => b.priority - a.priority || b.text.length - a.text.length);
  if (textCandidates.length > MAX_TEXT_CANDIDATES) {
    textCandidates.length = MAX_TEXT_CANDIDATES;
    truncated = true;
  }

  // ---- 3. Scan method bytecode for fill-array-data byte payloads and their nearby strings. ----
  const blobs: BlobCandidate[] = [];
  const loadedMethods: { dex: DexFile; method: DexFile['methods'][number] }[] = [];
  let methodsScanned = 0;
  let unitsScanned = 0;
  let blobScanStopped = false;
  for (const dex of state.dexes) {
    for (const method of dex.methods) {
      if (blobScanStopped) break;
      if (!method.codeOff) continue;
      if (methodsScanned >= MAX_DECODE_METHODS || unitsScanned >= MAX_DECODE_UNITS) {
        truncated = true;
        blobScanStopped = true;
        break;
      }
      const code = getMethodCode(dex, method);
      loadedMethods.push({ dex, method });
      if (!code) continue;
      methodsScanned++;
      unitsScanned += code.units.length;
      const methodStrings: string[] = [];
      const seenStrings = new Set<string>();
      for (const insn of code.insns) {
        if (insn.mnemonic !== 'const-string' && insn.mnemonic !== 'const-string/jumbo') continue;
        const s = insn.index !== undefined ? dex.strings[insn.index] : undefined;
        if (typeof s !== 'string' || s.length === 0 || s.length > 128) continue;
        addFromText(s);
        if (!seenStrings.has(s) && methodStrings.length < 24) {
          seenStrings.add(s);
          methodStrings.push(s);
        }
      }
      for (const insn of code.insns) {
        if (!insn.isPayload || insn.payload?.kind !== 'fill') continue;
        const payload = insn.payload;
        if (payload.elementWidth !== 1 || payload.dataPc === undefined) continue;
        const size = payload.size;
        if (size < 8 || size > 4096) continue;
        if (blobs.length >= MAX_BLOB_CANDIDATES) {
          truncated = true;
          blobScanStopped = true;
          break;
        }
        const bytes = new Uint8Array(size);
        for (let k = 0; k < size; k++) {
          const unit = code.units[payload.dataPc + (k >> 1)] ?? 0;
          bytes[k] = (unit >> ((k & 1) * 8)) & 0xff;
        }
        blobs.push({ bytes, method: method.label, keys: methodStrings });
      }
    }
    if (blobScanStopped) break;
  }
  // Release the code caches this pass prepared; the code view reparses on demand.
  for (const entry of loadedMethods) {
    entry.method.codeLoaded = false;
    entry.method.code = undefined;
  }

  const metaKeys: string[] = [];
  const pushMeta = (value: string | undefined): void => {
    if (value && value.trim() && !metaKeys.includes(value)) metaKeys.push(value);
  };
  pushMeta(state.appLabel);
  pushMeta(state.packageName);
  if (state.packageName) for (const part of state.packageName.split('.')) if (part.length >= 3) pushMeta(part);
  const fileBase = state.fileName?.replace(/^.*[\\/]/, '').replace(/\.[^.]+$/, '');
  pushMeta(fileBase);
  const globalTexts: string[] = [];
  for (const k of [...metaKeys, ...hintKeys, ...BUILTIN_KEYS]) {
    if (globalTexts.length >= GLOBAL_KEY_TEXTS) break;
    if (!globalTexts.includes(k)) globalTexts.push(k);
  }
  const globalKeys = buildKeySet(globalTexts, GLOBAL_KEY_TEXTS);

  const total = textCandidates.length + blobs.length;
  const progress: DecodeProgress = {
    phase: 'detect', detected: [...detected], done: 0, total, decoded: 0, threats: 0, unresolved: 0,
  };
  onProgress?.({ ...progress, detected: [...progress.detected] });
  await yieldToUi();
  progress.phase = 'decode';
  onProgress?.({ ...progress, detected: [...detected] });

  // ---- 4. Decode candidates and collect items. ----
  const items: DecodedItem[] = [];
  let decodedCount = 0;
  let threatCount = 0;
  let unresolvedCount = 0;
  let matchedHashCount = 0;
  let seq = 0;

  const addItem = (item: Omit<DecodedItem, 'id'>): void => {
    if (items.length >= MAX_DECODED_ITEMS) {
      truncated = true;
      return;
    }
    items.push({ ...item, id: `dec-${seq++}` });
  };

  const recordDecoded = (
    container: DecodedItem['container'], algorithm: string, chain: string[], source: string,
    value: string, key: string | undefined, cls: Classification, method?: string,
  ): void => {
    decodedCount++;
    if (cls.suspicious) threatCount++;
    addItem({
      kind: 'decoded', container, source, ...(method ? { method } : {}), algorithm, chain,
      ...(key ? { key } : {}), value: value.length > 4000 ? `${value.slice(0, 4000)}…` : value,
      severity: cls.suspicious ? cls.severity : 'low', suspicious: cls.suspicious,
      reason: cls.reason, indicators: cls.indicators,
    });
  };

  const recordUnresolved = (
    container: DecodedItem['container'], chain: string[], source: string, method?: string,
  ): void => {
    if (unresolvedCount >= MAX_UNRESOLVED) return;
    unresolvedCount++;
    addItem({
      kind: 'encrypted', container, source, ...(method ? { method } : {}), algorithm: 'unknown', chain,
      severity: 'low', suspicious: false, reason: null, indicators: [],
    });
  };

  let lastYield = Date.now();
  let sinceEmit = 0;
  let shownDecoded = -1;
  let shownThreats = -1;
  let shownUnresolved = -1;
  const pump = async (force = false): Promise<void> => {
    sinceEmit++;
    const now = Date.now();
    const countsChanged = decodedCount !== shownDecoded || threatCount !== shownThreats || unresolvedCount !== shownUnresolved;
    if (!force && !countsChanged && now - lastYield < 24 && sinceEmit < 12) return;
    progress.detected = [...detected];
    progress.decoded = decodedCount;
    progress.threats = threatCount;
    progress.unresolved = unresolvedCount;
    shownDecoded = decodedCount;
    shownThreats = threatCount;
    shownUnresolved = unresolvedCount;
    onProgress?.({ ...progress, detected: [...detected] });
    sinceEmit = 0;
    lastYield = Date.now();
    await yieldToUi();
  };

  const handleDecodedHit = (
    hit: CipherHit, container: DecodedItem['container'], source: string, chainPrefix: string[],
    method?: string,
  ): void => {
    const chain = [...chainPrefix, hit.algorithm];
    addDetected(hit.algorithm);
    recordDecoded(container, hit.algorithm, chain, source, hit.text, hit.key, hit.cls, method);
  };

  const derClassification = (der: DerDecoded): Classification => der.suspicious
    ? { suspicious: true, severity: der.severity, reason: 'private-key', indicators: der.indicator ? [der.indicator] : [] }
    : { suspicious: false, severity: 'low', reason: null, indicators: [] };

  for (const candidate of textCandidates) {
    const text = candidate.text;
    const source = preview(text);
    if (candidate.kind === 'base64-custom') {
      const raw = candidate.alphabet ? base64CustomDecode(text, candidate.alphabet) : null;
      if (raw && raw.length >= 4) {
        addDetected('base64-custom');
        const asText = isLikelyText(raw) ? (utf8Decode(raw) ?? null) : null;
        if (asText && readablePlaintext(asText)) {
          const cls = classifyPlaintext(asText);
          recordDecoded('string', 'base64-custom', ['base64-custom'], source, asText, undefined, cls);
        } else {
          const hit = tryCiphers(raw, globalKeys, raw.length >= 16);
          if (hit) handleDecodedHit(hit, 'string', source, ['base64-custom']);
          else if (raw.length >= 16 && shannonEntropy(raw) >= 4.3) recordUnresolved('string', ['base64-custom'], source);
        }
      }
      progress.done++;
      await pump();
      continue;
    }
    if (candidate.kind === 'hex' || candidate.kind === 'base64' || candidate.kind === 'base64url') {
      const unwrapped = unwrapEncodedText(text, [], 0);
      if (unwrapped) {
        const unwrappedText = unwrapped.text;
        // Base64/hex output that is itself a ciphertext is handled below.
        if (readablePlaintext(unwrappedText)) {
          const cls = classifyPlaintext(unwrappedText);
          const alg = unwrapped.chain[unwrapped.chain.length - 1] ?? candidate.kind;
          addDetected(alg);
          recordDecoded('string', alg, unwrapped.chain, source, unwrappedText, undefined, cls);
        }
      }
      if (!unwrapped || !readablePlaintext(unwrapped.text)) {
        const raw = candidate.kind === 'hex' ? hexToBytes(text) : base64ToBytes(text, candidate.kind === 'base64url');
        if (raw && raw.length >= 8) {
          const der = decodeDerStructure(raw);
          if (der) {
            addDetected(candidate.kind);
            addDetected(der.algorithm);
            recordDecoded(
              'string', der.algorithm, [candidate.kind, der.algorithm], source, der.value, undefined, derClassification(der),
            );
          } else {
            const hit = tryCiphers(raw, globalKeys, raw.length >= 16);
            if (hit) {
              handleDecodedHit(hit, 'string', source, [candidate.kind]);
            } else {
              const entropy = shannonEntropy(raw);
              if (raw.length >= 16 && entropy >= 4.3) recordUnresolved('string', [candidate.kind], source);
            }
          }
        }
      }
    } else if (candidate.kind === 'url') {
      try {
        const decoded = decodeURIComponent(text);
        if (decoded !== text && decoded.length <= 4096 && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(decoded)) {
          const cls = classifyPlaintext(decoded);
          if (cls.suspicious || readablePlaintext(decoded)) {
            addDetected('url');
            recordDecoded('string', 'url', ['url'], source, decoded, undefined, cls);
          }
        }
      } catch {
        // Invalid percent-encoding: ignore this candidate.
      }
    } else if (candidate.kind === 'rot13' || candidate.kind === 'rot47' || candidate.kind === 'reverse') {
      const decoded = candidate.kind === 'rot13' ? rot13(text) : candidate.kind === 'rot47' ? rot47(text) : reversed(text);
      const cls = classifyPlaintext(decoded);
      addDetected(candidate.kind);
      recordDecoded('string', candidate.kind, [candidate.kind], source, decoded, undefined, cls);
    } else {
      // High-entropy printable string: treat its bytes as a ciphertext.
      const bytes = utf8Encode(text);
      const hit = tryCiphers(bytes, globalKeys, bytes.length >= 16);
      const b64Hash = hit ? null : base64HashKind(text);
      if (hit) {
        handleDecodedHit(hit, 'string', source, []);
      } else if (b64Hash) {
        // Unpadded Base64URL digests (for example the SHA-256 of a signing
        // certificate) are hash-shaped values, not undecodable ciphertext.
        const lower = text.toLowerCase();
        if (!hashSet.has(lower) && hashCandidates.length < MAX_HASH_CANDIDATES) {
          hashSet.add(lower);
          hashCandidates.push({ value: text, type: b64Hash.type, algorithm: b64Hash.algorithm });
          addDetected(b64Hash.type);
        }
      } else if (shannonEntropy(bytes) >= 4.9 && text.length >= 12 && !/[\s{}[\]"']/.test(text)) {
        recordUnresolved('string', [], source);
      }
    }
    progress.done++;
    await pump();
  }

  const blobKeyCache = new Map<string, KeySet>();
  for (const blob of blobs) {
    const source = preview(`[bayt] ${BufferHex(blob.bytes.subarray(0, 32))}`);
    const der = decodeDerStructure(blob.bytes);
    if (der) {
      addDetected(der.algorithm);
      recordDecoded(
        'bytes', der.algorithm, [der.algorithm], source, der.value, undefined, derClassification(der), blob.method,
      );
      progress.done++;
      await pump();
      continue;
    }
    let hit: CipherHit | null = null;
    if (textQuality(blob.bytes) < 1.2) {
      const cacheKey = blob.keys.join('\u0000');
      let keys = blobKeyCache.get(cacheKey);
      if (!keys) {
        const texts: string[] = [];
        for (const k of [...blob.keys, ...globalTexts]) {
          if (texts.length >= BLOB_KEY_TEXTS) break;
          if (!texts.includes(k)) texts.push(k);
        }
        keys = mergeKeySets(buildKeySet(texts, BLOB_KEY_TEXTS), globalKeys);
        if (blobKeyCache.size < 128) blobKeyCache.set(cacheKey, keys);
      }
      hit = tryCiphers(blob.bytes, keys, blob.bytes.length >= 16);
    }
    if (hit) {
      handleDecodedHit(hit, 'bytes', source, [], blob.method);
    } else {
      const entropy = shannonEntropy(blob.bytes);
      if ((blob.bytes.length % 16 === 0 && entropy >= 3.8) || (blob.bytes.length >= 12 && entropy >= 4.5)) {
        recordUnresolved('bytes', [], source, blob.method);
      }
    }
    progress.done++;
    await pump();
  }

  // ---- 5. Hash identification and dictionary matching against DEX strings. ----
  if (hashCandidates.length > 0) {
    const need = { md5: false, sha1: false, sha256: false };
    for (const h of hashCandidates) {
      if (h.type === 'md5') need.md5 = true;
      else if (h.type === 'sha1') need.sha1 = true;
      else if (h.type === 'sha256') need.sha256 = true;
    }
    const md5Map = new Map<string, string>();
    const sha1Map = new Map<string, string>();
    const sha256Map = new Map<string, string>();
    const plaintexts: string[] = [];
    const seenPlain = new Set<string>();
    for (const p of [...BUILTIN_KEYS, ...metaKeys, ...hashPlainCandidates]) {
      if (!p || seenPlain.has(p)) continue;
      seenPlain.add(p);
      plaintexts.push(p);
    }
    for (const p of plaintexts) {
      const b = utf8Encode(p);
      if (need.md5) md5Map.set(BufferHex(md5(b)), p);
      if (need.sha1) sha1Map.set(BufferHex(sha1(b)), p);
      if (need.sha256) sha256Map.set(BufferHex(sha256(b)), p);
    }
    for (const h of hashCandidates) {
      let matched: string | undefined;
      if (h.type === 'md5') matched = md5Map.get(h.value.toLowerCase());
      else if (h.type === 'sha1') matched = sha1Map.get(h.value.toLowerCase());
      else if (h.type === 'sha256') matched = sha256Map.get(h.value.toLowerCase());
      if (!matched) continue;
      const cls = classifyPlaintext(matched);
      matchedHashCount++;
      if (cls.suspicious) threatCount++;
      addItem({
        kind: 'hash', container: 'string', source: preview(h.value), algorithm: h.algorithm,
        chain: [h.algorithm], value: h.value, matchedHash: matched,
        severity: cls.suspicious ? cls.severity : 'low', suspicious: cls.suspicious,
        reason: cls.reason, indicators: cls.indicators,
      });
    }
    await pump(true);
  }

  const notes: string[] = [];
  if (truncated) notes.push('truncated');
  const hasCryptoHint = detected.some((d) => /^(?:aes|des|3des|rc4|blowfish|chacha20|rsa|cipher|xor)/.test(d));
  if (hasCryptoHint && decodedCount === 0 && matchedHashCount === 0) notes.push('keys-missing');
  if (unresolvedCount > 0) notes.push('unresolved');
  if (textCandidates.length === 0 && blobs.length === 0 && hashCandidates.length === 0) notes.push('no-candidates');

  progress.phase = 'done';
  progress.done = progress.total;
  progress.detected = [...detected];
  progress.decoded = decodedCount;
  progress.threats = threatCount;
  progress.unresolved = unresolvedCount;
  onProgress?.({ ...progress, detected: [...detected] });

  return {
    examinedStrings: stringLimit,
    examinedBytes: blobs.length,
    detected: [...detected],
    items,
    decodedCount,
    unresolvedCount,
    threatCount,
    hashCount: hashCandidates.length,
    matchedHashCount,
    notes,
  };
}
