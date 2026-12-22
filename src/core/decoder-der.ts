/**
 * Minimal ASN.1/DER reader for the decoder.
 *
 * Base64 strings in APKs often wrap DER structures such as X.509 public keys,
 * PKCS#8 / PKCS#1 private keys and certificates. Those blobs look like random
 * bytes, so without structure recognition they show up as undecoded encrypted
 * data. This module parses the common structures without third-party code and
 * returns a readable summary plus a SHA-256 fingerprint.
 */

import { bytesToHex, sha256, utf8Decode } from './decoder-crypto';

export interface DerDecoded {
  /** Canonical scheme id, see src/i18n/decoder-text.ts. */
  algorithm: string;
  /** Readable summary shown as the decoded value. */
  value: string;
  /** True for structures that leak private key material. */
  suspicious: boolean;
  severity: 'high' | 'medium' | 'low';
  /** Short indicator text for suspicious structures. */
  indicator: string;
}

interface DerNode {
  tag: number;
  contentStart: number;
  end: number;
  constructed: boolean;
}

interface SpkiInfo {
  algorithm: string;
  /** Short key description used inside certificate summaries. */
  short: string;
  /** Complete one-line description for public key summaries. */
  label: string;
  detail: string;
}

const OID_RSA = '1.2.840.113549.1.1.1';
const OID_EC = '1.2.840.10045.2.1';
const OID_DSA = '1.2.840.10040.4.1';
const OID_ED25519 = '1.3.101.112';
const OID_ED448 = '1.3.101.113';
const OID_CN = '2.5.4.3';
const OID_O = '2.5.4.10';
const OID_OU = '2.5.4.11';

const EC_CURVES: Record<string, string> = {
  '1.2.840.10045.3.1.7': 'P-256',
  '1.3.132.0.34': 'P-384',
  '1.3.132.0.35': 'P-521',
  '1.3.132.0.10': 'secp256k1',
};

/* ------------------------------------------------------------------ */
/* DER reader                                                          */
/* ------------------------------------------------------------------ */

function readNode(bytes: Uint8Array, offset: number, limit: number): DerNode | null {
  if (offset < 0 || offset + 2 > limit) return null;
  const tag = bytes[offset];
  if ((tag & 0x1f) === 0x1f) return null; // multi-byte tags are not used by the supported structures
  const lenByte = bytes[offset + 1];
  let length: number;
  let contentStart: number;
  if (lenByte < 0x80) {
    length = lenByte;
    contentStart = offset + 2;
  } else {
    const count = lenByte & 0x7f;
    if (count === 0 || count > 3) return null; // indefinite or oversized length
    if (offset + 2 + count > limit) return null;
    if (bytes[offset + 2] === 0) return null; // non-minimal length encoding
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[offset + 2 + i];
    contentStart = offset + 2 + count;
  }
  const end = contentStart + length;
  if (end > limit) return null;
  return { tag, contentStart, end, constructed: (tag & 0x20) !== 0 };
}

function parseWhole(bytes: Uint8Array): DerNode | null {
  const node = readNode(bytes, 0, bytes.length);
  if (!node || node.end !== bytes.length) return null;
  return node;
}

function children(bytes: Uint8Array, node: DerNode, max = 16): DerNode[] | null {
  if (!node.constructed) return null;
  const out: DerNode[] = [];
  let off = node.contentStart;
  while (off < node.end) {
    if (out.length >= max) return null;
    const child = readNode(bytes, off, node.end);
    if (!child || child.end <= off) return null;
    out.push(child);
    off = child.end;
  }
  return out;
}

function body(bytes: Uint8Array, node: DerNode): Uint8Array {
  return bytes.subarray(node.contentStart, node.end);
}

function oidText(bytes: Uint8Array, node: DerNode): string | null {
  if (node.tag !== 0x06) return null;
  const b = body(bytes, node);
  if (b.length === 0 || b.length > 128) return null;
  const parts: number[] = [];
  let value = 0;
  for (let i = 0; i < b.length; i++) {
    value = value * 128 + (b[i] & 0x7f);
    if (value > 0xffffffff) return null;
    const more = (b[i] & 0x80) !== 0;
    if (more) {
      if (i === b.length - 1) return null;
      continue;
    }
    if (parts.length === 0) {
      // The first subidentifier packs the first two arcs.
      if (value < 40) parts.push(0, value);
      else if (value < 80) parts.push(1, value - 40);
      else parts.push(2, value - 80);
    } else {
      parts.push(value);
    }
    value = 0;
  }
  return parts.length >= 2 ? parts.join('.') : null;
}

/** Magnitude bytes of a non-negative INTEGER. */
function magnitude(bytes: Uint8Array, node: DerNode): Uint8Array | null {
  if (node.tag !== 0x02) return null;
  const b = body(bytes, node);
  if (b.length === 0) return null;
  if (b[0] & 0x80) return null; // negative two's complement value
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  return b.subarray(i);
}

function bitLength(mag: Uint8Array): number {
  if (mag.length === 0 || (mag.length === 1 && mag[0] === 0)) return 0;
  let bits = (mag.length - 1) * 8;
  let top = mag[0];
  while (top > 0) {
    bits++;
    top >>= 1;
  }
  return bits;
}

function smallNumber(mag: Uint8Array): number | null {
  if (mag.length > 4) return null;
  let n = 0;
  for (const x of mag) n = n * 256 + x;
  return n;
}

function bitString(bytes: Uint8Array, node: DerNode): Uint8Array | null {
  if (node.tag !== 0x03) return null;
  const b = body(bytes, node);
  if (b.length < 2 || b[0] !== 0) return null;
  return b.subarray(1);
}

function stringValue(bytes: Uint8Array, node: DerNode): string | null {
  const tag = node.tag;
  if (tag === 0x1e) {
    // BMPString: UTF-16BE without a terminator.
    const b = body(bytes, node);
    if (b.length === 0 || b.length % 2 !== 0 || b.length > 256) return null;
    let text = '';
    for (let i = 0; i < b.length; i += 2) text += String.fromCharCode((b[i] << 8) | b[i + 1]);
    const trimmed = text.trim();
    return trimmed ? clip(trimmed, 80) : null;
  }
  if (tag !== 0x0c && tag !== 0x13 && tag !== 0x16 && tag !== 0x14) return null;
  const text = utf8Decode(body(bytes, node))?.trim();
  return text ? clip(text, 80) : null;
}

function clip(text: string, max: number): string {
  const clean = text.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

function shortHex(bytes: Uint8Array, maxBytes: number): string {
  const head = bytesToHex(bytes.subarray(0, maxBytes));
  return bytes.length > maxBytes ? `${head}…` : head;
}

/* ------------------------------------------------------------------ */
/* Key structures                                                      */
/* ------------------------------------------------------------------ */

function parseSpki(bytes: Uint8Array, spkiNode: DerNode): SpkiInfo | null {
  const top = children(bytes, spkiNode, 4);
  if (!top || top.length !== 2) return null;
  const alg = children(bytes, top[0], 4);
  if (!alg || alg.length < 1 || alg.length > 2) return null;
  const oid = oidText(bytes, alg[0]);
  if (!oid) return null;
  const bits = bitString(bytes, top[1]);
  if (!bits || bits.length < 32) return null;

  if (oid === OID_RSA) {
    const seq = parseWhole(bits);
    if (!seq || seq.tag !== 0x30) return null;
    const nums = children(bits, seq, 3);
    if (!nums || nums.length !== 2) return null;
    const n = magnitude(bits, nums[0]);
    const e = magnitude(bits, nums[1]);
    if (!n || !e) return null;
    const size = bitLength(n);
    if (size < 512) return null;
    const exp = smallNumber(e);
    return {
      algorithm: 'rsa-public',
      short: `RSA ${size}-bit`,
      label: `RSA ${size}-bit public key (X.509 SPKI)`,
      detail: `e=${exp !== null ? String(exp) : bytesToHex(e)}\nn=${bytesToHex(n)}`,
    };
  }

  if (oid === OID_EC) {
    const curveOid = alg[1] ? oidText(bytes, alg[1]) : null;
    const curve = (curveOid ? EC_CURVES[curveOid] : undefined)
      ?? (bits.length === 65 ? 'P-256' : bits.length === 97 ? 'P-384' : bits.length === 133 ? 'P-521' : null);
    if (!curve) {
      return {
        algorithm: 'public-key',
        short: curveOid ? `EC (OID ${curveOid})` : 'EC',
        label: curveOid ? `EC public key (X.509 SPKI, OID ${curveOid})` : 'EC public key (X.509 SPKI)',
        detail: `point=${shortHex(bits, 140)}`,
      };
    }
    return {
      algorithm: 'ec-public',
      short: `EC ${curve}`,
      label: `EC ${curve} public key (X.509 SPKI)`,
      detail: `point=${bytesToHex(bits)}`,
    };
  }

  if (oid === OID_ED25519 || oid === OID_ED448) {
    const name = oid === OID_ED25519 ? 'Ed25519' : 'Ed448';
    return {
      algorithm: 'ed-public',
      short: name,
      label: `${name} public key (X.509 SPKI)`,
      detail: `key=${shortHex(bits, 96)}`,
    };
  }

  if (oid === OID_DSA) {
    return {
      algorithm: 'public-key',
      short: 'DSA',
      label: 'DSA public key (X.509 SPKI)',
      detail: `key=${shortHex(bits, 160)}`,
    };
  }

  return {
    algorithm: 'public-key',
    short: `OID ${oid}`,
    label: `Public key (X.509 SPKI, OID ${oid})`,
    detail: `key=${shortHex(bits, 160)}`,
  };
}

function rsaKeyBits(bytes: Uint8Array, seqNode: DerNode): number | null {
  const nums = children(bytes, seqNode, 10);
  if (!nums || nums.length !== 9 || !nums.every((n) => n.tag === 0x02)) return null;
  const version = magnitude(bytes, nums[0]);
  if (!version || version.length > 2) return null;
  const n = magnitude(bytes, nums[1]);
  const e = magnitude(bytes, nums[2]);
  if (!n || !e) return null;
  const size = bitLength(n);
  return size >= 512 ? size : null;
}

function parsePkcs1(bytes: Uint8Array, outer: DerNode, fp: string): DerDecoded | null {
  const top = children(bytes, outer, 10);
  if (!top) return null;

  if (top.length === 2 && top[0].tag === 0x02 && top[1].tag === 0x02) {
    const n = magnitude(bytes, top[0]);
    const e = magnitude(bytes, top[1]);
    if (!n || !e) return null;
    const size = bitLength(n);
    const exp = smallNumber(e);
    if (size < 512 || exp === null || exp < 3 || exp % 2 === 0) return null;
    return {
      algorithm: 'rsa-public',
      value: `RSA ${size}-bit public key (PKCS#1)\ne=${exp}\nn=${bytesToHex(n)}\nSHA-256: ${fp}`,
      suspicious: false,
      severity: 'low',
      indicator: '',
    };
  }

  if (top.length === 9) {
    const size = rsaKeyBits(bytes, outer);
    if (!size) return null;
    return {
      algorithm: 'rsa-private',
      value: `RSA ${size}-bit private key (PKCS#1)\nSHA-256: ${fp}`,
      suspicious: true,
      severity: 'high',
      indicator: `${size}-bit RSA private key`,
    };
  }

  return null;
}

function parsePkcs8(bytes: Uint8Array, outer: DerNode, fp: string): DerDecoded | null {
  const top = children(bytes, outer, 6);
  if (!top || top.length < 3) return null;
  if (top[0].tag !== 0x02 || top[1].tag !== 0x30 || top[2].tag !== 0x04) return null;
  const version = magnitude(bytes, top[0]);
  const versionNumber = version ? smallNumber(version) : null;
  if (versionNumber !== 0 && versionNumber !== 1) return null;
  // Optional attributes and public key fields after the private key are context-specific.
  for (let i = 3; i < top.length; i++) {
    if ((top[i].tag & 0x80) === 0) return null;
  }
  const alg = children(bytes, top[1], 4);
  if (!alg || alg.length < 1 || alg.length > 2) return null;
  const oid = oidText(bytes, alg[0]);
  if (!oid) return null;
  const keyBytes = body(bytes, top[2]);
  if (keyBytes.length < 32) return null;

  if (oid === OID_RSA) {
    const seq = parseWhole(keyBytes);
    if (!seq || seq.tag !== 0x30) return null;
    const size = rsaKeyBits(keyBytes, seq);
    if (!size) return null;
    return {
      algorithm: 'rsa-private',
      value: `RSA ${size}-bit private key (PKCS#8)\nSHA-256: ${fp}`,
      suspicious: true,
      severity: 'high',
      indicator: `${size}-bit RSA private key`,
    };
  }

  if (oid === OID_EC) {
    // RFC 5915 ECPrivateKey: SEQUENCE { INTEGER 1, OCTET STRING privateKey, ... }.
    const inner = parseWhole(keyBytes);
    const parts = inner && inner.tag === 0x30 ? children(keyBytes, inner, 8) : null;
    if (!parts || parts.length < 2 || parts[0].tag !== 0x02 || parts[1].tag !== 0x04) return null;
    const curveOid = alg[1] ? oidText(bytes, alg[1]) : null;
    const curve = curveOid ? EC_CURVES[curveOid] ?? `OID ${curveOid}` : 'EC';
    return {
      algorithm: 'ec-private',
      value: `EC ${curve} private key (PKCS#8)\nSHA-256: ${fp}`,
      suspicious: true,
      severity: 'high',
      indicator: `${curve} EC private key`,
    };
  }

  if (oid === OID_ED25519 || oid === OID_ED448) {
    // RFC 8410 CurvePrivateKey: the OCTET STRING holds an OCTET STRING of raw key bytes.
    const inner = parseWhole(keyBytes);
    if (!inner || inner.tag !== 0x04 || keyBytes.length > 66) return null;
    const name = oid === OID_ED25519 ? 'Ed25519' : 'Ed448';
    return {
      algorithm: 'private-key',
      value: `${name} private key (PKCS#8)\nSHA-256: ${fp}`,
      suspicious: true,
      severity: 'high',
      indicator: `${name} private key`,
    };
  }

  return {
    algorithm: 'private-key',
    value: `Private key (PKCS#8, OID ${oid})\nSHA-256: ${fp}`,
    suspicious: true,
    severity: 'high',
    indicator: `PKCS#8 private key (OID ${oid})`,
  };
}

/* ------------------------------------------------------------------ */
/* X.509 certificate                                                   */
/* ------------------------------------------------------------------ */

function nameValue(bytes: Uint8Array, nameNode: DerNode, wanted: readonly string[]): string | null {
  const sets = children(bytes, nameNode, 64);
  if (!sets) return null;
  for (const set of sets) {
    if (set.tag !== 0x31) continue;
    const attrs = children(bytes, set, 16);
    if (!attrs) continue;
    for (const attr of attrs) {
      const pair = children(bytes, attr, 4);
      if (!pair || pair.length !== 2) continue;
      const oid = oidText(bytes, pair[0]);
      if (!oid || !wanted.includes(oid)) continue;
      const value = stringValue(bytes, pair[1]);
      if (value) return `${oid === OID_CN ? 'CN' : oid === OID_O ? 'O' : 'OU'}=${value}`;
    }
  }
  return null;
}

function timeText(bytes: Uint8Array, node: DerNode): string | null {
  const text = utf8Decode(body(bytes, node));
  if (!text) return null;
  if (node.tag === 0x17) {
    const m = /^(\d{2})(\d{2})(\d{2})\d{4,6}Z$/.exec(text);
    if (!m) return null;
    const yy = Number(m[1]);
    return `${yy >= 50 ? 1900 + yy : 2000 + yy}-${m[2]}-${m[3]}`;
  }
  if (node.tag === 0x18) {
    const m = /^(\d{4})(\d{2})(\d{2})\d{4,6}Z$/.exec(text);
    if (!m) return null;
    return `${m[1]}-${m[2]}-${m[3]}`;
  }
  return null;
}

function parseCertificate(bytes: Uint8Array, outer: DerNode, fp: string): DerDecoded | null {
  const top = children(bytes, outer, 4);
  if (!top || top.length !== 3) return null;
  if (top[0].tag !== 0x30 || top[1].tag !== 0x30 || !bitString(bytes, top[2])) return null;
  const tbs = children(bytes, top[0], 16);
  if (!tbs) return null;
  const offset = tbs[0]?.tag === 0xa0 ? 1 : 0;
  if (tbs.length < offset + 6) return null;
  const serial = tbs[offset];
  const sigAlg = tbs[offset + 1];
  const issuer = tbs[offset + 2];
  const validity = tbs[offset + 3];
  const subject = tbs[offset + 4];
  const spkiNode = tbs[offset + 5];
  if (serial.tag !== 0x02 || sigAlg.tag !== 0x30 || issuer.tag !== 0x30) return null;
  if (validity.tag !== 0x30 || subject.tag !== 0x30 || spkiNode.tag !== 0x30) return null;
  const times = children(bytes, validity, 3);
  if (!times || times.length !== 2) return null;
  const from = timeText(bytes, times[0]);
  const to = timeText(bytes, times[1]);
  const key = parseSpki(bytes, spkiNode);
  if (!key) return null;
  const subjectName = nameValue(bytes, subject, [OID_CN]) ?? nameValue(bytes, subject, [OID_O, OID_OU]);
  const issuerName = nameValue(bytes, issuer, [OID_CN]) ?? nameValue(bytes, issuer, [OID_O, OID_OU]);
  const parts = ['X.509 certificate'];
  if (subjectName) parts.push(`subject: ${subjectName}`);
  if (issuerName) parts.push(`issuer: ${issuerName}`);
  if (from && to) parts.push(`valid: ${from} → ${to}`);
  parts.push(key.short);
  return {
    algorithm: 'x509-cert',
    value: `${parts.join(' · ')}\nSHA-256: ${fp}`,
    suspicious: false,
    severity: 'low',
    indicator: '',
  };
}

/* ------------------------------------------------------------------ */
/* Entry point                                                         */
/* ------------------------------------------------------------------ */

/**
 * Recognizes DER-encoded public keys, private keys and X.509 certificates.
 * Returns null for anything else so the caller can try cipher recovery.
 */
export function decodeDerStructure(input: Uint8Array): DerDecoded | null {
  if (input.length < 40 || input[0] !== 0x30) return null;
  const outer = parseWhole(input);
  if (!outer || outer.tag !== 0x30) return null;
  const fp = bytesToHex(sha256(input));

  const spki = parseSpki(input, outer);
  if (spki) {
    return {
      algorithm: spki.algorithm,
      value: `${spki.label}\n${spki.detail}\nSHA-256: ${fp}`,
      suspicious: false,
      severity: 'low',
      indicator: '',
    };
  }

  return parseCertificate(input, outer, fp)
    ?? parsePkcs8(input, outer, fp)
    ?? parsePkcs1(input, outer, fp);
}
