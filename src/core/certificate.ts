/**
 * APK signing certificate reader.
 *
 * Extracts the X.509 signer certificates from an APK without outside tools:
 *  - v1 (JAR) signatures: PKCS#7 SignedData blobs under `META-INF/*.RSA|DSA|EC`
 *  - v2, v3 and v3.1 signature scheme blocks inside the APK Signing Block
 *
 * The parsers are bounded and never throw on malformed input: bad lengths,
 * truncated records and oversized structures end up in `warnings`. The X.509
 * summary fields (subject, issuer, validity, key, serial) are decoded with a
 * small DER walker in this file; SHA-256 comes from `decoder-crypto`.
 */

import { inflateSync } from 'fflate';
import { bytesToHex, sha256, utf8Decode } from './decoder-crypto';

export type ApkSigningScheme = 'v1' | 'v2' | 'v3' | 'v3.1';

export interface ApkSigningCertificate {
  scheme: ApkSigningScheme;
  /** META-INF entry name for v1 signatures; absent for v2/v3/v3.1. */
  file?: string;
  der: Uint8Array;
  /** Lowercase hex SHA-256 fingerprint of the DER certificate. */
  sha256: string;
  subject: string | null;
  issuer: string | null;
  notBefore: string | null;
  notAfter: string | null;
  /** Short public-key summary, for example `RSA 2048-bit`. */
  key: string | null;
  /** Serial number as `0x` + hex, or null when it cannot be read. */
  serial: string | null;
}

export interface ApkSigningInfo {
  /** Schemes found, in the order v1, v2, v3, v3.1. */
  schemes: ApkSigningScheme[];
  /** Certificates in scheme order, then in the order they appear in the block. */
  certificates: ApkSigningCertificate[];
  /**
   * Number of signer records in the strongest scheme found
   * (v3.1 > v3 > v2 > v1); v1 counts signature files that yielded a certificate.
   */
  signerCount: number;
  warnings: string[];
}

/** Range reader for streaming callers (for example a browser File or the Android bridge). */
export interface ByteRangeSource {
  size: number;
  read(offset: number, length: number): Promise<Uint8Array>;
}

const SCHEME_ID_V2 = 0x7109871a;
const SCHEME_ID_V3 = 0xf05368c0;
const SCHEME_ID_V31 = 0x1b93ad61;
const SCHEME_ORDER: readonly ApkSigningScheme[] = ['v1', 'v2', 'v3', 'v3.1'];

const SIG_BLOCK_MAGIC = 'APK Sig Block 42';
const EOCD_SIGNATURE = 0x06054b50;
const ZIP64_LOCATOR_SIGNATURE = 0x07064b50;
const ZIP64_EOCD_SIGNATURE = 0x06064b50;
const CENTRAL_ENTRY_SIGNATURE = 0x02014b50;
const LOCAL_HEADER_SIGNATURE = 0x04034b50;

const MAX_SIGNING_BLOCK = 16 * 1024 * 1024;
const MAX_CERT_DER = 64 * 1024;
const MAX_SIGNERS = 64;
const MAX_CERTIFICATES = 64;
const MAX_V1_FILES = 32;
const MAX_SIG_FILE = 1024 * 1024;
const MAX_CENTRAL_DIR = 64 * 1024 * 1024;
const MAX_ZIP_ENTRIES = 200_000;
const MAX_WARNINGS = 20;
const MAX_NAME_TEXT = 256;

const V1_SIGNATURE_PATTERN = /^META-INF\/[^/\\]+\.(RSA|DSA|EC)$/i;

const OID_PKCS7_SIGNED_DATA = '1.2.840.113549.1.7.2';
const OID_RSA = '1.2.840.113549.1.1.1';
const OID_RSA_PSS = '1.2.840.113549.1.1.10';
const OID_EC = '1.2.840.10045.2.1';
const OID_DSA = '1.2.840.10040.4.1';
const OID_ED25519 = '1.3.101.112';
const OID_ED448 = '1.3.101.113';

const EC_CURVES: Record<string, string> = {
  '1.2.840.10045.3.1.7': 'P-256',
  '1.3.132.0.34': 'P-384',
  '1.3.132.0.35': 'P-521',
  '1.3.132.0.10': 'secp256k1',
};

const NAME_OIDS: Record<string, string> = {
  '2.5.4.3': 'CN',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '1.2.840.113549.1.9.1': 'emailAddress',
};

/* ------------------------------------------------------------------ */
/* Accumulator                                                         */
/* ------------------------------------------------------------------ */

interface Accumulator {
  schemes: Set<ApkSigningScheme>;
  certificates: ApkSigningCertificate[];
  signerCounts: Map<ApkSigningScheme, number>;
  certKeys: Set<string>;
  warningSet: Set<string>;
  warnings: string[];
}

function newAccumulator(): Accumulator {
  return {
    schemes: new Set<ApkSigningScheme>(),
    certificates: [],
    signerCounts: new Map<ApkSigningScheme, number>(),
    certKeys: new Set<string>(),
    warningSet: new Set<string>(),
    warnings: [],
  };
}

function warn(acc: Accumulator, message: string): void {
  const clean = message.trim();
  if (!clean || acc.warningSet.has(clean) || acc.warnings.length >= MAX_WARNINGS) return;
  acc.warningSet.add(clean);
  acc.warnings.push(clean);
}

function finish(acc: Accumulator): ApkSigningInfo {
  const schemes = SCHEME_ORDER.filter((s) => acc.schemes.has(s));
  let signerCount = 0;
  for (const scheme of SCHEME_ORDER) {
    const count = acc.signerCounts.get(scheme);
    if (count !== undefined) signerCount = count;
  }
  return { schemes, certificates: acc.certificates, signerCount, warnings: acc.warnings };
}

function errorText(err: unknown): string {
  return err instanceof Error && err.message ? err.message : 'unknown error';
}

/* ------------------------------------------------------------------ */
/* Little-endian readers                                               */
/* ------------------------------------------------------------------ */

function readU16(data: Uint8Array, offset: number): number | null {
  if (offset < 0 || offset + 2 > data.length) return null;
  return data[offset] | (data[offset + 1] << 8);
}

function readU32(data: Uint8Array, offset: number): number | null {
  if (offset < 0 || offset + 4 > data.length) return null;
  return (data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24)) >>> 0;
}

function readU64(data: Uint8Array, offset: number): number | null {
  if (offset < 0 || offset + 8 > data.length) return null;
  const lo = readU32(data, offset);
  const hi = readU32(data, offset + 4);
  if (lo === null || hi === null) return null;
  if (hi > 0x1fffff) return null; // beyond Number.MAX_SAFE_INTEGER
  return hi * 4294967296 + lo;
}

function matchesAscii(data: Uint8Array, offset: number, text: string): boolean {
  if (offset < 0 || offset + text.length > data.length) return false;
  for (let i = 0; i < text.length; i++) {
    if (data[offset + i] !== text.charCodeAt(i)) return false;
  }
  return true;
}

function asciiText(data: Uint8Array): string {
  const max = Math.min(data.length, MAX_NAME_TEXT);
  let out = '';
  for (let i = 0; i < max; i++) out += String.fromCharCode(data[i]);
  return out;
}

interface LengthPrefixed {
  start: number;
  length: number;
  next: number;
}

function readLengthPrefixed(data: Uint8Array, offset: number, limit: number): LengthPrefixed | null {
  if (offset < 0 || offset + 4 > limit) return null;
  const length = readU32(data, offset);
  if (length === null) return null;
  const start = offset + 4;
  if (start + length > limit) return null;
  return { start, length, next: start + length };
}

/* ------------------------------------------------------------------ */
/* DER walker                                                          */
/* ------------------------------------------------------------------ */

interface DerNode {
  start: number;
  contentStart: number;
  end: number;
  tag: number;
  constructed: boolean;
}

function readDerNode(bytes: Uint8Array, offset: number, limit: number): DerNode | null {
  if (offset < 0 || offset + 2 > limit) return null;
  const tag = bytes[offset];
  if ((tag & 0x1f) === 0x1f) return null; // multi-byte tags do not occur in X.509/PKCS#7
  const lenByte = bytes[offset + 1];
  let length: number;
  let contentStart: number;
  if (lenByte < 0x80) {
    length = lenByte;
    contentStart = offset + 2;
  } else {
    const count = lenByte & 0x7f;
    if (count === 0 || count > 4) return null; // indefinite or oversized lengths
    if (offset + 2 + count > limit) return null;
    if (bytes[offset + 2] === 0) return null; // non-minimal length
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[offset + 2 + i];
    contentStart = offset + 2 + count;
  }
  const end = contentStart + length;
  if (end > limit || end < contentStart) return null;
  return { start: offset, contentStart, end, tag, constructed: (tag & 0x20) !== 0 };
}

function parseDerWhole(bytes: Uint8Array): DerNode | null {
  const node = readDerNode(bytes, 0, bytes.length);
  return node && node.end === bytes.length ? node : null;
}

function derChildren(bytes: Uint8Array, node: DerNode, max = 16): DerNode[] | null {
  if (!node.constructed) return null;
  const out: DerNode[] = [];
  let offset = node.contentStart;
  while (offset < node.end) {
    if (out.length >= max) return null;
    const child = readDerNode(bytes, offset, node.end);
    if (!child || child.end <= offset) return null;
    out.push(child);
    offset = child.end;
  }
  return out;
}

function derBody(bytes: Uint8Array, node: DerNode): Uint8Array {
  return bytes.subarray(node.contentStart, node.end);
}

function derOid(bytes: Uint8Array, node: DerNode): string | null {
  if (node.tag !== 0x06) return null;
  const body = derBody(bytes, node);
  if (body.length === 0 || body.length > 64) return null;
  const parts: number[] = [];
  let value = 0;
  let first = true;
  for (let i = 0; i < body.length; i++) {
    if (value > 0x0fffffff) return null;
    value = value * 128 + (body[i] & 0x7f);
    if ((body[i] & 0x80) !== 0) {
      if (i === body.length - 1) return null;
      continue;
    }
    if (first) {
      if (value < 40) parts.push(0, value);
      else if (value < 80) parts.push(1, value - 40);
      else parts.push(2, value - 80);
      first = false;
    } else {
      parts.push(value);
    }
    if (parts.length > 32) return null;
    value = 0;
  }
  if (first || parts.length < 2) return null;
  return parts.join('.');
}

function cleanText(text: string, max: number): string {
  const clean = text.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

function derString(bytes: Uint8Array, node: DerNode): string | null {
  const body = derBody(bytes, node);
  if (body.length === 0 || body.length > 512) return null;
  if (node.tag === 0x1e) {
    // BMPString: UTF-16BE.
    if (body.length % 2 !== 0) return null;
    let text = '';
    for (let i = 0; i < body.length; i += 2) text += String.fromCharCode((body[i] << 8) | body[i + 1]);
    const trimmed = cleanText(text, 96);
    return trimmed || null;
  }
  if (node.tag !== 0x0c && node.tag !== 0x13 && node.tag !== 0x16 && node.tag !== 0x14 && node.tag !== 0x1a) return null;
  const text = utf8Decode(body);
  if (text === null) return null;
  const trimmed = cleanText(text, 96);
  return trimmed || null;
}

function derName(bytes: Uint8Array, node: DerNode): string | null {
  if (node.tag !== 0x30) return null;
  const sets = derChildren(bytes, node, 64);
  if (!sets) return null;
  const parts: string[] = [];
  for (const set of sets) {
    if (set.tag !== 0x31) continue;
    const attrs = derChildren(bytes, set, 8);
    if (!attrs) continue;
    for (const attr of attrs) {
      const pair = derChildren(bytes, attr, 4);
      if (!pair || pair.length !== 2) continue;
      const oid = derOid(bytes, pair[0]);
      const value = derString(bytes, pair[1]);
      if (!oid || !value) continue;
      const label = NAME_OIDS[oid];
      if (label) parts.push(`${label}=${value}`);
      if (parts.length >= 16) break;
    }
    if (parts.length >= 16) break;
  }
  if (parts.length === 0) return null;
  const text = parts.join(', ');
  return text.length > 240 ? `${text.slice(0, 240)}…` : text;
}

function derTime(bytes: Uint8Array, node: DerNode): string | null {
  if (node.tag !== 0x17 && node.tag !== 0x18) return null;
  const body = derBody(bytes, node);
  if (body.length === 0 || body.length > 32) return null;
  const text = utf8Decode(body);
  if (text === null) return null;
  if (node.tag === 0x17) {
    const m = /^(\d{2})(\d{2})(\d{2})\d{4}(?:\d{2})?Z$/.exec(text);
    if (!m) return null;
    const yy = Number(m[1]);
    return `${yy >= 50 ? 1900 + yy : 2000 + yy}-${m[2]}-${m[3]}`;
  }
  const m = /^(\d{4})(\d{2})(\d{2})\d{4}(?:\d{2})?(?:\.\d+)?Z$/.exec(text);
  if (!m) return null;
  return `${m[1]}-${m[2]}-${m[3]}`;
}

function derMagnitude(bytes: Uint8Array, node: DerNode): Uint8Array | null {
  if (node.tag !== 0x02) return null;
  const body = derBody(bytes, node);
  if (body.length === 0 || body.length > 1024 || (body[0] & 0x80) !== 0) return null;
  let i = 0;
  while (i < body.length - 1 && body[i] === 0) i++;
  return body.subarray(i);
}

function bitLength(mag: Uint8Array): number {
  let i = 0;
  while (i < mag.length - 1 && mag[i] === 0) i++;
  if (i === mag.length - 1 && mag[i] === 0) return 0;
  let bits = (mag.length - i - 1) * 8;
  let top = mag[i];
  while (top > 0) {
    bits++;
    top >>>= 1;
  }
  return bits;
}

function derBitStringBytes(bytes: Uint8Array, node: DerNode): Uint8Array | null {
  if (node.tag !== 0x03) return null;
  const body = derBody(bytes, node);
  if (body.length < 2 || body[0] !== 0) return null;
  return body.subarray(1);
}

function derKeySummary(bytes: Uint8Array, spki: DerNode): string | null {
  if (spki.tag !== 0x30) return null;
  const top = derChildren(bytes, spki, 4);
  if (!top || top.length !== 2 || top[0].tag !== 0x30 || top[1].tag !== 0x03) return null;
  const alg = derChildren(bytes, top[0], 4);
  if (!alg || alg.length < 1) return null;
  const oid = derOid(bytes, alg[0]);
  if (!oid) return null;

  if (oid === OID_RSA) {
    const keyBytes = derBitStringBytes(bytes, top[1]);
    const seq = keyBytes ? parseDerWhole(keyBytes) : null;
    if (seq && seq.tag === 0x30) {
      const nums = derChildren(keyBytes as Uint8Array, seq, 4);
      if (nums && nums.length >= 2) {
        const n = derMagnitude(keyBytes as Uint8Array, nums[0]);
        const bits = n ? bitLength(n) : 0;
        if (bits >= 256) return `RSA ${bits}-bit`;
      }
    }
    return 'RSA';
  }
  if (oid === OID_RSA_PSS) return 'RSA-PSS';
  if (oid === OID_EC) {
    const curveOid = alg[1] ? derOid(bytes, alg[1]) : null;
    const curve = curveOid ? EC_CURVES[curveOid] : undefined;
    return curve ? `EC ${curve}` : curveOid ? `EC (OID ${curveOid})` : 'EC';
  }
  if (oid === OID_ED25519) return 'Ed25519';
  if (oid === OID_ED448) return 'Ed448';
  if (oid === OID_DSA) return 'DSA';
  return `OID ${oid}`;
}

interface X509Fields {
  subject: string | null;
  issuer: string | null;
  notBefore: string | null;
  notAfter: string | null;
  key: string | null;
  serial: string | null;
}

function parseX509Fields(der: Uint8Array): X509Fields | null {
  const outer = parseDerWhole(der);
  if (!outer || outer.tag !== 0x30) return null;
  const top = derChildren(der, outer, 4);
  if (!top || top.length !== 3 || top[0].tag !== 0x30 || top[1].tag !== 0x30 || top[2].tag !== 0x03) return null;
  const tbs = derChildren(der, top[0], 16);
  if (!tbs) return null;
  const offset = tbs[0]?.tag === 0xa0 ? 1 : 0;
  if (tbs.length < offset + 6) return null;
  const serialNode = tbs[offset];
  const issuerNode = tbs[offset + 2];
  const validityNode = tbs[offset + 3];
  const subjectNode = tbs[offset + 4];
  const spkiNode = tbs[offset + 5];
  if (serialNode.tag !== 0x02 || issuerNode.tag !== 0x30 || validityNode.tag !== 0x30
    || subjectNode.tag !== 0x30 || spkiNode.tag !== 0x30) return null;
  const times = derChildren(der, validityNode, 3);
  if (!times || times.length !== 2) return null;
  const serial = derMagnitude(der, serialNode);
  return {
    subject: derName(der, subjectNode),
    issuer: derName(der, issuerNode),
    notBefore: derTime(der, times[0]),
    notAfter: derTime(der, times[1]),
    key: derKeySummary(der, spkiNode),
    serial: serial ? `0x${bytesToHex(serial)}` : null,
  };
}

/* ------------------------------------------------------------------ */
/* Certificates and PKCS#7                                             */
/* ------------------------------------------------------------------ */

function addCertificate(
  derInput: Uint8Array,
  scheme: ApkSigningScheme,
  file: string | undefined,
  acc: Accumulator,
): void {
  if (derInput.length === 0 || derInput.length > MAX_CERT_DER) {
    warn(acc, `Skipped a ${scheme} certificate with an invalid size`);
    return;
  }
  if (acc.certificates.length >= MAX_CERTIFICATES) {
    warn(acc, 'Certificate limit reached; further certificates were skipped');
    return;
  }
  // Copy into an exact-size buffer so the result does not retain a whole APK buffer.
  const der = derInput.slice();
  const fingerprint = bytesToHex(sha256(der));
  const key = `${scheme}|${file ?? ''}|${fingerprint}`;
  if (acc.certKeys.has(key)) return;
  acc.certKeys.add(key);
  const fields = parseX509Fields(der);
  if (!fields) warn(acc, `A ${scheme} certificate could not be parsed as X.509`);
  acc.certificates.push({
    scheme,
    ...(file !== undefined ? { file } : {}),
    der,
    sha256: fingerprint,
    subject: fields?.subject ?? null,
    issuer: fields?.issuer ?? null,
    notBefore: fields?.notBefore ?? null,
    notAfter: fields?.notAfter ?? null,
    key: fields?.key ?? null,
    serial: fields?.serial ?? null,
  });
}

/** Extracts X.509 certificates from a PKCS#7 SignedData (JAR signature block). */
function extractPkcs7Certificates(content: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  const outer = parseDerWhole(content);
  if (!outer || outer.tag !== 0x30) return out;
  const top = derChildren(content, outer, 4);
  if (!top || top.length < 2) return out;
  if (derOid(content, top[0]) !== OID_PKCS7_SIGNED_DATA) return out;
  const explicit = top[1];
  if (explicit.tag !== 0xa0) return out;
  const explicitKids = derChildren(content, explicit, 2);
  if (!explicitKids || explicitKids.length !== 1 || explicitKids[0].tag !== 0x30) return out;
  const signedData = derChildren(content, explicitKids[0], 12);
  if (!signedData || signedData.length < 4) return out;
  const certsNode = signedData.find((node) => node.tag === 0xa0);
  if (!certsNode) return out;
  const certs = derChildren(content, certsNode, 32);
  if (!certs) return out;
  for (const node of certs) {
    if (out.length >= MAX_CERTIFICATES) break;
    if (node.tag !== 0x30) continue;
    const der = content.subarray(node.start, node.end);
    if (der.length === 0 || der.length > MAX_CERT_DER) continue;
    if (!parseX509Fields(der)) continue;
    out.push(der);
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* APK Signing Block (v2 / v3 / v3.1)                                  */
/* ------------------------------------------------------------------ */

function parseSchemeSigner(
  data: Uint8Array,
  start: number,
  length: number,
  scheme: ApkSigningScheme,
  acc: Accumulator,
): void {
  const end = start + length;
  const signedData = readLengthPrefixed(data, start, end);
  if (!signedData) {
    warn(acc, `A ${scheme} signer is malformed`);
    return;
  }
  const signedEnd = signedData.start + signedData.length;
  // signed data = digests, certificates, [v3: minSdk, maxSdk,] additional attributes
  const digests = readLengthPrefixed(data, signedData.start, signedEnd);
  if (!digests) {
    warn(acc, `A ${scheme} signer has malformed signed data`);
    return;
  }
  const certs = readLengthPrefixed(data, digests.next, signedEnd);
  if (!certs) {
    warn(acc, `A ${scheme} signer has no certificate list`);
    return;
  }
  const certsEnd = certs.start + certs.length;
  let cursor = certs.start;
  let count = 0;
  while (cursor < certsEnd && count < MAX_CERTIFICATES) {
    const cert = readLengthPrefixed(data, cursor, certsEnd);
    if (!cert) {
      warn(acc, `A ${scheme} certificate list is malformed`);
      break;
    }
    addCertificate(data.subarray(cert.start, cert.start + cert.length), scheme, undefined, acc);
    cursor = cert.next;
    count++;
  }
  if (cursor < certsEnd) warn(acc, `The ${scheme} certificate limit (${MAX_CERTIFICATES}) was reached`);
}

function parseSchemeBlock(
  data: Uint8Array,
  start: number,
  length: number,
  scheme: ApkSigningScheme,
  acc: Accumulator,
): void {
  const end = start + length;
  const signers = readLengthPrefixed(data, start, end);
  if (!signers) {
    warn(acc, `The ${scheme} signature block is malformed`);
    return;
  }
  const signersEnd = signers.start + signers.length;
  let cursor = signers.start;
  let count = 0;
  while (cursor < signersEnd && count < MAX_SIGNERS) {
    const signer = readLengthPrefixed(data, cursor, signersEnd);
    if (!signer) {
      warn(acc, `The ${scheme} signer list is malformed`);
      break;
    }
    count++;
    parseSchemeSigner(data, signer.start, signer.length, scheme, acc);
    cursor = signer.next;
  }
  if (cursor < signersEnd) warn(acc, `The ${scheme} signer limit (${MAX_SIGNERS}) was reached`);
  acc.schemes.add(scheme);
  const previous = acc.signerCounts.get(scheme) ?? 0;
  if (count > previous) acc.signerCounts.set(scheme, count);
}

/**
 * Parses an APK Signing Block that ends at `blockEnd` in `data`
 * (the ZIP central directory starts at `blockEnd`). Quiet when there is no block.
 */
function parseSigningBlock(data: Uint8Array, blockEnd: number, acc: Accumulator): void {
  if (blockEnd < 32 || blockEnd > data.length) return;
  if (!matchesAscii(data, blockEnd - 16, SIG_BLOCK_MAGIC)) return;
  const footerSize = readU64(data, blockEnd - 24);
  if (footerSize === null || footerSize < 24 || footerSize > MAX_SIGNING_BLOCK) {
    warn(acc, 'APK Signing Block size is invalid');
    return;
  }
  const blockStart = blockEnd - footerSize - 8;
  if (blockStart < 0) {
    warn(acc, 'APK Signing Block is truncated');
    return;
  }
  const headerSize = readU64(data, blockStart);
  if (headerSize !== footerSize) {
    warn(acc, 'APK Signing Block header and footer sizes differ');
    return;
  }
  const pairsEnd = blockEnd - 24;
  const seen = new Set<number>();
  let pos = blockStart + 8;
  while (pos < pairsEnd) {
    if (pos + 12 > pairsEnd) {
      warn(acc, 'APK Signing Block has trailing bytes');
      return;
    }
    const pairLen = readU64(data, pos);
    if (pairLen === null || pairLen < 4 || pairLen > MAX_SIGNING_BLOCK || pos + 8 + pairLen > pairsEnd) {
      warn(acc, 'APK Signing Block entry is malformed');
      return;
    }
    const id = readU32(data, pos + 8);
    if (id === null) {
      warn(acc, 'APK Signing Block entry has no ID');
      return;
    }
    const valueStart = pos + 12;
    const valueLen = pairLen - 4;
    if (id === SCHEME_ID_V2 || id === SCHEME_ID_V3 || id === SCHEME_ID_V31) {
      const scheme: ApkSigningScheme = id === SCHEME_ID_V2 ? 'v2' : id === SCHEME_ID_V3 ? 'v3' : 'v3.1';
      if (seen.has(id)) {
        warn(acc, `Duplicate ${scheme} signature block entry`);
      } else {
        seen.add(id);
        parseSchemeBlock(data, valueStart, valueLen, scheme, acc);
      }
    }
    pos += 8 + pairLen;
  }
}

/* ------------------------------------------------------------------ */
/* v1 (JAR) signatures                                                 */
/* ------------------------------------------------------------------ */

interface V1Entry {
  name: string;
  method: number;
  compSize: number;
  uncompSize: number;
  localOffset: number;
}

function readCentralDirectory(cd: Uint8Array, entryCount: number, acc: Accumulator): V1Entry[] {
  const out: V1Entry[] = [];
  const limit = Math.min(entryCount, MAX_ZIP_ENTRIES);
  let pos = 0;
  let seen = 0;
  while (pos + 46 <= cd.length && seen < limit) {
    if (readU32(cd, pos) !== CENTRAL_ENTRY_SIGNATURE) {
      warn(acc, 'ZIP central directory entry is malformed');
      break;
    }
    const method = readU16(cd, pos + 10);
    const compSize = readU32(cd, pos + 20);
    const uncompSize = readU32(cd, pos + 24);
    const nameLen = readU16(cd, pos + 28);
    const extraLen = readU16(cd, pos + 30);
    const commentLen = readU16(cd, pos + 32);
    const localOffset = readU32(cd, pos + 42);
    if (method === null || compSize === null || uncompSize === null || nameLen === null
      || extraLen === null || commentLen === null || localOffset === null) {
      warn(acc, 'ZIP central directory entry is truncated');
      break;
    }
    const nameStart = pos + 46;
    const next = nameStart + nameLen + extraLen + commentLen;
    if (next > cd.length) {
      warn(acc, 'ZIP central directory entry is truncated');
      break;
    }
    seen++;
    const name = asciiText(cd.subarray(nameStart, nameStart + nameLen));
    if (V1_SIGNATURE_PATTERN.test(name)) {
      if (compSize === 0xffffffff || uncompSize === 0xffffffff || localOffset === 0xffffffff) {
        warn(acc, `Skipped ZIP64 signature entry ${name}`);
      } else if (out.length >= MAX_V1_FILES) {
        warn(acc, 'Too many META-INF signature files; further files were skipped');
      } else {
        out.push({ name, method, compSize, uncompSize, localOffset });
      }
    }
    pos = next;
  }
  return out;
}

function v1DataFromCompressed(entry: V1Entry, comp: Uint8Array, acc: Accumulator): Uint8Array | null {
  if (entry.method === 0) return comp;
  if (entry.method !== 8) {
    warn(acc, `Signature file ${entry.name} uses unsupported compression method ${entry.method}`);
    return null;
  }
  try {
    const cap = entry.uncompSize > 0 ? Math.min(entry.uncompSize, MAX_SIG_FILE) : MAX_SIG_FILE;
    const out = inflateSync(comp, { out: new Uint8Array(cap) });
    return out;
  } catch (err) {
    warn(acc, `Signature file ${entry.name} could not be inflated (${errorText(err)})`);
    return null;
  }
}

function checkV1EntryLimits(entry: V1Entry, acc: Accumulator): boolean {
  if (entry.compSize <= 0 || entry.compSize > MAX_SIG_FILE || entry.uncompSize > MAX_SIG_FILE) {
    warn(acc, `Skipped signature file ${entry.name} with an invalid size`);
    return false;
  }
  return true;
}

function loadV1File(data: Uint8Array, entry: V1Entry, acc: Accumulator): Uint8Array | null {
  if (!checkV1EntryLimits(entry, acc)) return null;
  const local = entry.localOffset;
  if (local < 0 || local + 30 > data.length || readU32(data, local) !== LOCAL_HEADER_SIGNATURE) {
    warn(acc, `Signature file ${entry.name} has no valid local header`);
    return null;
  }
  const nameLen = readU16(data, local + 26);
  const extraLen = readU16(data, local + 28);
  if (nameLen === null || extraLen === null) {
    warn(acc, `Signature file ${entry.name} has a truncated local header`);
    return null;
  }
  const start = local + 30 + nameLen + extraLen;
  const end = start + entry.compSize;
  if (start < 0 || end > data.length) {
    warn(acc, `Signature file ${entry.name} is truncated`);
    return null;
  }
  return v1DataFromCompressed(entry, data.subarray(start, end), acc);
}

function parseV1SignatureFile(entry: V1Entry, data: Uint8Array, acc: Accumulator): void {
  if (data.length === 0 || data.length > MAX_SIG_FILE) {
    warn(acc, `Signature file ${entry.name} is empty or too large`);
    return;
  }
  const ders = extractPkcs7Certificates(data);
  if (ders.length === 0) {
    warn(acc, `No certificate was found in ${entry.name}`);
    return;
  }
  for (const der of ders) addCertificate(der, 'v1', entry.name, acc);
  acc.schemes.add('v1');
  acc.signerCounts.set('v1', (acc.signerCounts.get('v1') ?? 0) + 1);
}

/* ------------------------------------------------------------------ */
/* ZIP end of central directory                                        */
/* ------------------------------------------------------------------ */

interface EocdInfo {
  centralDirOffset: number;
  centralDirSize: number;
  entryCount: number;
  /** True when the EOCD has ZIP64 sentinels that this buffer could not resolve. */
  zip64Pending?: boolean;
}

function zip64Needed(entries: number, cdSize: number, cdOffset: number): boolean {
  return entries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff;
}

/** Reads a ZIP64 EOCD record at `recOffset` and returns its central-directory fields. */
function fromZip64Record(recOffset: number, read: (offset: number, length: number) => Uint8Array | null): EocdInfo | null {
  if (recOffset < 0) return null;
  const rec = read(recOffset, 56);
  if (!rec || rec.length < 56 || readU32(rec, 0) !== ZIP64_EOCD_SIGNATURE) return null;
  const entries = readU64(rec, 32);
  const size = readU64(rec, 40);
  const offset = readU64(rec, 48);
  if (entries === null || size === null || offset === null) return null;
  return { centralDirOffset: offset, centralDirSize: size, entryCount: Math.min(entries, MAX_ZIP_ENTRIES) };
}

function parseEocd(data: Uint8Array, pos: number): EocdInfo | null {
  if (readU32(data, pos) !== EOCD_SIGNATURE) return null;
  const entries = readU16(data, pos + 10);
  const cdSize = readU32(data, pos + 12);
  const cdOffset = readU32(data, pos + 16);
  if (entries === null || cdSize === null || cdOffset === null) return null;
  if (!zip64Needed(entries, cdSize, cdOffset)) {
    return { centralDirOffset: cdOffset, centralDirSize: cdSize, entryCount: entries };
  }
  const pending: EocdInfo = { centralDirOffset: cdOffset, centralDirSize: cdSize, entryCount: entries, zip64Pending: true };
  const locPos = pos - 20;
  if (locPos < 0 || readU32(data, locPos) !== ZIP64_LOCATOR_SIGNATURE) return pending;
  const recOffset = readU64(data, locPos + 8);
  if (recOffset === null) return pending;
  return fromZip64Record(recOffset, (offset, length) => {
    if (offset < 0 || offset + length > data.length) return null;
    return data.subarray(offset, offset + length);
  }) ?? pending;
}

/** Finds the EOCD record in the last 65557 bytes of `data`; returns its position and fields. */
function findEocd(data: Uint8Array): { pos: number; info: EocdInfo } | null {
  if (data.length < 22) return null;
  const start = Math.max(0, data.length - 22 - 65535);
  let fallbackPos = -1;
  let fallbackInfo: EocdInfo | null = null;
  for (let pos = data.length - 22; pos >= start; pos--) {
    if (readU32(data, pos) !== EOCD_SIGNATURE) continue;
    const commentLen = readU16(data, pos + 20);
    if (commentLen === null) continue;
    const end = pos + 22 + commentLen;
    if (end === data.length) {
      const info = parseEocd(data, pos);
      if (info) return { pos, info };
    } else if (end < data.length && pos > fallbackPos) {
      const info = parseEocd(data, pos);
      if (info) {
        fallbackPos = pos;
        fallbackInfo = info;
      }
    }
  }
  return fallbackInfo && fallbackPos >= 0 ? { pos: fallbackPos, info: fallbackInfo } : null;
}

/* ------------------------------------------------------------------ */
/* Public entry points                                                 */
/* ------------------------------------------------------------------ */

/**
 * Reads the signing certificates of a complete APK (or any JAR-signed ZIP) from memory.
 * Garbage, plain ZIPs and truncated files return empty results plus warnings; this never throws.
 */
export function parseApkSigning(bytes: Uint8Array): ApkSigningInfo {
  const acc = newAccumulator();
  try {
    if (bytes.length < 22) {
      warn(acc, 'File is too small to be a ZIP/APK archive');
      return finish(acc);
    }
    const found = findEocd(bytes);
    if (!found) {
      warn(acc, 'ZIP end of central directory record was not found');
      return finish(acc);
    }
    if (found.info.zip64Pending) {
      warn(acc, 'ZIP64 end of central directory record was not found');
      return finish(acc);
    }
    const { centralDirOffset, centralDirSize, entryCount } = found.info;
    if (centralDirOffset < 0 || centralDirSize < 0 || centralDirOffset + centralDirSize > bytes.length) {
      warn(acc, 'ZIP central directory is out of range');
      return finish(acc);
    }
    parseSigningBlock(bytes, centralDirOffset, acc);
    if (centralDirSize > MAX_CENTRAL_DIR) {
      warn(acc, 'ZIP central directory is too large; v1 signatures were skipped');
    } else {
      const cd = bytes.subarray(centralDirOffset, centralDirOffset + centralDirSize);
      const entries = readCentralDirectory(cd, entryCount, acc);
      for (const entry of entries) {
        const fileData = loadV1File(bytes, entry, acc);
        if (fileData) parseV1SignatureFile(entry, fileData, acc);
      }
    }
  } catch (err) {
    warn(acc, `Signing data could not be parsed (${errorText(err)})`);
  }
  return finish(acc);
}

/**
 * Streaming variant of `parseApkSigning` that only reads the ZIP tail, the APK Signing
 * Block, the central directory and the small META-INF signature entries. Use this for
 * large APKs that are opened through a `ByteSource` instead of an in-memory buffer.
 */
export async function parseApkSigningFromSource(source: ByteRangeSource): Promise<ApkSigningInfo> {
  const acc = newAccumulator();
  try {
    if (source.size < 22) {
      warn(acc, 'File is too small to be a ZIP/APK archive');
      return finish(acc);
    }
    const tailLen = Math.min(source.size, 22 + 65535);
    const tailStart = source.size - tailLen;
    const tail = await source.read(tailStart, tailLen);
    if (tail.length < 22) {
      warn(acc, 'ZIP end of central directory record could not be read');
      return finish(acc);
    }
    const found = findEocd(tail);
    if (!found) {
      warn(acc, 'ZIP end of central directory record was not found');
      return finish(acc);
    }
    let info = found.info;
    if (info.zip64Pending) {
      // The EOCD uses ZIP64 sentinels; resolve the record through the locator before the EOCD.
      const locPos = found.pos - 20;
      const recOffset = locPos >= 0 && readU32(tail, locPos) === ZIP64_LOCATOR_SIGNATURE ? readU64(tail, locPos + 8) : null;
      if (recOffset === null) {
        warn(acc, 'ZIP64 end of central directory locator was not found');
        return finish(acc);
      }
      const rec = await source.read(recOffset, 56);
      const resolved = rec.length < 56
        ? null
        : fromZip64Record(recOffset, (offset, length) => (offset === recOffset && length <= rec.length ? rec : null));
      if (!resolved) {
        warn(acc, 'ZIP64 end of central directory record was not found');
        return finish(acc);
      }
      info = resolved;
    }
    if (info.centralDirOffset < 0 || info.centralDirOffset + info.centralDirSize > source.size) {
      warn(acc, 'ZIP central directory is out of range');
      return finish(acc);
    }

    // APK Signing Block: it ends where the central directory starts.
    if (info.centralDirOffset >= 32) {
      const footer = await source.read(info.centralDirOffset - 24, 24);
      if (footer.length === 24 && matchesAscii(footer, 8, SIG_BLOCK_MAGIC)) {
        const blockSize = readU64(footer, 0);
        if (blockSize === null || blockSize < 24 || blockSize > MAX_SIGNING_BLOCK) {
          warn(acc, 'APK Signing Block size is invalid');
        } else {
          const total = blockSize + 8;
          if (total > info.centralDirOffset) {
            warn(acc, 'APK Signing Block is truncated');
          } else {
            const block = await source.read(info.centralDirOffset - total, total);
            if (block.length === total) parseSigningBlock(block, total, acc);
            else warn(acc, 'APK Signing Block could not be read');
          }
        }
      }
    }

    if (info.centralDirSize > MAX_CENTRAL_DIR) {
      warn(acc, 'ZIP central directory is too large; v1 signatures were skipped');
    } else if (info.centralDirSize > 0) {
      const cd = await source.read(info.centralDirOffset, info.centralDirSize);
      if (cd.length < info.centralDirSize) {
        warn(acc, 'ZIP central directory could not be read');
      } else {
        const entries = readCentralDirectory(cd, info.entryCount, acc);
        for (const entry of entries) {
          if (!checkV1EntryLimits(entry, acc)) continue;
          const local = entry.localOffset;
          const header = local >= 0 && local + 30 <= source.size ? await source.read(local, 30) : new Uint8Array(0);
          if (header.length < 30 || readU32(header, 0) !== LOCAL_HEADER_SIGNATURE) {
            warn(acc, `Signature file ${entry.name} has no valid local header`);
            continue;
          }
          const nameLen = readU16(header, 26);
          const extraLen = readU16(header, 28);
          if (nameLen === null || extraLen === null) {
            warn(acc, `Signature file ${entry.name} has a truncated local header`);
            continue;
          }
          const start = local + 30 + nameLen + extraLen;
          if (start < 0 || start + entry.compSize > source.size) {
            warn(acc, `Signature file ${entry.name} is truncated`);
            continue;
          }
          const comp = await source.read(start, entry.compSize);
          if (comp.length < entry.compSize) {
            warn(acc, `Signature file ${entry.name} could not be read`);
            continue;
          }
          const fileData = v1DataFromCompressed(entry, comp, acc);
          if (fileData) parseV1SignatureFile(entry, fileData, acc);
        }
      }
    }
  } catch (err) {
    warn(acc, `Signing data could not be parsed (${errorText(err)})`);
  }
  return finish(acc);
}
