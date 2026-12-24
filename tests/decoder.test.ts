import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  aesDecrypt, aesEncryptBlock, base64ToBytes, bytesToHex, chacha20, hexToBytes, md5, pkcs7Unpad, rc4,
  sha1, sha256, shannonEntropy, textQuality, xorBytes,
} from '../src/core/decoder-crypto';
import {
  classifyPlaintext, decodeDexSecrets, type DecodeProgress, type DecodeDexInput,
} from '../src/core/decoder';
import { analyzeBytes } from '../src/core/analyze';
import type { DexCode, DexFile } from '../src/core/dex';
import type { DalvikInsn } from '../src/core/dalvik';

const hex = (u: Uint8Array): string => Buffer.from(u).toString('hex');
const te = (s: string): Uint8Array => new TextEncoder().encode(s);

function nodeHash(alg: string, data: Uint8Array): string {
  return crypto.createHash(alg).update(data).digest('hex');
}

function nodeAes(mode: string, key: Uint8Array, iv: Uint8Array | null, data: Uint8Array): Uint8Array {
  const cipher = crypto.createCipheriv(mode, Buffer.from(key), iv ? Buffer.from(iv) : null);
  return new Uint8Array(Buffer.concat([cipher.update(data), cipher.final()]));
}

function fakeDex(overrides: Partial<DexFile> & { strings?: string[]; methods?: DexFile['methods'] } = {}): DexFile {
  const strings = overrides.strings ?? [];
  const header = {
    version: '035', checksum: 0, signature: '', fileSize: 0, headerSize: 112, endianTag: 0x12345678, mapOff: 0,
    stringIdsSize: strings.length, stringIdsOff: 0, typeIdsSize: 0, typeIdsOff: 0, protoIdsSize: 0, protoIdsOff: 0,
    fieldIdsSize: 0, fieldIdsOff: 0, methodIdsSize: 0, methodIdsOff: 0, classDefsSize: 0, classDefsOff: 0,
    dataSize: 0, dataOff: 0,
  };
  return {
    index: 0, name: 'classes.dex', bytes: new Uint8Array(0), header, strings, stringOffsets: [],
    types: overrides.types ?? [], protos: [], fieldRefs: [], methodRefs: overrides.methodRefs ?? [],
    classes: [], methods: overrides.methods ?? [], sections: [], ...overrides,
  };
}

function blobDex(plaintext: string, methodStrings: string[], xorKey: number): DexFile {
  const bytes = new Uint8Array(plaintext.length);
  for (let i = 0; i < plaintext.length; i++) bytes[i] = plaintext.charCodeAt(i) ^ xorKey;
  return rawBlobDex(bytes, methodStrings);
}

function rawBlobDex(bytes: Uint8Array, methodStrings: string[]): DexFile {
  const size = bytes.length;
  const headerUnits = 4;
  const dataPc = 8 + headerUnits;
  const units = new Uint16Array(dataPc + Math.ceil(size / 2));
  const payloadPc = 8;
  units[payloadPc] = 0x0300;
  units[payloadPc + 1] = 1; // element width 1
  units[payloadPc + 2] = size & 0xffff;
  units[payloadPc + 3] = (size >> 16) & 0xffff;
  for (let k = 0; k < size; k++) units[dataPc + (k >> 1)] |= bytes[k] << ((k & 1) * 8);
  const insns: DalvikInsn[] = [
    { pc: 0, addr: 0, opcode: 0x1a, mnemonic: 'const-string', format: '21c', size: 2, regs: [0], index: 0 },
    { pc: 2, addr: 4, opcode: 0x26, mnemonic: 'fill-array-data', format: '31t', size: 3, regs: [0], target: payloadPc },
    {
      pc: payloadPc, addr: payloadPc * 2, opcode: 0, mnemonic: '<fill-array-data-payload>', format: 'payload',
      size: headerUnits + Math.ceil(size / 2), regs: [], isPayload: true,
      payload: { pc: payloadPc, kind: 'fill', size, units: headerUnits + Math.ceil(size / 2), elementWidth: 1, dataPc },
    },
  ];
  const code: DexCode = {
    registersSize: 1, insSize: 0, outsSize: 0, triesSize: 0, debugInfoOff: 0, units, insns, tries: [], lines: [],
  };
  const keyIndex = methodStrings.length;
  insns[0].index = keyIndex;
  const method: DexFile['methods'][number] = {
    idx: 0, dexIndex: 0, access: 0x9, name: 'decrypt', classType: 'Lcom/test/Crypto;',
    proto: { idx: 0, shorty: 'V', returnType: 'V', params: [], descriptor: '()V' },
    ref: 'Lcom/test/Crypto;->decrypt()V', isStatic: true, isDirect: true, constructor: false, codeOff: 1,
    codeLoaded: true, code, label: 'com.test.Crypto.decrypt()',
  };
  return fakeDex({ strings: [...methodStrings, 'ignored'], methods: [method] });
}

function input(extra: Partial<DecodeDexInput> & { strings: { text: string }[] }): DecodeDexInput {
  return { dexes: [], ...extra };
}

describe('decoder crypto primitives', () => {
  it('matches Node hashes for MD5, SHA-1 and SHA-256', () => {
    for (const sample of ['', 'abc', 'The quick brown fox jumps over the lazy dog', 'Türkçe gizli metin 12345', 'x'.repeat(200)]) {
      expect(hex(md5(te(sample)))).toBe(nodeHash('md5', te(sample)));
      expect(hex(sha1(te(sample)))).toBe(nodeHash('sha1', te(sample)));
      expect(hex(sha256(te(sample)))).toBe(nodeHash('sha256', te(sample)));
    }
  });

  it('implements AES-128/192/256 block encryption test vectors and modes', () => {
    const pt = hexToBytes('00112233445566778899aabbccddeeff')!;
    const k128 = hexToBytes('000102030405060708090a0b0c0d0e0f')!;
    const k192 = hexToBytes('000102030405060708090a0b0c0d0e0f1011121314151617')!;
    const k256 = hexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')!;
    expect(hex(aesEncryptBlock(k128, pt)!)).toBe('69c4e0d86a7b0430d8cdb78070b4c55a');
    expect(hex(aesEncryptBlock(k192, pt)!)).toBe('dda97ca4864cdfe06eaf70a0ec0d7191');
    expect(hex(aesEncryptBlock(k256, pt)!)).toBe('8ea2b7ca516745bfeafc49904b496089');

    const iv = hexToBytes('101112131415161718191a1b1c1d1e1f')!;
    const plain = te('Merhaba SmaliAtlas! gizli http://example.com/a?b=1 ' + 'x'.repeat(20));
    for (const [alg, mode, key, useIv] of [
      ['aes-128-ecb', 'ECB', k128, false],
      ['aes-256-ecb', 'ECB', k256, false],
      ['aes-128-cbc', 'CBC', k128, true],
      ['aes-192-cbc', 'CBC', k192, true],
      ['aes-256-cbc', 'CBC', k256, true],
      ['aes-128-ctr', 'CTR', k128, true],
      ['aes-256-ctr', 'CTR', k256, true],
    ] as const) {
      const enc = nodeAes(alg, key, useIv ? iv : null, plain);
      const dec = aesDecrypt(key, mode, enc, useIv ? iv : undefined);
      expect(dec, alg).not.toBeNull();
      const unpadded = pkcs7Unpad(dec!) ?? dec!;
      expect(hex(unpadded), alg).toBe(hex(plain));
    }
    expect(pkcs7Unpad(new Uint8Array(0))).toBeNull();
  });

  it('implements RC4, XOR, Base64/hex and plaintext scoring', () => {
    expect(hex(rc4(te('Plaintext'), te('Key')))).toBe('bbf316e8d940af0ad3');
    expect(hex(xorBytes(hexToBytes('0f00')!, te('a')))).toBe('6e61');
    expect(base64ToBytes('aGVsbG8gd29ybGQ=')).toEqual(te('hello world'));
    expect(base64ToBytes('not base64!')).toBeNull();
    expect(base64ToBytes('abc')).toBeNull();
    expect(hexToBytes('zz')).toBeNull();
    expect(bytesToHex(hexToBytes('0aFF')!)).toBe('0aff');
    expect(shannonEntropy(te('aaaaaaaa'))).toBe(0);
    expect(textQuality(te('http://evil.example.com/gate.php'))).toBeGreaterThan(2);
    expect(textQuality(new Uint8Array([0xff, 0x00, 0x01, 0x02]))).toBe(-1);
  });
});

describe('classifyPlaintext', () => {
  it('flags hidden URLs, commands, root, SMS and dynamic code indicators', () => {
    expect(classifyPlaintext('http://203.0.113.9/gate.php')).toMatchObject({ suspicious: true, reason: 'url' });
    expect(classifyPlaintext('Runtime.getRuntime().exec(cmd)')).toMatchObject({ suspicious: true, reason: 'command', severity: 'high' });
    expect(classifyPlaintext('/system/xbin/su')).toMatchObject({ suspicious: true, reason: 'root' });
    expect(classifyPlaintext('new DexClassLoader(path, ...)')).toMatchObject({ suspicious: true, reason: 'dynamic-code' });
    expect(classifyPlaintext('SmsManager.getDefault().sendTextMessage')).toMatchObject({ suspicious: true, reason: 'sms' });
    expect(classifyPlaintext('AccessibilityService')).toMatchObject({ suspicious: true, reason: 'accessibility' });
    expect(classifyPlaintext('merhaba dünya')).toMatchObject({ suspicious: false, reason: null });
  });
});

describe('decodeDexSecrets', () => {
  it('decodes Base64, hex, URL encoding, ROT13 and reversed values and reports threats live', async () => {
    const url = 'http://203.0.113.9/gate.php';
    const b64Url = Buffer.from(url, 'utf8').toString('base64');
    const b64Benign = Buffer.from('hello analyst', 'utf8').toString('base64');
    const hexSecret = Buffer.from('secret config value', 'utf8').toString('hex');
    const rot = 'uggc://rivy.rknzcyr.pbz/cngu'; // ROT13 of http://evil.example.com/path
    const rev = [...'http://c2.example.org/collect'].reverse().join('');
    const urlEnc = encodeURIComponent('http://198.51.100.4/x.php?q=1');
    const updates: DecodeProgress[] = [];
    const report = await decodeDexSecrets(input({
      strings: [{ text: b64Url }, { text: b64Benign }, { text: hexSecret }, { text: rot }, { text: rev }, { text: urlEnc }],
    }), (p) => updates.push(p));

    expect(report.detected).toEqual(expect.arrayContaining(['base64']));
    const byValue = (needle: string) => report.items.find((i) => (i.value ?? '').includes(needle));
    const urlItem = byValue(url);
    expect(urlItem).toMatchObject({ kind: 'decoded', suspicious: true, reason: 'url', algorithm: 'base64' });
    expect(byValue('hello analyst')).toMatchObject({ kind: 'decoded', suspicious: false });
    expect(byValue('secret config value')).toMatchObject({ kind: 'decoded', algorithm: 'hex', suspicious: false });
    expect(byValue('http://evil.example.com/path')).toMatchObject({ suspicious: true, reason: 'url', algorithm: 'rot13' });
    expect(byValue('http://c2.example.org/collect')).toMatchObject({ suspicious: true, reason: 'url', algorithm: 'reverse' });
    expect(byValue('http://198.51.100.4/x.php?q=1')).toMatchObject({ suspicious: true, reason: 'url', algorithm: 'url' });
    expect(report.threatCount).toBeGreaterThanOrEqual(4);
    expect(report.decodedCount).toBeGreaterThanOrEqual(6);

    const phases = updates.map((u) => u.phase);
    expect(phases[0]).toBe('detect');
    expect(phases).toContain('decode');
    expect(phases[phases.length - 1]).toBe('done');
    const liveThreat = updates.find((u) => u.phase === 'decode' && u.threats > 0);
    expect(liveThreat).toBeDefined();
    expect(updates[updates.length - 1].threats).toBe(report.threatCount);
  });

  it('recovers single-byte XOR, keyed XOR and RC4 payloads (not only AES)', async () => {
    const xorPlain = 'http://c2.example.net/x';
    const xorSingle = new Uint8Array(xorPlain.length);
    for (let i = 0; i < xorPlain.length; i++) xorSingle[i] = xorPlain.charCodeAt(i) ^ 0x5a;
    const rot = [...'http://c2.example.net/get'].reverse().join('');
    const xorRepPlain = 'http://203.0.113.44/beacon';
    const xorKeyed = xorBytes(te(xorRepPlain), te('mykey'));
    const rc4Key = 'secretkey';
    const rc4Plain = "SmsManager.getDefault().sendTextMessage('123', null, null, null, null)";
    const rc4Cipher = rc4(te(rc4Plain), te(rc4Key));
    const report = await decodeDexSecrets(input({
      strings: [
        { text: Buffer.from(xorSingle).toString('base64') },
        { text: Buffer.from(xorKeyed).toString('base64') },
        { text: bytesToHex(rc4Cipher) },
        { text: rot },
      ],
    }));
    const find = (needle: string) => report.items.find((i) => (i.value ?? '').includes(needle));
    expect(find(xorPlain)).toMatchObject({ suspicious: true, reason: 'url' });
    expect(find(xorPlain)?.chain).toEqual(['base64', 'xor-single']);
    expect(find(xorRepPlain)).toMatchObject({ suspicious: true, reason: 'url' });
    expect(find(xorRepPlain)?.chain).toEqual(['base64', 'xor-key']);
    expect(find(rc4Plain)).toMatchObject({ suspicious: true, reason: 'sms', severity: 'high' });
    expect(find(rc4Plain)?.chain).toEqual(['hex', 'rc4']);
    expect(report.detected).toEqual(expect.arrayContaining(['xor-single', 'xor-key', 'rc4']));
  }, 30_000);

  it('decodes AES-CBC (SHA-256 key) and AES-ECB (raw 16-byte key) from Base64 strings', async () => {
    const cbcPlain = 'http://203.0.113.9/panel';
    const cbcKeyText = 'secret';
    const cbcKey = sha256(te(cbcKeyText));
    const cbcCipher = nodeAes('aes-256-cbc', cbcKey, new Uint8Array(16), te(cbcPlain));
    const ecbPlain = 'http://203.0.113.77/c2';
    const ecbKeyText = 'aeskey0123456789';
    const ecbKey = te(ecbKeyText);
    const ecbCipher = nodeAes('aes-128-ecb', ecbKey, null, te(ecbPlain));
    const report = await decodeDexSecrets(input({
      strings: [
        { text: Buffer.from(cbcCipher).toString('base64') },
        { text: Buffer.from(ecbCipher).toString('base64') },
        { text: ecbKeyText },
      ],
    }));
    const find = (needle: string) => report.items.find((i) => (i.value ?? '').includes(needle));
    const cbc = find(cbcPlain);
    expect(cbc, JSON.stringify(report.items.slice(0, 5))).toBeDefined();
    expect(cbc?.chain).toEqual(['base64', 'aes-256-cbc']);
    expect(cbc?.key).toContain('sha256("secret")');
    expect(cbc?.suspicious).toBe(true);
    const ecb = find(ecbPlain);
    expect(ecb, JSON.stringify(report.items.slice(0, 5))).toBeDefined();
    expect(ecb?.value).toBe(ecbPlain);
    expect(ecb?.chain).toEqual(['base64', 'aes-128-ecb']);
    expect(ecb?.key).toContain('raw("aeskey0123456789")');
    expect(report.detected).toEqual(expect.arrayContaining(['aes-256-cbc', 'aes-128-ecb']));
  }, 30_000);

  it('identifies cipher hints and matches MD5/SHA-1/SHA-256 hashes against DEX strings', async () => {
    const md5Password = hex(md5(te('admin')));
    const sha1Secret = hex(sha1(te('secret')));
    const sha256Key = hex(sha256(te('mykey')));
    const unmatched = hex(sha256(te('not-in-the-pool-xyz')));
    const report = await decodeDexSecrets(input({
      strings: [
        { text: 'AES/CBC/PKCS5Padding' }, { text: 'RC4' }, { text: 'DESede' }, { text: 'Base64' },
        { text: md5Password }, { text: sha1Secret }, { text: sha256Key }, { text: unmatched },
      ],
    }));
    expect(report.detected).toEqual(expect.arrayContaining(['aes-cbc', 'rc4', '3des', 'base64', 'md5', 'sha1', 'sha256']));
    expect(report.hashCount).toBe(4);
    expect(report.matchedHashCount).toBe(3);
    const matched = report.items.filter((i) => i.kind === 'hash');
    expect(matched.map((i) => i.matchedHash).sort()).toEqual(['admin', 'mykey', 'secret']);
    expect(matched.find((i) => i.algorithm === 'hash-md5')?.value).toBe(md5Password);
    expect(matched.every((i) => i.severity === 'low')).toBe(true);
  });

  it('extracts fill-array-data byte payloads with method keys and decodes them', async () => {
    const plain = 'http://203.0.113.5/c2';
    const key = 0x3b;
    const dex = blobDex(plain, ['methodKey'], key);
    const report = await decodeDexSecrets({ dexes: [dex], strings: [{ text: 'ignored' }] });
    const item = report.items.find((i) => i.kind === 'decoded' && (i.value ?? '').includes(plain));
    expect(item, JSON.stringify(report.items)).toBeDefined();
    expect(item).toMatchObject({ container: 'bytes', method: 'com.test.Crypto.decrypt()', suspicious: true });
    expect(item?.chain).toEqual(['xor-single']);
    expect(report.examinedBytes).toBe(1);
  }, 30_000);

  it('decodes Base64 DER public keys, certificates and private keys; ignores identifier lookalikes', async () => {
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaSpkiDer = rsa.publicKey.export({ type: 'spki', format: 'der' });
    const rsaSpki = rsaSpkiDer.toString('base64');
    const rsaPkcs1 = rsa.publicKey.export({ type: 'pkcs1', format: 'der' }).toString('base64');
    const rsaPkcs8 = rsa.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecSpki = ec.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const ecPkcs8 = ec.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
    const ed = crypto.generateKeyPairSync('ed25519');
    const edSpki = ed.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const edPkcs8 = ed.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
    // Self-signed RSA certificate: CN=GhidraTest, O=TestOrg, valid 2026-12-22..2036-12-19.
    const certDer = Buffer.from(
      'MIIDHTCCAgWgAwIBAgICEjQwDQYJKoZIhvcNAQELBQAwJzETMBEGA1UEAwwKR2hpZHJhVGVzdDEQMA4GA1UECgwHVGVzdE9yZzAeFw0yNjEyMjIwNzU1MzhaFw0zNjEyMTkwNzU1MzhaMCcxEzARBgNVBAMMCkdoaWRyYVRlc3QxEDAOBgNVBAoMB1Rlc3RPcmcwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC2vFLNT7o2rSxOeGAjisuXlCp5EVco9RY6E4SbhWfc02lQFRjJR5OnPI/7rY7FtAMcS+/MmxnYsot2zbVGxGtRufLY/2gRTARTAv7DPQBGnmz3DHWgH9sIKd+AMADZE8pwHl3XhzxgByfNnl5zVrxXBeDEAXy0xqwzet8RT26qGbFCu0bClBYfNblSuoyHciZWPFKmeu3zF9MKGfBYbhgrVjoh787HrP6LvNax0LSd+CFu/WLufhnWcfXUJEd0tVkqI5172gdrMbqf7SCEgPWepLuP53NbGGKODtLbC6ZPldz6rUu2ilBH0LiDKGoPKDmH0/buVmZQD4HiNFPDmx0dAgMBAAGjUzBRMB0GA1UdDgQWBBST6/pFZ3aKvrjtjG8IbG6Ry5EbtjAfBgNVHSMEGDAWgBST6/pFZ3aKvrjtjG8IbG6Ry5EbtjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAmXLg4V/sTk/gGp7pfVr4qtwgr1SkrbfNT4unPTVqoKW7Q9mDLpTatMiWoMwetLuy1+8f6i00f4z7nI4BYUrJ8iBC9vpxAqhTqWOAQHPUP7bp94WvrDITaLbMog60IUJYugAvCRYPIeOX74zAMrQldbgiVTKsga5Hj430wP/HFhFV/m3AiElbf7JMGKhNBZ85WyVlXoxXSO/2d5sewkj+Kz2jDZWjTAJyeIccJvYEdeACrgkxUXZB5sOtTq+UWIj9ValTeWMci+SowRn3EjOd7ouDKgGIa/ktmRIstcnog4D5CFZdeHHiM7FA/Frq9LRREzonL/bGFuh+cw2fNlaTN',
      'base64',
    );
    const cert = certDer.toString('base64');
    // SHA-256 digest of a signing certificate, Base64URL without padding.
    const digestToken = Buffer.from(sha256(te('signing certificate'))).toString('base64url');
    expect(digestToken).toHaveLength(43);
    const lookalikes = [
      'QUERY_PRODUCT_DETAILS_WITH_DEVELOPER_SPECIFIED_ACCOUNT_NOT_SUPPORTED',
      'ShouldRetryOnExceptionPerRequestAttributeKey',
      '0657FD6D-A4AB-43C4-84E5-0933C84B4F4F',
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_',
      'Microsoft-Windows-International-Core',
    ];
    const report = await decodeDexSecrets(input({
      strings: [
        { text: rsaSpki }, { text: rsaPkcs1 }, { text: rsaPkcs8 }, { text: ecSpki }, { text: ecPkcs8 },
        { text: edSpki }, { text: edPkcs8 },
        { text: cert }, { text: digestToken }, ...lookalikes.map((text) => ({ text })),
      ],
    }));

    expect(report.unresolvedCount).toBe(0);
    expect(report.threatCount).toBe(3);
    expect(report.hashCount).toBe(1);
    const items = report.items;
    expect(items.every((i) => !lookalikes.some((t) => i.source.includes(t.slice(0, 12))))).toBe(true);

    const spkiItem = items.find((i) => i.value?.includes('RSA 2048-bit public key (X.509 SPKI)'));
    expect(spkiItem).toMatchObject({ kind: 'decoded', algorithm: 'rsa-public', suspicious: false, chain: ['base64', 'rsa-public'] });
    expect(spkiItem?.value).toContain('e=65537');
    expect(spkiItem?.value).toContain(`SHA-256: ${hex(sha256(new Uint8Array(rsaSpkiDer)))}`);
    expect(items.find((i) => i.value?.includes('RSA 2048-bit public key (PKCS#1)'))).toMatchObject({ algorithm: 'rsa-public' });
    expect(items.find((i) => i.value?.includes('EC P-256 public key (X.509 SPKI)'))).toMatchObject({ algorithm: 'ec-public', suspicious: false });

    const certItem = items.find((i) => i.algorithm === 'x509-cert');
    expect(certItem).toMatchObject({ kind: 'decoded', suspicious: false, chain: ['base64', 'x509-cert'] });
    expect(certItem?.value).toContain('X.509 certificate');
    expect(certItem?.value).toContain('subject: CN=GhidraTest');
    expect(certItem?.value).toContain('issuer: CN=GhidraTest');
    expect(certItem?.value).toContain('valid: 2026-12-22 → 2036-12-19');
    expect(certItem?.value).toContain('RSA 2048-bit');

    const rsaPrivate = items.find((i) => i.value?.includes('RSA 2048-bit private key (PKCS#8)'));
    expect(rsaPrivate).toMatchObject({
      kind: 'decoded', algorithm: 'rsa-private', suspicious: true, severity: 'high', reason: 'private-key',
      chain: ['base64', 'rsa-private'],
    });
    expect(rsaPrivate?.indicators).toEqual(['2048-bit RSA private key']);
    expect(items.find((i) => i.value?.includes('EC P-256 private key (PKCS#8)'))).toMatchObject({
      algorithm: 'ec-private', suspicious: true, reason: 'private-key',
    });
    expect(items.find((i) => i.value?.includes('Ed25519 public key (X.509 SPKI)'))).toMatchObject({
      algorithm: 'ed-public', suspicious: false,
    });
    expect(items.find((i) => i.value?.includes('Ed25519 private key (PKCS#8)'))).toMatchObject({
      algorithm: 'private-key', suspicious: true, severity: 'high', reason: 'private-key', indicators: ['Ed25519 private key'],
    });
    expect(report.detected).toEqual(expect.arrayContaining([
      'base64', 'rsa-public', 'ec-public', 'ed-public', 'x509-cert', 'rsa-private', 'ec-private', 'private-key',
    ]));
  }, 30_000);

  it('detects a DER public key stored in a fill-array-data byte payload', async () => {
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const der = new Uint8Array(rsa.publicKey.export({ type: 'spki', format: 'der' }));
    const report = await decodeDexSecrets({ dexes: [rawBlobDex(der, ['methodKey'])], strings: [{ text: 'methodKey' }] });
    const item = report.items.find((i) => i.algorithm === 'rsa-public');
    expect(item, JSON.stringify(report.items)).toMatchObject({
      kind: 'decoded', container: 'bytes', method: 'com.test.Crypto.decrypt()', suspicious: false,
    });
    expect(item?.value).toContain('RSA 2048-bit public key (X.509 SPKI)');
    expect(report.unresolvedCount).toBe(0);
  }, 30_000);

  it('reports unresolved encrypted data and hints for real APK samples without crashing', async () => {
    const bytes = new Uint8Array(fs.readFileSync('samples/demo.apk'));
    const project = await analyzeBytes('demo.apk', bytes);
    expect(project.decode).toBeDefined();
    expect(project.decode?.detected.length).toBeGreaterThan(0);
    expect(project.scan.findings.some((f) => f.id.startsWith('decoder-'))).toBe(false);
    // Unrelated high-entropy strings are not falsely decoded as threats.
    expect(project.decode?.threatCount).toBe(0);
  });

  it('recovers multi-byte XOR, ChaCha20 and AES-GCM payloads', async () => {
    const xorPlain = 'http://203.0.113.88/multi/panel.php?x=1';
    const xorCipher = xorBytes(te(xorPlain), te('K3y!'));

    const chachaText = 'http://203.0.113.70/chacha';
    const chachaKey = 'chachakey';
    const chachaCipher = chacha20(sha256(te(chachaKey)), new Uint8Array(12), te(chachaText));
    expect(chachaCipher).not.toBeNull();

    const gcmText = 'http://203.0.113.90/gcm';
    const gcmKeyText = 'aeskey0123456789';
    const gcmKey = te(gcmKeyText);
    const gcmNonce = new Uint8Array(12);
    const gcm = crypto.createCipheriv('aes-128-gcm', Buffer.from(gcmKey), Buffer.from(gcmNonce));
    const gcmCipher = new Uint8Array(Buffer.concat([
      gcm.update(Buffer.from(gcmText, 'utf8')), gcm.final(), gcm.getAuthTag(),
    ]));

    const report = await decodeDexSecrets(input({
      strings: [
        { text: Buffer.from(xorCipher).toString('base64') },
        { text: bytesToHex(chachaCipher!) }, { text: chachaKey },
        { text: Buffer.from(gcmCipher).toString('base64') }, { text: gcmKeyText },
      ],
    }));
    const find = (needle: string) => report.items.find((i) => (i.value ?? '').includes(needle));
    const xorItem = find(xorPlain);
    expect(xorItem, JSON.stringify(report.items.slice(0, 8))).toMatchObject({
      suspicious: true, reason: 'url', algorithm: 'xor-multi',
    });
    expect(xorItem?.chain).toEqual(['base64', 'xor-multi']);
    expect(xorItem?.key).toContain('K3y!');

    const chachaItem = find(chachaText);
    expect(chachaItem, JSON.stringify(report.items.slice(0, 8))).toMatchObject({
      suspicious: true, reason: 'url', algorithm: 'chacha20',
    });
    expect(chachaItem?.chain).toEqual(['hex', 'chacha20']);
    expect(chachaItem?.key).toContain(chachaKey);

    const gcmItem = find(gcmText);
    expect(gcmItem, JSON.stringify(report.items.slice(0, 8))).toMatchObject({
      suspicious: true, reason: 'url', algorithm: 'aes-128-gcm',
    });
    expect(gcmItem?.chain).toEqual(['base64', 'aes-128-gcm']);
    expect(gcmItem?.key).toContain(gcmKeyText);
    expect(gcmItem?.key).toContain('nonce=zero');
    expect(report.detected).toEqual(expect.arrayContaining(['xor-multi', 'chacha20', 'aes-128-gcm']));
  }, 30_000);

  it('decodes Base64 values that use a custom 64-character alphabet', async () => {
    const alphabet = 'ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/';
    const standard = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const plain = 'http://203.0.113.55/custom';
    const encoded = Buffer.from(plain, 'utf8').toString('base64');
    const custom = [...encoded].map((ch) => {
      const idx = standard.indexOf(ch);
      return idx < 0 ? ch : alphabet[idx];
    }).join('');
    const report = await decodeDexSecrets(input({
      strings: [{ text: alphabet }, { text: custom }],
    }));
    const item = report.items.find((i) => (i.value ?? '').includes(plain));
    expect(item, JSON.stringify(report.items.slice(0, 8))).toMatchObject({
      suspicious: true, reason: 'url', algorithm: 'base64-custom', chain: ['base64-custom'],
    });
    expect(report.detected).toContain('base64-custom');
  }, 30_000);
});
