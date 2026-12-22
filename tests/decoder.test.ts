import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  aesDecrypt, aesEncryptBlock, base64ToBytes, bytesToHex, hexToBytes, md5, pkcs7Unpad, rc4,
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
    const plain = te('Merhaba GhidraDroid! gizli http://example.com/a?b=1 ' + 'x'.repeat(20));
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

  it('reports unresolved encrypted data and hints for real APK samples without crashing', async () => {
    const bytes = new Uint8Array(fs.readFileSync('samples/demo.apk'));
    const project = await analyzeBytes('demo.apk', bytes);
    expect(project.decode).toBeDefined();
    expect(project.decode?.detected.length).toBeGreaterThan(0);
    expect(project.scan.findings.some((f) => f.id.startsWith('decoder-'))).toBe(false);
    // Unrelated high-entropy strings are not falsely decoded as threats.
    expect(project.decode?.threatCount).toBe(0);
  });
});
