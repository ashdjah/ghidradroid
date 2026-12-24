import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { traceDecryptFlows } from '../src/core/decrypt-flow';
import { sha256, utf8Encode, xorBytes } from '../src/core/decoder-crypto';
import type { DalvikInsn } from '../src/core/dalvik';
import type { DexCode, DexFile, DexMethod, DexMethodRef } from '../src/core/dex';

const te = (s: string): Uint8Array => utf8Encode(s);

interface CallSpec { cls: string; name: string; params?: string[]; ret?: string }

interface MethodSpec {
  name: string;
  literals?: string[];
  calls?: CallSpec[];
  xor?: boolean;
  blob?: Uint8Array;
}

function makeMethod(spec: MethodSpec): { dex: DexFile; method: DexMethod } {
  const strings = [...(spec.literals ?? [])];
  const methodRefs: DexMethodRef[] = (spec.calls ?? []).map((c, idx) => {
    const params = c.params ?? [];
    const ret = c.ret ?? 'V';
    const desc = `(${params.join('')})${ret}`;
    return {
      idx,
      classType: c.cls,
      name: c.name,
      ref: `${c.cls}->${c.name}${desc}`,
      proto: { idx, shorty: 'V', returnType: ret, params, descriptor: desc },
    };
  });
  const insns: DalvikInsn[] = [];
  let pc = 0;
  for (const literal of spec.literals ?? []) {
    insns.push({
      pc, addr: pc * 2, opcode: 0x1a, mnemonic: 'const-string', format: '21c', size: 2,
      regs: [0], index: strings.indexOf(literal),
    });
    pc += 2;
  }
  for (const [idx] of methodRefs.entries()) {
    insns.push({
      pc, addr: pc * 2, opcode: 0x71, mnemonic: 'invoke-static', format: '35c', size: 3,
      regs: [0, 1], index: idx, argRegs: [0, 1],
    });
    pc += 3;
  }
  if (spec.xor) {
    insns.push({ pc, addr: pc * 2, opcode: 0x97, mnemonic: 'xor-int', format: '23x', size: 2, regs: [0, 0, 1] });
    pc += 2;
  }
  let units = new Uint16Array(Math.max(1, pc + 4));
  if (spec.blob && spec.blob.length > 0) {
    const blob = spec.blob;
    const payloadPc = pc + 2;
    const dataPc = payloadPc + 4;
    const totalUnits = dataPc + Math.ceil(blob.length / 2);
    units = new Uint16Array(totalUnits);
    units[payloadPc] = 0x0300;
    units[payloadPc + 1] = 1;
    units[payloadPc + 2] = blob.length & 0xffff;
    units[payloadPc + 3] = (blob.length >> 16) & 0xffff;
    for (let k = 0; k < blob.length; k++) units[dataPc + (k >> 1)] |= blob[k] << ((k & 1) * 8);
    insns.push({
      pc, addr: pc * 2, opcode: 0x26, mnemonic: 'fill-array-data', format: '31t', size: 3,
      regs: [0], target: payloadPc,
    });
    insns.push({
      pc: payloadPc, addr: payloadPc * 2, opcode: 0, mnemonic: '<fill-array-data-payload>', format: 'payload',
      size: 4 + Math.ceil(blob.length / 2), regs: [], isPayload: true,
      payload: {
        pc: payloadPc, kind: 'fill', size: blob.length, units: 4 + Math.ceil(blob.length / 2),
        elementWidth: 1, dataPc,
      },
    });
  }
  const code: DexCode = {
    registersSize: 4, insSize: 0, outsSize: 2, triesSize: 0, debugInfoOff: 0, units, insns, tries: [], lines: [],
  };
  const descriptor = '()Ljava/lang/String;';
  const method: DexMethod = {
    idx: 0, dexIndex: 0, access: 0x9, name: spec.name, classType: 'Lcom/test/Crypto;',
    proto: { idx: 0, shorty: 'Ljava/lang/String;', returnType: 'Ljava/lang/String;', params: [], descriptor },
    ref: `Lcom/test/Crypto;->${spec.name}${descriptor}`, isStatic: true, isDirect: true, constructor: false,
    codeOff: 1, codeLoaded: true, code, label: `com.test.Crypto.${spec.name}()`,
  };
  const header = {
    version: '035', checksum: 0, signature: '', fileSize: 0, headerSize: 112, endianTag: 0x12345678, mapOff: 0,
    stringIdsSize: strings.length, stringIdsOff: 0, typeIdsSize: 0, typeIdsOff: 0,
    protoIdsSize: 0, protoIdsOff: 0, fieldIdsSize: 0, fieldIdsOff: 0,
    methodIdsSize: methodRefs.length, methodIdsOff: 0, classDefsSize: 0, classDefsOff: 0,
    dataSize: 0, dataOff: 0,
  };
  const dex: DexFile = {
    index: 0, name: 'classes.dex', bytes: new Uint8Array(0), header, strings, stringOffsets: [],
    types: [], protos: [], fieldRefs: [], methodRefs, classes: [], methods: [method], sections: [],
  };
  return { dex, method };
}

describe('traceDecryptFlows', () => {
  it('describes a Base64 decode flow with input, operation and output steps', () => {
    const plain = 'http://203.0.113.5/base64';
    const literal = Buffer.from(plain, 'utf8').toString('base64');
    const { dex, method } = makeMethod({
      name: 'decodeUrl',
      literals: [literal],
      calls: [{ cls: 'Landroid/util/Base64;', name: 'decode', params: ['Ljava/lang/String;', 'I'], ret: '[B' }],
    });
    const flows = traceDecryptFlows(dex, method);
    const flow = flows.find((f) => (f.output ?? '').includes(plain));
    expect(flow, JSON.stringify(flows)).toBeDefined();
    expect(flow).toMatchObject({
      methodKey: method.ref, methodLabel: 'com.test.Crypto.decodeUrl()', confidence: 'high', kind: 'base64',
    });
    expect(flow?.input).toBe(`"${literal}"`);
    expect(flow?.steps.map((s) => s.kind)).toEqual(['input', 'operation', 'output']);
    expect(flow?.steps[1].value).toContain('Base64.decode');
  });

  it('recovers an XOR flow from a fill-array-data payload and a literal key', () => {
    const plain = 'http://203.0.113.9/xor';
    const keyText = 'k3y!';
    const blob = xorBytes(te(plain), te(keyText));
    const { dex, method } = makeMethod({ name: 'decryptXor', literals: [keyText], xor: true, blob });
    const flows = traceDecryptFlows(dex, method);
    const flow = flows.find((f) => f.output === plain);
    expect(flow, JSON.stringify(flows)).toBeDefined();
    expect(flow?.kind).toBe('xor');
    expect(flow?.confidence).toBe('high');
    expect(flow?.input).toContain('[bytes');
    expect(flow?.steps.map((s) => s.kind)).toEqual(['input', 'key', 'operation', 'output']);
    expect(flow?.steps[1].value).toContain(keyText);
    expect(flow?.steps[2].value).toContain('XOR');
  });

  it('recovers a Base64 + XOR chain and labels it mixed', () => {
    const plain = 'http://203.0.113.11/xor2';
    const keyText = 'k3y!';
    const literal = Buffer.from(xorBytes(te(plain), te(keyText))).toString('base64');
    const { dex, method } = makeMethod({
      name: 'decodeXor',
      literals: [literal, keyText],
      calls: [{ cls: 'Landroid/util/Base64;', name: 'decode', params: ['Ljava/lang/String;', 'I'], ret: '[B' }],
      xor: true,
    });
    const flows = traceDecryptFlows(dex, method);
    const flow = flows.find((f) => f.output === plain);
    expect(flow, JSON.stringify(flows)).toBeDefined();
    expect(flow?.kind).toBe('mixed');
    expect(flow?.confidence).toBe('high');
    expect(flow?.steps[2].value).toContain('Base64.decode');
    expect(flow?.steps[2].value).toContain('XOR');
  });

  it('recovers an AES-CBC flow from a Base64 literal, key literal and cipher mode string', () => {
    const plain = 'http://203.0.113.9/panel';
    const key = sha256(te('secret'));
    const iv = new Uint8Array(16);
    const cipher = crypto.createCipheriv('aes-256-cbc', Buffer.from(key), Buffer.from(iv));
    const cipherText = Buffer.concat([cipher.update(Buffer.from(plain, 'utf8')), cipher.final()]).toString('base64');
    const { dex, method } = makeMethod({
      name: 'decryptAes',
      literals: [cipherText, 'secret', 'AES/CBC/PKCS5Padding'],
      calls: [{ cls: 'Ljavax/crypto/Cipher;', name: 'getInstance', params: ['Ljava/lang/String;'], ret: 'Ljavax/crypto/Cipher;' }],
    });
    const flows = traceDecryptFlows(dex, method);
    const flow = flows.find((f) => f.output === plain);
    expect(flow, JSON.stringify(flows)).toBeDefined();
    expect(flow?.kind).toBe('mixed');
    expect(flow?.confidence).toBe('high');
    expect(flow?.steps.map((s) => s.kind)).toEqual(['input', 'key', 'operation', 'output']);
    expect(flow?.steps[1].value).toContain('sha256("secret")');
    expect(flow?.steps[2].value).toContain('AES-256-CBC');
  });

  it('returns [] for a benign method with no decrypt-like operation', () => {
    const { dex, method } = makeMethod({
      name: 'greet',
      literals: ['hello world', 'this is plain text'],
      calls: [{ cls: 'Ljava/lang/StringBuilder;', name: 'append', params: ['Ljava/lang/String;'], ret: 'Ljava/lang/StringBuilder;' }],
    });
    expect(traceDecryptFlows(dex, method)).toEqual([]);
  });

  it('keeps a descriptive low-confidence flow when only operation hints exist', () => {
    const { dex, method } = makeMethod({
      name: 'decodeMaybe',
      literals: ['c2VjcmV0IGNvbmZpZyB2YWx1ZQ=='],
      calls: [{ cls: 'Landroid/util/Base64;', name: 'decode', params: ['Ljava/lang/String;', 'I'], ret: '[B' }],
    });
    const flows = traceDecryptFlows(dex, method);
    expect(flows.length).toBeGreaterThanOrEqual(1);
    expect(flows[0].steps.some((s) => s.kind === 'operation' && /Base64\.decode/.test(s.value))).toBe(true);
  });
});
