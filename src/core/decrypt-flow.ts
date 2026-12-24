/**
 * Heuristic decrypt-flow tracing for one Dalvik method.
 *
 * Looks at string literals, invoked method references, XOR opcodes and
 * fill-array-data byte payloads. When a literal input, key material and a
 * decrypt-like operation are present, it tries the matching pure-TypeScript
 * decoder primitive and describes the chain as input -> key -> operation ->
 * output. This is a heuristic trace, not proof of the method's purpose.
 */

import {
  getMethodCode, methodLabelFromRef, parseMethodRef, type DexFile, type DexMethod,
} from './dex';
import {
  aesDecrypt, aesGcmDecrypt, base64ToBytes, bytesToHex, chacha20, hexToBytes, isLikelyText,
  md5, pkcs7Unpad, rc4, sha256, textQuality, utf8Decode, utf8Encode, xorBytes, xorRecover,
} from './decoder-crypto';

export interface DecryptFlowStep {
  kind: 'input' | 'key' | 'operation' | 'output' | 'note';
  label: { tr: string; en: string };
  value: string;
}

export type DecryptFlowKind = 'base64' | 'hex' | 'xor' | 'aes' | 'rc4' | 'mixed' | 'unknown';

export interface DecryptFlow {
  methodKey?: string;
  methodLabel: string;
  confidence: 'high' | 'medium' | 'low';
  kind: DecryptFlowKind;
  input?: string;
  output?: string;
  steps: DecryptFlowStep[];
}

const STEP_LABELS: Record<DecryptFlowStep['kind'], { tr: string; en: string }> = {
  input: { tr: 'Girdi verisi', en: 'Input data' },
  key: { tr: 'Anahtar', en: 'Key' },
  operation: { tr: 'İşlem', en: 'Operation' },
  output: { tr: 'Çözülen çıktı', en: 'Recovered output' },
  note: { tr: 'Not', en: 'Note' },
};

const THREAT_TEXT_RE = /https?:\/\/|Runtime\.getRuntime|SmsManager|DexClassLoader|\/system\/(?:x?bin)\/su|AccessibilityService|\b(?:chmod\s+777|su\s+-c|pm\s+install)\b/i;
const AES_MODE_RE = /\b(?:AES|DESede|DES|Blowfish|ChaCha20)(?:\/([A-Za-z0-9]+))?(?:\/[A-Za-z0-9]+)?\b/i;

interface Payload {
  encoding: 'base64' | 'hex' | 'bytes';
  literal?: string;
  label: string;
  bytes: Uint8Array;
}

interface Observed {
  methodLabel: string;
  literals: string[];
  calls: string[];
  operations: string[];
  base64Api: boolean;
  hexApi: boolean;
  cipherApi: boolean;
  rc4Hint: boolean;
  xorOps: boolean;
  nameHint: boolean;
  aesMode: string | null;
  gcmHint: boolean;
  chachaHint: boolean;
  payloads: Payload[];
  blobs: Payload[];
}

function snippet(value: string, max = 160): string {
  const single = value.replace(/\s+/g, ' ').trim();
  return single.length > max ? `${single.slice(0, max - 1)}…` : single;
}

function step(kind: DecryptFlowStep['kind'], value: string): DecryptFlowStep {
  return { kind, label: STEP_LABELS[kind], value: snippet(value, 220) };
}

function readableText(bytes: Uint8Array): string | null {
  if (bytes.length < 3 || bytes.length > 1_000_000) return null;
  if (!isLikelyText(bytes)) return null;
  const text = utf8Decode(bytes);
  if (!text) return null;
  const trimmed = text.trim();
  if (trimmed.length < 2) return null;
  if (THREAT_TEXT_RE.test(text)) return text;
  return textQuality(bytes) >= 1.3 ? text : null;
}

function unpadAndRead(bytes: Uint8Array): string | null {
  const un = pkcs7Unpad(bytes);
  if (un) {
    const text = readableText(un);
    if (text) return text;
  }
  return readableText(bytes);
}

function classAndName(ref: string): { cls: string; name: string } | null {
  const parsed = parseMethodRef(ref);
  if (!parsed) return null;
  const cls = parsed.classType.startsWith('L') && parsed.classType.endsWith(';')
    ? parsed.classType.slice(1, -1).replace(/\//g, '.').replace(/\$/g, '.')
    : parsed.classType;
  return { cls, name: parsed.name };
}

function observe(dex: DexFile, method: DexMethod): Observed | null {
  const code = getMethodCode(dex, method);
  if (!code || code.insns.length === 0) return null;
  const methodLabel = method.label || methodLabelFromRef(method.ref);
  const literals: string[] = [];
  const seenLiterals = new Set<string>();
  const calls: string[] = [];
  const seenCalls = new Set<string>();
  const operations: string[] = [];
  const opSeen = new Set<string>();
  const addOp = (label: string): void => {
    if (!opSeen.has(label)) { opSeen.add(label); operations.push(label); }
  };
  let base64Api = false;
  let hexApi = false;
  let cipherApi = false;
  let rc4Hint = false;
  let xorOps = false;
  let aesMode: string | null = null;
  let gcmHint = false;
  let chachaHint = false;
  let parseHexRadix = false;

  for (const insn of code.insns) {
    if (insn.isPayload) continue;
    if (insn.mnemonic === 'const-string' || insn.mnemonic === 'const-string/jumbo') {
      const value = insn.index !== undefined ? dex.strings[insn.index] : undefined;
      if (typeof value === 'string' && value.length > 0 && value.length <= 4096 && !seenLiterals.has(value)) {
        seenLiterals.add(value);
        if (literals.length < 96) literals.push(value);
      }
    }
    if (insn.mnemonic.startsWith('xor-')) {
      xorOps = true;
      addOp('XOR');
    }
    if (insn.mnemonic.startsWith('invoke') && insn.index !== undefined) {
      const ref = dex.methodRefs[insn.index]?.ref;
      if (!ref) continue;
      if (!seenCalls.has(ref) && calls.length < 64) {
        seenCalls.add(ref);
        calls.push(ref);
      }
      const info = classAndName(ref);
      if (!info) continue;
      const { cls, name } = info;
      if ((cls === 'android.util.Base64' || cls === 'java.util.Base64') && /^decode/.test(name)) {
        base64Api = true;
        addOp('Base64.decode');
      }
      if ((cls === 'java.lang.Integer' || cls === 'java.lang.Long') && /^parse(?:Int|Long)$/.test(name)) {
        hexApi = true;
        addOp(`${cls.slice(cls.lastIndexOf('.') + 1)}.${name}`);
      }
      if (cls === 'javax.crypto.Cipher' || cls.startsWith('javax.crypto.spec.')) {
        cipherApi = true;
        addOp(`Cipher.${name}`);
      }
      if (cls === 'javax.crypto.spec.GCMParameterSpec') {
        cipherApi = true;
        gcmHint = true;
        addOp('GCMParameterSpec');
      }
      if (/chacha/i.test(cls) || /chacha/i.test(name)) {
        chachaHint = true;
        addOp('ChaCha20');
      }
      if (/rc4|arc4|arcfour/i.test(ref)) {
        rc4Hint = true;
        addOp('RC4');
      }
      if (/hex/i.test(name)) {
        hexApi = true;
        addOp(name);
      }
    }
  }

  for (const value of literals) {
    if (/^(?:0x)?(?:10|16)$/i.test(value)) parseHexRadix = true;
    if (/\bRC4\b|ARC4|ARCFOUR/i.test(value)) rc4Hint = true;
    if (/ChaCha20/i.test(value)) chachaHint = true;
    const mode = AES_MODE_RE.exec(value);
    if (mode && value.length <= 48) {
      const upper = mode[1]?.toUpperCase();
      if (upper === 'GCM') gcmHint = true;
      if (upper && ['ECB', 'CBC', 'CTR', 'GCM'].includes(upper)) aesMode = upper;
      cipherApi = cipherApi || value.startsWith('AES') || /^DES|Blowfish/i.test(value);
      if (value.startsWith('AES')) addOp(`Cipher.getInstance("${value}")`);
    }
  }
  if (hexApi && !parseHexRadix) {
    // parseInt/parseLong alone may be decimal; keep the API call as a weak hint only.
    hexApi = calls.some((ref) => {
      const info = classAndName(ref);
      return !!info && /^parse(?:Int|Long)$/.test(info.name) && literals.some((l) => l === '16');
    });
  }
  const nameHint = /decrypt|decipher|decode|crypt|xor|rc4|unobfusc|deobfusc/i.test(method.name);
  if (!base64Api && !hexApi && !cipherApi && !rc4Hint && !xorOps && !chachaHint && !nameHint) return null;

  // Literal payloads: Base64 and hex strings long enough to carry data.
  const payloads: Payload[] = [];
  const seenPayloadBytes = new Set<string>();
  const pushPayload = (p: Payload): void => {
    const digest = `${p.encoding}:${bytesToHex(p.bytes.subarray(0, 32))}:${p.bytes.length}`;
    if (p.bytes.length < 4 || seenPayloadBytes.has(digest) || payloads.length >= 8) return;
    seenPayloadBytes.add(digest);
    payloads.push(p);
  };
  const sortedLiterals = [...literals].sort((a, b) => b.length - a.length);
  for (const literal of sortedLiterals) {
    if (literal.length < 12 || literal.length > 4096) continue;
    const trimmed = literal.trim();
    if (/^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length % 2 === 0 && trimmed.length >= 16) {
      const bytes = hexToBytes(trimmed);
      if (bytes) pushPayload({ encoding: 'hex', literal, label: 'hex', bytes });
      continue;
    }
    if (literal.length < 16 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(literal)) continue;
    if (/^[A-Za-z]+$/.test(literal)) continue;
    const normalized = literal.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized.length % 4 === 0 ? normalized : normalized + '='.repeat(4 - (normalized.length % 4));
    const bytes = base64ToBytes(padded);
    if (bytes && bytes.length >= 6) pushPayload({ encoding: 'base64', literal, label: 'base64', bytes });
  }

  // fill-array-data byte payloads in the method body.
  const blobs: Payload[] = [];
  for (const insn of code.insns) {
    if (!insn.isPayload || insn.payload?.kind !== 'fill') continue;
    const p = insn.payload;
    if (p.elementWidth !== 1 || p.dataPc === undefined || p.size < 6 || p.size > 4096) continue;
    const bytes = new Uint8Array(p.size);
    for (let k = 0; k < p.size; k++) {
      const unit = code.units[p.dataPc + (k >> 1)] ?? 0;
      bytes[k] = (unit >> ((k & 1) * 8)) & 0xff;
    }
    if (blobs.length < 4) {
      blobs.push({
        encoding: 'bytes',
        label: `[bytes ${bytesToHex(bytes.subarray(0, 12))}${bytes.length > 12 ? '…' : ''}]`,
        bytes,
      });
    }
  }

  return {
    methodLabel, literals, calls, operations, base64Api, hexApi, cipherApi, rc4Hint, xorOps, nameHint,
    aesMode, gcmHint, chachaHint, payloads, blobs,
  };
}

interface KeyCandidate { label: string; bytes: Uint8Array }

function xorKeyCandidates(obs: Observed, payloadLiteral?: string): KeyCandidate[] {
  const out: KeyCandidate[] = [];
  const seen = new Set<string>();
  for (const text of obs.literals) {
    if (text === payloadLiteral) continue;
    const bytes = utf8Encode(text);
    if (bytes.length < 1 || bytes.length > 32 || !/^[\x20-\x7e]+$/.test(text)) continue;
    const id = bytesToHex(bytes);
    if (seen.has(id)) continue;
    seen.add(id);
    out.push({ label: `"${snippet(text, 28)}"`, bytes });
    if (out.length >= 12) break;
  }
  return out;
}

function aesKeyCandidates(obs: Observed, payloadLiteral?: string): KeyCandidate[] {
  const out: KeyCandidate[] = [];
  const seen = new Set<string>();
  const push = (label: string, bytes: Uint8Array): void => {
    const id = bytesToHex(bytes);
    if (seen.has(id)) return;
    seen.add(id);
    out.push({ label, bytes });
  };
  for (const text of obs.literals) {
    if (text === payloadLiteral || text.length === 0 || text.length > 128 || !/^[\x20-\x7e]+$/.test(text)) continue;
    const raw = utf8Encode(text);
    if (raw.length === 16 || raw.length === 24 || raw.length === 32) push(`raw("${snippet(text, 24)}")`, raw);
    push(`sha256("${snippet(text, 24)}")`, sha256(raw));
    push(`md5("${snippet(text, 24)}")`, md5(raw));
    if (out.length >= 36) break;
  }
  return out;
}

function nonceCandidates(obs: Observed, len: number, payloadLiteral?: string): Uint8Array[] {
  const out: Uint8Array[] = [new Uint8Array(len)];
  for (const text of obs.literals) {
    if (text === payloadLiteral) continue;
    const bytes = utf8Encode(text);
    if (bytes.length === len) out.push(bytes);
    if (out.length >= 5) break;
  }
  return out;
}

function buildFlows(obs: Observed, method: DexMethod): DecryptFlow[] {
  const flows: DecryptFlow[] = [];
  const key = method.ref;
  const baseLabel = obs.methodLabel;
  const addFlow = (flow: DecryptFlow): void => {
    if (flows.some((f) => f.kind === flow.kind && f.input === flow.input && f.output === flow.output)) return;
    if (flows.length < 6) flows.push(flow);
  };

  const operationText = obs.operations.length > 0 ? obs.operations.slice(0, 4).join(' → ') : null;
  const payloadList: Payload[] = [...obs.payloads, ...obs.blobs];

  for (const payload of payloadList) {
    const inputLabel = payload.literal ? `"${snippet(payload.literal, 96)}"` : payload.label;
    const encodingOps = payload.encoding === 'base64' ? 'Base64.decode' : payload.encoding === 'hex' ? 'Hex decode' : null;
    const prefix = encodingOps ? `${encodingOps} → ` : '';

    // 1. Weak encoding only: decoded bytes are already readable.
    if (payload.encoding !== 'bytes') {
      const decoded = readableText(payload.bytes);
      if (decoded) {
        const confidence = payload.encoding === 'base64' ? (obs.base64Api ? 'high' : 'medium')
          : (obs.hexApi ? 'high' : 'medium');
        addFlow({
          methodKey: key, methodLabel: baseLabel, confidence, kind: payload.encoding,
          input: inputLabel, output: decoded,
          steps: [
            step('input', inputLabel),
            step('operation', encodingOps ?? 'decode'),
            step('output', decoded),
          ],
        });
        continue;
      }
    }

    const keyList = xorKeyCandidates(obs, payload.literal);
    const hasCipherHint = obs.cipherApi || obs.aesMode !== null || obs.gcmHint || obs.rc4Hint || obs.chachaHint
      || obs.xorOps || obs.nameHint;

    // 2. AES (ECB / CBC / CTR / GCM).
    let recovered = false;
    if (obs.cipherApi || obs.aesMode !== null || obs.gcmHint) {
      const keys = aesKeyCandidates(obs, payload.literal);
      const modes: ('CBC' | 'ECB' | 'CTR' | 'GCM')[] = [];
      const known = obs.aesMode === 'ECB' || obs.aesMode === 'CBC' || obs.aesMode === 'CTR' || obs.aesMode === 'GCM'
        ? obs.aesMode : null;
      const preferred: ('CBC' | 'ECB' | 'CTR' | 'GCM')[] = known ? [known] : ['CBC', 'ECB', 'CTR', 'GCM'];
      for (const m of [...preferred, 'CBC', 'ECB', 'CTR', 'GCM'] as const) {
        if (!modes.includes(m)) modes.push(m);
      }
      const ivs16 = nonceCandidates(obs, 16, payload.literal);
      const nonces12 = nonceCandidates(obs, 12, payload.literal);
      for (const k of keys) {
        for (const mode of modes) {
          let plain: string | null = null;
          let modeLabel: string = mode;
          if (mode === 'ECB') {
            const out = aesDecrypt(k.bytes, 'ECB', payload.bytes);
            plain = out ? unpadAndRead(out) : null;
          } else if (mode === 'CBC') {
            for (const iv of ivs16) {
              const out = aesDecrypt(k.bytes, 'CBC', payload.bytes, iv);
              const text = out ? unpadAndRead(out) : null;
              if (text) { plain = text; modeLabel = iv.some((b) => b !== 0) ? 'CBC (literal IV)' : 'CBC (zero IV)'; break; }
            }
            if (!plain && payload.bytes.length >= 32) {
              const out = aesDecrypt(k.bytes, 'CBC', payload.bytes.subarray(16), payload.bytes.subarray(0, 16));
              const text = out ? unpadAndRead(out) : null;
              if (text) { plain = text; modeLabel = 'CBC (prefix IV)'; }
            }
          } else if (mode === 'CTR') {
            for (const iv of ivs16) {
              const out = aesDecrypt(k.bytes, 'CTR', payload.bytes, iv);
              const text = out ? readableText(out) : null;
              if (text) { plain = text; modeLabel = 'CTR'; break; }
            }
          } else {
            for (const nonce of nonces12) {
              const out = aesGcmDecrypt(k.bytes, nonce, payload.bytes);
              const text = out ? readableText(out) : null;
              if (text) { plain = text; modeLabel = 'GCM'; break; }
            }
            if (!plain && payload.bytes.length >= 28) {
              const out = aesGcmDecrypt(k.bytes, payload.bytes.subarray(0, 12), payload.bytes.subarray(12));
              const text = out ? readableText(out) : null;
              if (text) { plain = text; modeLabel = 'GCM (prefix nonce)'; }
            }
          }
          if (!plain) continue;
          const op = `${prefix}AES-${k.bytes.length * 8}-${modeLabel}`;
          addFlow({
            methodKey: key, methodLabel: baseLabel, confidence: 'high',
            kind: payload.encoding === 'bytes' ? 'aes' : 'mixed',
            input: inputLabel, output: plain,
            steps: [step('input', inputLabel), step('key', k.label), step('operation', op), step('output', plain)],
          });
          recovered = true;
          break;
        }
        if (recovered) break;
      }
    }
    if (recovered) continue;

    // 3. RC4.
    if (obs.rc4Hint) {
      for (const k of keyList) {
        const plainBytes = rc4(payload.bytes, k.bytes);
        const plain = readableText(plainBytes);
        if (!plain) continue;
        addFlow({
          methodKey: key, methodLabel: baseLabel, confidence: 'high',
          kind: payload.encoding === 'bytes' ? 'rc4' : 'mixed',
          input: inputLabel, output: plain,
          steps: [step('input', inputLabel), step('key', k.label), step('operation', `${prefix}RC4`), step('output', plain)],
        });
        recovered = true;
        break;
      }
    }
    if (recovered) continue;

    // 4. ChaCha20 (zero nonce, 32-byte key or SHA-256 of a key literal).
    if (obs.chachaHint) {
      const zero = new Uint8Array(12);
      for (const k of keyList) {
        const variants: { label: string; key: Uint8Array }[] = [{ label: `sha256(${k.label})`, key: sha256(k.bytes) }];
        if (k.bytes.length === 32) variants.push({ label: `raw(${k.label})`, key: k.bytes });
        for (const v of variants) {
          const out = chacha20(v.key, zero, payload.bytes);
          const plain = out ? readableText(out) : null;
          if (!plain) continue;
          addFlow({
            methodKey: key, methodLabel: baseLabel, confidence: 'high',
            kind: payload.encoding === 'bytes' ? 'unknown' : 'mixed',
            input: inputLabel, output: plain,
            steps: [step('input', inputLabel), step('key', v.label), step('operation', `${prefix}ChaCha20`), step('output', plain)],
          });
          recovered = true;
          break;
        }
        if (recovered) break;
      }
    }
    if (recovered) continue;

    // 5. XOR with a literal key, then with a recovered short repeating key.
    if (obs.xorOps || obs.nameHint || keyList.length > 0) {
      for (const k of keyList) {
        const plainBytes = xorBytes(payload.bytes, k.bytes);
        const plain = readableText(plainBytes);
        if (!plain) continue;
        addFlow({
          methodKey: key, methodLabel: baseLabel, confidence: 'high',
          kind: payload.encoding === 'bytes' ? 'xor' : 'mixed',
          input: inputLabel, output: plain,
          steps: [step('input', inputLabel), step('key', k.label), step('operation', `${prefix}XOR`), step('output', plain)],
        });
        recovered = true;
        break;
      }
      if (!recovered && obs.xorOps) {
        const found = xorRecover(payload.bytes);
        if (found) {
          const plain = readableText(found.plaintext);
          if (plain) {
            addFlow({
              methodKey: key, methodLabel: baseLabel, confidence: 'high',
              kind: payload.encoding === 'bytes' ? 'xor' : 'mixed',
              input: inputLabel, output: plain,
              steps: [
                step('input', inputLabel),
                step('key', `recovered("${snippet(found.keyText, 28)}")`),
                step('operation', `${prefix}XOR (${found.keyLength} bytes)`),
                step('output', plain),
              ],
            });
            recovered = true;
          }
        }
      }
    }
    if (recovered) continue;

    // 5b. Unresolved: keep a descriptive flow when there is a payload and a decrypt-like hint.
    if (hasCipherHint) {
      const kind: DecryptFlowKind = payload.encoding === 'bytes'
        ? (obs.cipherApi || obs.aesMode ? 'aes' : obs.rc4Hint ? 'rc4' : obs.xorOps ? 'xor' : 'unknown')
        : 'mixed';
      const steps: DecryptFlowStep[] = [step('input', inputLabel)];
      const firstKey = keyList[0]?.label ?? aesKeyCandidates(obs, payload.literal)[0]?.label;
      if (firstKey) steps.push(step('key', firstKey));
      if (operationText) steps.push(step('operation', `${prefix}${operationText}`));
      steps.push(step('note', 'No literal output could be recovered; data or key material may come from parameters, fields or runtime state.'));
      addFlow({
        methodKey: key, methodLabel: baseLabel, confidence: 'medium', kind,
        input: inputLabel, steps,
      });
    }
  }

  if (flows.length === 0 && operationText) {
    // Operation hints without a literal payload: still describe the suspected decrypt chain.
    const kind: DecryptFlowKind = obs.cipherApi || obs.aesMode ? 'aes' : obs.rc4Hint ? 'rc4' : obs.xorOps ? 'xor'
      : obs.base64Api ? 'base64' : obs.hexApi ? 'hex' : 'unknown';
    const steps: DecryptFlowStep[] = [step('operation', operationText)];
    const firstKey = xorKeyCandidates(obs)[0]?.label ?? aesKeyCandidates(obs)[0]?.label;
    if (firstKey) steps.push(step('key', firstKey));
    steps.push(step('note', 'No literal payload was found in this method; the input may come from parameters or fields.'));
    addFlow({
      methodKey: key, methodLabel: baseLabel, confidence: 'low', kind, steps,
    });
  }
  return flows;
}

/** Traces decrypt-like flows in one method; returns [] when no such flow exists. */
export function traceDecryptFlows(dex: DexFile, method: DexMethod): DecryptFlow[] {
  const obs = observe(dex, method);
  if (!obs) return [];
  return buildFlows(obs, method);
}
