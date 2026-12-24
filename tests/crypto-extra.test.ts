import { describe, expect, it } from 'vitest';
import {
  aesGcmDecrypt, base64CustomDecode, bytesToHex, chacha20, hexToBytes, isCustomBase64Alphabet,
  xorRecover, xorBytes,
} from '../src/core/decoder-crypto';

const te = (s: string): Uint8Array => new TextEncoder().encode(s);
const td = (b: Uint8Array): string => new TextDecoder().decode(b);

describe('AES-GCM', () => {
  it('decrypts the NIST SP 800-38D empty-plaintext and AAD test vectors', () => {
    // Test case 1: key = 0^128, IV = 0^96, empty plaintext, empty AAD.
    const key1 = new Uint8Array(16);
    const nonce1 = new Uint8Array(12);
    const tag1 = hexToBytes('58e2fccefa7e3061367f1d57a4e7455a')!;
    expect(aesGcmDecrypt(key1, nonce1, tag1)).toEqual(new Uint8Array(0));

    // Test case 2: one all-zero plaintext block.
    const ct2 = hexToBytes('0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf')!;
    expect(aesGcmDecrypt(key1, nonce1, ct2)).toEqual(new Uint8Array(16));

    // Test case 4: with AAD, 60-byte plaintext.
    const key4 = hexToBytes('feffe9928665731c6d6a8f9467308308')!;
    const nonce4 = hexToBytes('cafebabefacedbaddecaf888')!;
    const aad4 = hexToBytes('feedfacedeadbeeffeedfacedeadbeefabaddad2')!;
    const pt4 = hexToBytes(
      'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72' +
      '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
    )!;
    const ct4 = hexToBytes(
      '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e' +
      '21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47',
    )!;
    expect(bytesToHex(aesGcmDecrypt(key4, nonce4, ct4, aad4)!)).toBe(bytesToHex(pt4));
    expect(aesGcmDecrypt(key4, nonce4, ct4)).toBeNull();
  });

  it('rejects a tampered tag or ciphertext and accepts 192/256-bit keys', () => {
    const key = hexToBytes('000102030405060708090a0b0c0d0e0f')!;
    const nonce = hexToBytes('101112131415161718191a1b1c1d1e1f'.slice(0, 24))!;
    const tag = hexToBytes('58e2fccefa7e3061367f1d57a4e7455a')!;
    const tamperedTag = tag.slice();
    tamperedTag[15] ^= 1;
    expect(aesGcmDecrypt(key, nonce, tamperedTag)).toBeNull();
    const wrongNonce = nonce.slice();
    wrongNonce[0] ^= 1;
    expect(aesGcmDecrypt(new Uint8Array(16), new Uint8Array(12), tag)).not.toBeNull();
    expect(aesGcmDecrypt(new Uint8Array(16), wrongNonce, tag)).toBeNull();
    expect(aesGcmDecrypt(new Uint8Array(24), new Uint8Array(12), tag)).toBeNull();
    expect(aesGcmDecrypt(new Uint8Array(32), new Uint8Array(12), tag)).toBeNull();
    expect(aesGcmDecrypt(key, new Uint8Array(16), tag)).toBeNull();
  });
});

describe('ChaCha20', () => {
  it('matches the RFC 8439 section 2.4.2 test vector', () => {
    const key = hexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')!;
    const nonce = hexToBytes('000000000000004a00000000')!;
    const plain = te("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
    const expected =
      '6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b' +
      'f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8' +
      '07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736' +
      '5af90bbf74a35be6b40b8eedf2785e42874d';
    const cipher = chacha20(key, nonce, plain);
    expect(cipher).not.toBeNull();
    expect(bytesToHex(cipher!)).toBe(expected);
    expect(td(chacha20(key, nonce, cipher!)!)).toBe(td(plain));
    expect(chacha20(key, nonce, new Uint8Array(0))).toEqual(new Uint8Array(0));
    expect(chacha20(key.slice(0, 16), nonce, plain)).toBeNull();
    expect(chacha20(key, nonce.slice(0, 8), plain)).toBeNull();
  });
});

describe('multi-byte XOR recovery', () => {
  it('recovers a repeating key of 2..8 bytes from printable plaintext', () => {
    for (const keyText of ['K3', 'K3y!', 's3cr3tK']) {
      const plain = te('http://203.0.113.88/multi/panel.php?x=1');
      const key = te(keyText);
      const cipher = xorBytes(plain, key);
      const hit = xorRecover(cipher);
      expect(hit, keyText).not.toBeNull();
      expect(hit!.keyLength).toBe(key.length);
      expect(bytesToHex(hit!.key)).toBe(bytesToHex(key));
      expect(bytesToHex(hit!.plaintext)).toBe(bytesToHex(plain));
      expect(hit!.keyText).toBe(keyText);
    }
    const single = xorRecover(xorBytes(te('http://203.0.113.88/single'), te('Z')));
    expect(single === null || single.keyLength >= 2).toBe(true);
    expect(xorRecover(te('plain readable text with no encryption at all at all'))).toBeNull();
    expect(xorRecover(new Uint8Array(0))).toBeNull();
  });
});

describe('custom-alphabet Base64', () => {
  it('detects and decodes a shuffled 64-character alphabet', () => {
    const alphabet = 'ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/';
    expect(isCustomBase64Alphabet(alphabet)).toBe(true);
    expect(isCustomBase64Alphabet('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/')).toBe(false);
    expect(isCustomBase64Alphabet('A'.repeat(64))).toBe(false);
    const standard = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const encoded = 'aGVsbG8gd29ybGQ=';
    const custom = [...encoded].map((ch) => {
      const idx = standard.indexOf(ch);
      return idx < 0 ? ch : alphabet[idx];
    }).join('');
    expect(custom).not.toBe(encoded);
    const decoded = base64CustomDecode(custom, alphabet);
    expect(decoded).not.toBeNull();
    expect(td(decoded!)).toBe('hello world');
    expect(base64CustomDecode('not valid!', alphabet)).toBeNull();
    expect(base64CustomDecode('', alphabet)).toBeNull();
  });
});
