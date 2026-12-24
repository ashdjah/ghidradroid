/**
 * Localized display text for decoder scheme ids, threat reasons and notes.
 * Scheme ids are stable canonical identifiers produced by src/core/decoder.ts.
 */

import type { Locale } from './locale';
import type { ThreatReason } from '../core/decoder';

interface Pair { tr: string; en: string }

const LABELS: Record<string, Pair> = {
  // Cipher / encoding hints from strings, API tables and hash shapes.
  'aes': { tr: 'AES', en: 'AES' },
  'aes-cbc': { tr: 'AES-CBC', en: 'AES-CBC' },
  'aes-ecb': { tr: 'AES-ECB', en: 'AES-ECB' },
  'aes-ctr': { tr: 'AES-CTR', en: 'AES-CTR' },
  'aes-gcm': { tr: 'AES-GCM', en: 'AES-GCM' },
  'aes-cfb': { tr: 'AES-CFB', en: 'AES-CFB' },
  'aes-ofb': { tr: 'AES-OFB', en: 'AES-OFB' },
  'des': { tr: 'DES', en: 'DES' },
  '3des': { tr: '3DES', en: '3DES' },
  'rc4': { tr: 'RC4', en: 'RC4' },
  'blowfish': { tr: 'Blowfish', en: 'Blowfish' },
  'chacha20': { tr: 'ChaCha20', en: 'ChaCha20' },
  'rsa': { tr: 'RSA', en: 'RSA' },
  'pbkdf2': { tr: 'PBKDF2', en: 'PBKDF2' },
  'xor': { tr: 'XOR', en: 'XOR' },
  'cipher': { tr: 'Kripto API (Cipher)', en: 'Crypto API (Cipher)' },
  'messagedigest': { tr: 'MessageDigest (hash API)', en: 'MessageDigest (hash API)' },
  'md5': { tr: 'MD5 (hash)', en: 'MD5 (hash)' },
  'sha1': { tr: 'SHA-1 (hash)', en: 'SHA-1 (hash)' },
  'sha256': { tr: 'SHA-256 (hash)', en: 'SHA-256 (hash)' },
  'sha512': { tr: 'SHA-512 (hash)', en: 'SHA-512 (hash)' },
  // Decoded value schemes.
  'base64': { tr: 'Base64', en: 'Base64' },
  'base64-custom': { tr: 'Base64 (özel alfabe)', en: 'Base64 (custom alphabet)' },
  'rsa-public': { tr: 'RSA açık anahtarı', en: 'RSA public key' },
  'ec-public': { tr: 'EC açık anahtarı', en: 'EC public key' },
  'ed-public': { tr: 'Ed25519 açık anahtarı', en: 'Ed25519 public key' },
  'public-key': { tr: 'Açık anahtar (X.509)', en: 'Public key (X.509)' },
  'rsa-private': { tr: 'RSA özel anahtarı', en: 'RSA private key' },
  'ec-private': { tr: 'EC özel anahtarı', en: 'EC private key' },
  'private-key': { tr: 'Özel anahtar (PKCS#8)', en: 'Private key (PKCS#8)' },
  'x509-cert': { tr: 'X.509 sertifikası', en: 'X.509 certificate' },
  'base64url': { tr: 'Base64URL', en: 'Base64URL' },
  'hex': { tr: 'Hex', en: 'Hex' },
  'url': { tr: 'URL kodlaması', en: 'URL encoding' },
  'rot13': { tr: 'ROT13', en: 'ROT13' },
  'rot47': { tr: 'ROT47', en: 'ROT47' },
  'reverse': { tr: 'Ters çevirme', en: 'Reversed text' },
  'xor-single': { tr: 'XOR (tek bayt)', en: 'XOR (single byte)' },
  'xor-key': { tr: 'XOR (anahtarlı)', en: 'XOR (keyed)' },
  'xor-multi': { tr: 'XOR (çok baytlı, kurtarılan anahtar)', en: 'XOR (multi-byte, recovered key)' },
  'aes-128-ecb': { tr: 'AES-128-ECB', en: 'AES-128-ECB' },
  'aes-192-ecb': { tr: 'AES-192-ECB', en: 'AES-192-ECB' },
  'aes-256-ecb': { tr: 'AES-256-ECB', en: 'AES-256-ECB' },
  'aes-128-cbc': { tr: 'AES-128-CBC', en: 'AES-128-CBC' },
  'aes-192-cbc': { tr: 'AES-192-CBC', en: 'AES-192-CBC' },
  'aes-256-cbc': { tr: 'AES-256-CBC', en: 'AES-256-CBC' },
  'aes-128-ctr': { tr: 'AES-128-CTR', en: 'AES-128-CTR' },
  'aes-128-gcm': { tr: 'AES-128-GCM', en: 'AES-128-GCM' },
  'aes-192-gcm': { tr: 'AES-192-GCM', en: 'AES-192-GCM' },
  'aes-256-gcm': { tr: 'AES-256-GCM', en: 'AES-256-GCM' },
  'aes-192-ctr': { tr: 'AES-192-CTR', en: 'AES-192-CTR' },
  'aes-256-ctr': { tr: 'AES-256-CTR', en: 'AES-256-CTR' },
  'hash-md5': { tr: 'MD5 (hash eşleşmesi)', en: 'MD5 (hash match)' },
  'hash-sha1': { tr: 'SHA-1 (hash eşleşmesi)', en: 'SHA-1 (hash match)' },
  'hash-sha256': { tr: 'SHA-256 (hash eşleşmesi)', en: 'SHA-256 (hash match)' },
  'hash-sha512': { tr: 'SHA-512 (hash)', en: 'SHA-512 (hash)' },
  'unknown': { tr: 'Bilinmeyen şifreli veri', en: 'Unknown encrypted data' },
};

const REASONS: Record<ThreatReason, Pair> = {
  url: { tr: 'Gizli ağ adresi', en: 'Hidden network address' },
  command: { tr: 'Komut çalıştırma göstergesi', en: 'Command execution indicator' },
  root: { tr: 'Root veya analiz önleme göstergesi', en: 'Root or anti-analysis indicator' },
  'dynamic-code': { tr: 'Dinamik kod yükleme göstergesi', en: 'Dynamic code loading indicator' },
  sms: { tr: 'SMS API göstergesi', en: 'SMS API indicator' },
  accessibility: { tr: 'Erişilebilirlik API göstergesi', en: 'Accessibility API indicator' },
  'device-id': { tr: 'Cihaz kimliği API göstergesi', en: 'Device identifier API indicator' },
  'private-key': { tr: 'Gömülü özel anahtar', en: 'Embedded private key' },
};

const NOTES: Record<string, Pair> = {
  truncated: {
    tr: 'Aday sayısı büyük dosya için sınırlandı.',
    en: 'The candidate count was capped for this large file.',
  },
  'keys-missing': {
    tr: 'Şifreleme yöntemi algılandı ancak anahtar bulunamadı; hiçbir değer çözülemedi.',
    en: 'An encryption scheme was detected but no key was found; no value could be decoded.',
  },
  unresolved: {
    tr: 'Çözülemeyen şifreli adaylar var.',
    en: 'Some encrypted candidates could not be decoded.',
  },
  'no-candidates': {
    tr: 'Çözülecek şifreli veya kodlanmış aday bulunamadı.',
    en: 'No encrypted or encoded candidates were found.',
  },
};

export function decoderLabel(locale: Locale, id: string): string {
  const pair = LABELS[id];
  return pair ? pair[locale] : id;
}

export function decoderChain(locale: Locale, chain: readonly string[]): string {
  if (chain.length === 0) return decoderLabel(locale, 'unknown');
  return chain.map((id) => decoderLabel(locale, id)).join(' → ');
}

export function decoderReason(locale: Locale, reason: ThreatReason): string {
  return REASONS[reason][locale];
}

export function decoderNote(locale: Locale, code: string): string {
  const pair = NOTES[code];
  return pair ? pair[locale] : code;
}

export function decoderDetectedList(locale: Locale, ids: readonly string[]): string {
  return ids.map((id) => decoderLabel(locale, id)).join(', ');
}
