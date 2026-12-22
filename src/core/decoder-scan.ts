/**
 * Turns decoder results into scanner findings so decrypted secrets raise the
 * risk score and appear on the Scan tab like any other heuristic indicator.
 */

import type { ScanFinding, ScanReport, ScanSeverity } from './scan';
import type { DecodedItem, DecoderReport } from './decoder';
import { formatNumber, getLocale, translate, type Locale } from '../i18n/locale';
import { decoderChain, decoderLabel, decoderReason } from '../i18n/decoder-text';

const SEVERITY_ORDER: Record<ScanSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEVERITY_WEIGHT: Record<ScanSeverity, number> = { critical: 40, high: 20, medium: 8, low: 3, info: 0 };
const MAX_EVIDENCE = 12;
const CRYPTO_ID_RE = /^(?:aes|des|3des|rc4|blowfish|chacha20|rsa|cipher)/;

function clip(text: string, max: number): string {
  const clean = text.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

function evidenceLine(item: DecodedItem, locale: Locale): string {
  const scheme = item.chain.length > 0 ? decoderChain(locale, item.chain) : decoderLabel(locale, item.algorithm);
  const key = item.key ? ` · ${item.key}` : '';
  if (item.kind === 'hash') {
    const reason = item.suspicious && item.reason ? ` — ${decoderReason(locale, item.reason)}` : '';
    return `[${decoderLabel(locale, item.algorithm)}] ${clip(item.value ?? '', 80)} → "${clip(item.matchedHash ?? '', 120)}"${reason}`;
  }
  if (item.kind === 'decoded') {
    let reason = '';
    if (item.suspicious && item.reason) {
      const indicators = item.indicators.length > 0 ? `: ${item.indicators.join(', ')}` : '';
      reason = ` — ${decoderReason(locale, item.reason)}${indicators}`;
    }
    return `[${scheme}${key}] ${clip(item.source, 90)} → "${clip(item.value ?? '', 140)}"${reason}`;
  }
  const method = item.method ? `${clip(item.method, 80)} · ` : '';
  return `[${scheme}] ${method}${item.source}`;
}

function highestSeverity(items: readonly DecodedItem[]): ScanSeverity {
  let best: ScanSeverity = 'low';
  for (const item of items) {
    if (SEVERITY_ORDER[item.severity] < SEVERITY_ORDER[best]) best = item.severity;
  }
  return best;
}

/**
 * Adds decoder findings to a scan report and recomputes its stats, risk score
 * and verdict with the same weights and thresholds as scanFile().
 */
export function mergeDecoderFindings(
  report: ScanReport,
  decode: DecoderReport | undefined,
  locale: Locale = getLocale(),
): ScanReport {
  if (!decode) return report;
  const suspiciousItems = decode.items.filter((i) => i.suspicious);
  const benignItems = decode.items.filter((i) => (i.kind === 'decoded' || i.kind === 'hash') && !i.suspicious);
  const unresolvedItems = decode.items.filter((i) => i.kind === 'encrypted');
  const decodedValues = decode.decodedCount + decode.matchedHashCount;
  const detected = decode.detected.length > 0
    ? decode.detected.slice(0, 6).map((id) => decoderLabel(locale, id)).join(', ')
    : decoderLabel(locale, 'unknown');
  const extra: ScanFinding[] = [];

  if (decode.threatCount > 0) {
    const severity = suspiciousItems.length > 0 ? highestSeverity(suspiciousItems) : 'high';
    const evidence = suspiciousItems.slice(0, MAX_EVIDENCE).map((item) => evidenceLine(item, locale));
    extra.push({
      id: 'decoder-hidden-threats',
      title: translate(locale, 'decoder.finding.threats.title'),
      severity,
      category: 'obfuscation',
      detail: translate(locale, 'decoder.finding.threats.detail', {
        values: formatNumber(decodedValues, locale),
        threats: formatNumber(decode.threatCount, locale),
        methods: detected,
      }),
      evidence,
      evidenceTotal: Math.max(decode.threatCount, evidence.length),
    });
  }

  const benignCount = Math.max(0, decodedValues - decode.threatCount);
  if (benignCount > 0) {
    const evidence = benignItems.slice(0, MAX_EVIDENCE).map((item) => evidenceLine(item, locale));
    extra.push({
      id: 'decoder-decoded',
      title: translate(locale, 'decoder.finding.benign.title'),
      severity: 'low',
      category: 'obfuscation',
      detail: translate(locale, 'decoder.finding.benign.detail', {
        count: formatNumber(benignCount, locale),
        methods: detected,
      }),
      evidence,
      evidenceTotal: Math.max(benignCount, evidence.length),
    });
  }

  if (decode.unresolvedCount > 0 && unresolvedItems.length > 0) {
    const strongCrypto = decode.detected.some((id) => CRYPTO_ID_RE.test(id));
    const evidence = unresolvedItems.slice(0, MAX_EVIDENCE).map((item) => evidenceLine(item, locale));
    extra.push({
      id: 'decoder-unresolved',
      title: translate(locale, 'decoder.finding.unresolved.title'),
      severity: strongCrypto ? 'medium' : 'low',
      category: 'obfuscation',
      detail: translate(locale, 'decoder.finding.unresolved.detail', {
        count: formatNumber(decode.unresolvedCount, locale),
        methods: detected,
      }),
      evidence,
      evidenceTotal: Math.max(decode.unresolvedCount, evidence.length),
    });
  }

  if (extra.length === 0) return report;

  const findings = [...report.findings, ...extra].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.title.localeCompare(b.title, locale),
  );
  const stats = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: findings.length };
  let risk = 0;
  for (const f of findings) {
    stats[f.severity]++;
    risk += SEVERITY_WEIGHT[f.severity];
  }
  risk = Math.min(100, risk);
  const verdict = stats.critical > 0 || risk >= 50
    ? 'dangerous'
    : risk >= 16 ? 'suspicious' : risk > 0 ? 'low' : 'clean';
  return { ...report, findings, stats, riskScore: risk, verdict };
}
