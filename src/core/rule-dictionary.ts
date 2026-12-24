/**
 * Search and summary helpers for the heuristic rule dictionary.
 * Entries are resolved for one locale and read from the live rule table.
 */

import { getLocale, type Locale } from '../i18n/locale';
import { BEHAVIOR_RULES, type SignalSeverity } from './method-summary-rules';

export type RuleSeverityFilter = SignalSeverity | 'all';

export interface RuleDictionaryEntry {
  id: string;
  severity: SignalSeverity;
  title: string;
  detail: string;
  covers: string[];
  hasMatch: boolean;
}

export interface RuleSummary {
  total: number;
  high: number;
  suspicious: number;
  caution: number;
}

export const RULE_SEVERITY_ORDER: readonly SignalSeverity[] = ['high', 'suspicious', 'caution'];

/** Builds the localized dictionary from the current BEHAVIOR_RULES table. */
export function buildRuleDictionary(locale: Locale = getLocale()): RuleDictionaryEntry[] {
  return BEHAVIOR_RULES.map((rule) => ({
    id: rule.id,
    severity: rule.severity,
    title: rule.title[locale],
    detail: rule.detail[locale],
    covers: rule.covers ? [...rule.covers] : [],
    hasMatch: typeof rule.match === 'function',
  }));
}

/** Turkish-aware, diacritic-insensitive search fold. */
export function foldForSearch(value: string): string {
  return value
    .toLocaleLowerCase('tr')
    .replace(/ı/g, 'i')
    .replace(/İ/g, 'i')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Filters entries by severity and a free-text query. Every whitespace-separated
 * token must match the title, detail or rule id.
 */
export function filterRules(
  entries: readonly RuleDictionaryEntry[],
  query: string,
  severity: RuleSeverityFilter = 'all',
): RuleDictionaryEntry[] {
  const tokens = foldForSearch(query).split(' ').filter(Boolean);
  return entries.filter((entry) => {
    if (severity !== 'all' && entry.severity !== severity) return false;
    if (tokens.length === 0) return true;
    const haystack = foldForSearch(`${entry.title} ${entry.detail} ${entry.id}`);
    return tokens.every((token) => haystack.includes(token));
  });
}

/** Counts rules per severity tier. */
export function summarizeRules(entries: readonly RuleDictionaryEntry[]): RuleSummary {
  const summary: RuleSummary = { total: entries.length, high: 0, suspicious: 0, caution: 0 };
  for (const entry of entries) summary[entry.severity]++;
  return summary;
}
