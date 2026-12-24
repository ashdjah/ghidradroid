import { describe, expect, it } from 'vitest';
import { BEHAVIOR_RULES } from '../src/core/method-summary-rules';
import {
  buildRuleDictionary, filterRules, foldForSearch, summarizeRules, type RuleDictionaryEntry,
} from '../src/core/rule-dictionary';

const entries = buildRuleDictionary('tr');

describe('rule dictionary', () => {
  it('builds one localized entry for every behavior rule', () => {
    expect(BEHAVIOR_RULES.length).toBeGreaterThan(0);
    expect(entries).toHaveLength(BEHAVIOR_RULES.length);
    expect(entries.every((entry) => entry.title.length > 0 && entry.detail.length > 0)).toBe(true);
    expect(entries.every((entry) => entry.hasMatch)).toBe(true);
  });

  it('has unique rule ids', () => {
    const ids = entries.map((entry) => entry.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('localizes titles and details for Turkish and English', () => {
    const en = buildRuleDictionary('en');
    expect(en).toHaveLength(entries.length);
    const firstRule = BEHAVIOR_RULES[0];
    expect(entries[0].title).toBe(firstRule.title.tr);
    expect(en[0].title).toBe(firstRule.title.en);
    expect(entries[0].detail).toBe(firstRule.detail.tr);
    expect(en[0].detail).toBe(firstRule.detail.en);
  });

  it('summarizes counts per severity', () => {
    const summary = summarizeRules(entries);
    expect(summary.total).toBe(entries.length);
    expect(summary.high + summary.suspicious + summary.caution).toBe(summary.total);
    for (const level of ['high', 'suspicious', 'caution'] as const) {
      expect(summary[level]).toBe(entries.filter((entry) => entry.severity === level).length);
    }
  });

  it('filters by severity and combines it with the query', () => {
    const high = filterRules(entries, '', 'high');
    expect(high.length).toBe(summarizeRules(entries).high);
    expect(high.every((entry) => entry.severity === 'high')).toBe(true);
    const combined = filterRules(entries, 'yükleme', 'high');
    expect(combined.every((entry) => entry.severity === 'high')).toBe(true);
    expect(combined.length).toBeLessThanOrEqual(high.length);
    expect(filterRules(entries, '', 'all')).toHaveLength(entries.length);
  });

  it('matches titles and details with Turkish characters and case folding', () => {
    const sample = filterRules(entries, 'yükleme', 'all');
    expect(sample.length).toBeGreaterThan(0);
    expect(filterRules(entries, 'YÜKLEME', 'all')).toHaveLength(sample.length);
    expect(filterRules(entries, 'yukleme', 'all')).toHaveLength(sample.length);
    expect(foldForSearch('İÇERİK IŞIK')).toBe('icerik isik');
  });

  it('matches rule ids, detail text and multiple tokens', () => {
    const rule = entries[0];
    const byId = filterRules(entries, rule.id.toUpperCase(), 'all');
    expect(byId.some((entry) => entry.id === rule.id)).toBe(true);
    const detailWord = rule.detail.split(/\s+/).find((word) => word.length > 5) ?? '';
    expect(detailWord.length).toBeGreaterThan(0);
    const byDetail = filterRules(entries, detailWord, 'all');
    expect(byDetail.some((entry) => entry.id === rule.id)).toBe(true);
    const multi = filterRules(entries, `${rule.id} ${detailWord}`, 'all');
    expect(multi.some((entry) => entry.id === rule.id)).toBe(true);
  });

  it('returns an empty list for an unmatched query and handles an empty query', () => {
    expect(filterRules(entries, '', 'all')).toHaveLength(entries.length);
    expect(filterRules(entries, '   ', 'all')).toHaveLength(entries.length);
    expect(filterRules(entries, 'zzzz-no-such-rule-zzzz', 'all')).toEqual([]);
    const manual: RuleDictionaryEntry[] = [
      { id: 'a', severity: 'caution', title: 'Örnek Kural', detail: 'Açıklama', covers: [], hasMatch: true },
      { id: 'b', severity: 'high', title: 'Other rule', detail: 'Detail', covers: ['network'], hasMatch: false },
    ];
    expect(filterRules(manual, '', 'high')).toEqual([manual[1]]);
    expect(filterRules(manual, 'ornek', 'all')).toEqual([manual[0]]);
    expect(summarizeRules(manual)).toEqual({ total: 2, high: 1, suspicious: 0, caution: 1 });
  });
});
