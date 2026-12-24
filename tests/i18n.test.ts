import { afterEach, describe, expect, it } from 'vitest';
import {
  detectLocale, formatNumber, getLocale, normalizeLocale, setLocale, translate,
} from '../src/i18n/locale';
import { messages } from '../src/i18n/messages';
import * as app from '../src/i18n/messages/app';
import * as analyze from '../src/i18n/messages/analyze';
import * as scanui from '../src/i18n/messages/scanui';
import * as landing from '../src/i18n/messages/landing';
import * as overview from '../src/i18n/messages/overview';
import * as sidebar from '../src/i18n/messages/sidebar';
import * as code from '../src/i18n/messages/code';
import * as hex from '../src/i18n/messages/hex';
import * as strings from '../src/i18n/messages/strings';
import * as core from '../src/i18n/messages/core';
import * as settings from '../src/i18n/messages/settings';
import * as report from '../src/i18n/messages/report';
import * as compare from '../src/i18n/messages/compare';
import * as ai from '../src/i18n/messages/ai';

afterEach(() => {
  setLocale('tr');
});

describe('locale detection', () => {
  it('maps supported language tags and ignores unsupported ones', () => {
    expect(normalizeLocale('tr-TR')).toBe('tr');
    expect(normalizeLocale('TR')).toBe('tr');
    expect(normalizeLocale('tr_TR')).toBe('tr');
    expect(normalizeLocale('en-US')).toBe('en');
    expect(normalizeLocale('en')).toBe('en');
    expect(normalizeLocale('de-DE')).toBeNull();
    expect(normalizeLocale('')).toBeNull();
    expect(normalizeLocale(null)).toBeNull();
  });

  it('follows the device preference order and falls back to English', () => {
    expect(detectLocale(['tr-TR', 'en-US'])).toBe('tr');
    expect(detectLocale(['en-US', 'tr-TR'])).toBe('en');
    expect(detectLocale(['de-DE', 'tr-TR'])).toBe('tr');
    expect(detectLocale(['de-DE', 'fr-FR'])).toBe('en');
    expect(detectLocale([])).toBe('en');
    expect(detectLocale([''])).toBe('en');
  });
});

describe('message catalogs', () => {
  const domains = { app, analyze, scanui, landing, overview, sidebar, code, hex, strings, core, settings, report, compare, ai };

  it('has matching, non-empty Turkish and English entries in every domain', () => {
    for (const [name, domain] of Object.entries(domains)) {
      const trKeys = Object.keys(domain.tr).sort();
      const enKeys = Object.keys(domain.en).sort();
      expect(enKeys, name).toEqual(trKeys);
      for (const key of trKeys) {
        const trValue = (domain.tr as Record<string, string>)[key];
        const enValue = (domain.en as Record<string, string>)[key];
        expect(trValue.trim().length, `${name}.${key} (tr)`).toBeGreaterThan(0);
        expect(enValue.trim().length, `${name}.${key} (en)`).toBeGreaterThan(0);
      }
    }
  });

  it('does not define the same key in more than one domain', () => {
    const seen = new Map<string, string>();
    for (const [name, domain] of Object.entries(domains)) {
      for (const key of Object.keys(domain.tr)) {
        expect(seen.get(key), key).toBeUndefined();
        seen.set(key, name);
      }
    }
    expect(Object.keys(messages.tr).sort()).toEqual([...seen.keys()].sort());
    expect(Object.keys(messages.en).sort()).toEqual([...seen.keys()].sort());
  });

  it('starts in Turkish by default and translates with placeholders', () => {
    expect(getLocale()).toBe('tr');
    expect(translate('tr', 'analyze.readingFile')).toBe('Dosya okunuyor');
    expect(translate('en', 'analyze.readingFile')).toBe('Reading file');
    expect(translate('tr', 'app.loadedWarn', { name: 'demo.apk', format: 'APK', count: 2 }))
      .toBe('demo.apk açıldı · APK · 2 uyarı');
    expect(translate('en', 'analyze.decodeDetail', { list: 'AES-CBC', done: 1, total: 3 }))
      .toBe('AES-CBC · 1/3 candidates');
    expect(translate('en', 'analyze.readingFile', { unused: 'x' })).toBe('Reading file');
    expect(translate('en', 'analyze.decodeDetail', { list: 'X' })).toContain('{done}');
    setLocale('en');
    expect(getLocale()).toBe('en');
  });

  it('formats numbers with the locale separator', () => {
    expect(formatNumber(1234, 'tr')).toBe('1.234');
    expect(formatNumber(1234, 'en')).toBe('1,234');
  });
});
