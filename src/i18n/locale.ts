/**
 * App locale detection and lookup.
 *
 * The locale follows the device language: Turkish for `tr*`, English for
 * everything else. The Android WebView exposes the device locale through
 * `navigator.languages` / `navigator.language`, the same way other apps see it.
 */

import { messages, type MessageKey } from './messages';

export type Locale = 'tr' | 'en';
export type MessageVars = Record<string, string | number>;
export { type MessageKey };

/** Maps a BCP-47 language tag to a supported locale, or null when unsupported. */
export function normalizeLocale(tag: string | null | undefined): Locale | null {
  if (!tag) return null;
  const lower = tag.trim().toLowerCase().replace(/_/g, '-');
  if (lower === 'tr' || lower.startsWith('tr-')) return 'tr';
  if (lower === 'en' || lower.startsWith('en-')) return 'en';
  return null;
}

/**
 * Picks the first supported language from a preference list (defaults to the
 * browser/WebView list). Falls back to English for unsupported languages.
 */
export function detectLocale(languages?: readonly string[]): Locale {
  const list = languages ?? (typeof navigator !== 'undefined'
    ? [...(navigator.languages ?? []), navigator.language]
    : []);
  for (const tag of list) {
    const locale = normalizeLocale(tag);
    if (locale) return locale;
  }
  return 'en';
}

let currentLocale: Locale = 'tr';

/** Active locale used by non-React core helpers. Defaults to Turkish until the provider runs. */
export function getLocale(): Locale {
  return currentLocale;
}

export function setLocale(locale: Locale): void {
  currentLocale = locale;
}

export function localeTag(locale: Locale = currentLocale): string {
  return locale === 'tr' ? 'tr-TR' : 'en-US';
}

export function formatNumber(value: number, locale: Locale = currentLocale): string {
  return value.toLocaleString(localeTag(locale));
}

/** Looks up a message and replaces `{name}` placeholders. */
export function translate(locale: Locale, key: MessageKey, vars?: MessageVars): string {
  const dict: Record<string, string> = messages[locale];
  const template = dict[key] ?? messages.en[key] ?? key;
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) => (
    Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : match
  ));
}
