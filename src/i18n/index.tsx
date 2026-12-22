import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  detectLocale, formatNumber, getLocale, localeTag, normalizeLocale, setLocale, translate,
  type Locale, type MessageKey, type MessageVars,
} from './locale';

const LocaleContext = createContext<Locale>('tr');

/** Detects the device language once at startup and shares it with the React tree. */
export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale] = useState<Locale>(() => {
    const detected = detectLocale();
    setLocale(detected);
    return detected;
  });
  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);
  return <LocaleContext.Provider value={locale}>{children}</LocaleContext.Provider>;
}

export function useLocale(): Locale {
  return useContext(LocaleContext);
}

export interface I18n {
  locale: Locale;
  t: (key: MessageKey, vars?: MessageVars) => string;
  /** Locale-aware number formatting. */
  n: (value: number) => string;
}

export function useI18n(): I18n {
  const locale = useLocale();
  return useMemo(() => ({
    locale,
    t: (key: MessageKey, vars?: MessageVars) => translate(locale, key, vars),
    n: (value: number) => formatNumber(value, locale),
  }), [locale]);
}

export { detectLocale, formatNumber, getLocale, localeTag, normalizeLocale, setLocale, translate };
export type { Locale, MessageKey, MessageVars };
