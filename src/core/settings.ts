/** In-app preferences: sound, haptics, motion, accent colour and language. */

import { detectLocale, type Locale } from '../i18n/locale';

export type AccentId = 'blue' | 'teal' | 'violet' | 'green';
export type LocalePreference = 'auto' | 'tr' | 'en';

export interface AppSettings {
  sound: boolean;
  haptics: boolean;
  motion: boolean;
  accent: AccentId;
  locale: LocalePreference;
}

export const DEFAULT_SETTINGS: AppSettings = {
  sound: true,
  haptics: true,
  motion: true,
  accent: 'blue',
  locale: 'auto',
};

export const SETTINGS_STORAGE_KEY = 'smaliatlas.settings';
export const MAX_SETTINGS_JSON_BYTES = 16 * 1024;

export interface AccentPalette {
  accent: string;
  hover: string;
  strong: string;
  soft: string;
  border: string;
  onAccent: string;
}

/** Accent palettes; blue is the Miuix default and matches the CSS tokens. */
export const ACCENTS: Record<AccentId, AccentPalette> = {
  blue: {
    accent: '#277af7', hover: '#1b6fe0', strong: '#5daaff',
    soft: 'rgba(39, 122, 247, 0.16)', border: 'rgba(39, 122, 247, 0.45)', onAccent: '#ffffff',
  },
  teal: {
    accent: '#0f766e', hover: '#115e59', strong: '#5eead4',
    soft: 'rgba(20, 184, 166, 0.16)', border: 'rgba(20, 184, 166, 0.45)', onAccent: '#ffffff',
  },
  violet: {
    accent: '#7c3aed', hover: '#6d28d9', strong: '#c4b5fd',
    soft: 'rgba(124, 58, 237, 0.18)', border: 'rgba(124, 58, 237, 0.48)', onAccent: '#ffffff',
  },
  green: {
    accent: '#15803d', hover: '#166534', strong: '#86efac',
    soft: 'rgba(34, 197, 94, 0.15)', border: 'rgba(34, 197, 94, 0.42)', onAccent: '#ffffff',
  },
};

const ACCENT_IDS: readonly AccentId[] = ['blue', 'teal', 'violet', 'green'];
const LOCALE_PREFS: readonly LocalePreference[] = ['auto', 'tr', 'en'];

function isAccentId(value: unknown): value is AccentId {
  return typeof value === 'string' && (ACCENT_IDS as readonly string[]).includes(value);
}

function isLocalePreference(value: unknown): value is LocalePreference {
  return typeof value === 'string' && (LOCALE_PREFS as readonly string[]).includes(value);
}

/** Accepts partial or foreign JSON; missing or invalid fields fall back to defaults. */
export function parseSettings(raw: string | null | undefined): AppSettings {
  const out: AppSettings = { ...DEFAULT_SETTINGS };
  if (typeof raw !== 'string' || raw.length === 0) return out;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return out;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return out;
  const obj = parsed as Record<string, unknown>;
  if (typeof obj.sound === 'boolean') out.sound = obj.sound;
  if (typeof obj.haptics === 'boolean') out.haptics = obj.haptics;
  if (typeof obj.motion === 'boolean') out.motion = obj.motion;
  if (isAccentId(obj.accent)) out.accent = obj.accent;
  if (isLocalePreference(obj.locale)) out.locale = obj.locale;
  return out;
}

export function serializeSettings(settings: AppSettings): string {
  const clean: AppSettings = {
    sound: settings.sound === true,
    haptics: settings.haptics === true,
    motion: settings.motion === true,
    accent: isAccentId(settings.accent) ? settings.accent : DEFAULT_SETTINGS.accent,
    locale: isLocalePreference(settings.locale) ? settings.locale : DEFAULT_SETTINGS.locale,
  };
  return JSON.stringify(clean);
}

interface SettingsBridge {
  loadSettings?: () => string | null;
  saveSettings?: (json: string) => boolean | null;
}

function settingsBridge(): SettingsBridge | undefined {
  if (typeof window === 'undefined') return undefined;
  return (window as Window & { AndroidBridge?: SettingsBridge }).AndroidBridge;
}

/** Loads preferences from the Android bridge (filesDir) or localStorage fallback. */
export function loadSettings(): AppSettings {
  const bridge = settingsBridge();
  if (typeof bridge?.loadSettings === 'function') {
    try {
      return parseSettings(bridge.loadSettings() ?? null);
    } catch (error) {
      console.warn('[SmaliAtlas] Could not load settings from the bridge', error);
    }
  }
  if (typeof window !== 'undefined') {
    try {
      return parseSettings(window.localStorage.getItem(SETTINGS_STORAGE_KEY));
    } catch (error) {
      console.warn('[SmaliAtlas] Could not load stored settings', error);
    }
  }
  return { ...DEFAULT_SETTINGS };
}

/** Persists preferences; returns false when neither the bridge nor localStorage works. */
export function saveSettings(settings: AppSettings): boolean {
  const json = serializeSettings(settings);
  if (json.length > MAX_SETTINGS_JSON_BYTES) return false;
  const bridge = settingsBridge();
  if (typeof bridge?.saveSettings === 'function') {
    try {
      if (bridge.saveSettings(json) === true) return true;
    } catch (error) {
      console.warn('[SmaliAtlas] Could not save settings through the bridge', error);
    }
  }
  if (typeof window !== 'undefined') {
    try {
      window.localStorage.setItem(SETTINGS_STORAGE_KEY, json);
      return true;
    } catch (error) {
      console.warn('[SmaliAtlas] Could not store settings', error);
    }
  }
  return false;
}

/** Resolves the UI language from the preference; `auto` follows the device language. */
export function resolveLocale(preference: LocalePreference): Locale {
  if (preference === 'tr' || preference === 'en') return preference;
  return detectLocale();
}

/** Applies motion and accent preferences to the document root. */
export function applyAppearance(settings: AppSettings, root: HTMLElement | null = typeof document !== 'undefined' ? document.documentElement : null): void {
  if (!root) return;
  root.dataset.motion = settings.motion ? 'on' : 'off';
  const palette = ACCENTS[settings.accent] ?? ACCENTS.blue;
  root.style.setProperty('--accent', palette.accent);
  root.style.setProperty('--accent-hover', palette.hover);
  root.style.setProperty('--accent-strong', palette.strong);
  root.style.setProperty('--accent-soft', palette.soft);
  root.style.setProperty('--accent-border', palette.border);
  root.style.setProperty('--on-accent', palette.onAccent);
}
