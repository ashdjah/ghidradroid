/** In-app preferences: sound, haptics, motion, theme, accent colour and language. */

import { detectLocale, type Locale } from '../i18n/locale';

export type AccentId = 'blue' | 'teal' | 'violet' | 'green';
export type LocalePreference = 'auto' | 'tr' | 'en';
export type ThemePreference = 'dark' | 'light' | 'system';
export type EffectiveTheme = 'dark' | 'light';

export interface AppSettings {
  sound: boolean;
  haptics: boolean;
  motion: boolean;
  accent: AccentId;
  locale: LocalePreference;
  theme: ThemePreference;
  /** User-provided OpenRouter API key; stored in the app-private settings file. */
  openRouterApiKey: string;
  /** OpenRouter model id; `openrouter/free` routes only to free models. */
  aiModel: string;
}

export const DEFAULT_AI_MODEL = 'openrouter/free';
export const MAX_AI_KEY_CHARS = 256;
export const MAX_AI_MODEL_CHARS = 120;

export const DEFAULT_SETTINGS: AppSettings = {
  sound: true,
  haptics: true,
  motion: true,
  accent: 'blue',
  locale: 'auto',
  theme: 'dark',
  openRouterApiKey: '',
  aiModel: DEFAULT_AI_MODEL,
};

export const SETTINGS_STORAGE_KEY = 'smaliatlas.settings';
export const MAX_SETTINGS_JSON_BYTES = 16 * 1024;

export interface AccentPalette {
  accent: string;
  hover: string;
  strong: string;
  /** Readable strong tone on light surfaces. */
  strongLight: string;
  soft: string;
  border: string;
  onAccent: string;
}

/** Accent palettes; blue is the Miuix default and matches the CSS tokens. */
export const ACCENTS: Record<AccentId, AccentPalette> = {
  blue: {
    accent: '#277af7', hover: '#1b6fe0', strong: '#5daaff', strongLight: '#155fc9',
    soft: 'rgba(39, 122, 247, 0.16)', border: 'rgba(39, 122, 247, 0.45)', onAccent: '#ffffff',
  },
  teal: {
    accent: '#0f766e', hover: '#115e59', strong: '#5eead4', strongLight: '#0f766e',
    soft: 'rgba(20, 184, 166, 0.16)', border: 'rgba(20, 184, 166, 0.45)', onAccent: '#ffffff',
  },
  violet: {
    accent: '#7c3aed', hover: '#6d28d9', strong: '#c4b5fd', strongLight: '#5b21b6',
    soft: 'rgba(124, 58, 237, 0.18)', border: 'rgba(124, 58, 237, 0.48)', onAccent: '#ffffff',
  },
  green: {
    accent: '#15803d', hover: '#166534', strong: '#86efac', strongLight: '#15803d',
    soft: 'rgba(34, 197, 94, 0.15)', border: 'rgba(34, 197, 94, 0.42)', onAccent: '#ffffff',
  },
};

const ACCENT_IDS: readonly AccentId[] = ['blue', 'teal', 'violet', 'green'];
const LOCALE_PREFS: readonly LocalePreference[] = ['auto', 'tr', 'en'];
const THEME_PREFS: readonly ThemePreference[] = ['dark', 'light', 'system'];
const LIGHT_QUERY = '(prefers-color-scheme: light)';

function isAccentId(value: unknown): value is AccentId {
  return typeof value === 'string' && (ACCENT_IDS as readonly string[]).includes(value);
}

function isLocalePreference(value: unknown): value is LocalePreference {
  return typeof value === 'string' && (LOCALE_PREFS as readonly string[]).includes(value);
}

function isThemePreference(value: unknown): value is ThemePreference {
  return typeof value === 'string' && (THEME_PREFS as readonly string[]).includes(value);
}

/** Trims a pasted key and rejects control characters or oversized input. */
export function normalizeOpenRouterKey(value: unknown): string {
  if (typeof value !== 'string') return '';
  const cleaned = value.trim();
  if (cleaned.length === 0 || cleaned.length > MAX_AI_KEY_CHARS) return '';
  if (/[\s\u0000-\u001f\u007f]/.test(cleaned)) return '';
  return cleaned;
}

/** Accepts OpenRouter-style model ids and falls back to the free router. */
export function normalizeAiModel(value: unknown): string {
  if (typeof value !== 'string') return DEFAULT_AI_MODEL;
  const cleaned = value.trim();
  if (cleaned.length === 0 || cleaned.length > MAX_AI_MODEL_CHARS) return DEFAULT_AI_MODEL;
  if (!/^[A-Za-z0-9._~:/-]+$/.test(cleaned)) return DEFAULT_AI_MODEL;
  return cleaned;
}

/** True when the device asks for a light colour scheme; missing media queries mean dark. */
export function systemPrefersLight(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia(LIGHT_QUERY).matches === true;
  } catch {
    return false;
  }
}

/** Resolves `system` to the device colour scheme; `dark` is the fallback. */
export function resolveTheme(preference: ThemePreference): EffectiveTheme {
  if (preference === 'light') return 'light';
  if (preference === 'system') return systemPrefersLight() ? 'light' : 'dark';
  return 'dark';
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
  if (isThemePreference(obj.theme)) out.theme = obj.theme;
  out.openRouterApiKey = normalizeOpenRouterKey(obj.openRouterApiKey);
  out.aiModel = normalizeAiModel(obj.aiModel);
  return out;
}

export function serializeSettings(settings: AppSettings): string {
  const clean: AppSettings = {
    sound: settings.sound === true,
    haptics: settings.haptics === true,
    motion: settings.motion === true,
    accent: isAccentId(settings.accent) ? settings.accent : DEFAULT_SETTINGS.accent,
    locale: isLocalePreference(settings.locale) ? settings.locale : DEFAULT_SETTINGS.locale,
    theme: isThemePreference(settings.theme) ? settings.theme : DEFAULT_SETTINGS.theme,
    openRouterApiKey: normalizeOpenRouterKey(settings.openRouterApiKey),
    aiModel: normalizeAiModel(settings.aiModel),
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

/** Applies motion, theme and accent preferences to the document root. */
export function applyAppearance(settings: AppSettings, root: HTMLElement | null = typeof document !== 'undefined' ? document.documentElement : null): void {
  if (!root) return;
  root.dataset.motion = settings.motion ? 'on' : 'off';
  const theme = resolveTheme(isThemePreference(settings.theme) ? settings.theme : DEFAULT_SETTINGS.theme);
  root.dataset.theme = theme;
  const palette = ACCENTS[settings.accent] ?? ACCENTS.blue;
  root.style.setProperty('--accent', palette.accent);
  root.style.setProperty('--accent-hover', palette.hover);
  root.style.setProperty('--accent-strong', theme === 'light' ? palette.strongLight : palette.strong);
  root.style.setProperty('--accent-soft', palette.soft);
  root.style.setProperty('--accent-border', palette.border);
  root.style.setProperty('--on-accent', palette.onAccent);
}
