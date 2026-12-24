/** In-app preferences: sound, haptics, motion, theme, accent colour and language. */

import { detectLocale, type Locale } from '../i18n/locale';
import { normalizeCustomAiSkills, type CustomAiSkill } from './ai-skills';

export type AccentId = 'blue' | 'teal' | 'violet' | 'green';
export type LocalePreference = 'auto' | 'tr' | 'en';
export type ThemePreference = 'dark' | 'light' | 'system';
export type EffectiveTheme = 'dark' | 'light';
export type AiProvider = 'openrouter' | 'local' | 'device';

export interface AppSettings {
  sound: boolean;
  haptics: boolean;
  motion: boolean;
  accent: AccentId;
  locale: LocalePreference;
  theme: ThemePreference;
  /** Active chat provider: OpenRouter (BYOK), a local OpenAI-compatible server, or an on-device GGUF model. */
  aiProvider: AiProvider;
  /** User-provided OpenRouter API key; stored in the app-private settings file. */
  openRouterApiKey: string;
  /** OpenRouter model id; `openrouter/free` routes only to free models. */
  aiModel: string;
  /** Base URL of the local OpenAI-compatible server (loopback or private network only). */
  localAiUrl: string;
  /** Model name on the local server; empty until the user sets one. */
  localAiModel: string;
  /** Optional bearer token for the local server; sent only to the configured local URL. */
  localAiApiKey: string;
  /** Storage Access Framework URI of the selected on-device GGUF model. */
  deviceModelUri: string;
  /** Display name of the selected GGUF file (ends with `.gguf`). */
  deviceModelName: string;
  /** Size of the selected GGUF file in bytes when known. */
  deviceModelSize: number;
  /** User-defined AI skills, kept in the app-private settings file. */
  customAiSkills: CustomAiSkill[];
}

export const DEFAULT_AI_MODEL = 'openrouter/free';
export const MAX_AI_KEY_CHARS = 256;
export const MAX_AI_MODEL_CHARS = 120;
export const MAX_LOCAL_AI_URL_CHARS = 300;
export const LOCAL_AI_URL_PLACEHOLDER = 'http://192.168.1.10:11434/v1';
export const MAX_DEVICE_MODEL_URI_CHARS = 2048;
export const MAX_DEVICE_MODEL_NAME_CHARS = 200;

export const DEFAULT_SETTINGS: AppSettings = {
  sound: true,
  haptics: true,
  motion: true,
  accent: 'blue',
  locale: 'auto',
  theme: 'dark',
  aiProvider: 'openrouter',
  openRouterApiKey: '',
  aiModel: DEFAULT_AI_MODEL,
  localAiUrl: '',
  localAiModel: '',
  localAiApiKey: '',
  deviceModelUri: '',
  deviceModelName: '',
  deviceModelSize: 0,
  customAiSkills: [],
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
const AI_PROVIDERS: readonly AiProvider[] = ['openrouter', 'local', 'device'];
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

function normalizeAiProvider(value: unknown): AiProvider {
  return typeof value === 'string' && (AI_PROVIDERS as readonly string[]).includes(value)
    ? value as AiProvider
    : 'openrouter';
}

/** Trims a pasted API key and rejects control characters or oversized input. */
export function normalizeAiApiKey(value: unknown): string {
  if (typeof value !== 'string') return '';
  const cleaned = value.trim();
  if (cleaned.length === 0 || cleaned.length > MAX_AI_KEY_CHARS) return '';
  if (/[\s\u0000-\u001f\u007f]/.test(cleaned)) return '';
  return cleaned;
}

/** Trims a pasted OpenRouter key; same rules as any other AI API key. */
export function normalizeOpenRouterKey(value: unknown): string {
  return normalizeAiApiKey(value);
}

/** Accepts OpenRouter-style model ids and falls back to the free router. */
export function normalizeAiModel(value: unknown): string {
  if (typeof value !== 'string') return DEFAULT_AI_MODEL;
  const cleaned = value.trim();
  if (cleaned.length === 0 || cleaned.length > MAX_AI_MODEL_CHARS) return DEFAULT_AI_MODEL;
  if (!/^[A-Za-z0-9._~:/-]+$/.test(cleaned)) return DEFAULT_AI_MODEL;
  return cleaned;
}

/** Accepts a local model id (for example `qwen2.5-coder:7b`); empty means not configured. */
export function normalizeLocalAiModel(value: unknown): string {
  if (typeof value !== 'string') return '';
  const cleaned = value.trim();
  if (cleaned.length === 0 || cleaned.length > MAX_AI_MODEL_CHARS) return '';
  if (!/^[A-Za-z0-9._~:/-]+$/.test(cleaned)) return '';
  return cleaned;
}

/** Accepts only a Storage Access Framework URI for the selected on-device GGUF model. */
export function normalizeDeviceModelUri(value: unknown): string {
  if (typeof value !== 'string') return '';
  const cleaned = value.trim();
  if (cleaned.length === 0 || cleaned.length > MAX_DEVICE_MODEL_URI_CHARS) return '';
  if (!cleaned.startsWith('content://')) return '';
  if (/[\s\u0000-\u001f\u007f]/.test(cleaned)) return '';
  return cleaned;
}

/** Accepts the display name of a single `.gguf` file; empty or other extensions return ''. */
export function normalizeDeviceModelName(value: unknown): string {
  if (typeof value !== 'string') return '';
  const cleaned = value.trim();
  if (cleaned.length === 0 || cleaned.length > MAX_DEVICE_MODEL_NAME_CHARS) return '';
  if (/[\u0000-\u001f\u007f]/.test(cleaned)) return '';
  if (!cleaned.toLowerCase().endsWith('.gguf')) return '';
  return cleaned;
}

/** Accepts a non-negative finite file size and clamps it to a safe integer. */
export function normalizeDeviceModelSize(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return 0;
  return Math.min(Math.floor(value), Number.MAX_SAFE_INTEGER);
}

function parseIpv4Octets(host: string): number[] | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return null;
  const octets = match.slice(1).map(Number);
  return octets.every((part) => part >= 0 && part <= 255) ? octets : null;
}

/** Loopback, link-local, CGNAT/Tailscale and RFC 1918 ranges only. */
function isPrivateIpv4(octets: number[]): boolean {
  const [a, b] = octets;
  if (a === 127) return true;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function isPrivateIpv6(host: string): boolean {
  if (host === '::1') return true;
  const mappedDotted = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(host);
  if (mappedDotted) {
    const octets = parseIpv4Octets(mappedDotted[1]);
    return octets !== null && isPrivateIpv4(octets);
  }
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    return isPrivateIpv4([hi >> 8, hi & 0xff, lo >> 8, lo & 0xff]);
  }
  if (/^f[cd][0-9a-f]{0,2}:/.test(host)) return true;
  if (/^fe[89ab][0-9a-f]?:/.test(host)) return true;
  return false;
}

/** True only for localhost, `.local`/`.localhost` names and loopback/private IP literals. */
export function isLocalAiHostname(hostname: string): boolean {
  let host = hostname.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (!host) return false;
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) return true;
  if (host.includes(':')) return isPrivateIpv6(host);
  const octets = parseIpv4Octets(host);
  return octets !== null && isPrivateIpv4(octets);
}

/**
 * Validates and normalizes the base URL of a local OpenAI-compatible server.
 * Only http/https URLs without credentials, query or fragment on localhost,
 * `.local` names or private IP literals are accepted; anything else returns ''.
 */
export function normalizeLocalAiBaseUrl(value: unknown): string {
  if (typeof value !== 'string') return '';
  const cleaned = value.trim();
  if (cleaned.length === 0 || cleaned.length > MAX_LOCAL_AI_URL_CHARS) return '';
  if (/[\s\u0000-\u001f\u007f]/.test(cleaned)) return '';
  let url: URL;
  try {
    url = new URL(cleaned);
  } catch {
    return '';
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return '';
  if (url.username || url.password) return '';
  if (url.search || url.hash) return '';
  if (!isLocalAiHostname(url.hostname)) return '';
  const rawPath = url.pathname.replace(/\/+$/, '');
  const path = rawPath === '' ? '/' : rawPath;
  if (path !== '/' && !/^\/[A-Za-z0-9._~/-]+$/.test(path)) return '';
  if (path.split('/').some((segment) => segment === '..' || segment === '.')) return '';
  return path === '/' ? url.origin : `${url.origin}${path}`;
}

/** Builds the `/v1/chat/completions` URL for a valid local base URL, or '' when invalid. */
export function buildLocalAiChatUrl(value: unknown): string {
  const base = normalizeLocalAiBaseUrl(value);
  if (!base) return '';
  let url: URL;
  try {
    url = new URL(base);
    const path = url.pathname.replace(/\/+$/, '');
    let fullPath: string;
    if (/\/chat\/completions$/i.test(path)) fullPath = path;
    else if (/\/v1$/i.test(path)) fullPath = `${path}/chat/completions`;
    else fullPath = `${path}/v1/chat/completions`;
    return `${url.origin}${fullPath}`;
  } catch {
    return '';
  }
}

/** True when the active AI provider has everything it needs to send a request. */
export function isAiConfigured(settings: AppSettings): boolean {
  if (settings.aiProvider === 'device') {
    return normalizeDeviceModelUri(settings.deviceModelUri) !== '' && normalizeDeviceModelName(settings.deviceModelName) !== '';
  }
  if (settings.aiProvider === 'local') {
    return normalizeLocalAiBaseUrl(settings.localAiUrl) !== '' && normalizeLocalAiModel(settings.localAiModel) !== '';
  }
  return normalizeOpenRouterKey(settings.openRouterApiKey) !== '';
}

/** Model shown in the chat chips for the active provider. */
export function activeAiModel(settings: AppSettings): string {
  if (settings.aiProvider === 'device') return normalizeDeviceModelName(settings.deviceModelName) || '—';
  if (settings.aiProvider === 'local') return normalizeLocalAiModel(settings.localAiModel) || '—';
  return normalizeAiModel(settings.aiModel);
}

/** Resets look-and-feel preferences while keeping every AI field, including custom skills. */
export function resetAppearanceSettings(prev: AppSettings): AppSettings {
  return {
    ...DEFAULT_SETTINGS,
    aiProvider: prev.aiProvider,
    openRouterApiKey: prev.openRouterApiKey,
    aiModel: prev.aiModel,
    localAiUrl: prev.localAiUrl,
    localAiModel: prev.localAiModel,
    localAiApiKey: prev.localAiApiKey,
    deviceModelUri: prev.deviceModelUri,
    deviceModelName: prev.deviceModelName,
    deviceModelSize: prev.deviceModelSize,
    customAiSkills: prev.customAiSkills,
  };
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
  out.aiProvider = normalizeAiProvider(obj.aiProvider);
  out.openRouterApiKey = normalizeOpenRouterKey(obj.openRouterApiKey);
  out.aiModel = normalizeAiModel(obj.aiModel);
  out.localAiUrl = normalizeLocalAiBaseUrl(obj.localAiUrl);
  out.localAiModel = normalizeLocalAiModel(obj.localAiModel);
  out.localAiApiKey = normalizeAiApiKey(obj.localAiApiKey);
  const deviceUri = normalizeDeviceModelUri(obj.deviceModelUri);
  const deviceName = normalizeDeviceModelName(obj.deviceModelName);
  if (deviceUri && deviceName) {
    out.deviceModelUri = deviceUri;
    out.deviceModelName = deviceName;
    out.deviceModelSize = normalizeDeviceModelSize(obj.deviceModelSize);
  }
  out.customAiSkills = normalizeCustomAiSkills(obj.customAiSkills);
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
    aiProvider: normalizeAiProvider(settings.aiProvider),
    openRouterApiKey: normalizeOpenRouterKey(settings.openRouterApiKey),
    aiModel: normalizeAiModel(settings.aiModel),
    localAiUrl: normalizeLocalAiBaseUrl(settings.localAiUrl),
    localAiModel: normalizeLocalAiModel(settings.localAiModel),
    localAiApiKey: normalizeAiApiKey(settings.localAiApiKey),
    deviceModelUri: normalizeDeviceModelUri(settings.deviceModelUri),
    deviceModelName: normalizeDeviceModelName(settings.deviceModelName),
    deviceModelSize: normalizeDeviceModelSize(settings.deviceModelSize),
    customAiSkills: normalizeCustomAiSkills(settings.customAiSkills),
  };
  if (!clean.deviceModelUri || !clean.deviceModelName) {
    clean.deviceModelUri = '';
    clean.deviceModelName = '';
    clean.deviceModelSize = 0;
  }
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
  const jsonBytes = typeof TextEncoder !== 'undefined'
    ? new TextEncoder().encode(json).length
    : json.length;
  if (jsonBytes > MAX_SETTINGS_JSON_BYTES) return false;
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
