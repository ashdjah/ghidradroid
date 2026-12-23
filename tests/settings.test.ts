import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ACCENTS, DEFAULT_SETTINGS, SETTINGS_STORAGE_KEY, applyAppearance, loadSettings, parseSettings,
  resolveLocale, saveSettings, serializeSettings,
} from '../src/core/settings';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('settings parsing', () => {
  it('uses defaults for missing, foreign or broken input', () => {
    expect(parseSettings(null)).toEqual(DEFAULT_SETTINGS);
    expect(parseSettings('')).toEqual(DEFAULT_SETTINGS);
    expect(parseSettings('not json')).toEqual(DEFAULT_SETTINGS);
    expect(parseSettings('[]')).toEqual(DEFAULT_SETTINGS);
    expect(parseSettings('{"sound":"yes","accent":"pink","locale":"de"}')).toEqual(DEFAULT_SETTINGS);
  });

  it('keeps valid fields and ignores unknown keys while parsing partial JSON', () => {
    const parsed = parseSettings(JSON.stringify({ sound: false, accent: 'violet', locale: 'en', extra: 1 }));
    expect(parsed).toEqual({ ...DEFAULT_SETTINGS, sound: false, accent: 'violet', locale: 'en' });
    expect('extra' in parsed).toBe(false);
  });

  it('round-trips through serializeSettings', () => {
    const settings = { sound: false, haptics: false, motion: false, accent: 'green', locale: 'tr' } as const;
    expect(parseSettings(serializeSettings(settings))).toEqual(settings);
    expect(JSON.parse(serializeSettings(settings))).toEqual(settings);
  });

  it('resolves explicit languages and falls back to device detection for auto', () => {
    expect(resolveLocale('tr')).toBe('tr');
    expect(resolveLocale('en')).toBe('en');
    expect(['tr', 'en']).toContain(resolveLocale('auto'));
  });
});

describe('appearance', () => {
  it('sets the motion flag and accent CSS variables on the root element', () => {
    const props = new Map<string, string>();
    const root = {
      dataset: {} as DOMStringMap,
      style: { setProperty: (name: string, value: string) => { props.set(name, value); } },
    } as unknown as HTMLElement;
    applyAppearance({ ...DEFAULT_SETTINGS, motion: false, accent: 'teal' }, root);
    expect(root.dataset.motion).toBe('off');
    expect(root.dataset.accent).toBeUndefined();
    expect(props.get('--accent')).toBe(ACCENTS.teal.accent);
    expect(props.get('--accent-hover')).toBe(ACCENTS.teal.hover);
    expect(props.get('--accent-strong')).toBe(ACCENTS.teal.strong);
    expect(props.get('--accent-soft')).toBe(ACCENTS.teal.soft);
    expect(props.get('--accent-border')).toBe(ACCENTS.teal.border);
    expect(props.get('--on-accent')).toBe(ACCENTS.teal.onAccent);
  });

  it('falls back to the default blue palette for an unknown accent', () => {
    const props = new Map<string, string>();
    const root = {
      dataset: {} as DOMStringMap,
      style: { setProperty: (name: string, value: string) => { props.set(name, value); } },
    } as unknown as HTMLElement;
    applyAppearance({ ...DEFAULT_SETTINGS, accent: 'brown' as never }, root);
    expect(root.dataset.motion).toBe('on');
    expect(props.get('--accent')).toBe(ACCENTS.blue.accent);
  });
});

describe('storage', () => {
  it('uses the Android bridge when available', () => {
    const stored = new Map<string, string>();
    const bridge = {
      loadSettings: () => stored.get('settings') ?? '',
      saveSettings: (json: string) => { stored.set('settings', json); return true; },
    };
    vi.stubGlobal('window', { AndroidBridge: bridge });
    const next = { ...DEFAULT_SETTINGS, sound: false, accent: 'green' as const };
    expect(saveSettings(next)).toBe(true);
    expect(stored.get('settings')).toBe(serializeSettings(next));
    expect(loadSettings()).toEqual(next);
  });

  it('falls back to localStorage in the browser', () => {
    const storage = new Map<string, string>();
    const localStorage = {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => { storage.set(key, value); },
    };
    vi.stubGlobal('window', { localStorage });
    const next = { ...DEFAULT_SETTINGS, haptics: false, locale: 'tr' as const };
    expect(saveSettings(next)).toBe(true);
    expect(storage.get(SETTINGS_STORAGE_KEY)).toBe(serializeSettings(next));
    expect(loadSettings()).toEqual(next);
  });

  it('falls through to localStorage when the bridge throws and reports failure when no store works', () => {
    const storage = new Map<string, string>([[SETTINGS_STORAGE_KEY, JSON.stringify({ motion: false })]]);
    const localStorage = {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: () => { throw new Error('quota'); },
    };
    vi.stubGlobal('window', {
      AndroidBridge: {
        loadSettings: () => { throw new Error('bridge down'); },
        saveSettings: () => { throw new Error('bridge down'); },
      },
      localStorage,
    });
    expect(loadSettings()).toEqual({ ...DEFAULT_SETTINGS, motion: false });
    expect(saveSettings(DEFAULT_SETTINGS)).toBe(false);
  });
});
