import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ACCENTS, DEFAULT_AI_MODEL, DEFAULT_SETTINGS, SETTINGS_STORAGE_KEY, activeAiModel, applyAppearance, buildLocalAiChatUrl,
  isAiConfigured, isLocalAiHostname, loadSettings, normalizeAiApiKey, normalizeAiModel, normalizeDeviceModelName,
  normalizeDeviceModelSize, normalizeDeviceModelUri, normalizeLocalAiBaseUrl,
  normalizeLocalAiModel, normalizeOpenRouterKey, parseSettings, resetAppearanceSettings, resolveLocale, resolveTheme,
  saveSettings, serializeSettings, systemPrefersLight,
} from '../src/core/settings';

function makeRoot(): { root: HTMLElement; props: Map<string, string> } {
  const props = new Map<string, string>();
  const root = {
    dataset: {} as DOMStringMap,
    style: { setProperty: (name: string, value: string) => { props.set(name, value); } },
  } as unknown as HTMLElement;
  return { root, props };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('settings parsing', () => {
  it('uses defaults for missing, foreign or broken input', () => {
    expect(parseSettings(null)).toEqual(DEFAULT_SETTINGS);
    expect(parseSettings('')).toEqual(DEFAULT_SETTINGS);
    expect(parseSettings('not json')).toEqual(DEFAULT_SETTINGS);
    expect(parseSettings('[]')).toEqual(DEFAULT_SETTINGS);
    expect(parseSettings('{"sound":"yes","accent":"pink","locale":"de","theme":"neon"}')).toEqual(DEFAULT_SETTINGS);
  });

  it('defaults the theme to dark for settings saved before the theme field existed', () => {
    const old = JSON.stringify({ sound: false, haptics: true, motion: false, accent: 'teal', locale: 'en' });
    const parsed = parseSettings(old);
    expect(parsed.theme).toBe('dark');
    expect(parsed.sound).toBe(false);
    expect(parsed.accent).toBe('teal');
    expect(parsed.locale).toBe('en');
  });

  it('accepts each valid theme value and rejects unknown ones', () => {
    expect(parseSettings('{"theme":"light"}').theme).toBe('light');
    expect(parseSettings('{"theme":"system"}').theme).toBe('system');
    expect(parseSettings('{"theme":"dark"}').theme).toBe('dark');
    expect(parseSettings('{"theme":"LIGHT"}').theme).toBe('dark');
    expect(parseSettings('{"theme":2}').theme).toBe('dark');
  });

  it('keeps valid fields and ignores unknown keys while parsing partial JSON', () => {
    const parsed = parseSettings(JSON.stringify({ sound: false, accent: 'violet', locale: 'en', theme: 'light', extra: 1 }));
    expect(parsed).toEqual({ ...DEFAULT_SETTINGS, sound: false, accent: 'violet', locale: 'en', theme: 'light' });
    expect('extra' in parsed).toBe(false);
  });

  it('round-trips through serializeSettings', () => {
    const settings = {
      ...DEFAULT_SETTINGS,
      sound: false, haptics: false, motion: false, accent: 'green' as const, locale: 'tr' as const, theme: 'system' as const,
      aiProvider: 'local' as const, openRouterApiKey: 'sk-or-v1-test-key', aiModel: 'openai/gpt-4o-mini',
      localAiUrl: 'http://192.168.1.10:11434/v1', localAiModel: 'qwen2.5-coder:7b', localAiApiKey: 'local-test-key',
      customAiSkills: [{ id: 'custom-1', name: 'Hızlı tarama', description: 'Kısa özet', instruction: 'Üç kısa başlık kullan.' }],
    };
    expect(parseSettings(serializeSettings(settings))).toEqual(settings);
    expect(JSON.parse(serializeSettings(settings))).toEqual(settings);
  });

  it('keeps five custom skills with maximum fields under the 16 KiB settings limit', () => {
    const emoji = '\u{1F600}';
    const skills = [1, 2, 3, 4, 5].map((index) => ({
      id: `custom-${index}`,
      name: emoji.repeat(40),
      description: emoji.repeat(60),
      instruction: emoji.repeat(360),
    }));
    const settings = {
      ...DEFAULT_SETTINGS,
      openRouterApiKey: 'k'.repeat(256),
      localAiUrl: `http://192.168.1.10:11434/${'a'.repeat(250)}`,
      localAiModel: 'm'.repeat(120),
      localAiApiKey: 'l'.repeat(256),
      deviceModelUri: `content://${'d'.repeat(2037)}`,
      deviceModelName: `${'ş'.repeat(195)}.gguf`,
      deviceModelSize: 999_000_000,
      customAiSkills: skills,
    };
    const json = serializeSettings(settings);
    const bytes = new TextEncoder().encode(json).length;
    expect(bytes).toBeLessThanOrEqual(16 * 1024);
    const parsed = parseSettings(json);
    expect(parsed.customAiSkills).toHaveLength(5);
    expect(parsed.customAiSkills[0].instruction).toHaveLength(720);
    expect(parsed.deviceModelUri).toBe(settings.deviceModelUri);
    expect(parsed.deviceModelName).toBe(settings.deviceModelName);
    expect(parsed.localAiUrl).toBe(settings.localAiUrl);
  });

  it('keeps every AI field and custom skill when appearance is reset', () => {
    const skill = { id: 'custom-1', name: 'Denetim', description: '', instruction: 'Kanıt ekle.' };
    const prev = {
      ...DEFAULT_SETTINGS, sound: false, motion: false, accent: 'teal' as const, theme: 'light' as const,
      aiProvider: 'device' as const, openRouterApiKey: 'sk-or-v1-keep', aiModel: 'openai/keep',
      localAiUrl: 'http://localhost:11434', localAiModel: 'qwen2.5-coder:7b', localAiApiKey: 'local-keep',
      deviceModelUri: 'content://models/1', deviceModelName: 'model.gguf', deviceModelSize: 1234,
      customAiSkills: [skill],
    };
    const next = resetAppearanceSettings(prev);
    expect(next.sound).toBe(true);
    expect(next.motion).toBe(true);
    expect(next.accent).toBe('blue');
    expect(next.theme).toBe('dark');
    expect(next.aiProvider).toBe('device');
    expect(next.openRouterApiKey).toBe('sk-or-v1-keep');
    expect(next.aiModel).toBe('openai/keep');
    expect(next.localAiUrl).toBe('http://localhost:11434');
    expect(next.localAiModel).toBe('qwen2.5-coder:7b');
    expect(next.localAiApiKey).toBe('local-keep');
    expect(next.deviceModelUri).toBe('content://models/1');
    expect(next.deviceModelName).toBe('model.gguf');
    expect(next.deviceModelSize).toBe(1234);
    expect(next.customAiSkills).toEqual([skill]);
  });

  it('defaults AI fields for settings saved before they existed', () => {
    const parsed = parseSettings(JSON.stringify({ sound: false, accent: 'teal' }));
    expect(parsed.customAiSkills).toEqual([]);
    expect(parsed.aiProvider).toBe('openrouter');
    expect(parsed.openRouterApiKey).toBe('');
    expect(parsed.aiModel).toBe(DEFAULT_AI_MODEL);
    expect(parsed.localAiUrl).toBe('');
    expect(parsed.localAiModel).toBe('');
    expect(parsed.localAiApiKey).toBe('');
    expect(parsed.deviceModelUri).toBe('');
    expect(parsed.deviceModelName).toBe('');
    expect(parsed.deviceModelSize).toBe(0);
  });

  it('validates on-device GGUF settings and requires URI and name together', () => {
    expect(normalizeDeviceModelUri('  content://com.android.providers.downloads.documents/document/1 ')).toBe('content://com.android.providers.downloads.documents/document/1');
    expect(normalizeDeviceModelUri('file:///sdcard/model.gguf')).toBe('');
    expect(normalizeDeviceModelUri('https://example.com/model.gguf')).toBe('');
    expect(normalizeDeviceModelUri('content://bad path/model.gguf')).toBe('');
    expect(normalizeDeviceModelUri('x'.repeat(2049))).toBe('');
    expect(normalizeDeviceModelUri(null)).toBe('');
    expect(normalizeDeviceModelName('  Qwen2.5-Coder-1.5B-Q4_K_M.gguf ')).toBe('Qwen2.5-Coder-1.5B-Q4_K_M.gguf');
    expect(normalizeDeviceModelName('model.bin')).toBe('');
    expect(normalizeDeviceModelName('bad\nmodel.gguf')).toBe('');
    expect(normalizeDeviceModelName('a'.repeat(200))).toBe('');
    expect(normalizeDeviceModelSize(1234.9)).toBe(1234);
    expect(normalizeDeviceModelSize(-1)).toBe(0);
    expect(normalizeDeviceModelSize(Number.NaN)).toBe(0);
    expect(normalizeDeviceModelSize('123')).toBe(0);

    const stored = parseSettings(JSON.stringify({
      aiProvider: 'device',
      deviceModelUri: ' content://models/1 ',
      deviceModelName: ' Qwen2.5-1.5B-Q4_K_M.gguf ',
      deviceModelSize: 986000000,
    }));
    expect(stored.aiProvider).toBe('device');
    expect(stored.deviceModelUri).toBe('content://models/1');
    expect(stored.deviceModelName).toBe('Qwen2.5-1.5B-Q4_K_M.gguf');
    expect(stored.deviceModelSize).toBe(986000000);
    expect(isAiConfigured(stored)).toBe(true);
    expect(activeAiModel(stored)).toBe('Qwen2.5-1.5B-Q4_K_M.gguf');
    expect(isAiConfigured({ ...stored, openRouterApiKey: 'sk-or-v1-key' })).toBe(true);

    const missingName = parseSettings(JSON.stringify({ aiProvider: 'device', deviceModelUri: 'content://models/1' }));
    expect(missingName.deviceModelUri).toBe('');
    expect(missingName.deviceModelName).toBe('');
    expect(isAiConfigured(missingName)).toBe(false);
    const invalidName = parseSettings(JSON.stringify({
      aiProvider: 'device', deviceModelUri: 'content://models/1', deviceModelName: 'model.bin', deviceModelSize: 10,
    }));
    expect(invalidName.deviceModelUri).toBe('');
    expect(invalidName.deviceModelName).toBe('');
    expect(invalidName.deviceModelSize).toBe(0);
    expect(JSON.parse(serializeSettings({ ...stored, deviceModelUri: 'file:///bad' })).deviceModelUri).toBe('');
  });

  it('validates and normalizes local AI settings', () => {
    expect(normalizeLocalAiBaseUrl('  http://192.168.1.10:11434/v1/ ')).toBe('http://192.168.1.10:11434/v1');
    expect(normalizeLocalAiBaseUrl('http://localhost:11434')).toBe('http://localhost:11434');
    expect(normalizeLocalAiBaseUrl('http://127.0.0.1:11434/api/')).toBe('http://127.0.0.1:11434/api');
    expect(normalizeLocalAiBaseUrl('https://box.local:8443/v1')).toBe('https://box.local:8443/v1');
    expect(normalizeLocalAiBaseUrl('http://10.0.2.2:11434')).toBe('http://10.0.2.2:11434');
    expect(normalizeLocalAiBaseUrl('http://172.16.0.5:11434')).toBe('http://172.16.0.5:11434');
    expect(normalizeLocalAiBaseUrl('http://172.31.255.254:11434')).toBe('http://172.31.255.254:11434');
    expect(normalizeLocalAiBaseUrl('http://100.64.0.10:11434')).toBe('http://100.64.0.10:11434');
    expect(normalizeLocalAiBaseUrl('http://169.254.1.2:11434')).toBe('http://169.254.1.2:11434');
    expect(normalizeLocalAiBaseUrl('http://[::1]:11434/v1')).toBe('http://[::1]:11434/v1');
    expect(normalizeLocalAiBaseUrl('http://[fd00::1]:11434')).toBe('http://[fd00::1]:11434');

    const bad = [
      '', 'localhost:11434', 'ftp://localhost/x', 'http://8.8.8.8/v1', 'http://example.com/v1',
      'https://evil.local.example/v1', 'http://172.32.0.1/v1', 'http://172.15.0.1/v1', 'http://0.0.0.0:11434',
      'http://user:pass@localhost:11434', 'http://localhost:11434/?x=1', 'http://localhost:11434/#x',
      'http://localhost:11434/bad path', 'http://localhost:11434/bad$path', 'http://localhost:11434%2F.evil/v1',
      'x'.repeat(301),
    ];
    for (const value of bad) expect(normalizeLocalAiBaseUrl(value)).toBe('');

    expect(isLocalAiHostname('localhost')).toBe(true);
    expect(isLocalAiHostname('dev.local')).toBe(true);
    expect(isLocalAiHostname('[::1]')).toBe(true);
    expect(isLocalAiHostname('::ffff:192.168.1.5')).toBe(true);
    expect(isLocalAiHostname('::ffff:8.8.8.8')).toBe(false);
    expect(isLocalAiHostname('fe80::1')).toBe(true);
    expect(isLocalAiHostname('2001:db8::1')).toBe(false);
    expect(isLocalAiHostname('example.com')).toBe(false);

    expect(buildLocalAiChatUrl('http://192.168.1.10:11434')).toBe('http://192.168.1.10:11434/v1/chat/completions');
    expect(buildLocalAiChatUrl('http://192.168.1.10:11434/v1')).toBe('http://192.168.1.10:11434/v1/chat/completions');
    expect(buildLocalAiChatUrl('http://192.168.1.10:11434/api/v1/')).toBe('http://192.168.1.10:11434/api/v1/chat/completions');
    expect(buildLocalAiChatUrl('http://localhost:11434/v1/chat/completions')).toBe('http://localhost:11434/v1/chat/completions');
    expect(buildLocalAiChatUrl('https://box.local/custom/chat/completions')).toBe('https://box.local/custom/chat/completions');
    expect(buildLocalAiChatUrl('http://8.8.8.8')).toBe('');

    expect(normalizeLocalAiModel(' qwen2.5-coder:7b ')).toBe('qwen2.5-coder:7b');
    expect(normalizeLocalAiModel('llama3.2')).toBe('llama3.2');
    expect(normalizeLocalAiModel('')).toBe('');
    expect(normalizeLocalAiModel('bad model')).toBe('');
    expect(normalizeLocalAiModel(null)).toBe('');
    expect(normalizeAiApiKey('  local-secret ')).toBe('local-secret');

    const stored = parseSettings(JSON.stringify({
      aiProvider: 'local', localAiUrl: ' http://192.168.1.10:11434 ', localAiModel: ' qwen2.5-coder:7b ',
      localAiApiKey: ' local-key ',
    }));
    expect(stored.aiProvider).toBe('local');
    expect(stored.localAiUrl).toBe('http://192.168.1.10:11434');
    expect(stored.localAiModel).toBe('qwen2.5-coder:7b');
    expect(stored.localAiApiKey).toBe('local-key');
    expect(parseSettings(JSON.stringify({ aiProvider: 'other' })).aiProvider).toBe('openrouter');
    const invalid = parseSettings(JSON.stringify({
      aiProvider: 'local', localAiUrl: 'http://8.8.8.8/v1', localAiModel: 'bad model', localAiApiKey: 'bad key',
    }));
    expect(invalid.localAiUrl).toBe('');
    expect(invalid.localAiModel).toBe('');
    expect(invalid.localAiApiKey).toBe('');
    const serialized = JSON.parse(serializeSettings({ ...stored, localAiUrl: 'http://user:pass@localhost:11434' })) as { localAiUrl: string };
    expect(serialized.localAiUrl).toBe('');
  });

  it('checks readiness for the active provider only', () => {
    expect(isAiConfigured(DEFAULT_SETTINGS)).toBe(false);
    expect(isAiConfigured({ ...DEFAULT_SETTINGS, openRouterApiKey: 'sk-or-v1-key' })).toBe(true);
    expect(isAiConfigured({ ...DEFAULT_SETTINGS, aiProvider: 'local', openRouterApiKey: 'sk-or-v1-key' })).toBe(false);
    expect(isAiConfigured({
      ...DEFAULT_SETTINGS, aiProvider: 'local', localAiUrl: 'http://localhost:11434', localAiModel: 'qwen2.5-coder:7b',
    })).toBe(true);
    expect(isAiConfigured({
      ...DEFAULT_SETTINGS, aiProvider: 'local', localAiUrl: 'http://localhost:11434', localAiModel: '',
    })).toBe(false);
    expect(isAiConfigured({
      ...DEFAULT_SETTINGS, aiProvider: 'local', localAiUrl: 'http://example.com/v1', localAiModel: 'qwen2.5-coder:7b',
    })).toBe(false);
    const deviceBase = { ...DEFAULT_SETTINGS, aiProvider: 'device' as const, deviceModelUri: 'content://models/1', deviceModelName: 'm.gguf' };
    expect(isAiConfigured(deviceBase)).toBe(true);
    expect(isAiConfigured({ ...deviceBase, openRouterApiKey: 'sk-or-v1-key' })).toBe(true);
    expect(isAiConfigured({ ...deviceBase, deviceModelName: '' })).toBe(false);
    expect(isAiConfigured({ ...deviceBase, deviceModelUri: 'file:///m.gguf' })).toBe(false);
    expect(isAiConfigured({ ...DEFAULT_SETTINGS, aiProvider: 'device', openRouterApiKey: 'sk-or-v1-key' })).toBe(false);
  });

  it('normalizes the OpenRouter key and model and rejects bad values', () => {
    expect(normalizeOpenRouterKey('  sk-or-v1-abc  ')).toBe('sk-or-v1-abc');
    expect(normalizeOpenRouterKey('sk-or-v1 bad')).toBe('');
    expect(normalizeOpenRouterKey('x'.repeat(300))).toBe('');
    expect(normalizeOpenRouterKey(42)).toBe('');
    expect(normalizeAiModel('  openai/gpt-4o-mini  ')).toBe('openai/gpt-4o-mini');
    expect(normalizeAiModel('bad model name')).toBe(DEFAULT_AI_MODEL);
    expect(normalizeAiModel('')).toBe(DEFAULT_AI_MODEL);
    expect(normalizeAiModel(null)).toBe(DEFAULT_AI_MODEL);
  });

  it('keeps the AI key and model in stored JSON and drops invalid stored values', () => {
    const stored = parseSettings(JSON.stringify({
      openRouterApiKey: '  sk-or-v1-keep-me ',
      aiModel: 'meta-llama/llama-3.3-70b-instruct:free',
    }));
    expect(stored.openRouterApiKey).toBe('sk-or-v1-keep-me');
    expect(stored.aiModel).toBe('meta-llama/llama-3.3-70b-instruct:free');
    expect(JSON.parse(serializeSettings({ ...stored, openRouterApiKey: 'sk-or-v1 bad\nkey' })).openRouterApiKey).toBe('');
    expect(JSON.parse(serializeSettings({ ...stored, aiModel: 'bad model' })).aiModel).toBe(DEFAULT_AI_MODEL);
  });

  it('serializes unknown theme values as the dark default', () => {
    const dirty = { ...DEFAULT_SETTINGS, theme: 'sepia' as never };
    expect(JSON.parse(serializeSettings(dirty)).theme).toBe('dark');
    expect(DEFAULT_SETTINGS.theme).toBe('dark');
  });

  it('resolves explicit languages and falls back to device detection for auto', () => {
    expect(resolveLocale('tr')).toBe('tr');
    expect(resolveLocale('en')).toBe('en');
    expect(['tr', 'en']).toContain(resolveLocale('auto'));
  });
});

describe('theme resolution', () => {
  it('treats missing matchMedia as dark and reads the light preference when present', () => {
    expect(systemPrefersLight()).toBe(false);
    vi.stubGlobal('window', { matchMedia: () => ({ matches: true }) });
    expect(systemPrefersLight()).toBe(true);
    expect(resolveTheme('system')).toBe('light');
    vi.stubGlobal('window', { matchMedia: () => ({ matches: false }) });
    expect(systemPrefersLight()).toBe(false);
    expect(resolveTheme('system')).toBe('dark');
  });

  it('keeps explicit dark and light independent of the system preference', () => {
    vi.stubGlobal('window', { matchMedia: () => ({ matches: true }) });
    expect(resolveTheme('dark')).toBe('dark');
    expect(resolveTheme('light')).toBe('light');
  });

  it('falls back to dark when matchMedia throws', () => {
    vi.stubGlobal('window', { matchMedia: () => { throw new Error('unsupported'); } });
    expect(systemPrefersLight()).toBe(false);
    expect(resolveTheme('system')).toBe('dark');
  });
});

describe('appearance', () => {
  it('sets the motion flag, theme and accent CSS variables on the root element', () => {
    const { root, props } = makeRoot();
    applyAppearance({ ...DEFAULT_SETTINGS, motion: false, accent: 'teal', theme: 'dark' }, root);
    expect(root.dataset.motion).toBe('off');
    expect(root.dataset.theme).toBe('dark');
    expect(root.dataset.accent).toBeUndefined();
    expect(props.get('--accent')).toBe(ACCENTS.teal.accent);
    expect(props.get('--accent-hover')).toBe(ACCENTS.teal.hover);
    expect(props.get('--accent-strong')).toBe(ACCENTS.teal.strong);
    expect(props.get('--accent-soft')).toBe(ACCENTS.teal.soft);
    expect(props.get('--accent-border')).toBe(ACCENTS.teal.border);
    expect(props.get('--on-accent')).toBe(ACCENTS.teal.onAccent);
  });

  it('uses the light accent tone and data-theme for the light theme', () => {
    const { root, props } = makeRoot();
    applyAppearance({ ...DEFAULT_SETTINGS, accent: 'blue', theme: 'light' }, root);
    expect(root.dataset.theme).toBe('light');
    expect(props.get('--accent-strong')).toBe(ACCENTS.blue.strongLight);
    expect(props.get('--accent')).toBe(ACCENTS.blue.accent);
  });

  it('resolves the system theme from matchMedia', () => {
    vi.stubGlobal('window', { matchMedia: (query: string) => ({ matches: query === '(prefers-color-scheme: light)' }) });
    const { root, props } = makeRoot();
    applyAppearance({ ...DEFAULT_SETTINGS, accent: 'violet', theme: 'system' }, root);
    expect(root.dataset.theme).toBe('light');
    expect(props.get('--accent-strong')).toBe(ACCENTS.violet.strongLight);
    vi.stubGlobal('window', undefined);
    applyAppearance({ ...DEFAULT_SETTINGS, theme: 'system' }, root);
    expect(root.dataset.theme).toBe('dark');
  });

  it('falls back to the default blue palette for an unknown accent', () => {
    const { root, props } = makeRoot();
    applyAppearance({ ...DEFAULT_SETTINGS, accent: 'brown' as never }, root);
    expect(root.dataset.motion).toBe('on');
    expect(root.dataset.theme).toBe('dark');
    expect(props.get('--accent')).toBe(ACCENTS.blue.accent);
  });

  it('falls back to the dark theme for an unknown theme value', () => {
    const { root } = makeRoot();
    applyAppearance({ ...DEFAULT_SETTINGS, theme: 'sepia' as never }, root);
    expect(root.dataset.theme).toBe('dark');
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
    const next = { ...DEFAULT_SETTINGS, sound: false, accent: 'green' as const, theme: 'light' as const };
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
    const next = { ...DEFAULT_SETTINGS, haptics: false, locale: 'tr' as const, theme: 'system' as const };
    expect(saveSettings(next)).toBe(true);
    expect(storage.get(SETTINGS_STORAGE_KEY)).toBe(serializeSettings(next));
    expect(loadSettings()).toEqual(next);
  });

  it('loads old stored JSON without a theme field as dark', () => {
    const storage = new Map<string, string>([[SETTINGS_STORAGE_KEY, JSON.stringify({ motion: false, accent: 'teal' })]]);
    vi.stubGlobal('window', { localStorage: { getItem: (key: string) => storage.get(key) ?? null, setItem: () => undefined } });
    expect(loadSettings()).toEqual({ ...DEFAULT_SETTINGS, motion: false, accent: 'teal' });
  });

  it('falls through to localStorage when the bridge throws and reports failure when no store works', () => {
    const storage = new Map<string, string>([[SETTINGS_STORAGE_KEY, JSON.stringify({ motion: false, theme: 'light' })]]);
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
    expect(loadSettings()).toEqual({ ...DEFAULT_SETTINGS, motion: false, theme: 'light' });
    expect(saveSettings(DEFAULT_SETTINGS)).toBe(false);
  });
});
