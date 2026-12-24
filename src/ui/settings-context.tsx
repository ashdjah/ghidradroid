import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  applyAppearance, DEFAULT_SETTINGS, loadSettings, resolveLocale, saveSettings, type AppSettings,
} from '../core/settings';
import { I18nProvider } from '../i18n';

interface SettingsContextValue {
  settings: AppSettings;
  updateSettings: (patch: Partial<AppSettings>) => void;
  resetSettings: () => void;
}

const SettingsContext = createContext<SettingsContextValue | null>(null);

/** Owns the in-app preferences, persists them and drives the locale, accent, theme and motion state. */
export function SettingsProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<AppSettings>(() => {
    const initial = loadSettings();
    // Apply before the first paint so a saved accent or "animations off" never flashes.
    applyAppearance(initial);
    return initial;
  });
  const hydratedRef = useRef(false);

  useEffect(() => {
    applyAppearance(settings);
    if (!hydratedRef.current) {
      hydratedRef.current = true;
      return;
    }
    saveSettings(settings);
  }, [settings]);

  // "System" theme follows device colour-scheme changes while the app is open.
  useEffect(() => {
    if (settings.theme !== 'system') return undefined;
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return undefined;
    const query = window.matchMedia('(prefers-color-scheme: light)');
    const apply = () => applyAppearance(settings);
    if (typeof query.addEventListener === 'function') {
      query.addEventListener('change', apply);
      return () => query.removeEventListener('change', apply);
    }
    if (typeof query.addListener === 'function') {
      query.addListener(apply);
      return () => query.removeListener(apply);
    }
    return undefined;
  }, [settings]);

  const updateSettings = useCallback((patch: Partial<AppSettings>) => {
    setSettings((prev) => ({ ...prev, ...patch }));
  }, []);

  const resetSettings = useCallback(() => {
    // Keep every AI field (provider, keys, models, local URL, selected GGUF) when only the look/feel is reset.
    setSettings((prev) => ({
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
    }));
  }, []);

  const value = useMemo<SettingsContextValue>(
    () => ({ settings, updateSettings, resetSettings }),
    [settings, updateSettings, resetSettings],
  );

  return (
    <SettingsContext.Provider value={value}>
      <I18nProvider locale={resolveLocale(settings.locale)}>{children}</I18nProvider>
    </SettingsContext.Provider>
  );
}

export function useSettings(): SettingsContextValue {
  const ctx = useContext(SettingsContext);
  if (!ctx) throw new Error('useSettings must be used inside SettingsProvider');
  return ctx;
}
