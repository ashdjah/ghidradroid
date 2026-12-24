import { useEffect, useLayoutEffect, useRef, useState, type CSSProperties } from 'react';
import { Check, Eye, EyeOff, FileUp, RotateCcw, Settings as SettingsIcon, Trash2, X } from 'lucide-react';
import {
  ACCENTS, DEFAULT_AI_MODEL, LOCAL_AI_URL_PLACEHOLDER, MAX_AI_KEY_CHARS, MAX_AI_MODEL_CHARS, MAX_LOCAL_AI_URL_CHARS,
  normalizeAiApiKey, normalizeAiModel, normalizeDeviceModelName, normalizeDeviceModelUri, normalizeLocalAiBaseUrl,
  normalizeLocalAiModel, normalizeOpenRouterKey,
  type AccentId, type AiProvider, type LocalePreference, type ThemePreference,
} from '../core/settings';
import {
  DEVICE_MODEL_PICKED_EVENT, DEVICE_MODEL_PICK_ERROR_EVENT, isDeviceAiAvailable, normalizeDeviceSelection,
  requestDeviceModelPicker, unloadDeviceModel, deleteDeviceModelCopy,
} from '../core/ai-device';
import { formatBytes } from '../core/analyze';
import { useI18n, type MessageKey } from '../i18n';
import { useSettings } from './settings-context';
import { morphIn } from './motion';
import AiSkillSettings from './AiSkillSettings';

interface Props {
  open: boolean;
  onClose: () => void;
}

const ACCENT_OPTIONS: { id: AccentId; key: MessageKey }[] = [
  { id: 'blue', key: 'settings.accent.blue' },
  { id: 'teal', key: 'settings.accent.teal' },
  { id: 'violet', key: 'settings.accent.violet' },
  { id: 'green', key: 'settings.accent.green' },
];

const LOCALE_OPTIONS: { id: LocalePreference; key: MessageKey }[] = [
  { id: 'auto', key: 'settings.language.auto' },
  { id: 'tr', key: 'settings.language.tr' },
  { id: 'en', key: 'settings.language.en' },
];

const THEME_OPTIONS: { id: ThemePreference; key: MessageKey }[] = [
  { id: 'dark', key: 'settings.theme.dark' },
  { id: 'light', key: 'settings.theme.light' },
  { id: 'system', key: 'settings.theme.system' },
];

const AI_PROVIDER_OPTIONS: { id: AiProvider; key: MessageKey }[] = [
  { id: 'openrouter', key: 'settings.ai.providerOpenRouter' },
  { id: 'device', key: 'settings.ai.providerDevice' },
  { id: 'local', key: 'settings.ai.providerLocal' },
];

function ToggleRow({ label, desc, checked, onChange }: {
  label: string;
  desc: string;
  checked: boolean;
  onChange: (next: boolean) => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      className={`settings-toggle-row${checked ? ' on' : ''}`}
      onClick={() => onChange(!checked)}
    >
      <span className="settings-row-text">
        <strong>{label}</strong>
        <span>{desc}</span>
      </span>
      <span className="settings-switch" aria-hidden="true"><span /></span>
    </button>
  );
}

export default function SettingsDialog({ open, onClose }: Props) {
  const { t } = useI18n();
  const { settings, updateSettings, resetSettings } = useSettings();
  const [resetDone, setResetDone] = useState(false);
  const [showKey, setShowKey] = useState(false);
  const [pickError, setPickError] = useState<'not_gguf' | 'failed' | null>(null);
  const panelRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    if (open && panelRef.current) morphIn(panelRef.current, null);
  }, [open]);

  useEffect(() => {
    if (open) {
      setResetDone(false);
      setShowKey(false);
      setPickError(null);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  useEffect(() => {
    const onPicked = (event: Event) => {
      const detail = (event as CustomEvent<{ uri?: unknown; name?: unknown; size?: unknown }>).detail;
      const selection = normalizeDeviceSelection(detail?.uri, detail?.name, detail?.size);
      if (!selection.deviceModelUri || !selection.deviceModelName) {
        setPickError('not_gguf');
        return;
      }
      setPickError(null);
      deleteDeviceModelCopy();
      updateSettings(selection);
    };
    const onPickError = (event: Event) => {
      const code = (event as CustomEvent<unknown>).detail;
      setPickError(code === 'not_gguf' ? 'not_gguf' : 'failed');
    };
    window.addEventListener(DEVICE_MODEL_PICKED_EVENT, onPicked);
    window.addEventListener(DEVICE_MODEL_PICK_ERROR_EVENT, onPickError);
    return () => {
      window.removeEventListener(DEVICE_MODEL_PICKED_EVENT, onPicked);
      window.removeEventListener(DEVICE_MODEL_PICK_ERROR_EVENT, onPickError);
    };
  }, [updateSettings]);

  if (!open) return null;

  const localUrlInvalid = settings.localAiUrl.trim().length > 0 && normalizeLocalAiBaseUrl(settings.localAiUrl) === '';
  const localModelInvalid = settings.localAiModel.trim().length > 0 && normalizeLocalAiModel(settings.localAiModel) === '';
  const localProvider = settings.aiProvider === 'local';
  const deviceProvider = settings.aiProvider === 'device';
  const deviceAvailable = isDeviceAiAvailable();
  const deviceUri = normalizeDeviceModelUri(settings.deviceModelUri);
  const deviceName = normalizeDeviceModelName(settings.deviceModelName);
  const deviceSelected = deviceUri !== '' && deviceName !== '';

  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div ref={panelRef} className="modal settings-modal" role="dialog" aria-modal="true" aria-labelledby="settings-title">
        <div className="modal-head">
          <div className="about-title">
            <SettingsIcon size={18} />
            <div>
              <h2 id="settings-title">{t('settings.title')}</h2>
              <p>{t('settings.intro')}</p>
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label={t('settings.closeAria')}><X size={18} /></button>
        </div>
        <div className="modal-body settings-body">
          <section className="settings-section" aria-labelledby="settings-theme">
            <h3 id="settings-theme">{t('settings.section.theme')}</h3>
            <div className="settings-locales" role="radiogroup" aria-labelledby="settings-theme">
              {THEME_OPTIONS.map((opt) => {
                const selected = settings.theme === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    className={`settings-locale${selected ? ' selected' : ''}`}
                    onClick={() => updateSettings({ theme: opt.id })}
                  >
                    {t(opt.key)}
                  </button>
                );
              })}
            </div>
          </section>

          <section className="settings-section" aria-labelledby="settings-feedback">
            <h3 id="settings-feedback">{t('settings.section.feedback')}</h3>
            <ToggleRow
              label={t('settings.sound')}
              desc={t('settings.soundDesc')}
              checked={settings.sound}
              onChange={(sound) => updateSettings({ sound })}
            />
            <ToggleRow
              label={t('settings.haptics')}
              desc={t('settings.hapticsDesc')}
              checked={settings.haptics}
              onChange={(haptics) => updateSettings({ haptics })}
            />
          </section>

          <section className="settings-section" aria-labelledby="settings-motion">
            <h3 id="settings-motion">{t('settings.section.motion')}</h3>
            <ToggleRow
              label={t('settings.motion')}
              desc={t('settings.motionDesc')}
              checked={settings.motion}
              onChange={(motion) => updateSettings({ motion })}
            />
          </section>

          <section className="settings-section" aria-labelledby="settings-accent">
            <h3 id="settings-accent">{t('settings.section.accent')}</h3>
            <div className="settings-accents" role="radiogroup" aria-labelledby="settings-accent">
              {ACCENT_OPTIONS.map((opt) => {
                const selected = settings.accent === opt.id;
                const palette = ACCENTS[opt.id];
                const style = { '--swatch': palette.accent, '--swatch-strong': palette.strong } as CSSProperties;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    className={`settings-accent${selected ? ' selected' : ''}`}
                    style={style}
                    onClick={() => updateSettings({ accent: opt.id })}
                  >
                    <span className="settings-swatch" aria-hidden="true">{selected && <Check size={13} />}</span>
                    <span>{t(opt.key)}</span>
                  </button>
                );
              })}
            </div>
          </section>

          <section className="settings-section" aria-labelledby="settings-language">
            <h3 id="settings-language">{t('settings.section.language')}</h3>
            <div className="settings-locales" role="radiogroup" aria-labelledby="settings-language">
              {LOCALE_OPTIONS.map((opt) => {
                const selected = settings.locale === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    className={`settings-locale${selected ? ' selected' : ''}`}
                    onClick={() => updateSettings({ locale: opt.id })}
                  >
                    {t(opt.key)}
                  </button>
                );
              })}
            </div>
          </section>

          <section className="settings-section" aria-labelledby="settings-ai">
            <h3 id="settings-ai">{t('settings.section.ai')}</h3>
            <div className="settings-field">
              <label id="settings-ai-provider-label">{t('settings.ai.providerLabel')}</label>
              <div className="settings-providers" role="radiogroup" aria-labelledby="settings-ai-provider-label">
                {AI_PROVIDER_OPTIONS.map((opt) => {
                  const selected = settings.aiProvider === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      className={`settings-locale${selected ? ' selected' : ''}`}
                      onClick={() => {
                        if (settings.aiProvider === 'device' && opt.id !== 'device') unloadDeviceModel();
                        updateSettings({ aiProvider: opt.id });
                        setShowKey(false);
                        setPickError(null);
                      }}
                    >
                      {t(opt.key)}
                    </button>
                  );
                })}
              </div>
            </div>
            {localProvider ? (
              <>
                <div className="settings-field">
                  <label htmlFor="settings-ai-local-url">{t('settings.ai.localUrlLabel')}</label>
                  <input
                    id="settings-ai-local-url"
                    type="text"
                    inputMode="url"
                    value={settings.localAiUrl}
                    onChange={(e) => updateSettings({ localAiUrl: e.target.value })}
                    onBlur={() => {
                      const normalized = normalizeLocalAiBaseUrl(settings.localAiUrl);
                      // Keep invalid text so the user can fix it and the inline error stays visible.
                      if (normalized || settings.localAiUrl.trim() === '') updateSettings({ localAiUrl: normalized });
                    }}
                    placeholder={LOCAL_AI_URL_PLACEHOLDER}
                    aria-invalid={localUrlInvalid}
                    aria-describedby={localUrlInvalid ? 'settings-ai-local-url-desc settings-ai-local-url-error' : 'settings-ai-local-url-desc'}
                    maxLength={MAX_LOCAL_AI_URL_CHARS}
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                  />
                  {localUrlInvalid && (
                    <span id="settings-ai-local-url-error" className="settings-field-error" role="alert">
                      {t('settings.ai.localUrlInvalid')}
                    </span>
                  )}
                  <span id="settings-ai-local-url-desc" className="settings-field-desc">{t('settings.ai.localUrlDesc')}</span>
                </div>
                <div className="settings-field">
                  <label htmlFor="settings-ai-local-model">{t('settings.ai.localModelLabel')}</label>
                  <input
                    id="settings-ai-local-model"
                    type="text"
                    value={settings.localAiModel}
                    onChange={(e) => updateSettings({ localAiModel: e.target.value })}
                    onBlur={() => {
                      const normalized = normalizeLocalAiModel(settings.localAiModel);
                      if (normalized || settings.localAiModel.trim() === '') updateSettings({ localAiModel: normalized });
                    }}
                    placeholder={t('settings.ai.localModelPlaceholder')}
                    aria-invalid={localModelInvalid}
                    aria-describedby={localModelInvalid ? 'settings-ai-local-model-desc settings-ai-local-model-error' : 'settings-ai-local-model-desc'}
                    maxLength={MAX_AI_MODEL_CHARS}
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                  />
                  {localModelInvalid && (
                    <span id="settings-ai-local-model-error" className="settings-field-error" role="alert">
                      {t('settings.ai.localModelInvalid')}
                    </span>
                  )}
                  <span id="settings-ai-local-model-desc" className="settings-field-desc">{t('settings.ai.localModelDesc')}</span>
                </div>
                <div className="settings-field">
                  <label htmlFor="settings-ai-local-key">{t('settings.ai.localKeyLabel')}</label>
                  <span className="settings-input-wrap">
                    <input
                      id="settings-ai-local-key"
                      type={showKey ? 'text' : 'password'}
                      value={settings.localAiApiKey}
                      onChange={(e) => updateSettings({ localAiApiKey: e.target.value })}
                      onBlur={() => updateSettings({ localAiApiKey: normalizeAiApiKey(settings.localAiApiKey) })}
                      placeholder={t('settings.ai.localKeyPlaceholder')}
                      aria-describedby="settings-ai-local-key-desc"
                      maxLength={MAX_AI_KEY_CHARS}
                      autoComplete="off"
                      autoCapitalize="none"
                      spellCheck={false}
                    />
                    <button
                      type="button"
                      className="icon-btn settings-input-btn"
                      onClick={() => setShowKey((visible) => !visible)}
                      aria-label={showKey ? t('settings.ai.hideKey') : t('settings.ai.showKey')}
                      title={showKey ? t('settings.ai.hideKey') : t('settings.ai.showKey')}
                    >
                      {showKey ? <EyeOff size={15} /> : <Eye size={15} />}
                    </button>
                  </span>
                  <span id="settings-ai-local-key-desc" className="settings-field-desc">{t('settings.ai.localKeyDesc')}</span>
                </div>
                <p className="settings-ai-note">{t('settings.ai.localNote')}</p>
              </>
            ) : deviceProvider ? (
              <>
                <div className="settings-field">
                  <label>{t('settings.ai.deviceModelLabel')}</label>
                  <div className={`settings-device-current${deviceSelected ? ' has-model' : ''}`} role="status">
                    {deviceSelected ? (
                      <>
                        <strong className="mono" title={deviceName}>{deviceName}</strong>
                        {settings.deviceModelSize > 0 && <span>{formatBytes(settings.deviceModelSize)}</span>}
                      </>
                    ) : (
                      <span>{t('settings.ai.deviceEmpty')}</span>
                    )}
                  </div>
                  {!deviceAvailable && (
                    <span className="settings-field-desc">{t('settings.ai.deviceUnsupported')}</span>
                  )}
                  {deviceAvailable && (
                    <div className="settings-device-actions">
                      <button
                        type="button"
                        className="btn btn-small"
                        onClick={() => {
                          setPickError(null);
                          if (!requestDeviceModelPicker()) setPickError('failed');
                        }}
                      >
                        <FileUp size={14} /> {t(deviceSelected ? 'settings.ai.devicePickAgain' : 'settings.ai.devicePick')}
                      </button>
                      {deviceSelected && (
                        <button
                          type="button"
                          className="btn btn-small btn-ghost"
                          onClick={() => {
                            deleteDeviceModelCopy();
                            setPickError(null);
                            updateSettings({ deviceModelUri: '', deviceModelName: '', deviceModelSize: 0 });
                          }}
                        >
                          <Trash2 size={13} /> {t('settings.ai.deviceRemove')}
                        </button>
                      )}
                    </div>
                  )}
                  {pickError && (
                    <span className="settings-field-error" role="alert">
                      {t(pickError === 'not_gguf' ? 'settings.ai.devicePickNotGguf' : 'settings.ai.devicePickFailed')}
                    </span>
                  )}
                  <span className="settings-field-desc">{t('settings.ai.deviceModelDesc')}</span>
                </div>
                <p className="settings-ai-note">{t('settings.ai.deviceNote')}</p>
              </>
            ) : (
              <>
                <div className="settings-field">
                  <label htmlFor="settings-ai-key">{t('settings.ai.keyLabel')}</label>
                  <span className="settings-input-wrap">
                    <input
                      id="settings-ai-key"
                      type={showKey ? 'text' : 'password'}
                      value={settings.openRouterApiKey}
                      onChange={(e) => updateSettings({ openRouterApiKey: e.target.value })}
                      onBlur={() => updateSettings({ openRouterApiKey: normalizeOpenRouterKey(settings.openRouterApiKey) })}
                      placeholder={t('settings.ai.keyPlaceholder')}
                      aria-describedby="settings-ai-key-desc"
                      maxLength={MAX_AI_KEY_CHARS}
                      autoComplete="off"
                      autoCapitalize="none"
                      spellCheck={false}
                    />
                    <button
                      type="button"
                      className="icon-btn settings-input-btn"
                      onClick={() => setShowKey((visible) => !visible)}
                      aria-label={showKey ? t('settings.ai.hideKey') : t('settings.ai.showKey')}
                      title={showKey ? t('settings.ai.hideKey') : t('settings.ai.showKey')}
                    >
                      {showKey ? <EyeOff size={15} /> : <Eye size={15} />}
                    </button>
                  </span>
                  <span id="settings-ai-key-desc" className="settings-field-desc">{t('settings.ai.keyDesc')}</span>
                </div>
                <div className="settings-field">
                  <label htmlFor="settings-ai-model">{t('settings.ai.modelLabel')}</label>
                  <input
                    id="settings-ai-model"
                    type="text"
                    value={settings.aiModel}
                    onChange={(e) => updateSettings({ aiModel: e.target.value })}
                    onBlur={() => updateSettings({ aiModel: normalizeAiModel(settings.aiModel) })}
                    placeholder={DEFAULT_AI_MODEL}
                    aria-describedby="settings-ai-model-desc"
                    maxLength={MAX_AI_MODEL_CHARS}
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                  />
                  <span id="settings-ai-model-desc" className="settings-field-desc">{t('settings.ai.modelDesc')}</span>
                </div>
                <p className="settings-ai-note">{t('settings.ai.note')}</p>
              </>
            )}
            <AiSkillSettings />
          </section>

          <div className="settings-footer">
            <button
              type="button"
              className="btn settings-reset-btn"
              onClick={() => { resetSettings(); setResetDone(true); }}
            >
              <RotateCcw size={14} />
              {t('settings.reset')}
            </button>
            <span className="settings-reset-note" role="status" aria-live="polite">
              {resetDone ? t('settings.resetDone') : ''}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
