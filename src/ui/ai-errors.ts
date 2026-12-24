import type { AiErrorCode } from '../core/ai-client';
import type { AiProvider } from '../core/settings';
import type { MessageKey } from '../i18n';

export type AiUiErrorCode = AiErrorCode | 'generic';

/** Maps an AI request failure to the TR/EN message shown in the UI. */
export function aiErrorKey(code: AiUiErrorCode, provider: AiProvider = 'openrouter'): MessageKey {
  if (provider === 'device') {
    switch (code) {
      case 'device-unsupported': return 'ai.error.deviceUnsupported';
      case 'device-config':
      case 'local-config':
      case 'missing-key': return 'ai.error.deviceConfig';
      case 'device-load': return 'ai.error.deviceLoad';
      case 'device-storage': return 'ai.error.deviceStorage';
      case 'device-copy': return 'ai.error.deviceCopy';
      case 'device-busy': return 'ai.error.deviceBusy';
      case 'device-context': return 'ai.error.deviceContext';
      case 'device-runtime':
      case 'bad-response':
      case 'server':
      case 'model':
      case 'invalid-key':
      case 'credits':
      case 'rate-limit':
      case 'network': return 'ai.error.deviceRuntime';
      case 'timeout': return 'ai.error.timeout';
      case 'aborted': return 'ai.error.aborted';
      case 'empty': return 'ai.error.empty';
      default: return 'ai.error.generic';
    }
  }
  if (provider === 'local') {
    switch (code) {
      case 'local-config':
      case 'missing-key': return 'ai.error.localConfig';
      case 'invalid-key': return 'ai.error.invalidKey.local';
      case 'credits': return 'ai.error.server.local';
      case 'rate-limit': return 'ai.error.rateLimit.local';
      case 'model': return 'ai.error.model.local';
      case 'network': return 'ai.error.network.local';
      case 'timeout': return 'ai.error.timeout';
      case 'aborted': return 'ai.error.aborted';
      case 'server': return 'ai.error.server.local';
      case 'bad-response': return 'ai.error.badResponse.local';
      case 'empty': return 'ai.error.empty';
      default: return 'ai.error.generic';
    }
  }
  switch (code) {
    case 'local-config': return 'ai.error.localConfig';
    case 'missing-key': return 'ai.error.missingKey';
    case 'invalid-key': return 'ai.error.invalidKey';
    case 'credits': return 'ai.error.credits';
    case 'rate-limit': return 'ai.error.rateLimit';
    case 'model': return 'ai.error.model';
    case 'network': return 'ai.error.network';
    case 'timeout': return 'ai.error.timeout';
    case 'aborted': return 'ai.error.aborted';
    case 'server': return 'ai.error.server';
    case 'bad-response': return 'ai.error.badResponse';
    case 'empty': return 'ai.error.empty';
    default: return 'ai.error.generic';
  }
}

/** Provider chip label. */
export function aiProviderKey(provider: AiProvider): MessageKey {
  if (provider === 'device') return 'ai.provider.device';
  if (provider === 'local') return 'ai.provider.local';
  return 'ai.provider.openrouter';
}

/** Chat view subtitle for the active provider. */
export function aiSubtitleKey(provider: AiProvider): MessageKey {
  if (provider === 'device') return 'ai.subtitle.device';
  if (provider === 'local') return 'ai.subtitle.local';
  return 'ai.subtitle';
}

/** Privacy footnote for the active provider. */
export function aiPrivacyKey(provider: AiProvider): MessageKey {
  if (provider === 'device') return 'ai.privacy.device';
  if (provider === 'local') return 'ai.privacy.local';
  return 'ai.privacy';
}

/** Code-tab answer source note for the active provider. */
export function aiCodeNoteKey(provider: AiProvider): MessageKey {
  if (provider === 'device') return 'ai.code.note.device';
  if (provider === 'local') return 'ai.code.note.local';
  return 'ai.code.note';
}

/** Title shown when the active provider has no credentials/model configured. */
export function aiNoKeyTitleKey(provider: AiProvider): MessageKey {
  if (provider === 'device') return 'ai.noDevice.title';
  if (provider === 'local') return 'ai.noLocal.title';
  return 'ai.noKey.title';
}

/** Body shown when the active provider has no credentials/model configured. */
export function aiNoKeyBodyKey(provider: AiProvider): MessageKey {
  if (provider === 'device') return 'ai.noDevice.body';
  if (provider === 'local') return 'ai.noLocal.body';
  return 'ai.noKey.body';
}
