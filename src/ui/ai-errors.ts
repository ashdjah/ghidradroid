import type { AiErrorCode } from '../core/ai-client';
import type { AiProvider } from '../core/settings';
import type { MessageKey } from '../i18n';

export type AiUiErrorCode = AiErrorCode | 'generic';

/** Maps an AI request failure to the TR/EN message shown in the UI. */
export function aiErrorKey(code: AiUiErrorCode, provider: AiProvider = 'openrouter'): MessageKey {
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
