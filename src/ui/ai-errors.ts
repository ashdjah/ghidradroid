import type { AiErrorCode } from '../core/ai-client';
import type { MessageKey } from '../i18n';

export type AiUiErrorCode = AiErrorCode | 'generic';

/** Maps an AI request failure to the TR/EN message shown in the UI. */
export function aiErrorKey(code: AiUiErrorCode): MessageKey {
  switch (code) {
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
