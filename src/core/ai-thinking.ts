/**
 * Helpers for showing model reasoning ("thinking") and timing estimates.
 * Reasoning can arrive as a separate API field or inside think tags
 * produced by local/GGUF models (some chat templates pre-open the tag and
 * only emit the closing tag).
 */

import type { Locale } from '../i18n/locale';

const THINK_OPEN = '<' + 'think' + '>';
const THINK_CLOSE = '<' + '/' + 'think' + '>';
const THINK_TAG_RE = new RegExp('</?' + 'think' + '>', 'g');

export interface SplitThinking {
  /** Visible reasoning text; empty when the model did not think out loud. */
  reasoning: string;
  /** Final answer with reasoning blocks removed. */
  answer: string;
}

/** Splits raw model output into reasoning and answer text. */
export function splitThinkBlocks(raw: string): SplitThinking {
  const text = raw.replace(/\r\n?/g, '\n');
  const parts: string[] = [];
  let answer = '';
  let pos = 0;
  let sawOpen = false;
  for (;;) {
    const open = text.indexOf(THINK_OPEN, pos);
    if (open < 0) break;
    sawOpen = true;
    answer += text.slice(pos, open);
    const close = text.indexOf(THINK_CLOSE, open + THINK_OPEN.length);
    if (close < 0) {
      parts.push(text.slice(open + THINK_OPEN.length));
      pos = text.length;
      break;
    }
    parts.push(text.slice(open + THINK_OPEN.length, close));
    pos = close + THINK_CLOSE.length;
  }
  answer += text.slice(pos);
  if (!sawOpen) {
    const close = text.indexOf(THINK_CLOSE);
    if (close >= 0) {
      // Chat templates such as Qwen3 open the thinking block in the prompt,
      // so the generated text starts inside it and only contains the close tag.
      parts.push(text.slice(0, close));
      answer = text.slice(close + THINK_CLOSE.length);
    } else {
      answer = text;
    }
  }
  const reasoning = parts.join('\n\n').replace(THINK_TAG_RE, '').trim();
  const cleanAnswer = answer.replace(THINK_TAG_RE, '').trim();
  return { reasoning, answer: cleanAnswer };
}

/** Formats a duration in milliseconds for UI timing labels. */
export function formatDuration(ms: number, locale: Locale): string {
  const safe = Number.isFinite(ms) && ms > 0 ? ms : 0;
  const totalSec = safe / 1000;
  const sec = totalSec < 10 ? Math.round(totalSec * 10) / 10 : Math.round(totalSec);
  if (sec >= 60) {
    const minutes = Math.floor(sec / 60);
    const seconds = Math.round(sec - minutes * 60);
    const safeMinutes = seconds === 60 ? minutes + 1 : minutes;
    const safeSeconds = seconds === 60 ? 0 : seconds;
    return locale === 'tr' ? `${safeMinutes} dk ${safeSeconds} sn` : `${safeMinutes} min ${safeSeconds} s`;
  }
  const fixed = sec < 10 ? sec.toFixed(1) : String(Math.round(sec));
  const text = locale === 'tr' ? fixed.replace('.', ',') : fixed;
  return locale === 'tr' ? `${text} sn` : `${text} s`;
}

/** Estimates remaining milliseconds from token progress; null when unknown. */
export function estimateTokenEta(produced: number, maxTokens: number, elapsedMs: number): number | null {
  if (!Number.isFinite(produced) || !Number.isFinite(maxTokens) || !Number.isFinite(elapsedMs)) return null;
  if (produced <= 0 || maxTokens <= produced || elapsedMs <= 0) return null;
  return Math.round(((maxTokens - produced) * elapsedMs) / produced);
}
