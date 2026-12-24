import { useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, Loader2, Sparkles, Square } from 'lucide-react';
import { formatDuration } from '../core/ai-thinking';
import { useI18n } from '../i18n';
import { AiMarkdown } from './Markdown';

function useElapsed(startedAt: number | null): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (startedAt === null) return undefined;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 250);
    return () => window.clearInterval(timer);
  }, [startedAt]);
  return startedAt === null ? 0 : Math.max(0, now - startedAt);
}

export interface AiActivityProps {
  label: string;
  startedAt: number | null;
  /** Estimated remaining generation time; null or undefined hides the estimate. */
  etaMs?: number | null;
  /** Device GGUF copy progress into app storage. */
  loading?: { copied: number; total: number; etaMs: number | null } | null;
  /** Live reasoning text (device thinking models). */
  reasoning?: string;
  /** Live answer text (device provider). */
  answer?: string;
  /** False for non-streaming providers (OpenRouter/local), which show a short note. */
  streamed?: boolean;
  onStop?: () => void;
}

/** Pending row with elapsed time, optional ETA, live thinking and live answer. */
export function AiPendingActivity({ label, startedAt, etaMs, loading, reasoning, answer, streamed, onStop }: AiActivityProps) {
  const { t, locale } = useI18n();
  const elapsed = useElapsed(startedAt);
  const copying = Boolean(loading && loading.total > 0 && loading.copied < loading.total);
  const activeEta = copying ? loading?.etaMs ?? null : etaMs;
  const percent = copying && loading ? Math.max(0, Math.min(100, Math.round((loading.copied / loading.total) * 100))) : 0;
  return (
    <div className="ai-activity">
      <div className="ai-activity-row">
        <Loader2 size={14} className="spin" aria-hidden="true" />
        <span className="ai-activity-label" role="status" aria-live="polite">{label}</span>
        <span className="ai-activity-time" aria-live="off">{t('ai.elapsed', { time: formatDuration(elapsed, locale) })}</span>
        {copying && loading && (
          <span className="ai-activity-time" aria-live="off">{t('ai.copyProgress', { percent })}</span>
        )}
        {activeEta !== null && activeEta !== undefined && (
          <span className="ai-activity-time" aria-live="off">{t('ai.eta', { time: formatDuration(activeEta, locale) })}</span>
        )}
        {onStop && (
          <button type="button" className="btn btn-small btn-ghost" onClick={onStop}>
            <Square size={12} /> {t('ai.stop')}
          </button>
        )}
      </div>
      {streamed === false && <p className="ai-activity-note">{t('ai.nonStreamingHint')}</p>}
      {reasoning && reasoning.trim() && (
        <div className="ai-think ai-think-live">
          <div className="ai-think-head">
            <Sparkles size={12} />
            <span>{t('ai.thinking.live')}</span>
          </div>
          <div className="ai-think-text" aria-live="off">{reasoning}</div>
        </div>
      )}
      {answer && answer.trim() && (
        <div className="ai-live-answer" aria-live="off">
          <div className="ai-live-answer-label">{t('ai.liveAnswer')}</div>
          <AiMarkdown text={answer} />
        </div>
      )}
    </div>
  );
}

export interface AiThinkingBlockProps {
  reasoning: string;
  thinkingMs?: number;
  thinkingEstimated?: boolean;
}

/** Collapsible model reasoning with its measured or estimated thinking time. */
export function AiThinkingBlock({ reasoning, thinkingMs, thinkingEstimated }: AiThinkingBlockProps) {
  const { t, locale } = useI18n();
  const [open, setOpen] = useState(true);
  if (!reasoning.trim()) return null;
  const timeLabel = thinkingMs && thinkingMs > 0
    ? t(thinkingEstimated ? 'ai.thinking.estimated' : 'ai.thinking.time', { time: formatDuration(thinkingMs, locale) })
    : '';
  return (
    <div className="ai-think">
      <button
        type="button"
        className="ai-think-head ai-think-toggle"
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
      >
        {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
        <span>{t('ai.thinking.title')}</span>
        {timeLabel && <span className="ai-think-time">{timeLabel}</span>}
      </button>
      {open && <div className="ai-think-text">{reasoning}</div>}
    </div>
  );
}

/** Completed answer total duration. */
export function AiTimingMeta({ durationMs }: { durationMs?: number }) {
  const { t, locale } = useI18n();
  if (!durationMs || durationMs <= 0) return null;
  return <div className="ai-timing-meta">{t('ai.totalTime', { time: formatDuration(durationMs, locale) })}</div>;
}
