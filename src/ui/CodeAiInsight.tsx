import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Bot, KeyRound, Loader2, RefreshCw, Sparkles, Square } from 'lucide-react';
import type { Project } from '../core/analyze';
import { AI_CODE_INSIGHT_MAX_CHARS, buildAiContext, type AiContextOptions } from '../core/ai-context';
import { runAiAgent, type AiAgentStatus } from '../core/ai-agent';
import { AiRequestError } from '../core/ai-client';
import { loadElfCode } from '../core/ai-tools';
import { normalizeOpenRouterKey } from '../core/settings';
import { useI18n } from '../i18n';
import { useSettings } from './settings-context';
import { AiMarkdown } from './Markdown';
import { aiErrorKey, type AiUiErrorCode } from './ai-errors';

export interface CodeAiInsightController {
  hasKey: boolean;
  running: boolean;
  phase: AiAgentStatus | null;
  answer: string;
  model: string;
  error: AiUiErrorCode | null;
  analyze: () => void;
  stop: () => void;
}

function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, Math.max(0, max - 1))}…` : text;
}

/**
 * Owns one inline AI analysis request for the code item selected in the Code
 * tab. The selected method or ELF function is sent as part of the analysis
 * context; the model may still call the read-only tools to inspect callees.
 */
export function useCodeAiInsight(project: Project, selectedKey: string): CodeAiInsightController {
  const { t, locale } = useI18n();
  const { settings } = useSettings();
  const [running, setRunning] = useState(false);
  const [phase, setPhase] = useState<AiAgentStatus | null>(null);
  const [answer, setAnswer] = useState('');
  const [model, setModel] = useState('');
  const [error, setError] = useState<AiUiErrorCode | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const apiKey = normalizeOpenRouterKey(settings.openRouterApiKey);
  const hasKey = apiKey.length > 0;

  useEffect(() => () => {
    abortRef.current?.abort();
    abortRef.current = null;
  }, []);

  const analyze = () => {
    if (running || !hasKey) return;
    const method = project.methods.get(selectedKey);
    const fn = project.elf?.functionByKey.get(selectedKey);
    if (!method && !fn) return;
    const label = method ? method.label : (fn!.name || `sub_${fn!.addr.toString(16)}`);
    const promptKey = method ? 'ai.code.promptMethod' : 'ai.code.promptElf';
    setRunning(true);
    setPhase('thinking');
    setError(null);
    setAnswer('');
    setModel('');
    const controller = new AbortController();
    abortRef.current = controller;
    void (async () => {
      try {
        const options: AiContextOptions = {
          locale,
          view: 'code',
          selectedKey,
          maxChars: AI_CODE_INSIGHT_MAX_CHARS,
        };
        if (fn) {
          const code = await loadElfCode(project, fn);
          if (controller.signal.aborted) return;
          if (code) {
            options.elfDisasm = code.disasm;
            options.elfPseudo = code.pseudo;
          }
        }
        const context = buildAiContext(project, options);
        const question = t(promptKey, { label: clip(label, 160) });
        const reply = await runAiAgent({
          apiKey,
          model: settings.aiModel,
          locale,
          context,
          history: [],
          question,
          env: { project, locale },
          signal: controller.signal,
          onStatus: (next) => {
            if (abortRef.current === controller) setPhase(next);
          },
        });
        if (abortRef.current === controller && reply.content.trim()) {
          setAnswer(reply.content);
          setModel(reply.model);
        }
      } catch (caught) {
        if (abortRef.current === controller) {
          if (caught instanceof AiRequestError) {
            if (caught.code !== 'aborted') setError(caught.code);
          } else {
            setError('generic');
          }
        }
      } finally {
        if (abortRef.current === controller) {
          abortRef.current = null;
          setRunning(false);
          setPhase(null);
        }
      }
    })();
  };

  const stop = () => {
    const controller = abortRef.current;
    if (!controller) return;
    abortRef.current = null;
    controller.abort();
    setRunning(false);
    setPhase(null);
  };

  return { hasKey, running, phase, answer, model, error, analyze, stop };
}

/** Inline AI analysis card shown between the code tabs content. */
export default function CodeAiInsightPanel({ ai, onOpenSettings }: {
  ai: CodeAiInsightController;
  onOpenSettings: () => void;
}) {
  const { t } = useI18n();
  const statusKey = ai.phase === 'tools' ? 'ai.inspecting' : ai.phase === 'answering' ? 'ai.writing' : 'ai.sending';
  return (
    <section className="code-ai" aria-label={t('ai.code.title')}>
      <div className="code-ai-head">
        <Sparkles size={13} />
        <span>{t('ai.code.title')}</span>
        <span className="method-summary-tag">AI</span>
        {ai.hasKey && !ai.running && (
          <button type="button" className="btn btn-small code-ai-run" onClick={ai.analyze}>
            {ai.answer ? <RefreshCw size={12} /> : <Bot size={13} />} {t(ai.answer ? 'ai.code.reanalyze' : 'ai.code.analyze')}
          </button>
        )}
      </div>
      {!ai.hasKey ? (
        <div className="code-ai-nokey">
          <p><strong>{t('ai.noKey.title')}</strong> {t('ai.noKey.body')}</p>
          <button type="button" className="btn btn-small" onClick={onOpenSettings}>
            <KeyRound size={13} /> {t('ai.openSettings')}
          </button>
        </div>
      ) : (
        <>
          {!ai.running && !ai.answer && !ai.error && <p className="code-ai-hint">{t('ai.code.hint')}</p>}
          {ai.running && (
            <div className="code-ai-status" role="status">
              <Loader2 size={14} className="spin" />
              <span>{t(statusKey)}</span>
              <button type="button" className="btn btn-small btn-ghost" onClick={ai.stop}>
                <Square size={12} /> {t('ai.stop')}
              </button>
            </div>
          )}
          {ai.error && (
            <div className="ai-error" role="alert">
              <AlertTriangle size={15} />
              <span>{t(aiErrorKey(ai.error))}</span>
            </div>
          )}
          {ai.answer && (
            <>
              <div className="code-ai-answer">
                <AiMarkdown text={ai.answer} />
              </div>
              <div className="code-ai-foot">
                <span>{t('ai.code.note')}</span>
                {ai.model && <span className="mono">{t('ai.model', { model: ai.model })}</span>}
                <span>{t('ai.disclaimer')}</span>
              </div>
            </>
          )}
        </>
      )}
    </section>
  );
}
