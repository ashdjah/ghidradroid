import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Bot, KeyRound, Loader2, RefreshCw, Sparkles, Square } from 'lucide-react';
import type { Project } from '../core/analyze';
import { AI_CODE_INSIGHT_MAX_CHARS, buildAiContext, type AiContextOptions } from '../core/ai-context';
import { runAiAgent, type AiAgentStatus } from '../core/ai-agent';
import { AiRequestError } from '../core/ai-client';
import { DEVICE_AI_MAX_CONTEXT_CHARS } from '../core/ai-device';
import { loadElfCode } from '../core/ai-tools';
import {
  isAiConfigured, normalizeLocalAiBaseUrl, normalizeLocalAiModel, normalizeOpenRouterKey, type AiProvider,
} from '../core/settings';
import { useI18n } from '../i18n';
import { useSettings } from './settings-context';
import { AiMarkdown } from './Markdown';
import {
  aiCodeNoteKey, aiErrorKey, aiNoKeyBodyKey, aiNoKeyTitleKey, type AiUiErrorCode,
} from './ai-errors';

export interface CodeAiInsightController {
  /** True when the active provider (OpenRouter key, local URL + model or selected GGUF) is configured. */
  ready: boolean;
  provider: AiProvider;
  running: boolean;
  phase: AiAgentStatus | null;
  answer: string;
  /** Provider that produced the current answer, so its privacy note stays accurate after switching. */
  answerProvider: AiProvider | null;
  model: string;
  error: AiUiErrorCode | null;
  /** Provider that produced the current error. */
  errorProvider: AiProvider | null;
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
  const [answerProvider, setAnswerProvider] = useState<AiProvider | null>(null);
  const [model, setModel] = useState('');
  const [error, setError] = useState<AiUiErrorCode | null>(null);
  const [errorProvider, setErrorProvider] = useState<AiProvider | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const provider: AiProvider = settings.aiProvider;
  const apiKey = normalizeOpenRouterKey(settings.openRouterApiKey);
  const localUrl = normalizeLocalAiBaseUrl(settings.localAiUrl);
  const localModel = normalizeLocalAiModel(settings.localAiModel);
  const ready = isAiConfigured(settings);

  useEffect(() => () => {
    abortRef.current?.abort();
    abortRef.current = null;
  }, []);

  const analyze = () => {
    if (running || !ready) return;
    const method = project.methods.get(selectedKey);
    const fn = project.elf?.functionByKey.get(selectedKey);
    if (!method && !fn) return;
    const label = method ? method.label : (fn!.name || `sub_${fn!.addr.toString(16)}`);
    const promptKey = method ? 'ai.code.promptMethod' : 'ai.code.promptElf';
    setRunning(true);
    setPhase('thinking');
    setError(null);
    setErrorProvider(null);
    setAnswer('');
    setAnswerProvider(null);
    setModel('');
    const controller = new AbortController();
    abortRef.current = controller;
    void (async () => {
      try {
        const options: AiContextOptions = {
          locale,
          view: 'code',
          selectedKey,
          maxChars: provider === 'device' ? DEVICE_AI_MAX_CONTEXT_CHARS : AI_CODE_INSIGHT_MAX_CHARS,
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
          provider,
          localUrl,
          localApiKey: settings.localAiApiKey,
          deviceModelUri: settings.deviceModelUri,
          deviceModelName: settings.deviceModelName,
          model: provider === 'local' ? localModel : settings.aiModel,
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
          setAnswerProvider(provider);
          setModel(reply.model);
        }
      } catch (caught) {
        if (abortRef.current === controller) {
          if (caught instanceof AiRequestError) {
            if (caught.code !== 'aborted') {
              setError(caught.code);
              setErrorProvider(provider);
            }
          } else {
            setError('generic');
            setErrorProvider(provider);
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

  return {
    ready, provider, running, phase, answer, answerProvider, model, error, errorProvider, analyze, stop,
  };
}

/** Inline AI analysis card shown between the code tabs content. */
export default function CodeAiInsightPanel({ ai, onOpenSettings }: {
  ai: CodeAiInsightController;
  onOpenSettings: () => void;
}) {
  const { t } = useI18n();
  const statusKey = ai.phase === 'loading' ? 'ai.loadingModel' : ai.phase === 'tools' ? 'ai.inspecting' : ai.phase === 'answering' ? 'ai.writing' : 'ai.sending';
  return (
    <section className="code-ai" aria-label={t('ai.code.title')}>
      <div className="code-ai-head">
        <Sparkles size={13} />
        <span>{t('ai.code.title')}</span>
        <span className="method-summary-tag">AI</span>
        {ai.ready && !ai.running && (
          <button type="button" className="btn btn-small code-ai-run" onClick={ai.analyze}>
            {ai.answer ? <RefreshCw size={12} /> : <Bot size={13} />} {t(ai.answer ? 'ai.code.reanalyze' : 'ai.code.analyze')}
          </button>
        )}
      </div>
      {!ai.ready ? (
        <div className="code-ai-nokey">
          <p>
            <strong>{t(aiNoKeyTitleKey(ai.provider))}</strong>{' '}
            {t(aiNoKeyBodyKey(ai.provider))}
          </p>
          <button type="button" className="btn btn-small" onClick={onOpenSettings}>
            {ai.provider === 'openrouter' ? <KeyRound size={13} /> : <Bot size={13} />} {t('ai.openSettings')}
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
              <span>{t(aiErrorKey(ai.error, ai.errorProvider ?? ai.provider))}</span>
            </div>
          )}
          {ai.answer && (
            <>
              <div className="code-ai-answer">
                <AiMarkdown text={ai.answer} />
              </div>
              <div className="code-ai-foot">
                <span>{t(aiCodeNoteKey(ai.answerProvider ?? ai.provider))}</span>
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
