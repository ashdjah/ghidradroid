import { useEffect, useMemo, useRef, useState, type Dispatch, type FormEvent, type KeyboardEvent, type SetStateAction } from 'react';
import { AlertTriangle, Bot, Download, FileSearch, KeyRound, Send, Sparkles, Square, Trash2 } from 'lucide-react';
import type { Project } from '../core/analyze';
import type { FileAnnotation } from '../core/annotations';
import { AI_FULL_ANALYSIS_CONTEXT_CHARS, buildAiContext, type AiContextOptions } from '../core/ai-context';
import { runAiAgent, type AiAgentProgress, type AiAgentStatus } from '../core/ai-agent';
import { AiRequestError, type AiChatMessage } from '../core/ai-client';
import { DEVICE_AI_MAX_CONTEXT_CHARS } from '../core/ai-device';
import { loadElfCode as loadElfFunctionCode } from '../core/ai-tools';
import { listAiSkills, resolveAiSkill } from '../core/ai-skills';
import { exportTextFile } from '../core/export-text';
import type { ApkSigningInfo } from '../core/certificate';
import { parseElfRelocations, type ElfRelocationReport } from '../core/relocs';
import type { ResourceTableReport } from '../core/resource-table';
import {
  activeAiModel, isAiConfigured, normalizeLocalAiBaseUrl, normalizeLocalAiModel, normalizeOpenRouterKey,
  type AiProvider,
} from '../core/settings';
import { useI18n, type MessageKey } from '../i18n';
import { useSettings } from './settings-context';
import { AiPendingActivity, AiThinkingBlock, AiTimingMeta } from './AiThinking';
import { AiMarkdown } from './Markdown';
import AiSkillPicker from './AiSkillPicker';
import {
  aiErrorKey, aiNoKeyBodyKey, aiNoKeyTitleKey, aiPrivacyKey, aiProviderKey, aiSubtitleKey, type AiUiErrorCode,
} from './ai-errors';
import '../styles-ai.css';

interface Props {
  project: Project;
  view: string;
  selectedKey: string | null;
  annotation: FileAnnotation;
  messages: AiChatMessage[];
  setMessages: Dispatch<SetStateAction<AiChatMessage[]>>;
  onOpenSettings: () => void;
}

interface AiExtras {
  signing?: ApkSigningInfo | null;
  resources?: ResourceTableReport | null;
  relocations?: ElfRelocationReport | null;
}

interface ElfCode {
  disasm: string;
  pseudo: string;
}

function selectedLabel(project: Project, key: string | null): string | null {
  if (!key) return null;
  const method = project.methods.get(key);
  if (method) return method.label;
  const fn = project.elf?.functionByKey.get(key);
  if (fn) return fn.name || `sub_${fn.addr.toString(16)}`;
  return null;
}

async function loadOptional<T>(load: () => Promise<T>): Promise<T | null> {
  try {
    return await load();
  } catch {
    return null;
  }
}

function loadRelocations(project: Project): ElfRelocationReport | null {
  if (!project.elf) return null;
  try {
    return parseElfRelocations(project.bytes, project.elf);
  } catch {
    return null;
  }
}

export default function ChatView({ project, view, selectedKey, annotation, messages, setMessages, onOpenSettings }: Props) {
  const { t, n, locale } = useI18n();
  const { settings } = useSettings();
  const [input, setInput] = useState('');
  const [skillId, setSkillId] = useState('');
  const [pendingSkillName, setPendingSkillName] = useState('');
  const [fullMode, setFullMode] = useState(false);
  const [saveNote, setSaveNote] = useState<{ index: number; ok: boolean } | null>(null);
  const [sending, setSending] = useState(false);
  const [phase, setPhase] = useState<AiAgentStatus | null>(null);
  const [progress, setProgress] = useState<AiAgentProgress | null>(null);
  const [startedAt, setStartedAt] = useState<number | null>(null);
  const [error, setError] = useState<{ code: AiUiErrorCode; provider: AiProvider } | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const inFlightRef = useRef(false);
  const listRef = useRef<HTMLDivElement>(null);
  const stickRef = useRef(true);
  const projectIdRef = useRef(project.id);
  projectIdRef.current = project.id;
  const extrasRef = useRef<{ projectId: string; promise: Promise<AiExtras> } | null>(null);
  const elfCodeRef = useRef<{ projectId: string; key: string; promise: Promise<ElfCode | null> } | null>(null);
  const provider: AiProvider = settings.aiProvider;
  const apiKey = normalizeOpenRouterKey(settings.openRouterApiKey);
  const localUrl = normalizeLocalAiBaseUrl(settings.localAiUrl);
  const localModel = normalizeLocalAiModel(settings.localAiModel);
  const ready = isAiConfigured(settings);
  const modelLabel = activeAiModel(settings);
  const selected = useMemo(() => selectedLabel(project, selectedKey), [project, selectedKey]);
  const customSkills = settings.customAiSkills;
  const skills = useMemo(() => listAiSkills(customSkills, locale), [customSkills, locale]);
  const activeSkill = useMemo(() => resolveAiSkill(customSkills, skillId, locale), [customSkills, skillId, locale]);

  useEffect(() => {
    const list = listRef.current;
    if (list && stickRef.current) list.scrollTop = list.scrollHeight;
  }, [messages, sending, phase, progress, error]);

  useEffect(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    inFlightRef.current = false;
    setSending(false);
    setPhase(null);
    setProgress(null);
    setStartedAt(null);
    setPendingSkillName('');
    setFullMode(false);
    setSaveNote(null);
    setError(null);
    setInput('');
    stickRef.current = true;
    extrasRef.current = null;
    elfCodeRef.current = null;
  }, [project.id]);

  useEffect(() => () => {
    abortRef.current?.abort();
  }, []);

  const suggestions = useMemo(() => {
    const items: MessageKey[] = ['ai.suggest.summary', 'ai.suggest.scan'];
    if (project.decode && project.decode.items.length > 0) items.push('ai.suggest.decoder');
    if (selected) items.push('ai.suggest.selected');
    return items;
  }, [project.decode, selected]);

  const getExtras = (): Promise<AiExtras> => {
    if (extrasRef.current?.projectId === project.id) return extrasRef.current.promise;
    const promise = (async (): Promise<AiExtras> => {
      const extras: AiExtras = {};
      if (project.format === 'apk') {
        const loadSigning = project.loadSigning;
        const loadResources = project.loadResources;
        const [signing, resources] = await Promise.all([
          loadSigning ? loadOptional(() => loadSigning()) : Promise.resolve(null),
          loadResources ? loadOptional(() => loadResources()) : Promise.resolve(null),
        ]);
        extras.signing = signing;
        extras.resources = resources;
      }
      if (project.elf) extras.relocations = loadRelocations(project);
      return extras;
    })();
    extrasRef.current = { projectId: project.id, promise };
    return promise;
  };

  const getElfCode = (): Promise<ElfCode | null> => {
    if (!project.elf || !selectedKey || !project.elf.functionByKey.has(selectedKey)) return Promise.resolve(null);
    const cached = elfCodeRef.current;
    if (cached && cached.projectId === project.id && cached.key === selectedKey) return cached.promise;
    const fn = project.elf.functionByKey.get(selectedKey);
    const promise = fn ? loadElfFunctionCode(project, fn) : Promise.resolve(null);
    elfCodeRef.current = { projectId: project.id, key: selectedKey, promise };
    return promise;
  };

  const ask = async (raw: string, options: { full?: boolean } = {}) => {
    const question = raw.trim();
    if (!question || inFlightRef.current || !ready) return;
    const full = options.full === true && provider !== 'device';
    inFlightRef.current = true;
    const projectId = project.id;
    const skillForQuestion = activeSkill;
    setError(null);
    setSaveNote(null);
    const controller = new AbortController();
    abortRef.current = controller;
    const history = messages.slice(-40);
    setMessages([...history, { role: 'user', content: question }]);
    setInput('');
    setSending(true);
    setPhase('thinking');
    setProgress(null);
    setStartedAt(Date.now());
    setPendingSkillName(skillForQuestion?.name ?? '');
    setFullMode(full);
    try {
      const [extras, elfCode] = await Promise.all([getExtras(), getElfCode()]);
      const contextOptions: AiContextOptions = { locale, view, selectedKey, annotation, ...extras };
      if (provider === 'device') contextOptions.maxChars = DEVICE_AI_MAX_CONTEXT_CHARS;
      else if (full) contextOptions.maxChars = AI_FULL_ANALYSIS_CONTEXT_CHARS;
      if (elfCode) {
        contextOptions.elfDisasm = elfCode.disasm;
        contextOptions.elfPseudo = elfCode.pseudo;
      }
      const context = buildAiContext(project, contextOptions);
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
        history,
        question,
        skill: skillForQuestion,
        fullAnalysis: full,
        env: { project, locale, annotation, ...extras },
        signal: controller.signal,
        onStatus: (next) => {
          if (abortRef.current === controller && projectIdRef.current === projectId) setPhase(next);
        },
        onProgress: (next) => {
          if (abortRef.current === controller && projectIdRef.current === projectId) setProgress(next);
        },
      });
      if (abortRef.current === controller && projectIdRef.current === projectId && (reply.content.trim() || reply.reasoning.trim())) {
        setMessages((prev) => [...prev.slice(-39), {
          role: 'assistant',
          content: reply.content,
          reasoning: reply.reasoning,
          thinkingMs: reply.thinkingMs,
          thinkingEstimated: reply.thinkingEstimated,
          durationMs: reply.durationMs,
          ...(skillForQuestion ? { skill: skillForQuestion.name } : {}),
          ...(full ? { full: true } : {}),
          ...(reply.truncated ? { truncated: true } : {}),
        }]);
      }
    } catch (caught) {
      if (projectIdRef.current === projectId) {
        if (caught instanceof AiRequestError) {
          if (caught.code !== 'aborted') setError({ code: caught.code, provider });
        } else {
          setError({ code: 'generic', provider });
        }
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        inFlightRef.current = false;
        setSending(false);
        setPhase(null);
        setProgress(null);
        setStartedAt(null);
        setPendingSkillName('');
        setFullMode(false);
      }
    }
  };

  const stop = () => {
    abortRef.current?.abort();
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    void ask(input);
  };

  const onKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      void ask(input);
    }
  };

  const clear = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    inFlightRef.current = false;
    setSending(false);
    setPhase(null);
    setProgress(null);
    setStartedAt(null);
    setPendingSkillName('');
    setFullMode(false);
    setSaveNote(null);
    setMessages([]);
    setError(null);
  };

  const saveReport = (index: number, text: string) => {
    const base = project.name.replace(/\.[^.]+$/, '') || 'smali-atlas';
    const result = exportTextFile(`smali-atlas-${base}-ai-report.md`, text, 'text/markdown;charset=utf-8');
    setSaveNote({ index, ok: result !== 'failed' });
  };

  return (
    <div className="view ai-view">
      <div className="view-head">
        <div>
          <h2 className="view-title">{t('ai.title')}</h2>
          <p className="view-sub">{t(aiSubtitleKey(provider))}</p>
        </div>
        <div className="view-tools">
          <span className="viewbar-chip">{t(aiProviderKey(provider))}</span>
          <span className="viewbar-chip mono">{t('ai.model', { model: modelLabel })}</span>
        </div>
      </div>
      <div className="view-body ai-body">
        {!ready ? (
          <section className="ai-key-card">
            <div className="ai-key-card-head">
              {provider === 'openrouter' ? <KeyRound size={17} /> : <Bot size={17} />}
              {t(aiNoKeyTitleKey(provider))}
            </div>
            <p>{t(aiNoKeyBodyKey(provider))}</p>
            <button type="button" className="btn btn-primary" onClick={onOpenSettings}>
              {provider === 'openrouter' ? <KeyRound size={15} /> : <Bot size={15} />} {t('ai.openSettings')}
            </button>
          </section>
        ) : (
          <>
            <section className="ai-context-card" aria-label={t('ai.context.title')}>
              <div className="ai-context-head"><Sparkles size={13} /> {t('ai.context.title')}</div>
              <div className="ai-context-chips">
                <span className="ai-context-chip mono">{t('ai.context.file', { name: project.name })}</span>
                <span className="ai-context-chip">{t('ai.context.scan', { count: n(project.scan.findings.length) })}</span>
                {project.decode && (
                  <span className="ai-context-chip">{t('ai.context.decoder', { count: n(project.decode.items.length) })}</span>
                )}
                {selected && (
                  <span className="ai-context-chip mono accent">{t('ai.context.selected', { name: selected })}</span>
                )}
              </div>
            </section>

            <section className="ai-full-panel" aria-label={t('ai.full.title')}>
              <div className="ai-full-copy">
                <strong><FileSearch size={14} aria-hidden="true" /> {t('ai.full.title')}</strong>
                <p>{provider === 'device' ? t('ai.full.deviceNote') : t('ai.full.desc')}</p>
              </div>
              <button
                type="button"
                className="btn btn-primary ai-full-run"
                onClick={() => void ask(t('ai.full.prompt'), { full: true })}
                disabled={sending || !ready || provider === 'device'}
              >
                <FileSearch size={14} /> {t('ai.full.button')}
              </button>
            </section>

            <section className="ai-chat-panel" aria-label={t('ai.title')}>
              <div className="ai-chat-toolbar">
                <span className="ai-model-chip">{t('ai.model', { model: modelLabel })}</span>
                <AiSkillPicker
                  id="ai-chat-skill"
                  skills={skills}
                  value={activeSkill?.id ?? ''}
                  onChange={setSkillId}
                  disabled={sending}
                />
                {messages.length > 0 && (
                  <button type="button" className="btn btn-small btn-ghost" onClick={clear} disabled={sending}>
                    <Trash2 size={13} /> {t('ai.clear')}
                  </button>
                )}
              </div>
              {activeSkill && (
                <p className="ai-skill-hint"><Sparkles size={11} aria-hidden="true" /> {activeSkill.description}</p>
              )}

              <div
                className="ai-messages"
                ref={listRef}
                role="log"
                aria-live="polite"
                onScroll={(event) => {
                  const el = event.currentTarget;
                  stickRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
                }}
              >
                {messages.length === 0 && !sending ? (
                  <div className="ai-empty">
                    <span className="ai-empty-icon"><Bot size={21} /></span>
                    <strong>{t('ai.empty.title')}</strong>
                    <p>{t('ai.empty.body')}</p>
                    <div className="ai-suggestions">
                      {suggestions.map((key) => (
                        <button
                          type="button"
                          key={key}
                          className="ai-suggestion"
                          onClick={() => void ask(t(key))}
                          disabled={sending}
                        >
                          {t(key)}
                        </button>
                      ))}
                    </div>
                  </div>
                ) : (
                  messages.map((message, index) => (
                    <article key={index} className={`ai-msg ${message.role}`}>
                      <span className="ai-msg-role">{message.role === 'user' ? t('ai.you') : t('ai.assistant')}</span>
                      {message.role === 'assistant' && message.skill && (
                        <span className="ai-msg-skill">{t('ai.skills.applied', { name: message.skill })}</span>
                      )}
                      {message.role === 'assistant' ? (
                        <>
                          {message.reasoning && (
                            <AiThinkingBlock
                              reasoning={message.reasoning}
                              thinkingMs={message.thinkingMs}
                              thinkingEstimated={message.thinkingEstimated}
                            />
                          )}
                          {message.content.trim() ? (
                            <div className="ai-msg-body ai-msg-body-md"><AiMarkdown text={message.content} /></div>
                          ) : (
                            <p className="ai-incomplete-note">{t('ai.thinking.truncated')}</p>
                          )}
                          {message.truncated && (
                            <p className="ai-incomplete-note" role="status">{t('ai.truncatedNotice')}</p>
                          )}
                          <AiTimingMeta durationMs={message.durationMs} />
                          {message.full && message.content.trim() && (
                            <div className="ai-report-save">
                              <button type="button" className="btn btn-small btn-ghost" onClick={() => saveReport(index, message.content)}>
                                <Download size={13} /> {t('ai.full.save')}
                              </button>
                              {saveNote?.index === index && (
                                <span className={`ai-report-note${saveNote.ok ? '' : ' error'}`} role="status">
                                  {t(saveNote.ok ? 'ai.full.saved' : 'ai.full.saveFailed')}
                                </span>
                              )}
                            </div>
                          )}
                        </>
                      ) : (
                        <div className="ai-msg-body">{message.content}</div>
                      )}
                    </article>
                  ))
                )}
                {sending && (
                  <article className="ai-msg assistant pending">
                    <span className="ai-msg-role">{t('ai.assistant')}</span>
                    {pendingSkillName && (
                      <span className="ai-msg-skill">{t('ai.skills.applied', { name: pendingSkillName })}</span>
                    )}
                    <AiPendingActivity
                      label={t(fullMode ? 'ai.full.working' : phase === 'loading' ? 'ai.loadingModel' : phase === 'tools' ? 'ai.inspecting' : phase === 'answering' ? 'ai.writing' : 'ai.sending')}
                      startedAt={startedAt}
                      etaMs={progress?.etaMs ?? null}
                      loading={progress?.loading ?? null}
                      reasoning={progress?.reasoning}
                      answer={progress?.answer}
                      streamed={provider === 'device'}
                    />
                  </article>
                )}
              </div>

              {error && (
                <div className="ai-error" role="alert">
                  <AlertTriangle size={15} />
                  <span>{t(aiErrorKey(error.code, error.provider))}</span>
                </div>
              )}

              <form className="ai-composer" onSubmit={submit}>
                <textarea
                  value={input}
                  onChange={(event) => setInput(event.target.value)}
                  onKeyDown={onKeyDown}
                  placeholder={t('ai.inputPlaceholder')}
                  aria-label={t('ai.inputAria')}
                  rows={2}
                  maxLength={4000}
                  disabled={sending}
                />
                {sending ? (
                  <button type="button" className="btn" onClick={stop}>
                    <Square size={13} /> {t('ai.stop')}
                  </button>
                ) : (
                  <button type="submit" className="btn btn-primary" disabled={!input.trim() || !ready}>
                    <Send size={14} /> {t('ai.send')}
                  </button>
                )}
              </form>
            </section>

            <div className="ai-footnotes">
              <p>{t(aiPrivacyKey(provider))}</p>
              <p>{t('ai.disclaimer')}</p>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
