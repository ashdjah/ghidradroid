import { useEffect, useMemo, useRef, useState, type Dispatch, type FormEvent, type KeyboardEvent, type SetStateAction } from 'react';
import { AlertTriangle, Bot, KeyRound, Loader2, Send, Sparkles, Square, Trash2 } from 'lucide-react';
import { disassembleElfFunction, type Project } from '../core/analyze';
import type { FileAnnotation } from '../core/annotations';
import { buildAiContext, type AiContextOptions } from '../core/ai-context';
import {
  AiRequestError, buildOpenRouterMessages, requestOpenRouterChat,
  type AiChatMessage, type AiErrorCode,
} from '../core/ai-client';
import type { ApkSigningInfo } from '../core/certificate';
import type { ArchKey } from '../core/capstone';
import { buildElfCfg, elfPseudoCode } from '../core/elf-cfg';
import { parseElfRelocations, type ElfRelocationReport } from '../core/relocs';
import type { ResourceTableReport } from '../core/resource-table';
import { normalizeOpenRouterKey } from '../core/settings';
import { useI18n, type MessageKey } from '../i18n';
import { useSettings } from './settings-context';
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

type UiErrorCode = AiErrorCode | 'generic';

interface AiExtras {
  signing?: ApkSigningInfo | null;
  resources?: ResourceTableReport | null;
  relocations?: ElfRelocationReport | null;
}

interface ElfCode {
  disasm: string;
  pseudo: string;
}

function errorMessageKey(code: UiErrorCode): MessageKey {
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

async function loadElfCode(project: Project, key: string): Promise<ElfCode | null> {
  const elf = project.elf;
  const fn = elf?.functionByKey.get(key);
  if (!elf || !fn) return null;
  try {
    const lines = await disassembleElfFunction(project.bytes, elf, fn);
    const arch: ArchKey = fn.thumb ? 'thumb' : (elf.arch ?? 'x86-64');
    const blocks = buildElfCfg(lines, arch, 2000);
    const pseudo = elfPseudoCode(fn.name || `sub_${fn.addr.toString(16)}`, blocks).join('\n');
    const disasm = lines.map((line) =>
      `${line.address.toString(16).padStart(4, '0')}  ${line.mnemonic} ${line.opStr}${line.comment ? ` ; ${line.comment}` : ''}`,
    ).join('\n');
    return { disasm, pseudo };
  } catch {
    return null;
  }
}

export default function ChatView({ project, view, selectedKey, annotation, messages, setMessages, onOpenSettings }: Props) {
  const { t, n, locale } = useI18n();
  const { settings } = useSettings();
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<UiErrorCode | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const inFlightRef = useRef(false);
  const listRef = useRef<HTMLDivElement>(null);
  const projectIdRef = useRef(project.id);
  projectIdRef.current = project.id;
  const extrasRef = useRef<{ projectId: string; promise: Promise<AiExtras> } | null>(null);
  const elfCodeRef = useRef<{ projectId: string; key: string; promise: Promise<ElfCode | null> } | null>(null);
  const apiKey = normalizeOpenRouterKey(settings.openRouterApiKey);
  const hasKey = apiKey.length > 0;
  const selected = useMemo(() => selectedLabel(project, selectedKey), [project, selectedKey]);

  useEffect(() => {
    const list = listRef.current;
    if (list) list.scrollTop = list.scrollHeight;
  }, [messages, sending, error]);

  useEffect(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    inFlightRef.current = false;
    setSending(false);
    setError(null);
    setInput('');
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
    const promise = loadElfCode(project, selectedKey);
    elfCodeRef.current = { projectId: project.id, key: selectedKey, promise };
    return promise;
  };

  const ask = async (raw: string) => {
    const question = raw.trim();
    if (!question || inFlightRef.current || !hasKey) return;
    inFlightRef.current = true;
    const projectId = project.id;
    setError(null);
    const controller = new AbortController();
    abortRef.current = controller;
    const history = messages.slice(-40);
    setMessages([...history, { role: 'user', content: question }]);
    setInput('');
    setSending(true);
    try {
      const [extras, elfCode] = await Promise.all([getExtras(), getElfCode()]);
      const contextOptions: AiContextOptions = { locale, view, selectedKey, annotation, ...extras };
      if (elfCode) {
        contextOptions.elfDisasm = elfCode.disasm;
        contextOptions.elfPseudo = elfCode.pseudo;
      }
      const context = buildAiContext(project, contextOptions);
      const payload = buildOpenRouterMessages(locale, context, history, question);
      const reply = await requestOpenRouterChat({
        apiKey,
        model: settings.aiModel,
        messages: payload,
        signal: controller.signal,
      });
      if (abortRef.current === controller && projectIdRef.current === projectId) {
        setMessages((prev) => [...prev.slice(-39), { role: 'assistant', content: reply.content }]);
      }
    } catch (caught) {
      if (projectIdRef.current === projectId) {
        if (caught instanceof AiRequestError) {
          if (caught.code !== 'aborted') setError(caught.code);
        } else {
          setError('generic');
        }
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        inFlightRef.current = false;
        setSending(false);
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
    setMessages([]);
    setError(null);
  };

  return (
    <div className="view ai-view">
      <div className="view-head">
        <div>
          <h2 className="view-title">{t('ai.title')}</h2>
          <p className="view-sub">{t('ai.subtitle')}</p>
        </div>
        <div className="view-tools">
          <span className="viewbar-chip">{t('ai.model', { model: settings.aiModel })}</span>
        </div>
      </div>
      <div className="view-body ai-body">
        {!hasKey ? (
          <section className="ai-key-card">
            <div className="ai-key-card-head"><KeyRound size={17} /> {t('ai.noKey.title')}</div>
            <p>{t('ai.noKey.body')}</p>
            <button type="button" className="btn btn-primary" onClick={onOpenSettings}>
              <KeyRound size={15} /> {t('ai.openSettings')}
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

            <section className="ai-chat-panel" aria-label={t('ai.title')}>
              <div className="ai-chat-toolbar">
                <span className="ai-model-chip">{t('ai.model', { model: settings.aiModel })}</span>
                {messages.length > 0 && (
                  <button type="button" className="btn btn-small btn-ghost" onClick={clear} disabled={sending}>
                    <Trash2 size={13} /> {t('ai.clear')}
                  </button>
                )}
              </div>

              <div className="ai-messages" ref={listRef} role="log" aria-live="polite">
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
                      <div className="ai-msg-body">{message.content}</div>
                    </article>
                  ))
                )}
                {sending && (
                  <article className="ai-msg assistant pending" role="status">
                    <span className="ai-msg-role">{t('ai.assistant')}</span>
                    <div className="ai-msg-body"><Loader2 size={14} /> {t('ai.sending')}</div>
                  </article>
                )}
              </div>

              {error && (
                <div className="ai-error" role="alert">
                  <AlertTriangle size={15} />
                  <span>{t(errorMessageKey(error))}</span>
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
                  <button type="submit" className="btn btn-primary" disabled={!input.trim() || !hasKey}>
                    <Send size={14} /> {t('ai.send')}
                  </button>
                )}
              </form>
            </section>

            <div className="ai-footnotes">
              <p>{t('ai.privacy')}</p>
              <p>{t('ai.disclaimer')}</p>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
