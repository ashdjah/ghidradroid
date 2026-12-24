/**
 * On-device GGUF chat through the Android bridge (llama.cpp JNI).
 *
 * This provider never touches the network: messages go to the native
 * LocalAiEngine, which copies the user-selected `.gguf` file into app-private
 * storage, loads it from there and generates the reply on the phone. Polling
 * keeps the WebView responsive and makes cancellation immediate.
 */

import { AiRequestError, buildAiSystemPrompt, type OpenRouterMessage } from './ai-client';
import type { AiChatMessage } from './ai-client';
import { estimateTokenEta, splitThinkBlocks } from './ai-thinking';
import type { AiSkill } from './ai-skills';
import { normalizeDeviceModelUri, normalizeDeviceModelName, normalizeDeviceModelSize, type AiProvider } from './settings';
import type { AndroidFileBridge } from './platform-source';
import type { Locale } from '../i18n/locale';

export const DEVICE_MODEL_PICKED_EVENT = 'smaliatlas:gguf-picked';
export const DEVICE_MODEL_PICK_ERROR_EVENT = 'smaliatlas:gguf-pick-error';

/** Character budget for the analysis context shown to a small local model. */
export const DEVICE_AI_MAX_CONTEXT_CHARS = 3000;
export const DEVICE_AI_MAX_HISTORY_MESSAGES = 4;
export const DEVICE_AI_MAX_MESSAGE_CHARS = 1000;
export const DEVICE_AI_MAX_OUTPUT_TOKENS = 768;
export const DEVICE_AI_TEMPERATURE = 0.2;
export const DEVICE_AI_TOP_P = 0.95;
export const DEVICE_AI_LOAD_TIMEOUT_MS = 600_000;
export const DEVICE_AI_REPLY_TIMEOUT_MS = 300_000;
export const DEVICE_AI_LOAD_POLL_MS = 150;
export const DEVICE_AI_POLL_MS = 80;

export interface DeviceModelInfo {
  desc: string;
  nCtx: number;
  nCtxTrain: number;
  params: number;
  size: number;
  chatTemplate: boolean;
}

export type DeviceModelState =
  | { state: 'unloaded' }
  | { state: 'loading'; copied?: number; total?: number }
  | { state: 'unsupported' }
  | { state: 'ready'; model: DeviceModelInfo }
  | { state: 'error'; code: string };

export interface DeviceLoadProgress {
  copied: number;
  total: number;
  etaMs: number | null;
}

export interface DeviceGenerationProgress {
  reasoning: string;
  answer: string;
  producedTokens: number;
  maxTokens: number;
  etaMs: number | null;
}

function deviceBridge(): AndroidFileBridge | undefined {
  if (typeof window === 'undefined') return undefined;
  return window.AndroidBridge;
}

/** True when the Android bridge exposes the native GGUF engine methods. */
export function isDeviceAiAvailable(): boolean {
  const bridge = deviceBridge();
  return !!bridge
    && typeof bridge.loadDeviceModel === 'function'
    && typeof bridge.getDeviceModelState === 'function'
    && typeof bridge.startDeviceChat === 'function'
    && typeof bridge.pollDeviceChat === 'function'
    && typeof bridge.cancelDeviceChat === 'function';
}

/** Opens the Android Storage Access Framework picker for a `.gguf` file. */
export function requestDeviceModelPicker(): boolean {
  const bridge = deviceBridge();
  if (!bridge || typeof bridge.pickDeviceModel !== 'function') return false;
  try {
    return bridge.pickDeviceModel() !== false;
  } catch {
    return false;
  }
}

/** Frees the loaded GGUF model; safe when the bridge or model is unavailable. */
export function unloadDeviceModel(): boolean {
  const bridge = deviceBridge();
  if (!bridge || typeof bridge.unloadDeviceModel !== 'function') return false;
  try {
    return bridge.unloadDeviceModel() !== false;
  } catch {
    return false;
  }
}

/** Frees the loaded model and deletes the app-private GGUF copy; older bridges only unload. */
export function deleteDeviceModelCopy(): boolean {
  const bridge = deviceBridge();
  if (!bridge) return false;
  if (typeof bridge.deleteDeviceModelCopy === 'function') {
    try {
      return bridge.deleteDeviceModelCopy() !== false;
    } catch {
      return false;
    }
  }
  if (typeof bridge.unloadDeviceModel === 'function') {
    try {
      return bridge.unloadDeviceModel() !== false;
    } catch {
      return false;
    }
  }
  return false;
}

function readBridgeText(read: () => string | null | undefined): string {
  try {
    const value = read();
    return typeof value === 'string' ? value : '';
  } catch {
    return '';
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function parseJsonObject(raw: string | null | undefined): Record<string, unknown> | null {
  if (typeof raw !== 'string' || raw.trim().length === 0) return null;
  try {
    return asRecord(JSON.parse(raw));
  } catch {
    return null;
  }
}

function positiveInt(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.floor(value) : 0;
}

function nonNegativeInt(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? Math.floor(value) : 0;
}

function parseModelInfo(value: unknown): DeviceModelInfo | null {
  const obj = asRecord(value);
  if (!obj) return null;
  const nCtx = positiveInt(obj.nCtx);
  if (nCtx <= 0) return null;
  return {
    desc: typeof obj.desc === 'string' ? obj.desc : '',
    nCtx,
    nCtxTrain: positiveInt(obj.nCtxTrain),
    params: positiveInt(obj.params),
    size: positiveInt(obj.size),
    chatTemplate: obj.chatTemplate === true,
  };
}

/** Parses the JSON returned by `AndroidBridge.getDeviceModelState()`. */
export function parseDeviceModelState(raw: string | null | undefined): DeviceModelState {
  if (typeof raw !== 'string' || raw.trim().length === 0) return { state: 'unloaded' };
  const obj = parseJsonObject(raw);
  if (!obj) return { state: 'error', code: 'invalid' };
  switch (obj.state) {
    case 'unloaded': return { state: 'unloaded' };
    case 'loading': {
      const total = positiveInt(obj.total);
      if (total <= 0) return { state: 'loading' };
      return { state: 'loading', copied: Math.min(total, nonNegativeInt(obj.copied)), total };
    }
    case 'unsupported': return { state: 'unsupported' };
    case 'ready': {
      const model = parseModelInfo(obj.model);
      return model ? { state: 'ready', model } : { state: 'error', code: 'invalid' };
    }
    case 'error': {
      return { state: 'error', code: typeof obj.code === 'string' && obj.code ? obj.code : 'failed' };
    }
    default:
      return { state: 'error', code: 'invalid' };
  }
}

function clipText(text: string, max: number): string {
  const clean = text.trim();
  return clean.length > max ? `${clean.slice(0, Math.max(0, max - 1))}…` : clean;
}

/** Builds the bounded message list sent to the on-device model (no tools). */
export function buildDeviceMessages(
  locale: Locale,
  context: string,
  history: readonly AiChatMessage[],
  question: string,
  skill: AiSkill | null = null,
): OpenRouterMessage[] {
  const messages: OpenRouterMessage[] = [
    { role: 'system', content: buildAiSystemPrompt(locale, context, 'device', skill) },
  ];
  const recent = history
    .filter((message) => (message.role === 'user' || message.role === 'assistant') && message.content.trim().length > 0)
    .slice(-DEVICE_AI_MAX_HISTORY_MESSAGES);
  for (const message of recent) {
    messages.push({ role: message.role, content: clipText(message.content, DEVICE_AI_MAX_MESSAGE_CHARS) });
  }
  messages.push({ role: 'user', content: clipText(question, DEVICE_AI_MAX_MESSAGE_CHARS) });
  return messages;
}

function delay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new AiRequestError('aborted'));
      return;
    }
    const timer = setTimeout(() => {
      cleanup();
      resolve();
    }, Math.max(0, ms));
    const onAbort = () => {
      cleanup();
      reject(new AiRequestError('aborted'));
    };
    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export interface DeviceTurnOptions {
  /** Storage Access Framework URI of the selected GGUF file. */
  uri: string;
  /** Display name of the selected model, used as the model label. */
  modelName?: string;
  messages: readonly OpenRouterMessage[];
  maxTokens?: number;
  temperature?: number;
  topP?: number;
  signal?: AbortSignal;
  loadTimeoutMs?: number;
  timeoutMs?: number;
  loadPollMs?: number;
  pollMs?: number;
  /** Called once when the native side reports that the model is loading. */
  onLoading?: () => void;
  /** Called while the picked GGUF is being copied into app storage. */
  onLoadProgress?: (progress: DeviceLoadProgress) => void;
  /** Called right before native generation starts. */
  onGenerating?: () => void;
  /** Called on every poll while tokens are generated (live thinking, answer, ETA). */
  onProgress?: (progress: DeviceGenerationProgress) => void;
}

export interface DeviceTurnResult {
  content: string;
  model: string;
  /** Reasoning text from ` thinking` tags; empty when the model did not think out loud. */
  reasoning: string;
  /** Measured thinking time before the answer started; 0 when no reasoning text was emitted. */
  thinkingMs: number;
  /** Always false for the device provider: timing is measured from poll timestamps. */
  thinkingEstimated: boolean;
  durationMs: number;
}

async function ensureDeviceModelLoaded(
  bridge: AndroidFileBridge,
  uri: string,
  options: Pick<DeviceTurnOptions, 'signal' | 'loadTimeoutMs' | 'loadPollMs' | 'onLoading' | 'onLoadProgress'>,
): Promise<DeviceModelInfo> {
  if (options.signal?.aborted) throw new AiRequestError('aborted');
  let accepted = false;
  try {
    accepted = bridge.loadDeviceModel!(uri) !== false;
  } catch {
    accepted = false;
  }
  if (!accepted) {
    const state = parseDeviceModelState(readBridgeText(() => bridge.getDeviceModelState!()));
    throw new AiRequestError(state.state === 'unsupported' ? 'device-unsupported' : 'device-config');
  }

  const deadline = Date.now() + (options.loadTimeoutMs ?? DEVICE_AI_LOAD_TIMEOUT_MS);
  let loadingAnnounced = false;
  let baseAt = 0;
  let baseCopied = 0;
  let lastProgressKey = '';
  for (;;) {
    if (options.signal?.aborted) throw new AiRequestError('aborted');
    const state = parseDeviceModelState(readBridgeText(() => bridge.getDeviceModelState!()));
    if (state.state === 'ready') return state.model;
    if (state.state === 'unsupported') throw new AiRequestError('device-unsupported');
    if (state.state === 'error') {
      if (state.code === 'access') throw new AiRequestError('device-config');
      if (state.code === 'storage') throw new AiRequestError('device-storage');
      if (state.code === 'copy') throw new AiRequestError('device-copy');
      throw new AiRequestError('device-load');
    }
    if (state.state === 'loading') {
      if (!loadingAnnounced) {
        loadingAnnounced = true;
        options.onLoading?.();
      }
      if (state.total !== undefined && state.total > 0) {
        const copied = state.copied ?? 0;
        const now = Date.now();
        if (baseAt === 0 || copied < baseCopied) {
          baseAt = now;
          baseCopied = copied;
        }
        let etaMs: number | null = null;
        if (copied < state.total) {
          const elapsed = now - baseAt;
          const delta = copied - baseCopied;
          if (elapsed > 0 && delta > 0) {
            etaMs = Math.min(DEVICE_AI_LOAD_TIMEOUT_MS, Math.round(((state.total - copied) * elapsed) / delta));
          }
        }
        const roundedEta = etaMs === null ? 'n' : String(Math.round(etaMs / 500));
        const key = `${copied}/${state.total}/${roundedEta}`;
        if (key !== lastProgressKey) {
          lastProgressKey = key;
          options.onLoadProgress?.({ copied, total: state.total, etaMs });
        }
      }
    }
    if (Date.now() >= deadline) throw new AiRequestError('device-load');
    await delay(options.loadPollMs ?? DEVICE_AI_LOAD_POLL_MS, options.signal);
  }
}

/** Loads the model if needed, sends the chat messages and polls until the reply completes. */
export async function requestDeviceTurn(options: DeviceTurnOptions): Promise<DeviceTurnResult> {
  const bridge = deviceBridge();
  if (!bridge || !isDeviceAiAvailable()) throw new AiRequestError('device-unsupported');
  const uri = normalizeDeviceModelUri(options.uri);
  if (!uri) throw new AiRequestError('device-config');
  if (options.signal?.aborted) throw new AiRequestError('aborted');

  const payloadMessages = options.messages
    .filter((message) => (message.role === 'system' || message.role === 'user' || message.role === 'assistant')
      && typeof message.content === 'string' && message.content.trim().length > 0)
    .map((message) => ({ role: message.role, content: message.content as string }));
  if (payloadMessages.length === 0) throw new AiRequestError('device-runtime');

  await ensureDeviceModelLoaded(bridge, uri, options);
  if (options.signal?.aborted) throw new AiRequestError('aborted');
  options.onGenerating?.();

  const maxTokens = Math.max(1, Math.min(DEVICE_AI_MAX_OUTPUT_TOKENS, Math.floor(options.maxTokens ?? DEVICE_AI_MAX_OUTPUT_TOKENS)));
  const temperature = Math.min(2, Math.max(0, options.temperature ?? DEVICE_AI_TEMPERATURE));
  const topP = Math.min(1, Math.max(0.05, options.topP ?? DEVICE_AI_TOP_P));

  let startRaw = '';
  try {
    startRaw = bridge.startDeviceChat!(JSON.stringify(payloadMessages), maxTokens, temperature, topP) ?? '';
  } catch {
    throw new AiRequestError('device-runtime');
  }
  const start = parseJsonObject(startRaw);
  if (!start || start.ok !== true || typeof start.id !== 'string' || start.id.length === 0) {
    const code = start && typeof start.code === 'string' ? start.code : '';
    if (code === 'busy' || code === 'loading') throw new AiRequestError('device-busy');
    if (code === 'unsupported') throw new AiRequestError('device-unsupported');
    if (code === 'not_ready') throw new AiRequestError('device-load');
    throw new AiRequestError('device-runtime');
  }

  const id = start.id;
  const startedAt = Date.now();
  let text = '';
  let answerStartedAt: number | null = null;
  let seenReasoning = false;
  let cancelSent = false;
  const cancelRemote = () => {
    if (cancelSent) return;
    cancelSent = true;
    try {
      if (typeof bridge.cancelDeviceChat === 'function') bridge.cancelDeviceChat(id);
    } catch {
      // The generation may already have finished on the native side.
    }
  };
  const onAbort = () => cancelRemote();
  options.signal?.addEventListener('abort', onAbort, { once: true });
  const timeoutMs = options.timeoutMs ?? DEVICE_AI_REPLY_TIMEOUT_MS;
  try {
    for (;;) {
      if (options.signal?.aborted) {
        cancelRemote();
        throw new AiRequestError('aborted');
      }
      const poll = parseJsonObject(readBridgeText(() => bridge.pollDeviceChat!(id)));
      if (!poll || typeof poll.status !== 'string') {
        cancelRemote();
        throw new AiRequestError('device-runtime');
      }
      if (typeof poll.text === 'string') text = poll.text;
      const split = splitThinkBlocks(text);
      if (split.reasoning && !seenReasoning) {
        // A pre-opened thinking block just closed: previous text was reasoning, not the answer.
        seenReasoning = true;
        answerStartedAt = null;
      }
      if (split.answer && answerStartedAt === null) answerStartedAt = Date.now();
      const producedTokens = nonNegativeInt(poll.produced);
      const pollMaxTokens = positiveInt(poll.maxTokens) || maxTokens;
      const genElapsedMs = nonNegativeInt(poll.genElapsedMs);
      const etaMs = estimateTokenEta(producedTokens, pollMaxTokens, genElapsedMs);
      options.onProgress?.({
        reasoning: split.reasoning,
        answer: split.answer,
        producedTokens,
        maxTokens: pollMaxTokens,
        etaMs,
      });
      switch (poll.status) {
        case 'running':
          break;
        case 'done': {
          const finishedAt = Date.now();
          const final = splitThinkBlocks(text);
          if (!final.answer && !final.reasoning) throw new AiRequestError('empty');
          const modelName = normalizeDeviceModelName(options.modelName ?? '') || 'GGUF';
          const durationMs = Math.max(0, finishedAt - startedAt);
          const thinkingMs = final.reasoning
            ? Math.max(0, (answerStartedAt ?? finishedAt) - startedAt)
            : 0;
          return {
            content: final.answer,
            model: modelName,
            reasoning: final.reasoning,
            thinkingMs,
            thinkingEstimated: false,
            durationMs,
          };
        }
        case 'cancelled':
          throw new AiRequestError('aborted');
        case 'error': {
          const code = typeof poll.code === 'string' ? poll.code : '';
          if (code === 'context') throw new AiRequestError('device-context');
          if (code === 'memory') throw new AiRequestError('device-load');
          if (code === 'not_ready') throw new AiRequestError('device-load');
          throw new AiRequestError('device-runtime');
        }
        default:
          cancelRemote();
          throw new AiRequestError('device-runtime');
      }
      if (Date.now() - startedAt >= timeoutMs) {
        cancelRemote();
        throw new AiRequestError('timeout');
      }
      await delay(options.pollMs ?? DEVICE_AI_POLL_MS, options.signal);
    }
  } finally {
    options.signal?.removeEventListener('abort', onAbort);
  }
}

/** True when the stored selection has both a URI and a `.gguf` display name. */
export function normalizeDeviceSelection(uri: unknown, name: unknown, size: unknown): {
  deviceModelUri: string;
  deviceModelName: string;
  deviceModelSize: number;
} {
  const cleanUri = normalizeDeviceModelUri(uri);
  const cleanName = normalizeDeviceModelName(name);
  if (!cleanUri || !cleanName) return { deviceModelUri: '', deviceModelName: '', deviceModelSize: 0 };
  return { deviceModelUri: cleanUri, deviceModelName: cleanName, deviceModelSize: normalizeDeviceModelSize(size) };
}

/** Provider label helper used by tests and UI code that needs the raw provider id. */
export const DEVICE_AI_PROVIDER: AiProvider = 'device';
