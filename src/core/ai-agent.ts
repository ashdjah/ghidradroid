/**
 * Runs the tool-calling loop for the AI chat. A round is one request to the
 * active provider (OpenRouter or the user's local server). The model can
 * request read-only local tools; their results are appended as `tool`
 * messages and sent back to the same endpoint until the model gives a final
 * text answer or the call limits are reached.
 */

import {
  AI_FULL_MAX_OUTPUT_TOKENS, AiRequestError, buildOpenRouterMessages, requestOpenRouterTurn,
  type AiChatMessage, type OpenRouterMessage, type OpenRouterTurnResult,
} from './ai-client';
import { buildDeviceMessages, requestDeviceTurn } from './ai-device';
import {
  AI_TOOLS, AI_TOOL_MAX_RESULT_CHARS, executeAiTool, type AiToolEnv,
} from './ai-tools';
import type { AiProvider } from './settings';
import type { AiSkill } from './ai-skills';
import type { Locale } from '../i18n/locale';

export const AI_MAX_TOOL_ROUNDS = 6;
export const AI_MAX_TOOL_CALLS = 16;
export const AI_MAX_TOTAL_TOOL_CHARS = 32_000;
/** Whole-app analysis mode: larger tool budget for the "Analyze the whole app" button. */
export const AI_FULL_MAX_TOOL_ROUNDS = 14;
export const AI_FULL_MAX_TOOL_CALLS = 40;
export const AI_FULL_MAX_TOTAL_TOOL_CHARS = 96_000;

export type AiAgentStatus = 'thinking' | 'tools' | 'answering' | 'loading';

export interface AiAgentProgress {
  /** Reasoning text seen so far. */
  reasoning: string;
  /** Answer text seen so far. */
  answer: string;
  /** Device provider only: tokens produced and the generation budget. */
  producedTokens?: number;
  maxTokens?: number;
  /** Estimated remaining generation time in milliseconds; null when unknown. */
  etaMs?: number | null;
  /** Device provider only: GGUF copy progress into app storage. */
  loading?: { copied: number; total: number; etaMs: number | null };
}

export interface AiAgentOptions {
  /** OpenRouter API key; ignored by the local provider. */
  apiKey: string;
  /** Chat provider; defaults to OpenRouter. */
  provider?: AiProvider;
  /** Base URL of the local OpenAI-compatible server (local provider only). */
  localUrl?: string;
  /** Optional bearer token for the local server (local provider only). */
  localApiKey?: string;
  /** Storage Access Framework URI of the selected GGUF model (device provider only). */
  deviceModelUri?: string;
  /** Display name of the selected GGUF model (device provider only). */
  deviceModelName?: string;
  model?: string;
  locale: Locale;
  context: string;
  history: readonly AiChatMessage[];
  question: string;
  env: AiToolEnv;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  onStatus?: (status: AiAgentStatus) => void;
  /** Live progress for providers that can stream (the device provider); unused for request/response providers. */
  onProgress?: (progress: AiAgentProgress) => void;
  /** Optional skill selected by the user; adds task focus and output format to the system prompt. */
  skill?: AiSkill | null;
  /** Whole-app analysis mode: larger tool budget and a report-focused system prompt block. */
  fullAnalysis?: boolean;
}

export interface AiAgentResult {
  content: string;
  model: string;
  /** Number of tool calls that were executed. */
  toolCalls: number;
  /** Model reasoning text; empty when the model did not share its thinking. */
  reasoning: string;
  /** Thinking time in milliseconds; 0 when no reasoning text was returned. */
  thinkingMs: number;
  /** True when thinkingMs is estimated from non-streaming request time (OpenRouter/local). */
  thinkingEstimated: boolean;
  /** Total time from question to final answer in milliseconds. */
  durationMs: number;
  /** True when the provider stopped the final answer at the output token limit. */
  truncated: boolean;
}

function clipToolResult(text: string, max: number): string {
  if (text.length <= max) return text;
  return `${text.slice(0, Math.max(0, max - 80))}…\n[Tool result clipped; call the tool again with a smaller range or higher offset.]`;
}

/**
 * Runs the model loop. When the provider rejects tool use on the first round,
 * the same question is retried once without tools so non-tool models still
 * answer from the enlarged analysis context.
 */
export async function runAiAgent(options: AiAgentOptions): Promise<AiAgentResult> {
  const provider: AiProvider = options.provider === 'local' || options.provider === 'device' ? options.provider : 'openrouter';
  const fullAnalysis = options.fullAnalysis === true;
  const maxRounds = fullAnalysis ? AI_FULL_MAX_TOOL_ROUNDS : AI_MAX_TOOL_ROUNDS;
  const maxCalls = fullAnalysis ? AI_FULL_MAX_TOOL_CALLS : AI_MAX_TOOL_CALLS;
  const maxToolChars = fullAnalysis ? AI_FULL_MAX_TOTAL_TOOL_CHARS : AI_MAX_TOTAL_TOOL_CHARS;
  const agentStartedAt = Date.now();
  if (provider === 'device') {
    // On-device GGUF runs without tool calling: the model answers from the bounded analysis context.
    const uri = (options.deviceModelUri ?? '').trim();
    if (!uri) throw new AiRequestError('device-config');
    const messages = buildDeviceMessages(options.locale, options.context, options.history, options.question, options.skill ?? null);
    options.onStatus?.('thinking');
    const reply = await requestDeviceTurn({
      uri,
      modelName: options.deviceModelName,
      messages,
      signal: options.signal,
      onLoading: () => options.onStatus?.('loading'),
      onLoadProgress: (progress) => options.onProgress?.({
        reasoning: '', answer: '', loading: { copied: progress.copied, total: progress.total, etaMs: progress.etaMs },
      }),
      onGenerating: () => options.onStatus?.('answering'),
      onProgress: (progress) => options.onProgress?.({
        reasoning: progress.reasoning,
        answer: progress.answer,
        producedTokens: progress.producedTokens,
        maxTokens: progress.maxTokens,
        etaMs: progress.etaMs,
      }),
    });
    if (!reply.content.trim() && !reply.reasoning.trim()) throw new AiRequestError('empty');
    return {
      content: reply.content,
      model: reply.model,
      toolCalls: 0,
      reasoning: reply.reasoning,
      thinkingMs: reply.thinkingMs,
      thinkingEstimated: reply.thinkingEstimated,
      durationMs: Math.max(0, Date.now() - agentStartedAt),
      truncated: false,
    };
  }
  const messages: OpenRouterMessage[] = buildOpenRouterMessages(
    options.locale,
    options.context,
    options.history,
    options.question,
    provider,
    options.skill ?? null,
    fullAnalysis,
  );
  let toolsEnabled = true;
  let executed = 0;
  let toolChars = 0;
  let usedModel = options.model ?? '';
  let requestMs = 0;
  const reasoningParts: string[] = [];
  options.onStatus?.('thinking');

  const finish = (content: string, model: string, truncated = false): AiAgentResult => {
    const reasoning = reasoningParts.join('\n\n');
    return {
      content,
      model,
      toolCalls: executed,
      reasoning,
      thinkingMs: reasoning ? requestMs : 0,
      thinkingEstimated: reasoning ? true : false,
      durationMs: Math.max(0, Date.now() - agentStartedAt),
      truncated,
    };
  };

  const request = async (useTools: boolean): Promise<OpenRouterTurnResult> => {
    const startedAt = Date.now();
    const turn = await requestOpenRouterTurn({
      apiKey: options.apiKey,
      provider,
      localUrl: options.localUrl,
      localApiKey: options.localApiKey,
      model: options.model,
      messages,
      tools: useTools ? AI_TOOLS : undefined,
      maxTokens: fullAnalysis ? AI_FULL_MAX_OUTPUT_TOKENS : undefined,
      signal: options.signal,
      fetchImpl: options.fetchImpl,
      timeoutMs: options.timeoutMs,
    });
    requestMs += Math.max(0, Date.now() - startedAt);
    if (turn.reasoning.trim()) reasoningParts.push(turn.reasoning.trim());
    return turn;
  };

  const retryWithoutTools = async (caught: unknown, wasFirstRound: boolean): Promise<Awaited<ReturnType<typeof request>>> => {
    if (caught instanceof AiRequestError && caught.code === 'aborted') throw caught;
    if (!toolsEnabled || !wasFirstRound) throw caught;
    const unsupported = caught instanceof AiRequestError
      && (caught.code === 'model' || caught.code === 'server')
      && (caught.status === 400 || caught.status === 404 || caught.status === 422);
    if (!unsupported) throw caught;
    toolsEnabled = false;
    const system = messages[0];
    if (system && system.role === 'system' && typeof system.content === 'string') {
      system.content += '\n\nNOTE: Tool calling is not available for this model or provider. Answer from the analysis context above. If a detail is missing, say clearly that you could not inspect it and what the user can open manually.';
    }
    options.onStatus?.('answering');
    try {
      return await request(false);
    } catch (retryError) {
      if (retryError instanceof AiRequestError && retryError.code === 'server' && (retryError.status === 400 || retryError.status === 404)) {
        // A 400/404 from a tool-capable request can also mean the model itself is unknown.
        throw caught;
      }
      throw retryError;
    }
  };

  for (let round = 0; round <= maxRounds; round++) {
    if (options.signal?.aborted) throw new AiRequestError('aborted');
    const useTools = toolsEnabled && round < maxRounds && executed < maxCalls;
    options.onStatus?.(round === 0 ? 'thinking' : 'answering');
    let turn: Awaited<ReturnType<typeof request>>;
    try {
      turn = await request(useTools);
    } catch (caught) {
      if (round === 0 && useTools) turn = await retryWithoutTools(caught, true);
      else throw caught;
    }
    usedModel = turn.model;
    if (turn.toolCalls.length === 0 || !useTools) {
      if (!turn.content && !turn.reasoning) throw new AiRequestError('empty');
      return finish(turn.content, usedModel, turn.truncated);
    }
    if (executed >= maxCalls) {
      if (turn.content) return finish(turn.content, usedModel, turn.truncated);
      messages.push({ role: 'user', content: 'Tool call limit reached. Give your final answer now using the data already gathered.' });
      break;
    }

    messages.push(turn.assistantMessage);
    const available = maxCalls - executed;
    const calls = turn.toolCalls.slice(0, available);
    options.onStatus?.('tools');
    for (const call of calls) {
      if (options.signal?.aborted) throw new AiRequestError('aborted');
      const output = await executeAiTool(options.env, call.function.name, call.function.arguments);
      executed++;
      const room = maxToolChars - toolChars;
      const content = room < 500
        ? '[Tool output omitted: total tool-output budget for this question is reached. Answer from the data already gathered or request a narrower range.]'
        : clipToolResult(output, Math.min(AI_TOOL_MAX_RESULT_CHARS, room));
      toolChars += content.length;
      messages.push({
        role: 'tool',
        tool_call_id: call.id,
        name: call.function.name,
        content,
      });
    }
    if (turn.toolCalls.length > available) {
      for (const dropped of turn.toolCalls.slice(available)) {
        messages.push({
          role: 'tool',
          tool_call_id: dropped.id,
          name: dropped.function.name,
          content: '[Tool output omitted: tool call limit reached for this question. Answer from the data already gathered.]',
        });
      }
      messages.push({
        role: 'user',
        content: 'Tool call limit reached. Give your final answer now using the data already gathered.',
      });
    }
  }

  // All tool rounds were used. Ask once more without tools for a final answer.
  options.onStatus?.('answering');
  messages.push({
    role: 'user',
    content: 'Tool call limit reached. Give your final answer now using the data already gathered. Do not request more tools.',
  });
  const finalTurn = await request(false);
  if (!finalTurn.content && !finalTurn.reasoning) throw new AiRequestError('empty');
  return finish(finalTurn.content, finalTurn.model || usedModel, finalTurn.truncated);
}
