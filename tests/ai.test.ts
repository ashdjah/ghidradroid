import { beforeAll, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import { analyzeBytes, type Project } from '../src/core/analyze';
import { buildAiContext, MAX_AI_CONTEXT_CHARS } from '../src/core/ai-context';
import { parseElfRelocations } from '../src/core/relocs';
import {
  AI_MAX_HISTORY_MESSAGES, AI_REQUEST_TIMEOUT_MS, LOCAL_AI_REQUEST_TIMEOUT_MS, AiRequestError, OPENROUTER_CHAT_URL,
  buildAiSystemPrompt, buildOpenRouterMessages, requestOpenRouterChat, requestOpenRouterTurn,
  type AiChatMessage, type OpenRouterMessage,
} from '../src/core/ai-client';

let demo: Project;
let lib: Project;

beforeAll(async () => {
  demo = await analyzeBytes('demo.apk', new Uint8Array(fs.readFileSync('samples/demo.apk')));
  lib = await analyzeBytes('libdemo.so', new Uint8Array(fs.readFileSync('samples/libdemo.so')));
});

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const MESSAGES: OpenRouterMessage[] = [
  { role: 'system', content: 'system' },
  { role: 'user', content: 'hello' },
];

async function expectCode(promise: Promise<unknown>, code: string): Promise<AiRequestError> {
  try {
    await promise;
    throw new Error('expected AiRequestError');
  } catch (caught) {
    expect(caught).toBeInstanceOf(AiRequestError);
    const error = caught as AiRequestError;
    expect(error.code).toBe(code);
    expect(error.message).not.toContain('sk-or-v1-secret');
    return error;
  }
}

describe('AI analysis context', () => {
  it('includes all main analysis outputs and the selected method', () => {
    const method = [...demo.methods.values()].find((info) => info.hasCode && info.className.includes('MainActivity'))
      ?? [...demo.methods.values()].find((info) => info.hasCode);
    expect(method).toBeDefined();
    const context = buildAiContext(demo, {
      locale: 'en',
      view: 'code',
      selectedKey: method!.key,
      annotation: { title: 'Release check', note: 'Inspect the loader first' },
    });
    expect(MAX_AI_CONTEXT_CHARS).toBeGreaterThanOrEqual(64_000);
    expect(context.length).toBeLessThanOrEqual(MAX_AI_CONTEXT_CHARS);
    expect(context).toContain('SMALIATLAS ANALYSIS CONTEXT');
    expect(context).toContain('read_method');
    expect(context).toContain('get_findings');
    expect(context).toContain('file: demo.apk');
    expect(context).toContain('## File notes and warnings');
    expect(context).toContain('## Manifest and components');
    expect(context).toContain('## Permission evidence');
    expect(context).toContain('## Scan (heuristic malware-indicator scan)');
    expect(context).toContain('## Decoder');
    expect(context).toContain('## APK contents');
    expect(context).toContain('## Strings sample');
    expect(context).toContain('## Selected method (Code tab)');
    expect(context).toContain(method!.ref);
    expect(context).toContain('### Heuristic method summary');
    expect(context).toContain('### Pseudo-Java (heuristic decompiler)');
    expect(context).toContain('### Smali listing (bounded)');
    expect(context).toContain('user annotation: title="Release check"');
    expect(context).toContain('Inspect the loader first');
    expect(context).toContain('heuristic');
  });

  it('includes the selected ELF function summary, disassembly and pseudo-code', () => {
    const fib = lib.elf!.functions.find((fn) => fn.name === 'fib');
    expect(fib).toBeDefined();
    const relocations = parseElfRelocations(lib.bytes, lib.elf!);
    const context = buildAiContext(lib, {
      locale: 'tr', view: 'code', selectedKey: fib!.key, relocations,
      elfDisasm: '1132  mov eax, edi', elfPseudo: 'fib(n): return n',
    });
    expect(context).toContain('## Selected ELF function (Code tab)');
    expect(context).toContain('name: fib');
    expect(context).toContain('### Disassembly (bounded)');
    expect(context).toContain('### Pseudo-code (bounded)');
    expect(context).toContain('## ELF');
    expect(context).toContain('## ELF relocations');
    expect(context).toContain('functions:');
    expect(context).not.toContain('## Selected method');
  });

  it('includes lazily loaded signing certificates, resources and archive entries', async () => {
    const signing = await demo.loadSigning!();
    const resources = await demo.loadResources!();
    const context = buildAiContext(demo, { locale: 'en', signing, resources });
    expect(context).toContain('## Signing certificates');
    expect(context).toContain('certificates:');
    expect(context).toContain('## Resource table');
    expect(context).toContain('## APK contents');
    expect(context).toContain('archive entries:');
    expect(context).toContain('archive sample:');
    const unavailable = buildAiContext(demo, { locale: 'en', signing: null, resources: null });
    expect(unavailable).toContain('signing certificate report not available');
    expect(unavailable).toContain('resource table report not available');
  });

  it('caps the context, keeps every section header and appends a truncation note', () => {
    const context = buildAiContext(demo, {
      locale: 'en', maxChars: 2_500, signing: null, resources: null, relocations: null,
      annotation: { title: 'Check', note: 'Keep this note in the budget' },
    });
    expect(context.length).toBeLessThanOrEqual(2_500);
    expect(context).toContain('Context truncated');
    for (const title of ['## File notes and warnings', '## Manifest and components', '## Scan (heuristic malware-indicator scan)', '## Decoder', '## APK contents', '## Strings sample (bounded)']) {
      expect(context).toContain(title);
    }
  });

  it('teaches the model about untrusted data and the active language', () => {
    const en = buildAiSystemPrompt('en', 'CTX');
    expect(en).toContain('untrusted data');
    expect(en).toContain('Default to English');
    expect(en).toContain('definitive malware verdict');
    expect(en).toContain('read_method');
    expect(en).toContain('list_files');
    expect(en).toContain('read_file');
    expect(en).not.toContain('=== FULL APP ANALYSIS MODE ===');
    expect(en).toContain('Markdown');
    expect(en).toContain('CTX');
    const tr = buildAiSystemPrompt('tr', 'CTX');
    expect(tr).toContain('Default to Turkish');
    const full = buildAiSystemPrompt('en', 'CTX', 'openrouter', null, true);
    expect(full).toContain('=== FULL APP ANALYSIS MODE ===');
    expect(full).toContain('concrete evidence');
    expect(full.indexOf('=== FULL APP ANALYSIS MODE ===')).toBeLessThan(full.indexOf('=== SMALIATLAS ANALYSIS CONTEXT ==='));
  });

  it('describes the local endpoint in the system prompt for the local provider', () => {
    const local = buildAiSystemPrompt('en', 'CTX', 'local');
    expect(local).toContain('local AI server');
    expect(local).toContain('local or private-network AI server');
    expect(local).not.toContain('OpenRouter endpoint');
    expect(buildAiSystemPrompt('en', 'CTX')).toContain('OpenRouter endpoint');
  });
});

describe('local AI network permissions', () => {
  it('keeps CSP, cleartext WebView and the two Android permissions in sync', () => {
    const html = fs.readFileSync('index.html', 'utf8');
    expect(html).toMatch(/connect-src[^"]*http: https:/);
    expect(html).not.toMatch(/connect-src[^"]*\bhttp:\s+https:\s+http:/);
    const manifest = fs.readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8');
    expect(manifest).toContain('android:usesCleartextTraffic="true"');
    expect(manifest).toContain('android:allowBackup="false"');
    const permissions = [...manifest.matchAll(/<uses-permission android:name="([^"]+)"/g)].map((match) => match[1]);
    expect(permissions).toEqual(['android.permission.INTERNET', 'android.permission.REQUEST_INSTALL_PACKAGES']);
    const activity = fs.readFileSync('android/app/src/main/java/com/smaliatlas/app/MainActivity.kt', 'utf8');
    expect(activity).toContain('mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_ALWAYS_ALLOW');
    expect(activity).toContain('url.scheme != "https" || url.host != "appassets.androidplatform.net"');
  });
});

describe('OpenRouter message building', () => {
  it('keeps only the last history messages and ends with the new question', () => {
    const history: AiChatMessage[] = [];
    for (let i = 0; i < 20; i++) history.push({ role: i % 2 === 0 ? 'user' : 'assistant', content: `message ${i}` });
    history.push({ role: 'assistant', content: 'x'.repeat(9_000) });
    const messages = buildOpenRouterMessages('en', 'CONTEXT', history, '  final question?  ');
    expect(messages[0].role).toBe('system');
    expect(messages[0].content ?? '').toContain('CONTEXT');
    expect(messages).toHaveLength(2 + AI_MAX_HISTORY_MESSAGES);
    expect(messages[1].content).toBe('message 9');
    expect((messages[messages.length - 2].content ?? '').length).toBeLessThanOrEqual(6_000);
    expect(messages[messages.length - 1]).toEqual({ role: 'user', content: 'final question?' });
  });
});

describe('Local AI request', () => {
  it('posts to the local OpenAI-compatible endpoint without OpenRouter headers', async () => {
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, _init?: RequestInit) =>
      jsonResponse(200, { model: 'qwen2.5-coder:7b', choices: [{ message: { content: '  local answer  ' } }] }));
    const result = await requestOpenRouterChat({
      apiKey: '', provider: 'local', localUrl: 'http://192.168.1.10:11434', model: 'qwen2.5-coder:7b',
      messages: MESSAGES, fetchImpl: fetchMock as typeof fetch,
    });
    expect(result).toEqual({ content: 'local answer', model: 'qwen2.5-coder:7b' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('http://192.168.1.10:11434/v1/chat/completions');
    expect(init?.method).toBe('POST');
    expect(init?.redirect).toBe('error');
    const headers = init?.headers as Record<string, string>;
    expect(headers['Content-Type']).toBe('application/json');
    expect(headers.Authorization).toBeUndefined();
    expect(headers['X-Title']).toBeUndefined();
    const body = JSON.parse(String(init?.body)) as { model: string; reasoning?: unknown };
    expect(body.model).toBe('qwen2.5-coder:7b');
    expect(body.reasoning).toBeUndefined();
    expect(LOCAL_AI_REQUEST_TIMEOUT_MS).toBeGreaterThan(AI_REQUEST_TIMEOUT_MS);
  });

  it('normalizes local paths and sends the optional local bearer key', async () => {
    const urls: string[] = [];
    const fetchMock = vi.fn(async (url: RequestInfo | URL, _init?: RequestInit) => {
      urls.push(String(url));
      return jsonResponse(200, { choices: [{ message: { content: 'ok' } }] });
    });
    for (const localUrl of ['http://localhost:11434/v1', 'http://localhost:11434/v1/chat/completions', 'http://localhost:11434/api/']) {
      await requestOpenRouterChat({
        apiKey: '', provider: 'local', localUrl, localApiKey: ' secret ', model: 'qwen2.5-coder:7b',
        messages: MESSAGES, fetchImpl: fetchMock as typeof fetch,
      });
    }
    expect(urls).toEqual([
      'http://localhost:11434/v1/chat/completions',
      'http://localhost:11434/v1/chat/completions',
      'http://localhost:11434/api/v1/chat/completions',
    ]);
    const headers = fetchMock.mock.calls[0][1]?.headers as Record<string, string>;
    expect(headers.Authorization).toBe('Bearer secret');
    expect(headers['X-Title']).toBeUndefined();
  });

  it('rejects missing, invalid or non-local configuration without touching the network', async () => {
    const fetchMock = vi.fn();
    const bad: { localUrl?: string; model?: string }[] = [
      { localUrl: '', model: 'qwen2.5-coder:7b' },
      { localUrl: 'http://localhost:11434', model: '' },
      { localUrl: 'http://localhost:11434', model: 'bad model' },
      { localUrl: 'http://example.com/v1', model: 'qwen2.5-coder:7b' },
      { localUrl: 'http://8.8.8.8/v1', model: 'qwen2.5-coder:7b' },
      { localUrl: 'http://user:pass@localhost:11434', model: 'qwen2.5-coder:7b' },
      { localUrl: 'http://localhost:11434/v1?x=1', model: 'qwen2.5-coder:7b' },
    ];
    for (const entry of bad) {
      await expectCode(requestOpenRouterChat({
        apiKey: '', provider: 'local', ...entry, messages: MESSAGES, fetchImpl: fetchMock as typeof fetch,
      }), 'local-config');
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('keeps requiring the OpenRouter key when the provider is OpenRouter', async () => {
    const fetchMock = vi.fn();
    await expectCode(requestOpenRouterChat({
      apiKey: '', provider: 'openrouter', localUrl: 'http://localhost:11434', model: 'qwen2.5-coder:7b',
      messages: MESSAGES, fetchImpl: fetchMock as typeof fetch,
    }), 'missing-key');
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('OpenRouter request', () => {
  it('posts to the fixed endpoint with the bearer key and reads string content', async () => {
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, _init?: RequestInit) =>
      jsonResponse(200, { model: 'free/model:latest', choices: [{ message: { content: '  answer  ' } }] }));
    const result = await requestOpenRouterChat({
      apiKey: '  sk-or-v1-secret  ', model: 'openai/gpt-4o-mini', messages: MESSAGES, fetchImpl: fetchMock as typeof fetch,
    });
    expect(result).toEqual({ content: 'answer', model: 'free/model:latest' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe(OPENROUTER_CHAT_URL);
    expect(init?.method).toBe('POST');
    const headers = init?.headers as Record<string, string>;
    expect(init?.redirect).toBe('error');
    expect(headers.Authorization).toBe('Bearer sk-or-v1-secret');
    expect(headers['Content-Type']).toBe('application/json');
    expect(headers['X-Title']).toBe('SmaliAtlas');
    const body = JSON.parse(String(init?.body)) as { model: string; messages: OpenRouterMessage[]; max_tokens: number };
    expect(body.model).toBe('openai/gpt-4o-mini');
    expect(body.messages).toEqual(MESSAGES);
    expect(body.max_tokens).toBeGreaterThan(0);
  });

  it('reports finish_reason and marks length-limited turns as truncated', async () => {
    const fetchMock = vi.fn(async () => jsonResponse(200, {
      model: 'free/model',
      choices: [{ message: { content: 'partial' }, finish_reason: 'length' }],
    }));
    const cut = await requestOpenRouterTurn({
      apiKey: 'sk-or-v1-secret', model: 'free/model', messages: MESSAGES, fetchImpl: fetchMock as typeof fetch,
    });
    expect(cut.finishReason).toBe('length');
    expect(cut.truncated).toBe(true);
    const normalMock = vi.fn(async () => jsonResponse(200, {
      model: 'free/model',
      choices: [{ message: { content: 'complete' }, finish_reason: 'stop' }],
    }));
    const normal = await requestOpenRouterTurn({
      apiKey: 'sk-or-v1-secret', model: 'free/model', messages: MESSAGES, fetchImpl: normalMock as typeof fetch,
    });
    expect(normal.finishReason).toBe('stop');
    expect(normal.truncated).toBe(false);
  });

  it('sends tools when requested and parses tool calls', async () => {
    const tools = [{ type: 'function' as const, function: { name: 'read_method', description: 'Read a method', parameters: { type: 'object', properties: {} } } }];
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, _init?: RequestInit) => jsonResponse(200, {
      model: 'tool/model',
      choices: [{
        message: {
          content: null,
          tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'read_method', arguments: '{"method":"L/a;->b()V"}' } }],
        },
      }],
    }));
    const result = await requestOpenRouterTurn({
      apiKey: 'sk-or-v1-secret', model: 'tool/model', messages: MESSAGES, tools, fetchImpl: fetchMock as typeof fetch,
    });
    const body = JSON.parse(String(fetchMock.mock.calls[0][1]?.body)) as { tools?: unknown[]; max_tokens: number };
    expect(body.tools).toEqual(tools);
    expect(body.max_tokens).toBeGreaterThanOrEqual(2_000);
    expect(result.content).toBe('');
    expect(result.toolCalls).toHaveLength(1);
    expect(result.toolCalls[0].function.name).toBe('read_method');
    expect(result.assistantMessage.role).toBe('assistant');
    expect(result.assistantMessage.tool_calls).toHaveLength(1);
  });

  it('requests reasoning from OpenRouter and extracts reasoning fields and think tags', async () => {
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, _init?: RequestInit) => jsonResponse(200, {
      model: 'reason/model',
      choices: [{
        message: {
          content: ' thinkingextra thought</think>  Final answer  ',
          reasoning: 'step one step two',
          reasoning_details: [
            { type: 'reasoning.text', text: 'step one ' },
            { type: 'reasoning.text', text: 'step two' },
            { type: 'reasoning.summary', summary: 'summary text' },
            { type: 'reasoning.encrypted', data: 'opaque' },
          ],
        },
      }],
    }));
    const result = await requestOpenRouterTurn({
      apiKey: 'sk-or-v1-secret', model: 'reason/model', messages: MESSAGES, fetchImpl: fetchMock as typeof fetch,
    });
    const body = JSON.parse(String(fetchMock.mock.calls[0][1]?.body)) as { reasoning?: unknown };
    expect(body.reasoning).toEqual({ enabled: true });
    expect(result.content).toBe('Final answer');
    expect(result.reasoning).toContain('step one step two');
    expect(result.reasoning).toContain('summary text');
    expect(result.reasoning).toContain('extra thought');
    expect(result.reasoning.match(/step one/g)).toHaveLength(1);
    expect(result.reasoning).not.toContain('opaque');
    expect(result.reasoningDetails).toHaveLength(4);
  });

  it('returns reasoning-only turns without treating them as empty answers', async () => {
    const fetchMock = vi.fn(async () => jsonResponse(200, {
      model: 'reason/model',
      choices: [{ message: { content: '', reasoning: 'unfinished chain of thought' } }],
    }));
    const turn = await requestOpenRouterTurn({
      apiKey: 'sk-or-v1-secret', model: 'reason/model', messages: MESSAGES, fetchImpl: fetchMock as typeof fetch,
    });
    expect(turn.content).toBe('');
    expect(turn.reasoning).toBe('unfinished chain of thought');
    await expectCode(requestOpenRouterChat({
      apiKey: 'sk-or-v1-secret', model: 'reason/model', messages: MESSAGES, fetchImpl: fetchMock as typeof fetch,
    }), 'empty');
  });

  it('reads reasoning_content and preserves reasoning details on tool-call assistant messages', async () => {
    const fetchMock = vi.fn(async () => jsonResponse(200, {
      model: 'tool/model',
      choices: [{
        message: {
          content: null,
          reasoning_content: 'need a file',
          reasoning_details: [{ type: 'reasoning.text', text: 'need a file' }],
          tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'list_classes', arguments: '{}' } }],
        },
      }],
    }));
    const result = await requestOpenRouterTurn({
      apiKey: 'sk-or-v1-secret', model: 'tool/model', messages: MESSAGES, fetchImpl: fetchMock as typeof fetch,
    });
    expect(result.reasoning).toBe('need a file');
    expect(result.assistantMessage.reasoning).toBe('need a file');
    expect(result.assistantMessage.reasoning_details).toEqual([{ type: 'reasoning.text', text: 'need a file' }]);
  });

  it('joins array content parts and falls back to the requested model', async () => {
    const fetchMock = vi.fn(async () => jsonResponse(200, {
      choices: [{ message: { content: [{ type: 'text', text: 'part one' }, { type: 'text', text: 'part two' }] } }],
    }));
    const result = await requestOpenRouterChat({
      apiKey: 'sk-or-v1-secret', messages: MESSAGES, fetchImpl: fetchMock as typeof fetch,
    });
    expect(result).toEqual({ content: 'part one\npart two', model: 'openrouter/free' });
  });

  it('rejects a missing or invalid key without touching the network', async () => {
    const fetchMock = vi.fn();
    await expectCode(requestOpenRouterChat({ apiKey: '', messages: MESSAGES, fetchImpl: fetchMock as typeof fetch }), 'missing-key');
    await expectCode(requestOpenRouterChat({ apiKey: 'sk-or-v1 bad key', messages: MESSAGES, fetchImpl: fetchMock as typeof fetch }), 'missing-key');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('maps HTTP statuses to specific error codes', async () => {
    const cases: [number, string][] = [[401, 'invalid-key'], [403, 'invalid-key'], [402, 'credits'], [404, 'model'], [429, 'rate-limit'], [500, 'server'], [503, 'server']];
    for (const [status, code] of cases) {
      const fetchMock = vi.fn(async () => jsonResponse(status, { error: { message: 'failure' } }));
      const error = await expectCode(requestOpenRouterChat({ apiKey: 'sk-or-v1-secret', messages: MESSAGES, fetchImpl: fetchMock as typeof fetch }), code);
      expect(error.status).toBe(status);
    }
  });

  it('maps network failures, bad payloads, empty answers and API error bodies', async () => {
    const rejectMock = vi.fn(async () => { throw new Error('offline'); });
    await expectCode(requestOpenRouterChat({ apiKey: 'sk-or-v1-secret', messages: MESSAGES, fetchImpl: rejectMock as typeof fetch }), 'network');

    const badJson = vi.fn(async () => new Response('not json', { status: 200 }));
    await expectCode(requestOpenRouterChat({ apiKey: 'sk-or-v1-secret', messages: MESSAGES, fetchImpl: badJson as typeof fetch }), 'bad-response');

    const noChoices = vi.fn(async () => jsonResponse(200, { choices: [] }));
    await expectCode(requestOpenRouterChat({ apiKey: 'sk-or-v1-secret', messages: MESSAGES, fetchImpl: noChoices as typeof fetch }), 'bad-response');

    const empty = vi.fn(async () => jsonResponse(200, { choices: [{ message: { content: '   ' } }] }));
    await expectCode(requestOpenRouterChat({ apiKey: 'sk-or-v1-secret', messages: MESSAGES, fetchImpl: empty as typeof fetch }), 'empty');

    const errorBody = vi.fn(async () => jsonResponse(200, { error: { message: 'model unavailable' } }));
    await expectCode(requestOpenRouterChat({ apiKey: 'sk-or-v1-secret', messages: MESSAGES, fetchImpl: errorBody as typeof fetch }), 'server');
  });

  it('keeps timeout and abort active while the response body is pending', async () => {
    const stalledFetch = vi.fn((_url: RequestInfo | URL, init?: RequestInit) => Promise.resolve({
      ok: true,
      status: 200,
      json: () => new Promise<unknown>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
        if (init?.signal?.aborted) reject(new Error('aborted'));
      }),
    } as Response));
    await expectCode(requestOpenRouterChat({
      apiKey: 'sk-or-v1-secret', messages: MESSAGES, fetchImpl: stalledFetch as typeof fetch, timeoutMs: 10,
    }), 'timeout');
    const controller = new AbortController();
    const request = requestOpenRouterChat({
      apiKey: 'sk-or-v1-secret', messages: MESSAGES, fetchImpl: stalledFetch as typeof fetch, signal: controller.signal,
    });
    setTimeout(() => controller.abort(), 5);
    await expectCode(request, 'aborted');
  });

  it('handles abort signals, timeouts and pre-aborted calls', async () => {
    const preAborted = new AbortController();
    preAborted.abort();
    const neverCalled = vi.fn();
    await expectCode(requestOpenRouterChat({
      apiKey: 'sk-or-v1-secret', messages: MESSAGES, signal: preAborted.signal, fetchImpl: neverCalled as typeof fetch,
    }), 'aborted');
    expect(neverCalled).not.toHaveBeenCalled();

    const hangingFetch = vi.fn((_url: RequestInfo | URL, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
    }));
    await expectCode(requestOpenRouterChat({
      apiKey: 'sk-or-v1-secret', messages: MESSAGES, fetchImpl: hangingFetch as typeof fetch, timeoutMs: 10,
    }), 'timeout');

    const controller = new AbortController();
    const request = requestOpenRouterChat({
      apiKey: 'sk-or-v1-secret', messages: MESSAGES, signal: controller.signal, fetchImpl: hangingFetch as typeof fetch,
    });
    controller.abort();
    await expectCode(request, 'aborted');
  });
});
