import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import { analyzeBytes, type Project } from '../src/core/analyze';
import { runAiAgent } from '../src/core/ai-agent';
import { buildAiSystemPrompt, requestOpenRouterTurn, type OpenRouterMessage } from '../src/core/ai-client';
import {
  DEVICE_AI_MAX_CONTEXT_CHARS, DEVICE_AI_MAX_HISTORY_MESSAGES, buildDeviceMessages, isDeviceAiAvailable,
  parseDeviceModelState, requestDeviceModelPicker, requestDeviceTurn, unloadDeviceModel, deleteDeviceModelCopy,
} from '../src/core/ai-device';
import { aiErrorKey, aiNoKeyBodyKey, aiNoKeyTitleKey, aiPrivacyKey, aiProviderKey, aiSubtitleKey } from '../src/ui/ai-errors';
import type { AndroidFileBridge } from '../src/core/platform-source';

const MODEL_URI = 'content://com.android.providers.downloads.documents/document/42';
const THINK_OPEN = '<' + 'think' + '>';
const READY_STATE = JSON.stringify({
  state: 'ready',
  model: { desc: 'Qwen2.5 1.5B Instruct Q4_K_M', nCtx: 4096, nCtxTrain: 32768, params: 1543714304, size: 986000000, chatTemplate: true },
});
const MESSAGES: OpenRouterMessage[] = [
  { role: 'system', content: 'system' },
  { role: 'user', content: 'hello' },
];

let demo: Project;

beforeAll(async () => {
  demo = await analyzeBytes('demo.apk', new Uint8Array(fs.readFileSync('samples/demo.apk')));
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function stubWindow(bridge: AndroidFileBridge | undefined): void {
  vi.stubGlobal('window', bridge ? { AndroidBridge: bridge } : {});
}

function makeBridge(overrides: Partial<AndroidFileBridge> = {}): AndroidFileBridge {
  return {
    loadDeviceModel: vi.fn(() => true),
    getDeviceModelState: vi.fn(() => READY_STATE),
    startDeviceChat: vi.fn(() => JSON.stringify({ ok: true, id: 'req-1' })),
    pollDeviceChat: vi.fn(() => JSON.stringify({ status: 'done', text: '  answer  ' })),
    cancelDeviceChat: vi.fn(() => true),
    unloadDeviceModel: vi.fn(() => true),
    ...overrides,
  };
}

async function expectCode(promise: Promise<unknown>, code: string): Promise<void> {
  await expect(promise).rejects.toMatchObject({ name: 'AiRequestError', code });
}

describe('on-device GGUF bridge and state', () => {
  it('detects the bridge methods and forwards picker, unload and copy-delete calls', () => {
    expect(isDeviceAiAvailable()).toBe(false);
    expect(requestDeviceModelPicker()).toBe(false);
    expect(unloadDeviceModel()).toBe(false);
    expect(deleteDeviceModelCopy()).toBe(false);
    const pickDeviceModel = vi.fn(() => true);
    const deleteDeviceModelCopyBridge = vi.fn(() => true);
    stubWindow(makeBridge({ pickDeviceModel, deleteDeviceModelCopy: deleteDeviceModelCopyBridge }));
    expect(isDeviceAiAvailable()).toBe(true);
    expect(requestDeviceModelPicker()).toBe(true);
    expect(unloadDeviceModel()).toBe(true);
    expect(deleteDeviceModelCopy()).toBe(true);
    expect(deleteDeviceModelCopyBridge).toHaveBeenCalledTimes(1);
    expect(pickDeviceModel).toHaveBeenCalledTimes(1);
    const unloadDeviceModelBridge = vi.fn(() => true);
    stubWindow(makeBridge({ unloadDeviceModel: unloadDeviceModelBridge }));
    expect(deleteDeviceModelCopy()).toBe(true);
    expect(unloadDeviceModelBridge).toHaveBeenCalledTimes(1);
  });

  it('parses every native state and rejects malformed payloads', () => {
    expect(parseDeviceModelState(null)).toEqual({ state: 'unloaded' });
    expect(parseDeviceModelState('')).toEqual({ state: 'unloaded' });
    expect(parseDeviceModelState('not json')).toEqual({ state: 'error', code: 'invalid' });
    expect(parseDeviceModelState(JSON.stringify({ state: 'loading' }))).toEqual({ state: 'loading' });
    expect(parseDeviceModelState(JSON.stringify({ state: 'loading', copied: 40, total: 100 }))).toEqual({ state: 'loading', copied: 40, total: 100 });
    expect(parseDeviceModelState(JSON.stringify({ state: 'loading', copied: 400, total: 100 }))).toEqual({ state: 'loading', copied: 100, total: 100 });
    expect(parseDeviceModelState(JSON.stringify({ state: 'loading', copied: 'x', total: 0 }))).toEqual({ state: 'loading' });
    expect(parseDeviceModelState(JSON.stringify({ state: 'unsupported' }))).toEqual({ state: 'unsupported' });
    expect(parseDeviceModelState(JSON.stringify({ state: 'error', code: 'access', detail: 'x' }))).toEqual({ state: 'error', code: 'access' });
    expect(parseDeviceModelState(JSON.stringify({ state: 'ready', model: { desc: 'm', nCtx: 0, nCtxTrain: 4096, params: 1, size: 1, chatTemplate: true } })))
      .toEqual({ state: 'error', code: 'invalid' });
    expect(parseDeviceModelState(READY_STATE)).toEqual({
      state: 'ready',
      model: { desc: 'Qwen2.5 1.5B Instruct Q4_K_M', nCtx: 4096, nCtxTrain: 32768, params: 1543714304, size: 986000000, chatTemplate: true },
    });
  });

  it('builds bounded messages for the device provider without advertising tools', () => {
    const history = Array.from({ length: 8 }, (_, index) => ({
      role: index % 2 === 0 ? 'user' as const : 'assistant' as const,
      content: `message ${index} ${'x'.repeat(2000)}`,
    }));
    const messages = buildDeviceMessages('tr', 'CONTEXT', history, `  ${'q'.repeat(2000)}  `);
    expect(messages).toHaveLength(2 + DEVICE_AI_MAX_HISTORY_MESSAGES);
    expect(messages[0].role).toBe('system');
    expect(messages[0].content).toContain('CONTEXT');
    expect(messages[0].content).toContain('no tools');
    expect(messages[0].content).toContain('local GGUF model');
    expect(messages[0].content).not.toContain('read_method');
    expect(messages[0].content).not.toContain('OpenRouter endpoint');
    expect(messages[messages.length - 1].role).toBe('user');
    expect((messages[messages.length - 1].content ?? '').length).toBeLessThanOrEqual(1000);
    expect(String(messages[1].content)).toContain('message 4');
    expect(messages.some((message) => String(message.content).includes('message 3'))).toBe(false);
    expect(DEVICE_AI_MAX_CONTEXT_CHARS).toBeGreaterThanOrEqual(3000);
  });

  it('maps device error codes and provider labels to localized keys', () => {
    expect(aiErrorKey('device-config', 'device')).toBe('ai.error.deviceConfig');
    expect(aiErrorKey('device-load', 'device')).toBe('ai.error.deviceLoad');
    expect(aiErrorKey('device-storage', 'device')).toBe('ai.error.deviceStorage');
    expect(aiErrorKey('device-copy', 'device')).toBe('ai.error.deviceCopy');
    expect(aiErrorKey('device-busy', 'device')).toBe('ai.error.deviceBusy');
    expect(aiErrorKey('device-context', 'device')).toBe('ai.error.deviceContext');
    expect(aiErrorKey('device-runtime', 'device')).toBe('ai.error.deviceRuntime');
    expect(aiErrorKey('device-unsupported', 'device')).toBe('ai.error.deviceUnsupported');
    expect(aiErrorKey('timeout', 'device')).toBe('ai.error.timeout');
    expect(aiErrorKey('aborted', 'device')).toBe('ai.error.aborted');
    expect(aiProviderKey('device')).toBe('ai.provider.device');
    expect(aiSubtitleKey('device')).toBe('ai.subtitle.device');
    expect(aiPrivacyKey('device')).toBe('ai.privacy.device');
    expect(aiNoKeyTitleKey('device')).toBe('ai.noDevice.title');
    expect(aiNoKeyBodyKey('device')).toBe('ai.noDevice.body');
    expect(buildAiSystemPrompt('en', 'CTX', 'device')).toContain('Default to English');
    expect(buildAiSystemPrompt('en', 'CTX', 'device')).not.toContain('OpenRouter');
  });
});

describe('on-device GGUF turn', () => {
  it('loads the model, starts generation and polls until the reply completes', async () => {
    let loadChecks = 0;
    let pollChecks = 0;
    let captured: { messages: unknown; maxTokens: number; temperature: number; topP: number } | null = null;
    const bridge = makeBridge({
      loadDeviceModel: vi.fn(() => true),
      getDeviceModelState: vi.fn(() => {
        loadChecks += 1;
        return loadChecks >= 3 ? READY_STATE : JSON.stringify({ state: 'loading' });
      }),
      startDeviceChat: vi.fn((messagesJson: string, maxTokens: number, temperature: number, topP: number) => {
        captured = { messages: JSON.parse(messagesJson), maxTokens, temperature, topP };
        return JSON.stringify({ ok: true, id: 'req-1' });
      }),
      pollDeviceChat: vi.fn(() => {
        pollChecks += 1;
        if (pollChecks >= 3) return JSON.stringify({ status: 'done', text: '  Merhaba dünya  ' });
        return JSON.stringify({ status: 'running', text: pollChecks === 2 ? 'Merha' : '' });
      }),
    });
    stubWindow(bridge);
    const phases: string[] = [];
    const result = await requestDeviceTurn({
      uri: MODEL_URI,
      modelName: 'Qwen2.5-1.5B-Q4_K_M.gguf',
      messages: MESSAGES,
      onLoading: () => phases.push('loading'),
      onGenerating: () => phases.push('generating'),
      loadPollMs: 1,
      pollMs: 1,
    });
    expect(result).toEqual({
      content: 'Merhaba dünya',
      model: 'Qwen2.5-1.5B-Q4_K_M.gguf',
      reasoning: '',
      thinkingMs: 0,
      thinkingEstimated: false,
      durationMs: expect.any(Number),
    });
    expect(phases).toEqual(['loading', 'generating']);
    expect(bridge.loadDeviceModel).toHaveBeenCalledWith(MODEL_URI);
    expect(bridge.getDeviceModelState).toHaveBeenCalledTimes(3);
    expect(captured).not.toBeNull();
    expect(captured!.messages).toEqual(MESSAGES);
    expect(captured!.maxTokens).toBe(768);
    expect(captured!.temperature).toBeCloseTo(0.2);
    expect(captured!.topP).toBeCloseTo(0.95);
    expect(bridge.pollDeviceChat).toHaveBeenCalledWith('req-1');
  });

  it('rejects a missing bridge, invalid URI or unsupported native library without waiting', async () => {
    stubWindow(undefined);
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES }), 'device-unsupported');
    stubWindow(makeBridge());
    await expectCode(requestDeviceTurn({ uri: 'file:///model.gguf', messages: MESSAGES }), 'device-config');
    const unsupported = makeBridge({ loadDeviceModel: vi.fn(() => false), getDeviceModelState: vi.fn(() => JSON.stringify({ state: 'unsupported' })) });
    stubWindow(unsupported);
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES }), 'device-unsupported');
    const accessDenied = makeBridge({ loadDeviceModel: vi.fn(() => false), getDeviceModelState: vi.fn(() => JSON.stringify({ state: 'error', code: 'access' })) });
    stubWindow(accessDenied);
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES }), 'device-config');
    stubWindow(makeBridge());
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: [] as OpenRouterMessage[] }), 'device-runtime');
  });

  it('maps native load, busy, context, runtime and empty errors', async () => {
    const loadError = makeBridge({ getDeviceModelState: vi.fn(() => JSON.stringify({ state: 'error', code: 'invalid' })) });
    stubWindow(loadError);
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES }), 'device-load');

    const storageError = makeBridge({ getDeviceModelState: vi.fn(() => JSON.stringify({ state: 'error', code: 'storage' })) });
    stubWindow(storageError);
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES }), 'device-storage');

    const copyError = makeBridge({ getDeviceModelState: vi.fn(() => JSON.stringify({ state: 'error', code: 'copy' })) });
    stubWindow(copyError);
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES }), 'device-copy');

    stubWindow(makeBridge({ startDeviceChat: vi.fn(() => JSON.stringify({ ok: false, code: 'busy' })) }));
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES }), 'device-busy');

    stubWindow(makeBridge({ pollDeviceChat: vi.fn(() => JSON.stringify({ status: 'error', code: 'context' })) }));
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES }), 'device-context');

    stubWindow(makeBridge({ pollDeviceChat: vi.fn(() => JSON.stringify({ status: 'error', code: 'runtime' })) }));
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES }), 'device-runtime');

    stubWindow(makeBridge({ pollDeviceChat: vi.fn(() => JSON.stringify({ status: 'error', code: 'memory' })) }));
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES }), 'device-load');

    stubWindow(makeBridge({ pollDeviceChat: vi.fn(() => JSON.stringify({ status: 'done', text: '   ' })) }));
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES }), 'empty');

    stubWindow(makeBridge({ pollDeviceChat: vi.fn(() => 'not json') }));
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES }), 'device-runtime');
  });

  it('stops a slow load and a running reply on abort and cancels the native request', async () => {
    const loadingBridge = makeBridge({ getDeviceModelState: vi.fn(() => JSON.stringify({ state: 'loading' })) });
    stubWindow(loadingBridge);
    const loadController = new AbortController();
    const loading = requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES, signal: loadController.signal, loadPollMs: 50 });
    setTimeout(() => loadController.abort(), 5);
    await expectCode(loading, 'aborted');

    const cancelDeviceChat = vi.fn(() => true);
    const runningBridge = makeBridge({
      pollDeviceChat: vi.fn(() => JSON.stringify({ status: 'running', text: '' })),
      cancelDeviceChat,
    });
    stubWindow(runningBridge);
    const controller = new AbortController();
    const running = requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES, signal: controller.signal, pollMs: 50 });
    setTimeout(() => controller.abort(), 5);
    await expectCode(running, 'aborted');
    expect(cancelDeviceChat).toHaveBeenCalledWith('req-1');

    const preAborted = new AbortController();
    preAborted.abort();
    const untouched = makeBridge();
    stubWindow(untouched);
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES, signal: preAborted.signal }), 'aborted');
    expect(untouched.loadDeviceModel).not.toHaveBeenCalled();
  });

  it('times out a stalled reply, cancels it and times out a stalled load', async () => {
    const cancelDeviceChat = vi.fn(() => true);
    const stalled = makeBridge({
      pollDeviceChat: vi.fn(() => JSON.stringify({ status: 'running', text: '' })),
      cancelDeviceChat,
    });
    stubWindow(stalled);
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES, pollMs: 2, timeoutMs: 15 }), 'timeout');
    expect(cancelDeviceChat).toHaveBeenCalledWith('req-1');

    const loading = makeBridge({ getDeviceModelState: vi.fn(() => JSON.stringify({ state: 'loading' })) });
    stubWindow(loading);
    await expectCode(requestDeviceTurn({ uri: MODEL_URI, messages: MESSAGES, loadPollMs: 2, loadTimeoutMs: 15 }), 'device-load');
  });

  it('reports GGUF copy progress with an estimated remaining time while loading', async () => {
    let checks = 0;
    const bridge = makeBridge({
      getDeviceModelState: vi.fn(() => {
        checks += 1;
        if (checks === 1) return JSON.stringify({ state: 'loading', copied: 10, total: 100 });
        if (checks === 2) return JSON.stringify({ state: 'loading', copied: 60, total: 100 });
        return READY_STATE;
      }),
    });
    stubWindow(bridge);
    const loadingProgress: { copied: number; total: number; etaMs: number | null }[] = [];
    const result = await requestDeviceTurn({
      uri: MODEL_URI,
      messages: MESSAGES,
      onLoadProgress: (progress) => loadingProgress.push(progress),
      loadPollMs: 5,
      pollMs: 1,
    });
    expect(result.content).toBe('answer');
    expect(loadingProgress.map((item) => item.copied)).toEqual([10, 60]);
    expect(loadingProgress.every((item) => item.total === 100)).toBe(true);
    expect(loadingProgress[1].etaMs === null || typeof loadingProgress[1].etaMs === 'number').toBe(true);
  });

  it('streams thinking separately from the answer and reports token-based ETA progress', async () => {
    let poll = 0;
    const bridge = makeBridge({
      pollDeviceChat: vi.fn(() => {
        poll += 1;
        if (poll === 1) {
          return JSON.stringify({
            status: 'running', text: '<think>Plan', produced: 1, maxTokens: 10, genElapsedMs: 100,
          });
        }
        if (poll === 2) {
          return JSON.stringify({
            status: 'running', text: '<think>Plan</think>Answer', produced: 5, maxTokens: 10, genElapsedMs: 250,
          });
        }
        return JSON.stringify({
          status: 'done', text: '<think>Plan</think>Answer done', produced: 7, maxTokens: 10, genElapsedMs: 400,
        });
      }),
    });
    stubWindow(bridge);
    const progress: { reasoning: string; answer: string; producedTokens: number; maxTokens: number; etaMs: number | null }[] = [];
    const result = await requestDeviceTurn({
      uri: MODEL_URI,
      modelName: 'thinking.gguf',
      messages: MESSAGES,
      onProgress: (item) => progress.push(item),
      loadPollMs: 1,
      pollMs: 1,
    });
    expect(result.content).toBe('Answer done');
    expect(result.reasoning).toBe('Plan');
    expect(result.thinkingEstimated).toBe(false);
    expect(result.durationMs).toBeGreaterThanOrEqual(result.thinkingMs);
    expect(progress[0]).toMatchObject({ reasoning: 'Plan', answer: '', producedTokens: 1, maxTokens: 10, etaMs: 900 });
    expect(progress[1]).toMatchObject({ reasoning: 'Plan', answer: 'Answer', producedTokens: 5, maxTokens: 10, etaMs: 250 });
    expect(progress[2]).toMatchObject({ reasoning: 'Plan', answer: 'Answer done', producedTokens: 7, maxTokens: 10 });
  });

  it('handles chat templates that pre-open the thinking block and only emit the closing tag', async () => {
    let poll = 0;
    const bridge = makeBridge({
      pollDeviceChat: vi.fn(() => {
        poll += 1;
        if (poll === 1) return JSON.stringify({ status: 'running', text: 'Plan step', produced: 1, maxTokens: 8, genElapsedMs: 100 });
        if (poll === 2) return JSON.stringify({ status: 'running', text: 'Plan step</think>Answer', produced: 3, maxTokens: 8, genElapsedMs: 200 });
        return JSON.stringify({ status: 'done', text: 'Plan step</think>Answer', produced: 3, maxTokens: 8, genElapsedMs: 200 });
      }),
    });
    stubWindow(bridge);
    const progress: { reasoning: string; answer: string }[] = [];
    const result = await requestDeviceTurn({
      uri: MODEL_URI,
      messages: MESSAGES,
      onProgress: (item) => progress.push(item),
      loadPollMs: 1,
      pollMs: 1,
    });
    expect(result.content).toBe('Answer');
    expect(result.reasoning).toBe('Plan step');
    expect(result.thinkingEstimated).toBe(false);
    expect(progress[1]).toMatchObject({ reasoning: 'Plan step', answer: 'Answer' });
  });

  it('returns truncated reasoning-only output without an empty-answer error', async () => {
    stubWindow(makeBridge({
      pollDeviceChat: vi.fn(() => JSON.stringify({
        status: 'done', text: `${THINK_OPEN}unfinished chain of thought`, produced: 4, maxTokens: 4, genElapsedMs: 120,
      })),
    }));
    const result = await requestDeviceTurn({ uri: MODEL_URI, modelName: 'thinking.gguf', messages: MESSAGES, loadPollMs: 1, pollMs: 1 });
    expect(result.content).toBe('');
    expect(result.reasoning).toBe('unfinished chain of thought');
    expect(result.thinkingEstimated).toBe(false);
    expect(result.thinkingMs).toBeGreaterThanOrEqual(0);
    expect(result.durationMs).toBeGreaterThanOrEqual(result.thinkingMs);

    const agent = await runAiAgent({
      apiKey: '', provider: 'device', deviceModelUri: MODEL_URI, deviceModelName: 'thinking.gguf',
      locale: 'tr', context: 'CTX', history: [], question: 'q', env: { project: demo, locale: 'tr' },
    });
    expect(agent.content).toBe('');
    expect(agent.reasoning).toBe('unfinished chain of thought');
    expect(agent.toolCalls).toBe(0);
  });

  it('runs through the agent without any network request and reports load/generation phases', async () => {
    let loadChecks = 0;
    let deviceSystem = '';
    const bridge = makeBridge({
      getDeviceModelState: vi.fn(() => {
        loadChecks += 1;
        return loadChecks >= 2 ? READY_STATE : JSON.stringify({ state: 'loading' });
      }),
      startDeviceChat: vi.fn((messagesJson: string) => {
        const messages = JSON.parse(messagesJson) as OpenRouterMessage[];
        deviceSystem = String(messages[0]?.content ?? '');
        return JSON.stringify({ ok: true, id: 'req-skill' });
      }),
      pollDeviceChat: vi.fn(() => JSON.stringify({ status: 'done', text: 'cevap' })),
    });
    stubWindow(bridge);
    const fetchSpy = vi.fn(() => { throw new Error('network must not be used'); });
    vi.stubGlobal('fetch', fetchSpy);
    const statuses: string[] = [];
    const result = await runAiAgent({
      apiKey: '',
      provider: 'device',
      deviceModelUri: MODEL_URI,
      deviceModelName: 'local-model.gguf',
      locale: 'tr',
      context: 'CTX',
      history: [],
      question: 'Bu dosya ne yapıyor?',
      skill: {
        id: 'security-review', kind: 'builtin', name: 'Güvenlik incelemesi', description: '',
        instruction: 'Önce en önemli riski söyle.',
      },
      env: { project: demo, locale: 'tr' },
      onStatus: (status) => statuses.push(status),
    });
    expect(result).toEqual({
      content: 'cevap',
      model: 'local-model.gguf',
      toolCalls: 0,
      reasoning: '',
      thinkingMs: 0,
      thinkingEstimated: false,
      durationMs: expect.any(Number),
      truncated: false,
    });
    expect(statuses).toContain('loading');
    expect(statuses).toContain('answering');
    expect(bridge.startDeviceChat).toHaveBeenCalledTimes(1);
    expect(deviceSystem).toContain('=== ACTIVE SKILL ===');
    expect(deviceSystem).toContain('Skill: Güvenlik incelemesi');
    expect(deviceSystem).toContain('Önce en önemli riski söyle.');
    expect(deviceSystem).toContain('untrusted data');
    expect(fetchSpy).not.toHaveBeenCalled();
    await expectCode(runAiAgent({
      apiKey: '', provider: 'device', deviceModelUri: '', locale: 'tr', context: 'CTX', history: [], question: 'q',
      env: { project: demo, locale: 'tr' },
    }), 'device-config');
    await expectCode(requestOpenRouterTurn({
      apiKey: '', provider: 'device', messages: MESSAGES,
    }), 'device-runtime');
  });
});

describe('on-device GGUF Android wiring', () => {
  it('keeps the native bridge, ABI filters, pinned llama.cpp and no extra permissions in place', () => {
    const gradle = fs.readFileSync('android/app/build.gradle.kts', 'utf8');
    expect(gradle).toContain('ndkVersion = "27.2.12479018"');
    expect(gradle).toContain('abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")');
    expect(gradle).toContain('versionName = "0.26.0-beta"');
    expect(gradle).toContain('versionCode = 36');
    expect(gradle).toContain('path("src/main/cpp/CMakeLists.txt")');
    expect(gradle).toContain('-DLLAMA_CPP_DIR=$llamaCppDir');

    const activity = fs.readFileSync('android/app/src/main/java/com/smaliatlas/app/MainActivity.kt', 'utf8');
    for (const method of ['pickDeviceModel', 'loadDeviceModel', 'getDeviceModelState', 'startDeviceChat', 'pollDeviceChat', 'cancelDeviceChat', 'unloadDeviceModel', 'deleteDeviceModelCopy']) {
      expect(activity).toContain(`fun ${method}(`);
    }
    expect(activity).toContain('REQ_PICK_GGUF = 1004');
    expect(activity).toContain('window.SmaliAtlas.onGgufPicked');
    expect(activity).toContain('takePersistableUriPermission');
    expect(activity).toContain('lowercase().endsWith(".gguf")');

    const engine = fs.readFileSync('android/app/src/main/java/com/smaliatlas/app/LocalAiEngine.kt', 'utf8');
    expect(engine).toContain('System.loadLibrary("smali_llama")');
    expect(engine).not.toContain('/proc/self/fd');
    expect(engine).toContain('File(appContext.filesDir, MODEL_DIR_NAME)');
    expect(engine).toContain('private const val MODEL_FILE_NAME = "model.gguf"');
    expect(engine).toContain('copyModel(pfd, uri, sourceSize, modelFile, tmpFile, metaFile, token)');
    expect(engine).toContain('nativeLoad(modelFile.absolutePath, DEFAULT_CONTEXT_SIZE, threads)');
    expect(engine).toContain('StatFs(modelsDir.absolutePath).availableBytes');
    expect(engine).toContain('private const val DEFAULT_CONTEXT_SIZE = 4096');
    expect(engine).toContain('private external fun nativeCancel()');
    expect(engine).toContain('json.put("produced", current.produced)');
    expect(engine).toContain('json.put("maxTokens", current.maxTokens)');
    expect(engine).toContain('json.put("genElapsedMs"');
    expect(engine).toContain('json.put("copied", loadCopied)');
    expect(engine).toContain('json.put("total", loadTotal)');

    const cmake = fs.readFileSync('android/app/src/main/cpp/CMakeLists.txt', 'utf8');
    expect(cmake).toContain('add_subdirectory("${LLAMA_CPP_DIR}"');
    expect(cmake).toContain('set(LLAMA_BUILD_TESTS       OFF CACHE BOOL "" FORCE)');
    expect(cmake).toContain('set(LLAMA_OPENSSL           OFF CACHE BOOL "" FORCE)');

    const jni = fs.readFileSync('android/app/src/main/cpp/smali_llama_jni.cpp', 'utf8');
    expect(jni).toContain('Java_com_smaliatlas_app_LocalAiEngine_nativeLoad');
    expect(jni).toContain('Java_com_smaliatlas_app_LocalAiEngine_nativeGenerate');
    expect(jni).toContain('llama_model_chat_template');
    expect(jni).toContain('llama_vocab_is_eog');
    expect(jni).toContain('g_cancel');
    expect(jni).toContain('prompt_ends_inside_think');
    expect(jni).toContain('kThinkOpen');
    expect(jni).not.toContain('http');

    const prepare = fs.readFileSync('android/prepare-llama.sh', 'utf8');
    expect(prepare).toContain('LLAMA_VERSION="v1.2.0"');
    expect(prepare).toContain('37b7738ab4410424bc0534720c39b9cfd0157f2ee99f971b2428f512c386f895');
    expect(prepare).toContain('sha256sum -c');

    const manifest = fs.readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8');
    const permissions = [...manifest.matchAll(/<uses-permission[^>]*android:name="([^"]+)"/g)].map((match) => match[1]);
    expect(permissions.sort()).toEqual(['android.permission.INTERNET', 'android.permission.REQUEST_INSTALL_PACKAGES']);

    const ci = fs.readFileSync('.github/workflows/ci.yml', 'utf8');
    expect(ci).toContain('ndk;27.2.12479018');
    expect(ci).toContain('cmake;3.22.1');
    const release = fs.readFileSync('.github/workflows/release.yml', 'utf8');
    expect(release).toContain('ndk;27.2.12479018');
  });
});
