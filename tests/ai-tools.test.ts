import { beforeAll, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { analyzeBytes, type Project } from '../src/core/analyze';
import { runAiAgent } from '../src/core/ai-agent';
import { AiRequestError, type OpenRouterMessage } from '../src/core/ai-client';
import { AI_TOOLS, executeAiTool, type AiToolEnv } from '../src/core/ai-tools';
import { listAiSkills, resolveAiSkill } from '../src/core/ai-skills';
import { AiMarkdown, parseMarkdownBlocks } from '../src/ui/Markdown';
import CodeAiInsightPanel, { type CodeAiInsightController } from '../src/ui/CodeAiInsight';
import { I18nProvider } from '../src/i18n';

let demo: Project;
let lib: Project;

beforeAll(async () => {
  demo = await analyzeBytes('demo.apk', new Uint8Array(fs.readFileSync('samples/demo.apk')));
  lib = await analyzeBytes('libdemo.so', new Uint8Array(fs.readFileSync('samples/libdemo.so')));
});

function env(project: Project, locale: 'tr' | 'en' = 'en'): AiToolEnv {
  return { project, locale };
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const QUESTION = 'Kodu incele ve özetle';

describe('AI tool catalog and execution', () => {
  it('exposes the read-only code and output tools', () => {
    const names = AI_TOOLS.map((tool) => tool.function.name);
    for (const name of [
      'search_code', 'list_classes', 'list_class_methods', 'read_method', 'read_elf_function',
      'search_strings', 'get_findings', 'get_decoder_items', 'get_components',
      'list_files', 'read_file', 'read_manifest', 'get_resources', 'get_signing', 'list_elf_functions',
    ]) {
      expect(names).toContain(name);
    }
    for (const tool of AI_TOOLS) {
      expect(tool.type).toBe('function');
      expect(tool.function.parameters.type).toBe('object');
    }
  });

  it('searches code and reads a full method with pagination', async () => {
    const target = [...demo.methods.values()]
      .filter((info) => info.hasCode)
      .sort((a, b) => (b.method.code?.insns.length ?? 0) - (a.method.code?.insns.length ?? 0))[0];
    expect(target).toBeDefined();
    const simpleClass = target!.className.split('.').pop() ?? target!.className;
    const search = await executeAiTool(env(demo), 'search_code', { query: simpleClass, limit: 20 });
    expect(search).toContain('classes');
    expect(search).toContain(simpleClass);
    const methodLine = search.split('\n').find((line) => line.startsWith('- ') && line.includes(target!.ref));
    expect(methodLine).toBeDefined();
    const ref = methodLine!.slice(2).split(' | ')[0];
    const method = demo.methods.get(ref);
    expect(method).toBeDefined();

    const full = await executeAiTool(env(demo), 'read_method', { method: ref });
    expect(full).toContain('Pseudo-Java (heuristic decompiler)');
    expect(full).toContain('Smali listing');
    expect(full).toContain(method!.label);

    const first = await executeAiTool(env(demo), 'read_method', { method: ref, offset: 0, limit: 200 });
    const second = await executeAiTool(env(demo), 'read_method', { method: ref, offset: 200, limit: 200 });
    expect(first).toContain('nextOffset=200');
    expect(first).toContain('showing chars 0-200 of 280');
    expect(second).toContain('.end method');
    expect(second).not.toContain('nextOffset');
    expect(first).not.toBe(second);

    const smaliOnly = await executeAiTool(env(demo), 'read_method', { method: method!.label, format: 'smali' });
    expect(smaliOnly).toContain('Smali listing');
    expect(smaliOnly).not.toContain('Pseudo-Java');

    const missing = await executeAiTool(env(demo), 'read_method', { method: 'no_such_method_xyz' });
    expect(missing).toContain('No method matched');
    const noArgs = await executeAiTool(env(demo), 'read_method', {});
    expect(noArgs).toContain('Error: method is required');
  });

  it('lists classes and class members', async () => {
    const classes = await executeAiTool(env(demo), 'list_classes', { query: 'MainActivity' });
    expect(classes).toContain('classes:');
    expect(classes).toContain('MainActivity');
    const paged = await executeAiTool(env(demo), 'list_classes', { offset: 0, limit: 2 });
    expect(paged).toContain('total=');
    expect(paged.split('\n').filter((line) => line.startsWith('- '))).toHaveLength(2);

    const members = await executeAiTool(env(demo), 'list_class_methods', { class: 'MainActivity' });
    expect(members).toContain('class:');
    expect(members).toContain('methods:');
    expect(members).toContain('label=');
    const notFound = await executeAiTool(env(demo), 'list_class_methods', { class: 'zzz_not_a_class_zzz' });
    expect(notFound).toContain('No class matched');
    const byDescriptor = await executeAiTool(env(demo), 'list_class_methods', { class: 'Lcom/smaliatlas/demo/Vault;' });
    expect(byDescriptor).toContain('com.smaliatlas.demo.Vault');
    const loaderGroup = {
      ...demo.classes[0],
      cls: { ...demo.classes[0].cls, name: 'com.example.Loader', simpleName: 'Loader', descriptor: 'Lcom/example/Loader;' },
    };
    const byLName = await executeAiTool(env({ ...demo, classes: [loaderGroup] }), 'list_class_methods', { class: 'Loader' });
    expect(byLName).toContain('com.example.Loader');

    const baseGroup = demo.classes[0];
    const makeGroup = (name: string, simpleName: string, descriptor: string) => ({
      ...baseGroup,
      cls: { ...baseGroup.cls, name, simpleName, descriptor },
    });
    const lProject = {
      ...demo,
      classes: [makeGroup('lo.X', 'X', 'Llo/X;'), makeGroup('com.foo.Xylophone', 'Xylophone', 'Lcom/foo/Xylophone;')],
    };
    const lQuery = await executeAiTool(env(lProject), 'list_classes', { query: 'lo/x' });
    expect(lQuery).toContain('lo.X');
    expect(lQuery).not.toContain('Xylophone');
    const lDescriptor = await executeAiTool(env(lProject), 'list_classes', { query: 'Lcom/foo/Xylophone;' });
    expect(lDescriptor).toContain('com.foo.Xylophone');
  });

  it('returns all scan findings with evidence, filtering and paging', async () => {
    const all = await executeAiTool(env(demo), 'get_findings', { limit: 40 });
    expect(all).toContain(`scan findings: total=${demo.scan.findings.length}`);
    const first = demo.scan.findings[0];
    expect(all).toContain(first.title);
    expect(all).toContain(`detail: ${first.detail}`);
    if (first.evidence.length > 0) expect(all).toContain(first.evidence[0].replace(/\s+/g, ' ').slice(0, 20));

    const severity = demo.scan.findings[0].severity;
    const filtered = await executeAiTool(env(demo), 'get_findings', { severity, limit: 40 });
    const expected = demo.scan.findings.filter((finding) => finding.severity === severity).length;
    expect(filtered).toContain(`total=${expected}`);
    expect(filtered).toContain(`severity=${severity}`);

    const page = await executeAiTool(env(demo), 'get_findings', { offset: 1, limit: 2 });
    expect(page).toContain(`total=${demo.scan.findings.length}; showing=2-${Math.min(demo.scan.findings.length, 3)}`);
  });

  it('returns decoder items and manifest components', async () => {
    const decoderItems = demo.decode?.items ?? [];
    const decode = await executeAiTool(env(demo), 'get_decoder_items', { limit: 40 });
    expect(decode).toContain(`decoder items: total=${decoderItems.length}`);
    if (decoderItems.length > 0) {
      expect(decode).toContain(decoderItems[0].source.replace(/\s+/g, ' ').slice(0, 20));
    }
    const components = await executeAiTool(env(demo), 'get_components', { limit: 60 });
    const expectedComponents = demo.manifest?.components ?? [];
    expect(components).toContain('components:');
    if (expectedComponents.length > 0) expect(components).toContain(expectedComponents[0].name);
  });

  it('searches strings with callers and reads ELF functions', async () => {
    const target = demo.strings.find((item) => item.xrefs > 0 && item.text.length >= 10 && item.text.length < 80);
    expect(target).toBeDefined();
    const query = target!.text.slice(0, 10);
    const strings = await executeAiTool(env(demo), 'search_strings', { query, limit: 10 });
    expect(strings).toContain('strings matching');
    expect(strings).toContain(target!.text.slice(0, 8));

    const allStrings = await executeAiTool(env(demo), 'search_strings', { limit: 3 });
    expect(allStrings).toContain('strings (all):');
    expect(allStrings).toContain('total=');
    expect(allStrings.split('\n').filter((line) => line.startsWith('- '))).toHaveLength(3);
    const allElfFunctions = await executeAiTool(env(lib), 'list_elf_functions', { limit: 100 });
    expect(allElfFunctions).toContain('ELF functions:');
    expect(allElfFunctions).toContain('fib');
    expect(await executeAiTool(env(demo), 'list_elf_functions', {})).toContain('not an ELF binary');

    const fib = lib.elf!.functions.find((fn) => fn.name === 'fib');
    expect(fib).toBeDefined();
    const code = await executeAiTool(env(lib), 'read_elf_function', { function: 'fib' });
    expect(code).toContain('function: fib');
    expect(code).toContain('### Disassembly');
    expect(code).toContain('### Pseudo-code');
    const byAddress = await executeAiTool(env(lib), 'read_elf_function', { function: `0x${fib!.addr.toString(16)}` });
    expect(byAddress).toContain('function: fib');
    const missing = await executeAiTool(env(lib), 'read_elf_function', { function: 'no_such_fn_xyz' });
    expect(missing).toContain('No ELF function matched');
    const notElf = await executeAiTool(env(demo), 'read_elf_function', { function: 'fib' });
    expect(notElf).toContain('not an ELF binary');
  });

  it('lists and reads archive files and raw bytes with paging', async () => {
    const files = await executeAiTool(env(demo), 'list_files', { limit: 2 });
    expect(files).toContain('files: total=');
    expect(files).toContain('archive entries=');
    expect(files).toContain('nextOffset=2');
    expect(files.split('\n').filter((line) => line.startsWith('- '))).toHaveLength(2);
    const filtered = await executeAiTool(env(demo), 'list_files', { query: 'manifest' });
    expect(filtered).toContain('META-INF/MANIFEST.MF');

    const manifestFile = await executeAiTool(env(demo), 'read_file', { path: 'META-INF/MANIFEST.MF' });
    expect(manifestFile).toContain('file: META-INF/MANIFEST.MF');
    expect(manifestFile).toContain('mode: text');
    expect(manifestFile).toContain('Manifest-Version');

    const first = await executeAiTool(env(demo), 'read_file', { path: 'META-INF/MANIFEST.MF', offset: 0, limit: 100 });
    expect(first).toContain('showing chars 0-100');
    expect(first).toContain('nextOffset=100');
    const second = await executeAiTool(env(demo), 'read_file', { path: 'META-INF/MANIFEST.MF', offset: 100, limit: 100 });
    expect(second).not.toContain('showing chars 0-100');
    expect(first).not.toBe(second);

    const xml = await executeAiTool(env(demo), 'read_file', { path: 'AndroidManifest.xml' });
    expect(xml).toContain('decoded from binary AXML');
    const binaryAsText = await executeAiTool(env(demo), 'read_file', { path: 'resources.arsc', format: 'text' });
    expect(binaryAsText).toContain('not valid UTF-8 text');
    const rawHex = await executeAiTool(env(demo), 'read_file', { path: 'resources.arsc', format: 'hex', offset: 0, limit: 32 });
    expect(rawHex).toContain('mode: hex');
    expect(rawHex).toContain('showing bytes 0-32 of');
    expect(rawHex).toContain('nextOffset=32');
    expect(rawHex).toMatch(/^0{8}  /m);

    const missing = await executeAiTool(env(demo), 'read_file', { path: 'res/does-not-exist.xml' });
    expect(missing).toContain('No archive entry named');
    expect(missing).toContain('Use list_files');

    const sections = await executeAiTool(env(lib), 'list_files', { limit: 5 });
    expect(sections).toContain('sections: total=');
    const raw = await executeAiTool(env(lib), 'read_file', { offset: 0, limit: 16 });
    expect(raw).toContain('raw file: libdemo.so');
    expect(raw).toContain('7f 45 4c 46');
  });

  it('does not loop on raw files whose loaded prefix is shorter than the file', async () => {
    const truncated: Project = { ...demo, bytes: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]), size: 100, readRange: undefined };
    const atStart = await executeAiTool(env(truncated), 'read_file', { offset: 0, limit: 16 });
    expect(atStart).toContain('showing bytes 0-10 of 10');
    expect(atStart).toContain('raw preview covers the first');
    expect(atStart).not.toContain('nextOffset');
    const pastEnd = await executeAiTool(env(truncated), 'read_file', { offset: 50, limit: 16 });
    expect(pastEnd).toContain('showing bytes 10-10 of 10');
    expect(pastEnd).not.toContain('nextOffset');
  });

  it('reads manifest lines, resource entries and signing certificates', async () => {
    const manifest = await executeAiTool(env(demo), 'read_manifest', { limit: 3 });
    expect(manifest).toContain('manifest: package=');
    expect(manifest).toMatch(/\n\s+1\| /);
    expect(manifest).toContain('nextOffset=3');
    const manifestPage = await executeAiTool(env(demo), 'read_manifest', { offset: 1, limit: 1 });
    expect(manifestPage).toContain('showing=2-2');
    const noManifest = await executeAiTool(env(lib), 'read_manifest', {});
    expect(noManifest).toContain('no AndroidManifest.xml');

    const resourceReport = demo.loadResources ? await demo.loadResources() : null;
    const resources = await executeAiTool(env(demo), 'get_resources', { limit: 3 });
    expect(resources).toContain('resources: total=');
    if (resourceReport && resourceReport.entries.length > 0) {
      expect(resources).toContain(resourceReport.entries[0].name);
      const typed = await executeAiTool(env(demo), 'get_resources', { type: resourceReport.entries[0].type, limit: 60 });
      expect(typed).toContain(`type=${resourceReport.entries[0].type}`);
    }
    expect(await executeAiTool(env(lib), 'get_resources', {})).toContain('not available');

    const signingReport = demo.loadSigning ? await demo.loadSigning() : null;
    const signing = await executeAiTool(env(demo), 'get_signing', {});
    expect(signing).toContain('signing: schemes=');
    if (signingReport && signingReport.certificates.length > 0) {
      expect(signing).toContain(signingReport.certificates[0].sha256);
    }
    expect(await executeAiTool(env(lib), 'get_signing', {})).toContain('not available');
  });

  it('reports invalid arguments and unknown tools as tool errors', async () => {
    const unknown = await executeAiTool(env(demo), 'do_magic', {});
    expect(unknown).toContain('Error: unknown tool');
    const badJson = await executeAiTool(env(demo), 'search_code', '{not json');
    expect(badJson).toContain('Error: invalid arguments');
    const noQuery = await executeAiTool(env(demo), 'search_code', {});
    expect(noQuery).toContain('Error: query is required');
    const badPath = await executeAiTool(env(demo), 'read_elf_function', {});
    expect(badPath).toContain('not an ELF binary');
  });
});

describe('AI agent tool loop', () => {
  it('executes requested tools, sends results back and returns the final answer', async () => {
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { messages: OpenRouterMessage[]; tools?: unknown[] };
      if (fetchMock.mock.calls.length === 1) {
        expect(Array.isArray(body.tools)).toBe(true);
        return jsonResponse(200, {
          model: 'tool/model',
          choices: [{
            message: {
              content: null,
              tool_calls: [
                { id: 'call_a', type: 'function', function: { name: 'search_code', arguments: JSON.stringify({ query: 'MainActivity' }) } },
                { id: 'call_b', type: 'function', function: { name: 'get_findings', arguments: JSON.stringify({ limit: 3 }) } },
              ],
            },
          }],
        });
      }
      const toolMessages = body.messages.filter((message) => message.role === 'tool');
      expect(toolMessages).toHaveLength(2);
      expect(toolMessages[0].tool_call_id).toBe('call_a');
      expect(toolMessages[0].name).toBe('search_code');
      expect(toolMessages[0].content).toContain('MainActivity');
      expect(toolMessages[1].tool_call_id).toBe('call_b');
      expect(toolMessages[1].content).toContain('scan findings');
      const assistant = body.messages.find((message) => message.role === 'assistant');
      expect(assistant?.tool_calls).toHaveLength(2);
      return jsonResponse(200, { model: 'tool/model', choices: [{ message: { content: '## Özet\n\n- **Bulgu** doğrulandı.' } }] });
    });
    const statuses: string[] = [];
    const result = await runAiAgent({
      apiKey: 'sk-or-v1-secret',
      model: 'tool/model',
      locale: 'tr',
      context: 'CTX',
      history: [],
      question: QUESTION,
      env: env(demo, 'tr'),
      fetchImpl: fetchMock as typeof fetch,
      onStatus: (status) => statuses.push(status),
    });
    expect(result.content).toBe('## Özet\n\n- **Bulgu** doğrulandı.');
    expect(result.toolCalls).toBe(2);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(statuses).toContain('tools');
    expect(statuses[statuses.length - 1]).toBe('answering');
  });

  it('adds the selected skill to the system prompt and keeps core safety rules', async () => {
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, _init?: RequestInit) =>
      jsonResponse(200, { model: 'tool/model', choices: [{ message: { content: 'Rapor.' } }] }));
    const custom = [{ id: 'custom-1', name: 'Denetim notu', description: 'Kısa', instruction: 'Her bulguya kanıt ekle.' }];
    const skill = resolveAiSkill(custom, 'custom-1', 'tr');
    expect(skill?.name).toBe('Denetim notu');
    const result = await runAiAgent({
      apiKey: 'sk-or-v1-secret', model: 'tool/model', locale: 'tr', context: 'CTX', history: [], question: QUESTION,
      env: env(demo, 'tr'), fetchImpl: fetchMock as typeof fetch, skill,
    });
    expect(result.content).toBe('Rapor.');
    const body = JSON.parse(String(fetchMock.mock.calls[0][1]?.body)) as { messages: OpenRouterMessage[] };
    const system = String(body.messages[0].content);
    expect(system).toContain('=== ACTIVE SKILL ===');
    expect(system).toContain('Skill: Denetim notu');
    expect(system).toContain('Her bulguya kanıt ekle.');
    expect(system).toContain('untrusted data');
    expect(system.indexOf('=== ACTIVE SKILL ===')).toBeLessThan(system.indexOf('=== SMALIATLAS ANALYSIS CONTEXT ==='));
  });

  it('raises the tool budget, output tokens and adds the full-analysis block in whole-app mode', async () => {
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      const call = fetchMock.mock.calls.length;
      const body = JSON.parse(String(init?.body)) as { messages: OpenRouterMessage[]; tools?: unknown[]; max_tokens?: number };
      expect(body.max_tokens).toBe(4096);
      if (call === 1) {
        const system = String(body.messages[0].content);
        expect(system).toContain('=== FULL APP ANALYSIS MODE ===');
        expect(system).toContain('=== END FULL APP ANALYSIS MODE ===');
        expect(system).toContain('list_files');
        expect(system.indexOf('=== FULL APP ANALYSIS MODE ===')).toBeLessThan(system.indexOf('=== SMALIATLAS ANALYSIS CONTEXT ==='));
        expect(Array.isArray(body.tools)).toBe(true);
        const calls = Array.from({ length: 17 }, (_, index) => ({
          id: `batch_${index}`,
          type: 'function',
          function: { name: 'list_classes', arguments: JSON.stringify({ limit: 1, offset: index }) },
        }));
        return jsonResponse(200, { model: 'tool/model', choices: [{ message: { content: null, tool_calls: calls } }] });
      }
      if (call <= 8) {
        expect(Array.isArray(body.tools)).toBe(true);
        return jsonResponse(200, {
          model: 'tool/model',
          choices: [{ message: { content: null, tool_calls: [{ id: `call_${call}`, type: 'function', function: { name: 'list_classes', arguments: '{"limit":1}' } }] } }],
        });
      }
      return jsonResponse(200, { model: 'tool/model', choices: [{ message: { content: '## Rapor\n\nTamamlandı.' } }] });
    });
    const result = await runAiAgent({
      apiKey: 'sk-or-v1-secret', model: 'tool/model', locale: 'tr', context: 'CTX', history: [], question: QUESTION,
      env: env(demo, 'tr'), fetchImpl: fetchMock as typeof fetch, fullAnalysis: true,
    });
    expect(result.toolCalls).toBe(24);
    expect(result.content).toContain('Rapor');
    expect(fetchMock).toHaveBeenCalledTimes(9);
  });

  it('collects reasoning across tool rounds and marks non-streaming thinking time as estimated', async () => {
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      if (fetchMock.mock.calls.length === 1) {
        return jsonResponse(200, {
          model: 'reason/tool',
          choices: [{
            message: {
              content: null,
              reasoning: 'first thought',
              reasoning_details: [{ type: 'reasoning.text', text: 'first thought' }],
              tool_calls: [{ id: 'c1', type: 'function', function: { name: 'list_classes', arguments: '{"limit":1}' } }],
            },
          }],
        });
      }
      const body = JSON.parse(String(init?.body)) as { messages: OpenRouterMessage[] };
      const assistant = body.messages.find((message) => message.role === 'assistant');
      expect(assistant?.reasoning).toBe('first thought');
      expect(assistant?.reasoning_details).toEqual([{ type: 'reasoning.text', text: 'first thought' }]);
      return jsonResponse(200, { model: 'reason/tool', choices: [{ message: { content: 'Sonuç.', reasoning: 'second thought' } }] });
    });
    const result = await runAiAgent({
      apiKey: 'sk-or-v1-secret', model: 'reason/tool', locale: 'tr', context: 'CTX', history: [], question: QUESTION,
      env: env(demo, 'tr'), fetchImpl: fetchMock as typeof fetch,
    });
    expect(result.content).toBe('Sonuç.');
    expect(result.reasoning).toBe('first thought\n\nsecond thought');
    expect(result.thinkingEstimated).toBe(true);
    expect(result.thinkingMs).toBeGreaterThanOrEqual(0);
    expect(result.durationMs).toBeGreaterThanOrEqual(result.thinkingMs);
    expect(result.toolCalls).toBe(1);
  });

  it('returns a reasoning-only OpenRouter answer without an empty-answer error', async () => {
    const fetchMock = vi.fn(async () => jsonResponse(200, {
      model: 'reason/model', choices: [{ message: { content: '', reasoning: 'unfinished chain' } }],
    }));
    const result = await runAiAgent({
      apiKey: 'sk-or-v1-secret', model: 'reason/model', locale: 'tr', context: 'CTX', history: [], question: QUESTION,
      env: env(demo, 'tr'), fetchImpl: fetchMock as typeof fetch,
    });
    expect(result.content).toBe('');
    expect(result.reasoning).toBe('unfinished chain');
    expect(result.thinkingEstimated).toBe(true);
    expect(result.toolCalls).toBe(0);
  });

  it('marks a final answer as truncated when the provider stops at the token limit', async () => {
    const fetchMock = vi.fn(async () => jsonResponse(200, {
      model: 'tool/model',
      choices: [{ message: { content: 'Yarım yanıt' }, finish_reason: 'length' }],
    }));
    const result = await runAiAgent({
      apiKey: 'sk-or-v1-secret', model: 'tool/model', locale: 'tr', context: 'CTX', history: [], question: QUESTION,
      env: env(demo, 'tr'), fetchImpl: fetchMock as typeof fetch,
    });
    expect(result.content).toBe('Yarım yanıt');
    expect(result.truncated).toBe(true);
    const stopMock = vi.fn(async () => jsonResponse(200, {
      model: 'tool/model',
      choices: [{ message: { content: 'Tam yanıt' }, finish_reason: 'stop' }],
    }));
    const done = await runAiAgent({
      apiKey: 'sk-or-v1-secret', model: 'tool/model', locale: 'tr', context: 'CTX', history: [], question: QUESTION,
      env: env(demo, 'tr'), fetchImpl: stopMock as typeof fetch,
    });
    expect(done.content).toBe('Tam yanıt');
    expect(done.truncated).toBe(false);
  });

  it('passes tool errors back to the model and still returns an answer', async () => {
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      if (fetchMock.mock.calls.length === 1) {
        return jsonResponse(200, {
          choices: [{ message: { tool_calls: [{ id: 'bad', type: 'function', function: { name: 'read_method', arguments: '{}' } }] } }],
        });
      }
      const body = JSON.parse(String(init?.body)) as { messages: OpenRouterMessage[] };
      const tool = body.messages.find((message) => message.role === 'tool');
      expect(tool?.content).toContain('Error: method is required');
      return jsonResponse(200, { choices: [{ message: { content: 'Argüman eksikti.' } }] });
    });
    const result = await runAiAgent({
      apiKey: 'sk-or-v1-secret', locale: 'tr', context: 'CTX', history: [], question: QUESTION,
      env: env(demo, 'tr'), fetchImpl: fetchMock as typeof fetch,
    });
    expect(result.content).toBe('Argüman eksikti.');
    expect(result.toolCalls).toBe(1);
  });

  it('retries once without tools when the provider rejects tool use', async () => {
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { messages: OpenRouterMessage[]; tools?: unknown[] };
      if (fetchMock.mock.calls.length === 1) {
        expect(body.tools).toBeDefined();
        return jsonResponse(404, { error: { message: 'No endpoints found that support tool use.' } });
      }
      expect(body.tools).toBeUndefined();
      expect(body.messages[0].content).toContain('Tool calling is not available');
      return jsonResponse(200, { choices: [{ message: { content: 'Araçsız yanıt.' } }] });
    });
    const result = await runAiAgent({
      apiKey: 'sk-or-v1-secret', locale: 'tr', context: 'CTX', history: [], question: QUESTION,
      env: env(demo, 'tr'), fetchImpl: fetchMock as typeof fetch,
    });
    expect(result.content).toBe('Araçsız yanıt.');
    expect(result.toolCalls).toBe(0);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('caps tool calls and answers every requested call id with a tool message', async () => {
    const idCalls = Array.from({ length: 17 }, (_, index) => ({
      id: `call_${index}`,
      type: 'function',
      function: { name: 'list_classes', arguments: JSON.stringify({ limit: 1, offset: index }) },
    }));
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      if (fetchMock.mock.calls.length === 1) {
        return jsonResponse(200, { choices: [{ message: { content: null, tool_calls: idCalls } }] });
      }
      const body = JSON.parse(String(init?.body)) as { messages: OpenRouterMessage[]; tools?: unknown[] };
      expect(body.tools).toBeUndefined();
      const assistant = body.messages.find((message) => message.role === 'assistant');
      expect(assistant?.tool_calls).toHaveLength(17);
      const toolMessages = body.messages.filter((message) => message.role === 'tool');
      expect(toolMessages).toHaveLength(17);
      expect(toolMessages.map((message) => message.tool_call_id)).toEqual(idCalls.map((call) => call.id));
      expect(toolMessages[16].content).toContain('Tool output omitted');
      return jsonResponse(200, { choices: [{ message: { content: 'Sınırlı yanıt.' } }] });
    });
    const result = await runAiAgent({
      apiKey: 'sk-or-v1-secret', locale: 'tr', context: 'CTX', history: [], question: QUESTION,
      env: env(demo, 'tr'), fetchImpl: fetchMock as typeof fetch,
    });
    expect(result.content).toBe('Sınırlı yanıt.');
    expect(result.toolCalls).toBe(16);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('routes the agent loop to the local server with the tool-less retry', async () => {
    const fetchMock = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
      expect(String(url)).toBe('http://127.0.0.1:11434/v1/chat/completions');
      const body = JSON.parse(String(init?.body)) as { messages: OpenRouterMessage[]; tools?: unknown[] };
      if (fetchMock.mock.calls.length === 1) {
        expect(body.tools).toBeDefined();
        return jsonResponse(400, { error: { message: 'tools not supported' } });
      }
      expect(body.tools).toBeUndefined();
      expect(body.messages[0].content).toContain('local AI server');
      return jsonResponse(200, { choices: [{ message: { content: 'Yerel yanıt.' } }] });
    });
    const result = await runAiAgent({
      apiKey: '', provider: 'local', localUrl: 'http://127.0.0.1:11434', localApiKey: '',
      model: 'qwen2.5-coder:7b', locale: 'tr', context: 'CTX', history: [], question: QUESTION,
      env: env(demo, 'tr'), fetchImpl: fetchMock as typeof fetch,
    });
    expect(result.content).toBe('Yerel yanıt.');
    expect(result.toolCalls).toBe(0);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const headers = fetchMock.mock.calls[0][1]?.headers as Record<string, string>;
    expect(headers.Authorization).toBeUndefined();
    expect(headers['X-Title']).toBeUndefined();
    expect(fetchMock.mock.calls[0][1]?.redirect).toBe('error');
  });

  it('does not retry an invalid local configuration', async () => {
    const fetchMock = vi.fn();
    try {
      await runAiAgent({
        apiKey: '', provider: 'local', localUrl: 'http://example.com/v1', model: 'qwen2.5-coder:7b',
        locale: 'tr', context: 'CTX', history: [], question: QUESTION,
        env: env(demo, 'tr'), fetchImpl: fetchMock as typeof fetch,
      });
      throw new Error('expected failure');
    } catch (caught) {
      expect(caught).toBeInstanceOf(AiRequestError);
      expect((caught as AiRequestError).code).toBe('local-config');
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('does not retry authentication errors or after a successful first round', async () => {
    const authMock = vi.fn(async () => jsonResponse(401, { error: { message: 'bad key' } }));
    try {
      await runAiAgent({
        apiKey: 'sk-or-v1-secret', locale: 'tr', context: 'CTX', history: [], question: QUESTION,
        env: env(demo, 'tr'), fetchImpl: authMock as typeof fetch,
      });
      throw new Error('expected failure');
    } catch (caught) {
      expect(caught).toBeInstanceOf(AiRequestError);
      expect((caught as AiRequestError).code).toBe('invalid-key');
    }
    expect(authMock).toHaveBeenCalledTimes(1);

    const laterMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      const call = laterMock.mock.calls.length;
      if (call === 1) {
        return jsonResponse(200, {
          choices: [{ message: { tool_calls: [{ id: 'c1', type: 'function', function: { name: 'list_classes', arguments: '{"limit":1}' } }] } }],
        });
      }
      const body = JSON.parse(String(init?.body)) as { tools?: unknown[] };
      expect(body.tools).toBeDefined();
      return jsonResponse(400, { error: { message: 'bad request' } });
    });
    try {
      await runAiAgent({
        apiKey: 'sk-or-v1-secret', locale: 'tr', context: 'CTX', history: [], question: QUESTION,
        env: env(demo, 'tr'), fetchImpl: laterMock as typeof fetch,
      });
      throw new Error('expected failure');
    } catch (caught) {
      expect(caught).toBeInstanceOf(AiRequestError);
      expect((caught as AiRequestError).code).toBe('server');
    }
    expect(laterMock).toHaveBeenCalledTimes(2);
  });
});

describe('Code tab AI view', () => {
  const base: CodeAiInsightController = {
    ready: true, provider: 'openrouter', running: false, phase: null, answer: '', answerTruncated: false, answerProvider: null,
    model: '', skills: listAiSkills([], 'tr'), skillId: '', activeSkill: null, answerSkill: '', setSkillId: () => undefined,
    reasoning: '', thinkingMs: 0, thinkingEstimated: false, durationMs: 0, progress: null, startedAt: null,
    error: null, errorProvider: null, analyze: () => undefined, stop: () => undefined,
  };
  const render = (ai: CodeAiInsightController, locale: 'tr' | 'en' = 'tr') => renderToStaticMarkup(
    createElement(I18nProvider, { locale, children: createElement(CodeAiInsightPanel, { ai, onOpenSettings: () => undefined }) }),
  );

  it('renders idle, loading, error, Markdown answer and missing-key states', () => {
    const idle = render(base);
    expect(idle).toContain('Yapay zekâ görüşü');
    expect(idle).toContain('Kodu analiz et');
    expect(idle).toContain('code-ai');

    const running = render({ ...base, running: true, phase: 'tools' });
    expect(running).toContain('Kod ve çıktılar inceleniyor');
    expect(running).toContain('Durdur');

    const failed = render({ ...base, error: 'network' });
    expect(failed).toContain('OpenRouter’a ulaşılamadı');

    const done = render({ ...base, answer: '## Ne yapar?\n\n- **Dosya** okur.', model: 'free/model' });
    expect(done).toContain('<h3 class="ai-md-h ai-md-h2">Ne yapar?</h3>');
    expect(done).toContain('<strong>Dosya</strong>');
    expect(done).not.toContain('**Dosya**');
    expect(done).toContain('Yeniden analiz et');
    expect(done).toContain('free/model');
    expect(done).toContain('OpenRouter’a gönderilir');

    const cut = render({ ...base, answer: 'Kısa yanıt', answerTruncated: true });
    expect(cut).toContain('Yanıt çıktı sınırında kesildi');
    const cutEn = render({ ...base, answer: 'Short answer', answerTruncated: true }, 'en');
    expect(cutEn).toContain('The answer was cut at the output limit');

    const en = render({ ...base, ready: false }, 'en');
    expect(en).toContain('AI view');
    expect(en).toContain('OpenRouter API key needed');
    expect(en).toContain('Open settings');
  });

  it('renders the skill picker, selected skill hint and applied skill label', () => {
    const custom = [{ id: 'custom-1', name: 'Denetim notu', description: 'Kısa kontrol', instruction: 'Kanıt ekle.' }];
    const skills = listAiSkills(custom, 'tr');
    const active = resolveAiSkill(custom, 'explain-smali', 'tr');
    const html = render({ ...base, skills, skillId: 'explain-smali', activeSkill: active });
    expect(html).toContain('id="code-ai-skill"');
    expect(html).toContain('Skill yok (normal)');
    expect(html).toContain('Güvenlik incelemesi');
    expect(html).toContain('Smali/DEX açıklama');
    expect(html).toContain('Denetim notu');
    expect(html).toContain(active!.description);
    const done = render({ ...base, skills, answer: 'Cevap', answerSkill: 'Rapor yazma' });
    expect(done).toContain('Skill: Rapor yazma');
    const running = render({ ...base, skills, running: true, phase: 'thinking' });
    expect(running).toContain('id="code-ai-skill" disabled=""');
  });

  it('renders thinking text, thinking time, total time and live progress', () => {
    const done = render({
      ...base, answer: 'Cevap', reasoning: 'Adım adım düşünce', thinkingMs: 2100, thinkingEstimated: false, durationMs: 4200,
    });
    expect(done).toContain('Adım adım düşünce');
    expect(done).toContain('Düşünme: 2,1 sn');
    expect(done).toContain('Toplam: 4,2 sn');
    expect(done).toContain('aria-expanded="true"');

    const estimated = render({
      ...base, answer: 'Cevap', reasoning: 'Tahmin', thinkingMs: 3400, thinkingEstimated: true, durationMs: 5000,
    });
    expect(estimated).toContain('Düşünme (tahmini): 3,4 sn');

    const en = render({
      ...base, answer: 'Answer', reasoning: 'Thought', thinkingMs: 2100, thinkingEstimated: false, durationMs: 4200,
    }, 'en');
    expect(en).toContain('Thought');
    expect(en).toContain('Thinking: 2.1 s');
    expect(en).toContain('Total: 4.2 s');

    const live = render({
      ...base, provider: 'device', running: true, phase: 'answering', startedAt: Date.now(),
      progress: { reasoning: 'Canlı düşünce', answer: '', producedTokens: 2, maxTokens: 10, etaMs: 12000 },
    });
    expect(live).toContain('Canlı düşünce');
    expect(live).toContain('Düşünüyor');
    expect(live).toContain('Tahmini kalan');
    expect(live).toContain('Geçen süre');
    expect(live).not.toContain('Yanıt akışsız gelir');

    const nonStreaming = render({
      ...base, running: true, phase: 'thinking', startedAt: Date.now(), progress: null,
    });
    expect(nonStreaming).toContain('Yanıt akışsız gelir');
    expect(nonStreaming).not.toContain('Tahmini kalan');

    const copying = render({
      ...base, running: true, phase: 'loading', startedAt: Date.now(),
      progress: { reasoning: '', answer: '', loading: { copied: 50, total: 100, etaMs: 5000 } },
    });
    expect(copying).toContain('Kopyalanan: %50');
    expect(copying).toContain('Tahmini kalan');

    const truncated = render({
      ...base, reasoning: 'Yarım kalan düşünce', thinkingMs: 1200, thinkingEstimated: true, durationMs: 1500,
    });
    expect(truncated).toContain('Yarım kalan düşünce');
    expect(truncated).toContain('Model yanıtı tamamlayamadı');
    expect(truncated).toContain('Düşünme (tahmini): 1,2 sn');
    expect(truncated).toContain('Toplam: 1,5 sn');
  });

  it('renders local-provider missing-config, error, answer and English states', () => {
    const missing = render({ ...base, ready: false, provider: 'local' });
    expect(missing).toContain('Yerel yapay zekâ ayarları gerekli');
    expect(missing).toContain('Ayarları aç');
    expect(missing).not.toContain('OpenRouter API anahtarı gerekli');

    const failed = render({ ...base, provider: 'local', error: 'network' });
    expect(failed).toContain('Yerel sunucuya ulaşılamadı');
    expect(failed).not.toContain('OpenRouter’a ulaşılamadı');

    const badConfig = render({ ...base, provider: 'local', error: 'local-config' });
    expect(badConfig).toContain('Yerel sunucu adresi veya model adı eksik');

    const serverError = render({ ...base, provider: 'local', error: 'server' });
    expect(serverError).toContain('Yerel sunucu isteği reddetti veya hata döndürdü');

    const done = render({ ...base, provider: 'local', answer: 'Tamam.', model: 'qwen2.5-coder:7b' });
    expect(done).toContain('qwen2.5-coder:7b');
    expect(done).toContain('yerel yapay zekâ sunucusuna gönderilir');
    expect(done).not.toContain('OpenRouter’a gönderilir');

    const en = render({ ...base, ready: false, provider: 'local' }, 'en');
    expect(en).toContain('Local AI settings needed');
    expect(en).toContain('Open settings');
    const enDone = render({ ...base, provider: 'local', answer: 'Done.', model: 'qwen2.5-coder:7b' }, 'en');
    expect(enDone).toContain('sent to the local AI server');

    const switched = render({ ...base, provider: 'local', answer: 'Old answer.', answerProvider: 'openrouter' });
    expect(switched).toContain('OpenRouter’a gönderilir');
    expect(switched).not.toContain('yerel yapay zekâ sunucusuna gönderilir');
    const switchedError = render({ ...base, provider: 'local', error: 'network', errorProvider: 'openrouter' });
    expect(switchedError).toContain('OpenRouter’a ulaşılamadı');
  });
});

describe('AI Markdown renderer', () => {
  it('renders headings, inline styles, lists, code blocks and escapes HTML', () => {
    const source = [
      '## Başlık',
      '',
      '**Kalın** ve *eğik* ve `kod` satırı, [bağlantı](https://example.com/a).',
      '',
      '- birinci',
      '  - alt madde',
      '- ikinci',
      '',
      '1. sıra bir',
      '2. sıra iki',
      '',
      '```js',
      'const x = 1 < 2;',
      '```',
      '',
      '> alıntı',
      '',
      '<script>alert(1)</script>',
    ].join('\n');
    const blocks = parseMarkdownBlocks(source);
    expect(blocks.map((block) => block.type)).toEqual([
      'heading', 'paragraph', 'list', 'list', 'code', 'quote', 'paragraph',
    ]);
    const html = renderToStaticMarkup(createElement(AiMarkdown, { text: source }));
    expect(html).toContain('<h3 class="ai-md-h ai-md-h2">Başlık</h3>');
    expect(html).toContain('<strong>Kalın</strong>');
    expect(html).toContain('<em>eğik</em>');
    expect(html).toContain('<code class="ai-md-code">kod</code>');
    expect(html).toContain('bağlantı (https://example.com/a)');
    expect(html).not.toContain('href=');
    expect(html).toContain('<ul class="ai-md-list">');
    expect(html).toContain('class="ai-md-sub"');
    expect(html).toContain('<ol class="ai-md-list" start="1">');
    expect(html).toContain('<pre class="ai-md-pre"><code>const x = 1 &lt; 2;</code></pre>');
    expect(html).toContain('<blockquote class="ai-md-quote">alıntı</blockquote>');
    expect(html).not.toContain('<script>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).not.toContain('**Kalın**');
  });

  it('handles unclosed fences and underscore bold safely', () => {
    const blocks = parseMarkdownBlocks('__Dikkat__\n\n```\nplain code\nmore code');
    expect(blocks).toEqual([
      { type: 'paragraph', text: '__Dikkat__' },
      { type: 'code', lang: '', text: 'plain code\nmore code' },
    ]);
    const html = renderToStaticMarkup(createElement(AiMarkdown, { text: '__Dikkat__' }));
    expect(html).toContain('<strong>Dikkat</strong>');
  });
});
