import { describe, expect, it } from 'vitest';
import { summarizeElfFunction, type ElfSummaryInput } from '../src/core/elf-summary';
import type { ElfFunction } from '../src/core/elf';
import type { XrefEntry } from '../src/core/analyze';

function fn(name: string, addr = 0x1000, size = 64): ElfFunction {
  return { key: name, name, addr, end: addr + size, size, exported: true, source: 'both', section: '.text' };
}

function xref(fromKey: string, fromLabel: string, targetKey: string, targetLabel: string): XrefEntry {
  return { fromKey, fromLabel, addr: 0, kind: 'call', targetKey, targetLabel, targetInProject: true };
}

function input(entries: XrefEntry[], strings: { text: string; vaddr?: number }[] = [], imports: string[] = []): ElfSummaryInput {
  const byFrom = new Map<string, XrefEntry[]>();
  const byTarget = new Map<string, XrefEntry[]>();
  for (const e of entries) {
    byFrom.set(e.fromKey, [...(byFrom.get(e.fromKey) ?? []), e]);
    byTarget.set(e.targetKey, [...(byTarget.get(e.targetKey) ?? []), e]);
  }
  return { elf: { imports: imports.map((name) => ({ name })) }, strings, xrefs: { byFrom, byTarget } };
}

describe('ELF function summary', () => {
  it('decodes a JNI export and flags risky method names', () => {
    const summary = summarizeElfFunction(input([], [], ['system', 'socket', 'fopen']), fn('Java_com_example_App_inject_1payload'));
    const ids = summary.signals.map((s) => s.id);
    expect(ids).toContain('elf-jni-export');
    expect(summary.signals[0].severity).toBe('suspicious');
    expect(summary.facts.jni?.className).toBe('com.example.App');
    expect(summary.facts.jni?.methodName).toBe('inject_payload');
    expect(summary.facts.imports).toEqual(['system', 'socket']);
  });

  it('summarizes system call, anti-analysis, crypto and network names', () => {
    expect(summarizeElfFunction(input([]), fn('do_system')).signals.map((s) => s.id)).toContain('elf-system-call');
    expect(summarizeElfFunction(input([]), fn('frida_check')).signals.map((s) => s.id)).toContain('elf-anti-analysis');
    expect(summarizeElfFunction(input([]), fn('aes_decrypt')).signals.map((s) => s.id)).toContain('elf-crypto');
    expect(summarizeElfFunction(input([]), fn('http_send')).signals.map((s) => s.id)).toContain('elf-network');
  });

  it('reports dangerous strings and call edges inside the function range', () => {
    const edges = [xref('target', 'target', 'callee', 'helper'), xref('caller', 'caller', 'target', 'target')];
    const strings = [
      { text: 'https://example.test/c2', vaddr: 0x1010 },
      { text: 'harmless literal', vaddr: 0x1020 },
      { text: 'login', vaddr: 0x2000 },
    ];
    const summary = summarizeElfFunction(input(edges, strings), fn('target'));
    expect(summary.facts.callerCount).toBe(1);
    expect(summary.facts.calleeCount).toBe(1);
    expect(summary.facts.callees).toEqual(['helper']);
    expect(summary.facts.strings).toEqual(['https://example.test/c2', 'harmless literal']);
    const sig = summary.signals.find((s) => s.id === 'elf-dangerous-strings');
    expect(sig?.evidence).toEqual(['"https://example.test/c2"']);
  });

  it('matches notable imports with suffixes such as SSL_CTX_new', () => {
    const summary = summarizeElfFunction(input([], [], ['SSL_CTX_new', 'fopen', 'curl_easy_init']), fn('helper_add'));
    expect(summary.facts.imports).toEqual(['SSL_CTX_new', 'curl_easy_init']);
  });

  it('adds a JNI_OnLoad signal and keeps benign functions signal-free', () => {
    const onload = summarizeElfFunction(input([], [{ text: 'RegisterNatives', vaddr: 0x5000 }]), fn('JNI_OnLoad'));
    expect(onload.signals.map((s) => s.id)).toEqual(['elf-jni-onload']);
    expect(onload.signals[0].evidence).toContain('string: RegisterNatives');
    const benign = summarizeElfFunction(input([]), fn('helper_add'));
    expect(benign.signals).toEqual([]);
    expect(benign.facts.size).toBe(64);
  });
});
