import { afterEach, describe, expect, it, vi } from 'vitest';
import { exportTextFile, safeExportFileName } from '../src/core/export-text';

describe('text export', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('makes safe .txt names', () => {
    expect(safeExportFileName('MainActivity.onCreate')).toBe('MainActivity.onCreate.txt');
    expect(safeExportFileName('weird name/$<>.txt')).toBe('weird_name_.txt');
    expect(safeExportFileName('   ')).toBe('export.txt');
    const long = safeExportFileName('a'.repeat(200));
    expect(long.length).toBeLessThanOrEqual(84);
    expect(long.endsWith('.txt')).toBe(true);
  });

  it('fails without text or without a window', () => {
    expect(exportTextFile('x', '')).toBe('failed');
    expect(exportTextFile('x', 'hello')).toBe('failed');
  });

  it('uses the Android bridge when present and reports its result', () => {
    const bridge = { exportText: vi.fn(() => true) };
    vi.stubGlobal('window', { AndroidBridge: bridge });
    expect(exportTextFile('demo', 'hello')).toBe('dialog');
    expect(bridge.exportText).toHaveBeenCalledWith('demo.txt', 'hello');
    bridge.exportText.mockReturnValue(false);
    expect(exportTextFile('demo', 'hello')).toBe('failed');
    bridge.exportText.mockImplementation(() => { throw new Error('boom'); });
    expect(exportTextFile('demo', 'hello')).toBe('failed');
  });

  it('falls back to a browser download without the bridge', () => {
    const anchor = { href: '', download: '', style: {} as Record<string, string>, click: vi.fn(), remove: vi.fn() };
    const appendChild = vi.fn();
    const createObjectURL = vi.fn(() => 'blob:demo');
    const revokeObjectURL = vi.fn();
    const waiters: (() => void)[] = [];
    vi.stubGlobal('window', { setTimeout: (fn: () => void) => { waiters.push(fn); return 1; } });
    vi.stubGlobal('document', { createElement: vi.fn(() => anchor), body: { appendChild } });
    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL });
    expect(exportTextFile('demo', 'hello')).toBe('download');
    expect(anchor.download).toBe('demo.txt');
    expect(appendChild).toHaveBeenCalledWith(anchor);
    expect(anchor.click).toHaveBeenCalledTimes(1);
    expect(anchor.remove).toHaveBeenCalledTimes(1);
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    waiters.forEach((fn) => fn());
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:demo');
  });
});
