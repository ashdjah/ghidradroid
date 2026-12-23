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

  it('keeps allowed report extensions and supports another default extension', () => {
    expect(safeExportFileName('report.md')).toBe('report.md');
    expect(safeExportFileName('report.JSON')).toBe('report.JSON');
    expect(safeExportFileName('analysis.html')).toBe('analysis.html');
    expect(safeExportFileName('notes', '.md')).toBe('notes.md');
    expect(safeExportFileName('evil.exe', '.json')).toBe('evil.exe.json');
    expect(safeExportFileName('x', '.exe')).toBe('x.txt');
    expect(safeExportFileName('../dir/report.md')).toBe('.._dir_report.md');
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
    expect(exportTextFile('report.md', '# title', 'text/markdown;charset=utf-8')).toBe('dialog');
    expect(bridge.exportText).toHaveBeenLastCalledWith('report.md', '# title');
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
    const blobTypes: string[] = [];
    class FakeBlob {
      constructor(public parts: unknown[], public options?: { type?: string }) {
        blobTypes.push(options?.type ?? '');
      }
    }
    const waiters: (() => void)[] = [];
    vi.stubGlobal('window', { setTimeout: (fn: () => void) => { waiters.push(fn); return 1; } });
    vi.stubGlobal('document', { createElement: vi.fn(() => anchor), body: { appendChild } });
    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL });
    vi.stubGlobal('Blob', FakeBlob);
    expect(exportTextFile('demo', 'hello')).toBe('download');
    expect(anchor.download).toBe('demo.txt');
    expect(blobTypes).toEqual(['text/plain;charset=utf-8']);
    expect(appendChild).toHaveBeenCalledWith(anchor);
    expect(anchor.click).toHaveBeenCalledTimes(1);
    expect(anchor.remove).toHaveBeenCalledTimes(1);
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    waiters.forEach((fn) => fn());
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:demo');

    expect(exportTextFile('report.html', '<!doctype html>', 'text/html;charset=utf-8')).toBe('download');
    expect(anchor.download).toBe('report.html');
    expect(blobTypes[blobTypes.length - 1]).toBe('text/html;charset=utf-8');
  });
});
