/**
 * Exports text from the code view: on Android the bridge opens the system
 * "save as" dialog (Storage Access Framework, no permission); in the browser
 * build a plain .txt file is downloaded.
 */

export type ExportResult = 'dialog' | 'download' | 'failed';

interface ExportBridge {
  exportText?: (fileName: string, text: string) => boolean | null;
}

/** Makes a safe .txt file name from class/method/function names. */
export function safeExportFileName(fileName: string): string {
  const cleaned = fileName.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80);
  if (cleaned.length === 0) return 'export.txt';
  return cleaned.toLowerCase().endsWith('.txt') ? cleaned : `${cleaned}.txt`;
}

export function exportTextFile(fileName: string, text: string): ExportResult {
  if (text.length === 0) return 'failed';
  const name = safeExportFileName(fileName);
  if (typeof window === 'undefined') return 'failed';
  const bridge = (window as Window & { AndroidBridge?: ExportBridge }).AndroidBridge;
  if (bridge?.exportText) {
    try {
      return bridge.exportText(name, text) === true ? 'dialog' : 'failed';
    } catch {
      return 'failed';
    }
  }
  try {
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    return 'download';
  } catch {
    return 'failed';
  }
}
