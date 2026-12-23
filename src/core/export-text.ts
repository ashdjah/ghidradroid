/**
 * Exports text from the code view: on Android the bridge opens the system
 * "save as" dialog (Storage Access Framework, no permission); in the browser
 * build a plain file is downloaded.
 */

export type ExportResult = 'dialog' | 'download' | 'failed';

interface ExportBridge {
  exportText?: (fileName: string, text: string) => boolean | null;
}

const ALLOWED_EXTENSIONS = ['.txt', '.md', '.json', '.html'];
const DEFAULT_MIME = 'text/plain;charset=utf-8';

function normalizeExtension(defaultExt: string): string {
  const ext = defaultExt.startsWith('.') ? defaultExt.toLowerCase() : `.${defaultExt.toLowerCase()}`;
  return ALLOWED_EXTENSIONS.includes(ext) ? ext : '.txt';
}

/**
 * Makes a safe file name with an allowed extension. Known extensions
 * (.txt, .md, .json, .html) are kept; anything else gets `defaultExt`.
 */
export function safeExportFileName(fileName: string, defaultExt = '.txt'): string {
  const ext = normalizeExtension(defaultExt);
  const cleaned = fileName.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80);
  if (cleaned.length === 0) return `export${ext}`;
  const lower = cleaned.toLowerCase();
  if (ALLOWED_EXTENSIONS.some((allowed) => lower.endsWith(allowed))) return cleaned;
  return `${cleaned}${ext}`;
}

export function exportTextFile(fileName: string, text: string, mimeType = DEFAULT_MIME): ExportResult {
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
    const mime = mimeType.trim() || DEFAULT_MIME;
    const blob = new Blob([text], { type: mime });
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
