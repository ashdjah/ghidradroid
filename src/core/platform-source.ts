/** Browser File and Android bridge adapters that expose files as chunked ByteSources. */

import { base64ToBytes } from './bytes';
import type { ByteSource } from './source';
import { getLocale, translate } from '../i18n/locale';

export interface AndroidFileBridge {
  openFile?: () => void;
  readChunk?: (offset: number, length: number) => string | null;
  closeFile?: () => void;
  openExternal?: (url: string) => void;
  startUpdateDownload?: (url: string, sha256: string, size: number) => string | null;
  getUpdateState?: () => string | null;
  installUpdate?: () => string | null;
  uninstallAndInstall?: () => string | null;
  getIconStyle?: () => string | null;
  setIconStyle?: (style: string) => boolean | null;
  exportText?: (fileName: string, text: string) => boolean | null;
  loadAnnotations?: () => string | null;
  saveAnnotations?: (json: string) => boolean | null;
  touchFeedback?: (sound: boolean, haptic: boolean) => void;
  pickDeviceModel?: () => boolean | null;
  loadDeviceModel?: (uri: string) => boolean | null;
  getDeviceModelState?: () => string | null;
  startDeviceChat?: (messagesJson: string, maxTokens: number, temperature: number, topP: number) => string | null;
  pollDeviceChat?: (id: string) => string | null;
  cancelDeviceChat?: (id: string) => boolean | null;
  unloadDeviceModel?: () => boolean | null;
  deleteDeviceModelCopy?: () => boolean | null;
}

const CHUNK_BYTES = 256 * 1024;

/** Lets the WebView paint progress between synchronous Java bridge reads. */
function yieldToUi(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function clampRange(size: number, offset: number, length: number): { start: number; want: number } {
  const start = Math.max(0, Math.min(size, Math.floor(offset)));
  const want = Math.max(0, Math.min(Math.floor(length), size - start));
  return { start, want };
}

/** Reads a browser File in slices; the whole file is never loaded into one buffer. */
export function fileSource(file: File): ByteSource {
  return {
    name: file.name,
    size: file.size,
    async read(offset, length) {
      const { start, want } = clampRange(file.size, offset, length);
      if (want === 0) return new Uint8Array(0);
      const out = new Uint8Array(want);
      let filled = 0;
      while (filled < want) {
        const n = Math.min(CHUNK_BYTES, want - filled);
        const buf = await file.slice(start + filled, start + filled + n).arrayBuffer();
        if (buf.byteLength === 0) break;
        const chunk = new Uint8Array(buf);
        const copy = Math.min(chunk.length, want - filled);
        out.set(chunk.subarray(0, copy), filled);
        filled += copy;
        if (chunk.length < n) break;
      }
      return filled === want ? out : out.subarray(0, filled);
    },
  };
}

/**
 * Reads a file opened by the native Android picker through AndroidBridge.readChunk.
 * The native side returns base64 for each range, an empty string at EOF, or a
 * string that starts with "!" to signal an error.
 */
export function nativeSource(name: string, size: number, bridge: AndroidFileBridge): ByteSource {
  return {
    name,
    size,
    async read(offset, length) {
      if (!bridge.readChunk) throw new Error(translate(getLocale(), 'core.source.noBridge'));
      const { start, want } = clampRange(size, offset, length);
      if (want === 0) return new Uint8Array(0);
      const out = new Uint8Array(want);
      let filled = 0;
      while (filled < want) {
        const n = Math.min(CHUNK_BYTES, want - filled);
        // Call through the injected object: Android WebView rejects Java bridge
        // methods that are invoked as detached functions (wrong `this`).
        const raw = bridge.readChunk(start + filled, n);
        if (raw === null || raw === undefined) throw new Error(translate(getLocale(), 'core.source.readFailed'));
        if (raw === '') break;
        if (raw.startsWith('!')) throw new Error(raw.slice(1) || translate(getLocale(), 'core.source.readFailed'));
        const chunk = base64ToBytes(raw);
        const copy = Math.min(chunk.length, want - filled);
        out.set(chunk.subarray(0, copy), filled);
        filled += copy;
        // Bridge reads are synchronous; yield so React can paint the progress
        // update before the next chunk is requested.
        await yieldToUi();
        if (chunk.length < n) break;
      }
      if (filled === 0) return new Uint8Array(0);
      return filled === want ? out : out.subarray(0, filled);
    },
  };
}
