/**
 * Chunked byte sources and determinate progress reporting.
 * The Android bridge and the browser both expose a ByteSource so the APK
 * pipeline never needs the whole file in memory (or in one JS string).
 */

export interface ByteSource {
  name: string;
  size: number;
  /** Returns up to `length` bytes starting at `offset`; an empty array means EOF. */
  read(offset: number, length: number): Promise<Uint8Array>;
}

import type { DecodeProgress } from './decoder';

export interface AnalysisProgress {
  percent: number;
  label: string;
  detail?: string;
  /** Live decoder state while hidden values are being decoded. */
  decode?: DecodeProgress;
}

export type ProgressFn = (p: AnalysisProgress) => void;

export interface ProgressReporter {
  /** Throttled, monotonic progress update. */
  report(percent: number, label: string, detail?: string): void;
  /** Always emits (used for phase starts and the final 100% value). */
  force(percent: number, label: string, detail?: string): void;
  /** Always emits with live decoder progress attached. */
  forceDecode(percent: number, label: string, detail: string | undefined, decode: DecodeProgress): void;
}

export const READ_CHUNK = 256 * 1024;

function clampPercent(value: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.min(100, Math.max(0, value));
}

/** Monotonic, throttled progress wrapper. Never emits a lower percent than before. */
export function createProgress(onProgress?: ProgressFn, minIntervalMs = 50): ProgressReporter {
  let lastPercent = -1;
  let lastEmit = 0;
  let lastLabel = '';
  let lastDetail: string | undefined;

  const emit = (percent: number, label: string, detail: string | undefined, force: boolean, decode?: DecodeProgress): void => {
    if (!onProgress) return;
    const safe = clampPercent(percent, lastPercent < 0 ? 0 : lastPercent);
    const next = lastPercent < 0 ? safe : Math.max(lastPercent, safe);
    const now = Date.now();
    if (!force && next < 100 && lastPercent >= 0 && now - lastEmit < minIntervalMs) return;
    if (!force && next === lastPercent && label === lastLabel && detail === lastDetail) return;
    lastPercent = next;
    lastEmit = now;
    lastLabel = label;
    lastDetail = detail;
    const update: AnalysisProgress = {
      percent: next, label,
      ...(detail === undefined ? {} : { detail }),
      ...(decode === undefined ? {} : { decode }),
    };
    onProgress(update);
  };

  return {
    report(percent, label, detail) {
      emit(percent, label, detail, false);
    },
    force(percent, label, detail) {
      emit(percent, label, detail, true);
    },
    forceDecode(percent, label, detail, decode) {
      emit(percent, label, detail, true, decode);
    },
  };
}

/** In-memory source that returns copies of at most READ_CHUNK bytes per call. */
export function memorySource(name: string, bytes: Uint8Array): ByteSource {
  return {
    name,
    size: bytes.length,
    async read(offset: number, length: number): Promise<Uint8Array> {
      const start = Math.max(0, Math.min(bytes.length, Math.floor(offset)));
      const want = Math.max(0, Math.min(READ_CHUNK, Math.floor(length)));
      const end = Math.min(bytes.length, start + want);
      if (end <= start) return new Uint8Array(0);
      return bytes.slice(start, end);
    },
  };
}

/**
 * Reads `length` bytes at `offset` in READ_CHUNK pieces. Short source reads
 * (for example a native bridge that returns at most 64 KiB) are retried until
 * the requested length is filled or the source reports EOF. The returned array
 * can be shorter than `length` only at EOF.
 */
export async function readExactAt(
  source: ByteSource,
  offset: number,
  length: number,
  onProgress?: (done: number, total: number) => void,
  chunkSize = READ_CHUNK,
): Promise<Uint8Array> {
  const total = Math.max(0, Math.floor(length));
  if (total === 0) return new Uint8Array(0);
  if (offset < 0 || offset + total > source.size) {
    throw new Error(`Read out of range: ${offset}+${total} > ${source.size}`);
  }
  const out = new Uint8Array(total);
  const size = Math.max(1, Math.min(Math.floor(chunkSize), READ_CHUNK));
  let done = 0;
  while (done < total) {
    const want = Math.min(size, total - done);
    const part = await source.read(offset + done, want);
    if (part.length === 0) break;
    const take = Math.min(part.length, want);
    out.set(take === part.length ? part : part.subarray(0, take), done);
    done += take;
    onProgress?.(done, total);
  }
  if (done === total) return out;
  // EOF before the declared range: return what exists, never uninitialised bytes.
  return out.slice(0, done);
}
