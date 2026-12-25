/**
 * ZIP/APK content browser helpers: builds a directory tree from ZIP entry
 * metadata and renders bounded text/hex previews of one entry read lazily
 * through the existing ZipArchive range reader.
 */

import type { ZipArchive, ZipEntry } from './zip';

export interface ArchiveEntryInput {
  name: string;
  originalSize: number;
  compressedSize: number;
  isDirectory?: boolean;
  encrypted?: boolean;
  method?: number;
}

export interface ArchiveTreeNode {
  name: string;
  path: string;
  kind: 'dir' | 'file';
  /** Uncompressed size (files) or sum of file sizes (directories). */
  size: number;
  compressedSize: number;
  /** Number of files under a directory. */
  fileCount: number;
  children?: ArchiveTreeNode[];
  entry?: ArchiveEntryInput;
}

export interface ArchivePreview {
  name: string;
  size: number;
  compressedSize: number;
  bytesRead: number;
  truncated: boolean;
  mode: 'text' | 'hex';
  text?: string;
  hex: string;
}

const BINARY_EXT_RE = /\.(dex|so|apk|xapk|apks|apkm|jar|zip|png|jpe?g|webp|gif|bmp|ico|ttf|otf|woff2?|mp3|mp4|m4a|ogg|wav|webm|arsc|bin|dat|odex|vdex|art|oat|aab|keystore|p12|jks)$/i;
const TEXT_EXT_RE = /\.(xml|txt|json|properties|cfg|conf|ini|smali|html?|css|js|mjs|ts|md|mf|version|kotlin_module|pro|gradle|yml|yaml|csv|log|sh|bat|pem|crt|cer)$/i;
const TEXT_NAMES_RE = /^(META-INF\/MANIFEST\.MF|META-INF\/.*\.(SF|RSA|DSA|EC))$/i;

/** Removes empty or duplicate slashes and leading slashes from an archive path. */
export function normalizeArchivePath(name: string): string {
  return name.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/{2,}/g, '/');
}

/** Builds a sorted directory tree (directories first, then files by name). */
export function buildArchiveTree(entries: readonly ArchiveEntryInput[]): ArchiveTreeNode[] {
  const root: ArchiveTreeNode = {
    name: '', path: '', kind: 'dir', size: 0, compressedSize: 0, fileCount: 0, children: [],
  };
  const dirs = new Map<string, ArchiveTreeNode>();
  dirs.set('', root);
  const ensureDir = (path: string): ArchiveTreeNode => {
    const existing = dirs.get(path);
    if (existing) return existing;
    const slash = path.lastIndexOf('/');
    const parentPath = slash >= 0 ? path.slice(0, slash) : '';
    const name = slash >= 0 ? path.slice(slash + 1) : path;
    const parent = ensureDir(parentPath);
    const node: ArchiveTreeNode = { name, path, kind: 'dir', size: 0, compressedSize: 0, fileCount: 0, children: [] };
    parent.children!.push(node);
    dirs.set(path, node);
    return node;
  };
  const seen = new Set<string>();
  for (const raw of entries) {
    const normalized = normalizeArchivePath(raw.name);
    if (!normalized || seen.has(normalized)) continue;
    seen.add(normalized);
    const isDir = raw.isDirectory === true || normalized.endsWith('/');
    const clean = normalized.replace(/\/+$/, '');
    if (!clean) continue;
    if (isDir) {
      ensureDir(clean);
      continue;
    }
    const slash = clean.lastIndexOf('/');
    const parentPath = slash >= 0 ? clean.slice(0, slash) : '';
    const fileName = slash >= 0 ? clean.slice(slash + 1) : clean;
    if (!fileName) continue;
    const parent = ensureDir(parentPath);
    parent.children!.push({
      name: fileName,
      path: clean,
      kind: 'file',
      size: raw.originalSize,
      compressedSize: raw.compressedSize,
      fileCount: 1,
      entry: raw,
    });
  }
  const finish = (node: ArchiveTreeNode): void => {
    if (node.kind === 'file' || !node.children) return;
    node.children.sort((a, b) => {
      if (a.kind !== b.kind) return a.kind === 'dir' ? -1 : 1;
      return a.name.localeCompare(b.name, 'en', { sensitivity: 'base' });
    });
    let size = 0;
    let compressed = 0;
    let files = 0;
    for (const child of node.children) {
      finish(child);
      size += child.size;
      compressed += child.compressedSize;
      files += child.fileCount;
    }
    node.size = size;
    node.compressedSize = compressed;
    node.fileCount = files;
  };
  finish(root);
  return root.children ?? [];
}

/** Preferred preview mode from the entry name. Unknown files fall back to auto-detect. */
export function previewKindForEntry(name: string): 'text' | 'hex' | 'auto' {
  if (TEXT_NAMES_RE.test(name) || TEXT_EXT_RE.test(name)) return 'text';
  if (BINARY_EXT_RE.test(name)) return 'hex';
  return 'auto';
}

function printableRatio(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  let ok = 0;
  for (const b of bytes) {
    if (b === 9 || b === 10 || b === 13 || (b >= 0x20 && b <= 0x7e) || b >= 0x80) ok++;
  }
  return ok / bytes.length;
}

/** Drops an incomplete UTF-8 sequence at the end of a byte range cut at a fixed limit. */
function trimIncompleteUtf8Tail(bytes: Uint8Array): Uint8Array {
  let i = bytes.length;
  let continuation = 0;
  while (i > 0 && continuation < 3 && (bytes[i - 1] & 0xc0) === 0x80) {
    i--;
    continuation++;
  }
  const leadIndex = i - 1;
  if (leadIndex < 0) return bytes;
  const lead = bytes[leadIndex];
  const needed = lead >= 0xc2 && lead <= 0xdf ? 2 : lead >= 0xe0 && lead <= 0xef ? 3 : lead >= 0xf0 && lead <= 0xf4 ? 4 : 1;
  if (needed > 1 && bytes.length - leadIndex < needed) return bytes.subarray(0, leadIndex);
  return bytes;
}

/** Decodes UTF-8 bytes as text when they look like readable text, else null. */
export function decodeTextPreview(bytes: Uint8Array): string | null {
  if (bytes.length === 0) return '';
  const sample = bytes.subarray(0, Math.min(bytes.length, 4096));
  const nonText = sample.reduce((count, b) => count + ((b < 0x09 || (b > 0x0d && b < 0x20) || b === 0x7f) ? 1 : 0), 0);
  if (nonText / sample.length > 0.05) return null;
  if (printableRatio(sample) < 0.85) return null;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(trimIncompleteUtf8Tail(bytes));
    if (text.includes('\u0000') || text.includes('\ufffd')) return null;
    return text;
  } catch {
    return null;
  }
}

/** Formats bytes as 16-byte hex rows with an ASCII column. */
export function formatHexPreview(bytes: Uint8Array, limit = 4096): string {
  const view = bytes.subarray(0, Math.min(bytes.length, Math.max(0, limit)));
  const rows: string[] = [];
  for (let off = 0; off < view.length; off += 16) {
    const chunk = view.subarray(off, Math.min(view.length, off + 16));
    const hex = [...chunk].map((b) => b.toString(16).padStart(2, '0')).join(' ').padEnd(47, ' ');
    const ascii = [...chunk].map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.')).join('');
    rows.push(`${off.toString(16).padStart(8, '0')}  ${hex}  |${ascii}|`);
  }
  return rows.join('\n');
}

/** Builds a text or hex preview for already-read bytes. */
export function buildArchivePreview(name: string, bytes: Uint8Array, totalSize: number, compressedSize = totalSize): ArchivePreview {
  const preferred = previewKindForEntry(name);
  const text = preferred === 'hex' ? null : decodeTextPreview(bytes);
  const mode: 'text' | 'hex' = text !== null ? 'text' : 'hex';
  return {
    name,
    size: totalSize,
    compressedSize,
    bytesRead: bytes.length,
    truncated: bytes.length < totalSize,
    mode,
    ...(text !== null ? { text } : {}),
    hex: formatHexPreview(bytes, 4096),
  };
}

/** Reads at most `maxBytes` of one ZIP entry through the lazy range reader. */
export async function readArchivePreview(archive: ZipArchive, name: string, maxBytes = 8192): Promise<ArchivePreview> {
  const entry: ZipEntry | undefined = archive.entry(name);
  if (!entry) throw new Error(`Entry not found: ${name}`);
  if (entry.isDirectory) throw new Error(`Entry is a directory: ${name}`);
  if (entry.encrypted) throw new Error(`Encrypted entry is not supported: ${name}`);
  const limit = Math.max(1, Math.min(64 * 1024, maxBytes));
  const source = await archive.entrySource(entry);
  const bytes = await source.read(0, Math.min(limit, entry.originalSize));
  const preferred = previewKindForEntry(name);
  const text = preferred === 'hex' ? null : decodeTextPreview(bytes);
  const preview: ArchivePreview = {
    name,
    size: entry.originalSize,
    compressedSize: entry.compressedSize,
    bytesRead: bytes.length,
    truncated: bytes.length < entry.originalSize,
    mode: text !== null ? 'text' : 'hex',
    ...(text !== null ? { text } : {}),
    hex: formatHexPreview(bytes, 4096),
  };
  return preview;
}
