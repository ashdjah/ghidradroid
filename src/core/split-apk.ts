/**
 * Split APK container handling (.apks, .xapk, .apkm):
 * reads base.apk plus split APKs from an outer ZIP archive, merges their
 * manifests, DEX files, native libraries and ZIP entry lists into one ApkInfo.
 */

import { unzipSync } from 'fflate';
import { inspectApk, type ApkInfo, type SplitApkInfo, type SplitApkRole } from './apk';
import { ANDROID_NS, parseAxml } from './axml';
import { parseApkSigningFromSource, type ApkSigningInfo } from './certificate';
import { parseResourceTable, type ResourceTableReport } from './resource-table';
import type { DexFile } from './dex';
import type { ZipArchive, ZipEntry } from './zip';

export const MAX_INNER_APK_BYTES = 128 * 1024 * 1024;
export const MAX_TOTAL_INNER_APK_BYTES = 512 * 1024 * 1024;
const MAX_INNER_MANIFEST_BYTES = 16 * 1024 * 1024;
const MAX_INNER_RESOURCES_BYTES = 64 * 1024 * 1024;

export interface SplitInspectHooks {
  /** Called before each inner APK is read (done counts finished splits). */
  onProgress?: (done: number, total: number, label: string) => void;
}

export interface SplitInspectionResult {
  apk: ApkInfo | null;
  baseEntry: ZipEntry | null;
  baseName: string | null;
  warnings: string[];
}

interface ParsedInner {
  name: string;
  entry: ZipEntry;
  info: ApkInfo;
  bytes: Uint8Array;
}

function baseFileName(entryName: string): string {
  return entryName.replace(/^.*[\\/]/, '');
}

/** True when the inner manifest declares a split name (attribute `split` on <manifest>). */
function manifestHasSplit(apkBytes: Uint8Array): boolean {
  try {
    const files = unzipSync(apkBytes, {
      filter: (file) => file.name === 'AndroidManifest.xml' && file.originalSize <= MAX_INNER_MANIFEST_BYTES,
    });
    const manifest = files['AndroidManifest.xml'];
    if (!manifest) return false;
    const axml = parseAxml(manifest);
    const attr = axml.root?.attrs.find((a) => a.name === 'split' && (a.ns === '' || a.ns === ANDROID_NS));
    return Boolean(attr && attr.value !== '');
  } catch {
    return false;
  }
}

function splitRole(name: string): SplitApkRole {
  const base = baseFileName(name).toLowerCase();
  if (/^split_config/.test(base) || /^config[._-]/.test(base) || /^base[-_.]/.test(base)) return 'config';
  return 'feature';
}

function splitWarnings(inner: ParsedInner, isBase: boolean, prefixed: boolean): string[] {
  const out = inner.info.warnings.filter((w) => {
    if (w === 'No classes*.dex found in the APK') return false;
    if (!isBase && (w === 'AndroidManifest.xml is missing' || w === 'resources.arsc is missing')) return false;
    return true;
  });
  return prefixed ? out.map((w) => `${inner.name}: ${w}`) : out;
}

function pickBaseInner(inners: ParsedInner[]): number {
  const byName = inners.findIndex((inner) => /^base(?:-master)?\.apk$/i.test(baseFileName(inner.name)));
  if (byName >= 0) return byName;
  const byManifest = inners.findIndex((inner) => Boolean(inner.info.manifest?.packageName) && !manifestHasSplit(inner.bytes));
  if (byManifest >= 0) return byManifest;
  const withPackage = inners.findIndex((inner) => Boolean(inner.info.manifest?.packageName));
  if (withPackage >= 0) return withPackage;
  return 0;
}

/**
 * Reads every inner APK of a split container and merges them into one ApkInfo.
 * The base APK is preferred by the name `base.apk`, then by having a manifest
 * without a split attribute. Oversized or invalid splits are skipped with warnings.
 */
export async function inspectSplitApkArchive(
  archive: ZipArchive,
  fileName: string,
  fileSize: number,
  hooks: SplitInspectHooks = {},
): Promise<SplitInspectionResult> {
  const warnings: string[] = [];
  // Bundletool .apks archives contain both splits/ and standalones/; the standalone
  // APKs are alternative full builds, not splits, so skip them when splits exist.
  const allApkEntries = archive.entries.filter((e) => !e.isDirectory && /\.apk$/i.test(e.name));
  const splitApkEntries = allApkEntries.filter((e) => !/(^|\/)standalones\//i.test(e.name));
  const apkEntries = splitApkEntries.length > 0 ? splitApkEntries : allApkEntries;
  const inners: ParsedInner[] = [];
  let totalBytes = 0;
  let done = 0;

  for (const entry of apkEntries) {
    hooks.onProgress?.(done, apkEntries.length, entry.name);
    done++;
    if (entry.encrypted) {
      warnings.push(`Skipped encrypted split: ${entry.name}`);
      continue;
    }
    if (entry.originalSize > MAX_INNER_APK_BYTES) {
      warnings.push(`Skipped oversized split: ${entry.name} (${entry.originalSize} bytes)`);
      continue;
    }
    if (totalBytes + entry.originalSize > MAX_TOTAL_INNER_APK_BYTES) {
      warnings.push(`Skipped split (total size limit): ${entry.name} (${entry.originalSize} bytes)`);
      continue;
    }
    totalBytes += entry.originalSize;
    let bytes: Uint8Array;
    try {
      bytes = await archive.readEntry(entry, { maxBytes: MAX_INNER_APK_BYTES });
    } catch (e) {
      warnings.push(`${entry.name}: ${(e as Error).message}`);
      continue;
    }
    let info: ApkInfo;
    try {
      info = inspectApk(bytes, baseFileName(entry.name));
    } catch (e) {
      warnings.push(`${entry.name}: ${(e as Error).message}`);
      continue;
    }
    if (info.entries.length === 0 && !info.manifest && info.dexes.length === 0) {
      warnings.push(`${entry.name}: not a ZIP APK archive`);
      continue;
    }
    inners.push({ name: entry.name, entry, info, bytes });
  }
  hooks.onProgress?.(apkEntries.length, apkEntries.length, '');

  if (inners.length === 0) {
    return { apk: null, baseEntry: null, baseName: null, warnings };
  }

  const baseIdx = pickBaseInner(inners);
  const ordered = [inners[baseIdx], ...inners.filter((_, i) => i !== baseIdx)];
  const base = ordered[0];
  const entries = ordered.flatMap((inner) => inner.info.entries.map((e) => ({
    name: `${inner.name}!/${e.name}`,
    compressedSize: e.compressedSize,
    originalSize: e.originalSize,
  }))).sort((a, b) => a.name.localeCompare(b.name));
  const nativeLibs = ordered.flatMap((inner) => inner.info.nativeLibs.map((lib) => ({
    path: `${inner.name}!/${lib.path}`,
    abi: lib.abi,
    name: lib.name,
    size: lib.size,
  }))).sort((a, b) => a.abi.localeCompare(b.abi) || a.path.localeCompare(b.path));

  const dexes: DexFile[] = [];
  const splits: SplitApkInfo[] = [];
  ordered.forEach((inner, i) => {
    const isBase = i === 0;
    for (const dex of inner.info.dexes) {
      dexes.push({ ...dex, name: `${inner.name}:${dex.name}`, index: dexes.length });
    }
    splits.push({
      name: inner.name,
      role: isBase ? 'base' : splitRole(inner.name),
      size: inner.entry.originalSize,
      dexCount: inner.info.dexes.length,
      nativeLibCount: inner.info.nativeLibs.length,
      ...(inner.info.manifest?.packageName ? { packageName: inner.info.manifest.packageName } : {}),
      warnings: splitWarnings(inner, isBase, false),
    });
    warnings.push(...splitWarnings(inner, isBase, true));
  });
  if (dexes.length === 0) warnings.push('No classes*.dex found in the split package');

  // Manifest, resources and the lazy signing/resource loaders must all come from
  // the same inner APK so the panel and the loaders never read different files.
  const contentInner = ordered.find((inner) => inner.info.manifest && inner.info.resources)
    ?? ordered.find((inner) => inner.info.manifest)
    ?? base;
  const manifest = contentInner.info.manifest;
  const resourcesSource = contentInner.info.resources ? contentInner.info : undefined;
  const apk: ApkInfo = {
    fileName,
    fileSize,
    entries,
    dexNames: dexes.map((dex) => dex.name),
    nativeLibs,
    totalUncompressed: entries.reduce((sum, e) => sum + e.originalSize, 0),
    ...(manifest ? { manifest } : {}),
    dexes,
    ...(resourcesSource?.resources ? { resources: resourcesSource.resources } : {}),
    ...(resourcesSource?.resourcesArscSize !== undefined ? { resourcesArscSize: resourcesSource.resourcesArscSize } : {}),
    warnings,
    splits,
    splitBaseName: base.name,
  };
  return { apk, baseEntry: contentInner.entry, baseName: contentInner.name, warnings };
}

/** Loads the signing certificates from the base APK inside a split container. */
export async function loadSplitBaseSigning(archive: ZipArchive, baseEntry: ZipEntry): Promise<ApkSigningInfo> {
  const bytes = await archive.readEntry(baseEntry, { maxBytes: MAX_INNER_APK_BYTES });
  return parseApkSigningFromSource({
    size: bytes.length,
    read: async (offset: number, length: number): Promise<Uint8Array> => {
      const start = Math.max(0, Math.min(bytes.length, Math.floor(offset)));
      const end = Math.min(bytes.length, start + Math.max(0, Math.floor(length)));
      return bytes.subarray(start, end);
    },
  });
}

/** Loads the resource table from the base APK's resources.arsc inside a split container. */
export async function loadSplitBaseResources(archive: ZipArchive, baseEntry: ZipEntry): Promise<ResourceTableReport> {
  const empty = (warning: string): ResourceTableReport => ({
    packages: [], entries: [], totalEntries: 0, truncated: false, warnings: [warning],
  });
  let bytes: Uint8Array;
  try {
    bytes = await archive.readEntry(baseEntry, { maxBytes: MAX_INNER_APK_BYTES });
  } catch (e) {
    return empty((e as Error).message);
  }
  let resBytes: Uint8Array | undefined;
  try {
    const files = unzipSync(bytes, {
      filter: (file) => file.name === 'resources.arsc' && file.originalSize <= MAX_INNER_RESOURCES_BYTES,
    });
    resBytes = files['resources.arsc'];
  } catch (e) {
    return empty((e as Error).message);
  }
  if (!resBytes) {
    return { packages: [], entries: [], totalEntries: 0, truncated: false, warnings: ['resources.arsc is missing'] };
  }
  try {
    return parseResourceTable(resBytes);
  } catch (e) {
    return empty((e as Error).message);
  }
}
