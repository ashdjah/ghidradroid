/**
 * Split APK container handling (.apks, .xapk, .apkm):
 * reads base.apk plus split APKs from an outer ZIP archive, merges their
 * manifests, DEX files, native libraries and ZIP entry lists into one ApkInfo.
 */

import { inspectApkStreaming, type ApkInfo, type SplitApkInfo, type SplitApkRole } from './apk';
import { parseApkSigningFromSource, type ApkSigningInfo } from './certificate';
import { parseResourceTable, type ResourceTableReport } from './resource-table';
import type { DexFile } from './dex';
import { openZip, type ZipArchive, type ZipEntry } from './zip';
import type { ByteSource } from './source';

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
}

function baseFileName(entryName: string): string {
  return entryName.replace(/^.*[\\/]/, '');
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
  const byManifest = inners.findIndex((inner) => Boolean(inner.info.manifest?.packageName) && !inner.info.manifest?.splitName);
  if (byManifest >= 0) return byManifest;
  const withPackage = inners.findIndex((inner) => Boolean(inner.info.manifest?.packageName));
  if (withPackage >= 0) return withPackage;
  return 0;
}

/**
 * Reads every inner APK of a split container lazily and merges them into one ApkInfo.
 * Inner APKs are opened through nested ByteSources, so large config/asset splits
 * are not loaded into memory as a whole. The base APK is preferred by the name
 * `base.apk`, then by having a manifest without a split attribute. Invalid or
 * encrypted splits are skipped with warnings.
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
  let done = 0;

  for (const entry of apkEntries) {
    hooks.onProgress?.(done, apkEntries.length, entry.name);
    done++;
    if (entry.encrypted) {
      warnings.push(`Skipped encrypted split: ${entry.name}`);
      continue;
    }
    let source: ByteSource;
    let innerArchive: ZipArchive;
    try {
      source = await archive.entrySource(entry);
      innerArchive = await openZip(source);
    } catch (e) {
      warnings.push(`${entry.name}: ${(e as Error).message}`);
      continue;
    }
    let info: ApkInfo;
    try {
      info = await inspectApkStreaming(source, baseFileName(entry.name), { archive: innerArchive });
    } catch (e) {
      warnings.push(`${entry.name}: ${(e as Error).message}`);
      continue;
    }
    if (info.entries.length === 0 && !info.manifest && info.dexes.length === 0) {
      warnings.push(`${entry.name}: not a ZIP APK archive`);
      continue;
    }
    inners.push({ name: entry.name, entry, info });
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

/** Loads the signing certificates from the base APK inside a split container without loading the whole APK. */
export async function loadSplitBaseSigning(archive: ZipArchive, baseEntry: ZipEntry): Promise<ApkSigningInfo> {
  const source = await archive.entrySource(baseEntry);
  return parseApkSigningFromSource({
    size: source.size,
    read: (offset: number, length: number): Promise<Uint8Array> => source.read(offset, length),
  });
}

/** Loads the resource table from the base APK's resources.arsc inside a split container. */
export async function loadSplitBaseResources(archive: ZipArchive, baseEntry: ZipEntry): Promise<ResourceTableReport> {
  const empty = (warning: string): ResourceTableReport => ({
    packages: [], entries: [], totalEntries: 0, truncated: false, warnings: [warning],
  });
  let source: ByteSource;
  let inner: ZipArchive;
  try {
    source = await archive.entrySource(baseEntry);
    inner = await openZip(source);
  } catch (e) {
    return empty((e as Error).message);
  }
  const resEntry = inner.entry('resources.arsc');
  if (!resEntry) {
    return { packages: [], entries: [], totalEntries: 0, truncated: false, warnings: ['resources.arsc is missing'] };
  }
  try {
    const resBytes = await inner.readEntry(resEntry, { maxBytes: MAX_INNER_RESOURCES_BYTES });
    return parseResourceTable(resBytes);
  } catch (e) {
    return empty((e as Error).message);
  }
}
