/** APK (ZIP) container handling: multi-dex, binary manifest, resources and native libs. */

import { unzipSync } from 'fflate';
import { extractManifest, parseArsc, parseAxml, type ManifestInfo } from './axml';
import { parseDex, type DexFile } from './dex';
import { openZip, type ZipArchive, type ZipEntry } from './zip';
import type { ByteSource } from './source';
import { getLocale, translate } from '../i18n/locale';

const MAX_ENTRY_BYTES = 128 * 1024 * 1024;
const MAX_TOTAL_BYTES = 512 * 1024 * 1024;
const MAX_TOTAL_DEX_BYTES = 512 * 1024 * 1024;
const MAX_RESOURCES_BYTES = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 16 * 1024 * 1024;

interface ZipEntryInfo {
  name: string;
  compressedSize: number;
  originalSize: number;
}

interface NativeLibInfo {
  path: string;
  abi: string;
  name: string;
  size: number;
}

export type SplitApkRole = 'base' | 'feature' | 'config';

export interface SplitApkInfo {
  /** Entry path inside the outer container (e.g. `base.apk`, `split_config.arm64_v8a.apk`). */
  name: string;
  role: SplitApkRole;
  size: number;
  dexCount: number;
  nativeLibCount: number;
  packageName?: string;
  warnings: string[];
}

export interface ApkInfo {
  fileName: string;
  fileSize: number;
  entries: ZipEntryInfo[];
  dexNames: string[];
  nativeLibs: NativeLibInfo[];
  totalUncompressed: number;
  manifest?: ManifestInfo;
  dexes: DexFile[];
  resources?: Map<number, string>;
  resourcesArscSize?: number;
  warnings: string[];
  /** Present for split APK containers (.apks, .xapk, .apkm); base APK is listed first. */
  splits?: SplitApkInfo[];
  /** Entry path of the base APK inside a split container. */
  splitBaseName?: string;
}

export interface ApkStreamHooks {
  /** Already-open archive (the caller read the central directory). */
  archive?: ZipArchive;
  /** Progress range in percent; defaults to 0..100. */
  startPercent?: number;
  endPercent?: number;
  onProgress?: (percent: number, label: string, detail?: string) => void;
}

function isZip(bytes: Uint8Array): boolean {
  return bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && (bytes[2] === 0x03 || bytes[2] === 0x05 || bytes[2] === 0x07);
}

/** Returns true when the archive looks like an Android APK (has a DEX or binary manifest). */
export function looksLikeApk(bytes: Uint8Array): boolean {
  if (!isZip(bytes)) return false;
  try {
    let found = false;
    unzipSync(bytes, {
      filter: (file) => {
        if (file.name === 'AndroidManifest.xml' || /^classes\d*\.dex$/.test(file.name)) found = true;
        return false;
      },
    });
    return found;
  } catch {
    return false;
  }
}

export function inspectApk(bytes: Uint8Array, fileName: string): ApkInfo {
  const info: ApkInfo = {
    fileName, fileSize: bytes.length, entries: [], dexNames: [], nativeLibs: [],
    totalUncompressed: 0, dexes: [], warnings: [],
  };
  if (!isZip(bytes)) {
    info.warnings.push('File is not a ZIP archive');
    return info;
  }
  const entries: ZipEntryInfo[] = [];
  let files: Record<string, Uint8Array> = {};
  let selectedBytes = 0;
  try {
    files = unzipSync(bytes, {
      filter: (file) => {
        entries.push({ name: file.name, compressedSize: file.size, originalSize: file.originalSize });
        const wanted = file.name === 'AndroidManifest.xml' || file.name === 'resources.arsc' || /^classes\d*\.dex$/.test(file.name);
        if (!wanted) return false;
        if (file.originalSize > MAX_ENTRY_BYTES || selectedBytes + file.originalSize > MAX_TOTAL_BYTES) {
          info.warnings.push(`Skipped oversized entry: ${file.name} (${file.originalSize} bytes)`);
          return false;
        }
        selectedBytes += file.originalSize;
        return true;
      },
    });
  } catch (e) {
    info.warnings.push(`ZIP read error: ${(e as Error).message}`);
  }
  info.entries = entries.sort((a, b) => a.name.localeCompare(b.name));
  info.totalUncompressed = entries.reduce((sum, e) => sum + e.originalSize, 0);
  info.nativeLibs = entries
    .filter((e) => /^lib\/[^/]+\/.+\.so$/.test(e.name))
    .map((e) => {
      const parts = e.name.split('/');
      return { path: e.name, abi: parts[1], name: parts[parts.length - 1], size: e.originalSize };
    })
    .sort((a, b) => a.abi.localeCompare(b.abi) || a.name.localeCompare(b.name));

  let resources: Map<number, string> | undefined;
  if (files['resources.arsc']) {
    resources = parseArsc(files['resources.arsc']);
    info.resources = resources;
    info.resourcesArscSize = files['resources.arsc'].length;
  }
  if (files['AndroidManifest.xml']) {
    try {
      const axml = parseAxml(files['AndroidManifest.xml']);
      info.manifest = extractManifest(axml.root, resources ?? new Map(), axml.pretty);
      if (axml.root && !info.manifest.packageName) {
        info.manifest.warnings.push('Manifest parsed but package attribute was not found');
      }
    } catch (e) {
      info.warnings.push(`Manifest parse error: ${(e as Error).message}`);
    }
  } else {
    info.warnings.push('AndroidManifest.xml is missing');
  }

  const dexNames = Object.keys(files).filter((n) => /^classes\d*\.dex$/.test(n)).sort((a, b) => {
    const na = Number(a.match(/\d+/)?.[0] ?? 1);
    const nb = Number(b.match(/\d+/)?.[0] ?? 1);
    return na - nb;
  });
  info.dexNames = dexNames;
  dexNames.forEach((n, i) => {
    try {
      info.dexes.push(parseDex(files[n], n, i));
    } catch (e) {
      info.warnings.push(`${n}: ${(e as Error).message}`);
    }
  });
  if (dexNames.length === 0) info.warnings.push('No classes*.dex found in the APK');
  return info;
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function dexSortKey(name: string): number {
  return Number(name.match(/\d+/)?.[0] ?? 1);
}

function yieldToUi(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

/**
 * Incremental APK inspection over a ByteSource: reads only the ZIP central
 * directory, the manifest, resources.arsc and each classesN.dex one at a time.
 */
export async function inspectApkStreaming(
  source: ByteSource,
  fileName: string,
  hooks: ApkStreamHooks = {},
): Promise<ApkInfo> {
  const info: ApkInfo = {
    fileName, fileSize: source.size, entries: [], dexNames: [], nativeLibs: [],
    totalUncompressed: 0, dexes: [], warnings: [],
  };
  const start = hooks.startPercent ?? 0;
  const end = hooks.endPercent ?? 100;
  const span = Math.max(0, end - start);
  const emit = (fraction: number, label: string, detail?: string): void => {
    if (!hooks.onProgress) return;
    const f = Math.min(1, Math.max(0, fraction));
    hooks.onProgress(start + span * f, label, detail);
  };

  const head = await source.read(0, Math.min(4, source.size));
  if (!isZip(head)) {
    info.warnings.push('File is not a ZIP archive');
    return info;
  }

  let archive = hooks.archive;
  if (!archive) {
    try {
      archive = await openZip(source, {
        onDirectoryProgress: (done, total) => emit(
          0.10 * (total > 0 ? done / total : 1),
          translate(getLocale(), 'core.apk.zipDirReading'),
          `${fmtBytes(done)} / ${fmtBytes(total)}`,
        ),
      });
    } catch (e) {
      info.warnings.push(`ZIP read error: ${(e as Error).message}`);
      return info;
    }
  }
  if (archive.truncated) {
    info.warnings.push(`Archive entry list is incomplete (${archive.entries.length} of ${archive.totalEntries} entries)`);
  }

  const entries: ZipEntryInfo[] = archive.entries.map((e) => ({
    name: e.name, compressedSize: e.compressedSize, originalSize: e.originalSize,
  }));
  info.entries = entries.sort((a, b) => a.name.localeCompare(b.name));
  info.totalUncompressed = entries.reduce((sum, e) => sum + e.originalSize, 0);
  info.nativeLibs = entries
    .filter((e) => /^lib\/[^/]+\/.+\.so$/.test(e.name))
    .map((e) => {
      const parts = e.name.split('/');
      return { path: e.name, abi: parts[1], name: parts[parts.length - 1], size: e.originalSize };
    })
    .sort((a, b) => a.abi.localeCompare(b.abi) || a.name.localeCompare(b.name));

  // resources.arsc: read in chunks, parse, then release the raw bytes.
  let resources: Map<number, string> | undefined;
  const resEntry = archive.entry('resources.arsc');
  if (resEntry) {
    if (resEntry.originalSize > MAX_RESOURCES_BYTES) {
      info.warnings.push(`Skipped oversized entry: resources.arsc (${resEntry.originalSize} bytes)`);
    } else {
      emit(0.12, translate(getLocale(), 'core.apk.resourcesReading'), `resources.arsc · ${fmtBytes(resEntry.originalSize)}`);
      try {
        const resBytes = await archive.readEntry(resEntry, {
          maxBytes: MAX_RESOURCES_BYTES,
          onProgress: (done, total) => emit(
            0.12 + 0.14 * (total > 0 ? done / total : 1),
            translate(getLocale(), 'core.apk.resourcesReading'),
            `resources.arsc · ${fmtBytes(done)} / ${fmtBytes(total)}`,
          ),
        });
        resources = parseArsc(resBytes);
        info.resources = resources;
        info.resourcesArscSize = resBytes.length;
        emit(0.27, translate(getLocale(), 'core.apk.resourcesParsed'), `resources.arsc · ${fmtBytes(resBytes.length)}`);
      } catch (e) {
        info.warnings.push(`resources.arsc: ${(e as Error).message}`);
      }
    }
  }

  // AndroidManifest.xml: small, read after resources because labels resolve via arsc.
  const manifestEntry = archive.entry('AndroidManifest.xml');
  if (!manifestEntry) {
    info.warnings.push('AndroidManifest.xml is missing');
  } else if (manifestEntry.originalSize > MAX_MANIFEST_BYTES) {
    info.warnings.push(`Skipped oversized entry: AndroidManifest.xml (${manifestEntry.originalSize} bytes)`);
  } else {
    emit(0.28, translate(getLocale(), 'core.apk.manifestReading'), fmtBytes(manifestEntry.originalSize));
    try {
      const manifestBytes = await archive.readEntry(manifestEntry, {
        maxBytes: MAX_MANIFEST_BYTES,
        onProgress: (done, total) => emit(
          0.28 + 0.04 * (total > 0 ? done / total : 1),
          translate(getLocale(), 'core.apk.manifestReading'),
          `${fmtBytes(done)} / ${fmtBytes(total)}`,
        ),
      });
      const axml = parseAxml(manifestBytes);
      info.manifest = extractManifest(axml.root, resources ?? new Map(), axml.pretty);
      if (axml.root && !info.manifest.packageName) {
        info.manifest.warnings.push('Manifest parsed but package attribute was not found');
      }
      emit(0.32, translate(getLocale(), 'core.apk.manifestParsed'), info.manifest.packageName ?? fileName);
    } catch (e) {
      info.warnings.push(`Manifest parse error: ${(e as Error).message}`);
    }
  }

  const dexPlan: { name: string; entry: ZipEntry; index: number; weight: number }[] = [];
  const allNames = archive.entries
    .map((e) => e.name)
    .filter((n) => /^classes\d*\.dex$/.test(n))
    .sort((a, b) => dexSortKey(a) - dexSortKey(b) || a.localeCompare(b));
  info.dexNames = allNames;
  if (allNames.length === 0) {
    info.warnings.push('No classes*.dex found in the APK');
    emit(1, translate(getLocale(), 'core.apk.indexReady'), `${fmtBytes(source.size)}`);
    return info;
  }
  allNames.forEach((name, index) => {
    const entry = archive.entry(name);
    if (!entry) return;
    dexPlan.push({ name, entry, index, weight: Math.max(1, entry.compressedSize) });
  });
  const totalWeight = dexPlan.reduce((sum, d) => sum + d.weight, 0) || 1;
  let weightDone = 0;
  let plannedDexBytes = 0;
  let skippedDexCount = 0;
  let skippedDexBytes = 0;
  const dexStart = 0.32;
  const dexEnd = 1;

  for (const dex of dexPlan) {
    const segStart = dexStart + (dexEnd - dexStart) * (weightDone / totalWeight);
    weightDone += dex.weight;
    const segEnd = dexStart + (dexEnd - dexStart) * (weightDone / totalWeight);
    const { name, entry, index } = dex;

    if (entry.encrypted) {
      info.warnings.push(`${name}: Encrypted ZIP entry is not supported`);
      emit(segEnd, translate(getLocale(), 'core.apk.dexSkipped'), name);
      continue;
    }
    if (entry.originalSize > MAX_ENTRY_BYTES) {
      info.warnings.push(`Skipped oversized entry: ${name} (${entry.originalSize} bytes)`);
      emit(segEnd, translate(getLocale(), 'core.apk.dexSkipped'), name);
      continue;
    }
    if (plannedDexBytes + entry.originalSize > MAX_TOTAL_DEX_BYTES) {
      skippedDexCount++;
      skippedDexBytes += entry.originalSize;
      emit(segEnd, translate(getLocale(), 'core.apk.dexSkipped'), name);
      continue;
    }
    plannedDexBytes += entry.originalSize;

    emit(segStart, translate(getLocale(), 'core.apk.dexReading', { name }), `${fmtBytes(0)} / ${fmtBytes(entry.compressedSize)}`);
    try {
      const dexBytes = await archive.readEntry(entry, {
        maxBytes: MAX_ENTRY_BYTES,
        onProgress: (done, total) => emit(
          segStart + (segEnd - segStart) * (total > 0 ? done / total : 1),
          translate(getLocale(), 'core.apk.dexReading', { name }),
          `${fmtBytes(done)} / ${fmtBytes(total)}`,
        ),
      });
      await yieldToUi();
      try {
        const parsed = parseDex(dexBytes, name, index);
        info.dexes.push(parsed);
        emit(segEnd, translate(getLocale(), 'core.apk.dexParsed', { name }), translate(getLocale(), 'core.apk.dexParsedDetail', { classes: parsed.classes.length, size: fmtBytes(dexBytes.length) }));
      } catch (e) {
        info.warnings.push(`${name}: ${(e as Error).message}`);
      }
    } catch (e) {
      info.warnings.push(`${name}: ${(e as Error).message}`);
      emit(segEnd, translate(getLocale(), 'core.apk.dexSkippedName', { name }), (e as Error).message);
    }
    await yieldToUi();
  }
  if (skippedDexCount > 0) {
    info.warnings.push(`Total DEX size limit (${fmtBytes(MAX_TOTAL_DEX_BYTES)}) exceeded; skipped ${skippedDexCount} DEX file(s) (${fmtBytes(skippedDexBytes)})`);
  }
  emit(1, translate(getLocale(), 'core.apk.indexReady'), `${info.dexes.length} DEX · ${fmtBytes(source.size)}`);
  return info;
}

