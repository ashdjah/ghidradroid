/** APK (ZIP) container handling: multi-dex, binary manifest, resources and native libs. */

import { unzipSync } from 'fflate';
import { extractManifest, parseArsc, parseAxml, type ManifestInfo } from './axml';
import { parseDex, type DexFile } from './dex';

const MAX_ENTRIES = 20000;
const MAX_ENTRY_BYTES = 128 * 1024 * 1024;
const MAX_TOTAL_BYTES = 192 * 1024 * 1024;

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
  let truncated = false;
  try {
    files = unzipSync(bytes, {
      filter: (file) => {
        if (entries.length >= MAX_ENTRIES) { truncated = true; return false; }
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
  if (truncated) info.warnings.push(`Archive has more than ${MAX_ENTRIES} entries; entry list is truncated`);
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
