/**
 * Parsing and text helpers for the native update download (AndroidBridge).
 *
 * The native side downloads the release APK, checks its SHA-256 against the
 * GitHub asset digest, and checks the APK signature against the pinned update
 * certificate. The results are shown as information only; the system installer
 * always asks the user before anything is installed.
 */

import { getLocale, translate, type Locale } from '../i18n/locale';

export type UpdatePhase = 'idle' | 'downloading' | 'verifying' | 'done' | 'error';

export interface UpdateState {
  status: UpdatePhase;
  bytes: number;
  total: number;
  sha256Ok: boolean | null;
  signatureOk: boolean | null;
  packageOk: boolean | null;
  versionOk: boolean | null;
  actualSha256: string | null;
  expectedSha256: string | null;
  versionName: string | null;
  error: string | null;
  canInstall: boolean;
}

export interface InstallResult {
  status: 'started' | 'permission' | 'error';
  error: string | null;
}

export interface UninstallResult {
  status: 'started' | 'saving' | 'error';
  savedName: string | null;
  error: string | null;
}

const PHASES: readonly string[] = ['idle', 'downloading', 'verifying', 'done', 'error'];
const INSTALL_STATUSES: readonly string[] = ['started', 'permission', 'error'];
const UNINSTALL_STATUSES: readonly string[] = ['started', 'saving', 'error'];

function boolOrNull(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null;
}

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function numberOrZero(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0;
}

/** Parses the JSON returned by AndroidBridge.getUpdateState(); bad input gives null. */
export function parseUpdateState(raw: string | null | undefined): UpdateState | null {
  if (typeof raw !== 'string' || raw.length === 0) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) return null;
    const obj = parsed as Record<string, unknown>;
    if (typeof obj.status !== 'string' || !PHASES.includes(obj.status)) return null;
    return {
      status: obj.status as UpdatePhase,
      bytes: numberOrZero(obj.bytes),
      total: numberOrZero(obj.total),
      sha256Ok: boolOrNull(obj.sha256Ok),
      signatureOk: boolOrNull(obj.signatureOk),
      packageOk: boolOrNull(obj.packageOk),
      versionOk: boolOrNull(obj.versionOk),
      actualSha256: stringOrNull(obj.actualSha256),
      expectedSha256: stringOrNull(obj.expectedSha256),
      versionName: stringOrNull(obj.versionName),
      error: stringOrNull(obj.error),
      canInstall: obj.canInstall === true,
    };
  } catch {
    // Not JSON: treat as missing state.
    return null;
  }
}

/** Parses the JSON returned by AndroidBridge.installUpdate(); bad input gives null. */
export function parseInstallResult(raw: string | null | undefined): InstallResult | null {
  if (typeof raw !== 'string' || raw.length === 0) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) return null;
    const obj = parsed as Record<string, unknown>;
    if (typeof obj.status !== 'string' || !INSTALL_STATUSES.includes(obj.status)) return null;
    return {
      status: obj.status as InstallResult['status'],
      error: stringOrNull(obj.error),
    };
  } catch {
    // Not JSON: treat as missing result.
    return null;
  }
}

/** Parses the JSON returned by AndroidBridge.uninstallAndInstall(); bad input gives null. */
export function parseUninstallResult(raw: string | null | undefined): UninstallResult | null {
  if (typeof raw !== 'string' || raw.length === 0) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) return null;
    const obj = parsed as Record<string, unknown>;
    if (typeof obj.status !== 'string' || !UNINSTALL_STATUSES.includes(obj.status)) return null;
    return {
      status: obj.status as UninstallResult['status'],
      savedName: stringOrNull(obj.savedName),
      error: stringOrNull(obj.error),
    };
  } catch {
    // Not JSON: treat as missing state.
    return null;
  }
}

/** Error state used when the bridge cannot start the download at all. */
export function createUpdateErrorState(message: string): UpdateState {
  return {
    status: 'error',
    bytes: 0,
    total: 0,
    sha256Ok: null,
    signatureOk: null,
    packageOk: null,
    versionOk: null,
    actualSha256: null,
    expectedSha256: null,
    versionName: null,
    error: message,
    canInstall: false,
  };
}

function mark(value: boolean | null): string {
  if (value === true) return '✓';
  if (value === false) return '✗';
  return '—';
}

/** Information line shown after download and verification, for example `Doğrulama: SHA-256 ✓ · İmza ✓ · Paket ✓ · Sürüm ✓`. */
export function formatVerifySummary(state: UpdateState, locale: Locale = getLocale()): string {
  return translate(locale, 'core.ota.verifySummary', {
    sha256: mark(state.sha256Ok),
    signature: mark(state.signatureOk),
    pkg: mark(state.packageOk),
    version: mark(state.versionOk),
  });
}

/** Progress line, for example `İndiriliyor… %42 · 1,2 / 3,2 MB`. */
export function formatDownloadProgress(state: UpdateState, locale: Locale = getLocale()): string {
  if (state.total <= 0) return translate(locale, 'core.ota.downloading');
  const percent = Math.max(0, Math.min(100, Math.round((state.bytes / state.total) * 100)));
  const mb = (bytes: number): string => (bytes / (1024 * 1024)).toFixed(1).replace('.', locale === 'tr' ? ',' : '.');
  return translate(locale, 'core.ota.downloadProgress', {
    percent,
    done: mb(state.bytes),
    total: mb(state.total),
  });
}
