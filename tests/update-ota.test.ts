import { describe, expect, it } from 'vitest';
import {
  createUpdateErrorState,
  formatDownloadProgress,
  formatVerifySummary,
  parseInstallResult,
  parseUninstallResult,
  parseUpdateState,
  type UpdateState,
} from '../src/core/update-ota';

function state(extra: Partial<UpdateState> = {}): UpdateState {
  return {
    status: 'done',
    bytes: 3288441,
    total: 3288441,
    sha256Ok: true,
    signatureOk: true,
    packageOk: true,
    versionOk: true,
    actualSha256: 'a'.repeat(64),
    expectedSha256: 'a'.repeat(64),
    versionName: '0.6.0-wip',
    error: null,
    canInstall: true,
    ...extra,
  };
}

describe('native update state parsing', () => {
  it('parses a completed verification state', () => {
    const raw = JSON.stringify({
      status: 'done',
      bytes: 3288441,
      total: 3288441,
      sha256Ok: true,
      signatureOk: true,
      packageOk: true,
      versionOk: true,
      actualSha256: 'a'.repeat(64),
      expectedSha256: 'a'.repeat(64),
      versionName: '0.6.0-wip',
      error: null,
      canInstall: true,
    });
    expect(parseUpdateState(raw)).toEqual(state());
  });

  it('parses downloading progress and null verification fields', () => {
    const raw = JSON.stringify({
      status: 'downloading',
      bytes: 1024,
      total: 4096,
      sha256Ok: null,
      signatureOk: null,
      error: null,
      canInstall: false,
    });
    const parsed = parseUpdateState(raw);
    expect(parsed?.status).toBe('downloading');
    expect(parsed?.bytes).toBe(1024);
    expect(parsed?.total).toBe(4096);
    expect(parsed?.sha256Ok).toBeNull();
    expect(parsed?.signatureOk).toBeNull();
    expect(parsed?.actualSha256).toBeNull();
    expect(parsed?.error).toBeNull();
    expect(parsed?.canInstall).toBe(false);
  });

  it('returns null for bad JSON, unknown statuses and missing input', () => {
    expect(parseUpdateState(null)).toBeNull();
    expect(parseUpdateState('')).toBeNull();
    expect(parseUpdateState('not json')).toBeNull();
    expect(parseUpdateState('null')).toBeNull();
    expect(parseUpdateState(JSON.stringify({ status: 'installing' }))).toBeNull();
    expect(parseUpdateState(JSON.stringify({ bytes: 1 }))).toBeNull();
  });

  it('parses installer results and rejects bad input', () => {
    expect(parseInstallResult('{"status":"started"}')).toEqual({ status: 'started', error: null });
    expect(parseInstallResult('{"status":"permission"}')).toEqual({ status: 'permission', error: null });
    expect(parseInstallResult('{"status":"error","error":"boom"}')).toEqual({ status: 'error', error: 'boom' });
    expect(parseInstallResult('{"status":"weird"}')).toBeNull();
    expect(parseInstallResult('not json')).toBeNull();
    expect(parseInstallResult(null)).toBeNull();
  });

  it('parses uninstall-and-install results and rejects bad input', () => {
    expect(parseUninstallResult('{"status":"started","savedName":"GhidraDroid-debug.apk"}')).toEqual({
      status: 'started',
      savedName: 'GhidraDroid-debug.apk',
      error: null,
    });
    expect(parseUninstallResult('{"status":"saving"}')).toEqual({ status: 'saving', savedName: null, error: null });
    expect(parseUninstallResult('{"status":"error","error":"boom"}')).toEqual({
      status: 'error',
      savedName: null,
      error: 'boom',
    });
    expect(parseUninstallResult('{"status":"weird"}')).toBeNull();
    expect(parseUninstallResult('not json')).toBeNull();
    expect(parseUninstallResult(null)).toBeNull();
  });
});

describe('update text helpers', () => {
  it('formats the verification summary with check and cross marks', () => {
    expect(formatVerifySummary(state())).toBe('Doğrulama: SHA-256 ✓ · İmza ✓ · Paket ✓ · Sürüm ✓');
    expect(formatVerifySummary(state({ sha256Ok: false, signatureOk: true }))).toBe(
      'Doğrulama: SHA-256 ✗ · İmza ✓ · Paket ✓ · Sürüm ✓',
    );
    expect(formatVerifySummary(state({ signatureOk: false, packageOk: null }))).toBe(
      'Doğrulama: SHA-256 ✓ · İmza ✗ · Paket — · Sürüm ✓',
    );
  });

  it('formats the verification summary in English when requested', () => {
    expect(formatVerifySummary(state(), 'en')).toBe('Verification: SHA-256 ✓ · Signature ✓ · Package ✓ · Version ✓');
    expect(formatVerifySummary(state({ sha256Ok: false, versionOk: null }), 'en')).toBe(
      'Verification: SHA-256 ✗ · Signature ✓ · Package ✓ · Version —',
    );
  });

  it('formats download progress in English with dot decimals', () => {
    const half = state({ status: 'downloading', bytes: 2 * 1024 * 1024, total: 4 * 1024 * 1024 });
    expect(formatDownloadProgress(half, 'en')).toBe('Downloading… 50% · 2.0 / 4.0 MB');
    expect(formatDownloadProgress(state({ status: 'downloading', bytes: 0, total: 0 }), 'en')).toBe('Downloading…');
  });

  it('formats download progress with percent and megabytes', () => {
    const half = state({ status: 'downloading', bytes: 2 * 1024 * 1024, total: 4 * 1024 * 1024 });
    expect(formatDownloadProgress(half)).toBe('İndiriliyor… %50 · 2,0 / 4,0 MB');
    expect(formatDownloadProgress(state({ status: 'downloading', bytes: 5 * 1024 * 1024, total: 4 * 1024 * 1024 }))).toBe(
      'İndiriliyor… %100 · 5,0 / 4,0 MB',
    );
    expect(formatDownloadProgress(state({ status: 'downloading', bytes: 0, total: 0 }))).toBe('İndiriliyor…');
  });

  it('creates an error state for a download that could not start', () => {
    const err = createUpdateErrorState('İndirme başlatılamadı.');
    expect(err.status).toBe('error');
    expect(err.error).toBe('İndirme başlatılamadı.');
    expect(err.sha256Ok).toBeNull();
    expect(err.signatureOk).toBeNull();
  });
});
