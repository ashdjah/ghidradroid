import { describe, expect, it } from 'vitest';
import {
  MAX_UPDATE_APK_BYTES,
  RELEASES_API_URL,
  checkForUpdate,
  checkForUpdateResult,
  compareReleaseVersions,
  isAllowedDownloadUrl,
  isAllowedReleaseUrl,
  isVersionNewer,
  parseReleaseVersion,
  parseSha256Digest,
  pickNewestRelease,
} from '../src/core/update-check';

function release(tag: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    tag_name: tag,
    html_url: `https://github.com/ashdjah/ghidradroid/releases/tag/${tag}`,
    draft: false,
    prerelease: tag.includes('-'),
    ...extra,
  };
}

const SHA = 'a'.repeat(64);

function apkAsset(tag: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    name: 'GhidraDroid-debug.apk',
    state: 'uploaded',
    size: 3288441,
    digest: `sha256:${SHA}`,
    browser_download_url: `https://github.com/ashdjah/ghidradroid/releases/download/${tag}/GhidraDroid-debug.apk`,
    ...extra,
  };
}

function parsed(text: string) {
  const value = parseReleaseVersion(text);
  if (!value) throw new Error(`unparseable version: ${text}`);
  return value;
}

describe('release version parsing', () => {
  it('parses tags with and without the v prefix and pre-release suffix', () => {
    expect(parseReleaseVersion('v0.5.0-wip')).toEqual({
      version: { major: 0, minor: 5, patch: 0 },
      prerelease: true,
    });
    expect(parseReleaseVersion('1.2.3')).toEqual({
      version: { major: 1, minor: 2, patch: 3 },
      prerelease: false,
    });
    expect(parseReleaseVersion('latest')).toBeNull();
    expect(parseReleaseVersion('v1.2')).toBeNull();
    expect(parseReleaseVersion('v1.2.3.4')).toBeNull();
  });

  it('compares numeric parts and treats a final release as newer than a pre-release', () => {
    expect(compareReleaseVersions(parsed('0.5.0').version, parsed('0.4.2').version)).toBeGreaterThan(0);
    expect(compareReleaseVersions(parsed('0.4.10').version, parsed('0.4.2').version)).toBeGreaterThan(0);
    expect(compareReleaseVersions(parsed('1.0.0').version, parsed('0.9.9').version)).toBeGreaterThan(0);
    expect(compareReleaseVersions(parsed('0.5.0-wip').version, parsed('0.5.0').version)).toBe(0);

    expect(isVersionNewer(parsed('0.5.0'), parsed('0.5.0-wip'))).toBe(true);
    expect(isVersionNewer(parsed('0.5.0-wip'), parsed('0.5.0'))).toBe(false);
    expect(isVersionNewer(parsed('0.5.0-wip'), parsed('0.5.0-wip'))).toBe(false);
    expect(isVersionNewer(parsed('0.4.2-wip'), parsed('0.5.0-wip'))).toBe(false);
  });
});

describe('release page URLs', () => {
  it('accepts only GitHub release tag pages of this repository', () => {
    expect(isAllowedReleaseUrl('https://github.com/ashdjah/ghidradroid/releases/tag/v0.5.0-wip')).toBe(true);
    expect(isAllowedReleaseUrl('https://github.com/ashdjah/ghidradroid/releases')).toBe(false);
    expect(isAllowedReleaseUrl('https://github.com/ashdjah/ghidradroid/releases/tag/')).toBe(false);
    expect(isAllowedReleaseUrl('https://github.com/ashdjah/other/releases/tag/v1.0.0')).toBe(false);
    expect(isAllowedReleaseUrl('https://evil.example/ashdjah/ghidradroid/releases/tag/v1.0.0')).toBe(false);
    expect(isAllowedReleaseUrl('https://github.com/ashdjah/ghidradroid/releases/tag/../x')).toBe(false);
    expect(isAllowedReleaseUrl('https://github.com/ashdjah/ghidradroid/releases/tag/v1.0.0?x=1')).toBe(false);
    expect(isAllowedReleaseUrl('http://github.com/ashdjah/ghidradroid/releases/tag/v0.5.0-wip')).toBe(false);
  });
});

describe('update download URLs and digests', () => {
  it('accepts only this repository\'s APK release asset download URL', () => {
    const ok = 'https://github.com/ashdjah/ghidradroid/releases/download/v0.6.0-wip/GhidraDroid-debug.apk';
    expect(isAllowedDownloadUrl(ok)).toBe(true);
    expect(isAllowedDownloadUrl(ok.replace('GhidraDroid-debug.apk', 'other.apk'))).toBe(false);
    expect(isAllowedDownloadUrl(ok.replace('/ashdjah/ghidradroid/', '/ashdjah/other/'))).toBe(false);
    expect(isAllowedDownloadUrl(ok.replace('https://', 'http://'))).toBe(false);
    expect(isAllowedDownloadUrl(ok.replace('/v0.6.0-wip/', '/../v0.6.0-wip/'))).toBe(false);
    expect(isAllowedDownloadUrl(ok + '?x=1')).toBe(false);
    expect(isAllowedDownloadUrl('https://github.com/ashdjah/ghidradroid/releases/tag/v0.6.0-wip')).toBe(false);
  });

  it('parses only sha256 digests with 64 hex characters', () => {
    expect(parseSha256Digest(`sha256:${SHA}`)).toBe(SHA);
    expect(parseSha256Digest(`sha256:${SHA.toUpperCase()}`)).toBe(SHA);
    expect(parseSha256Digest(`sha512:${SHA}`)).toBeNull();
    expect(parseSha256Digest('sha256:abc')).toBeNull();
    expect(parseSha256Digest(`sha256:${'g'.repeat(64)}`)).toBeNull();
    expect(parseSha256Digest(null)).toBeNull();
    expect(parseSha256Digest(42)).toBeNull();
  });
});

describe('pickNewestRelease', () => {
  it('returns a newer release, including pre-releases', () => {
    const info = pickNewestRelease([release('v0.4.2-wip'), release('v0.5.0-wip', { prerelease: true })], '0.4.2-wip');
    expect(info).toEqual({
      tag: 'v0.5.0-wip',
      version: '0.5.0-wip',
      url: 'https://github.com/ashdjah/ghidradroid/releases/tag/v0.5.0-wip',
      prerelease: true,
      download: null,
    });
  });

  it('picks the highest version, not the first entry', () => {
    const info = pickNewestRelease([release('v0.6.0-wip'), release('v0.10.0-wip')], '0.4.2-wip');
    expect(info?.tag).toBe('v0.10.0-wip');
  });

  it('prefers a final release over a pre-release with the same numbers', () => {
    const info = pickNewestRelease([release('v0.6.0-wip'), release('v0.6.0', { prerelease: false })], '0.4.2-wip');
    expect(info?.tag).toBe('v0.6.0');
    expect(info?.prerelease).toBe(false);
  });

  it('returns null when the current version is up to date or newer', () => {
    expect(pickNewestRelease([release('v0.5.0-wip')], '0.5.0-wip')).toBeNull();
    expect(pickNewestRelease([release('v0.4.9-wip')], '0.5.0-wip')).toBeNull();
    expect(pickNewestRelease([release('v0.5.0-wip')], '0.5.0')).toBeNull();
    expect(pickNewestRelease([], '0.5.0-wip')).toBeNull();
    expect(pickNewestRelease(null, '0.5.0-wip')).toBeNull();
  });

  it('includes the APK download info from the chosen release assets', () => {
    const tag = 'v0.6.0-wip';
    const info = pickNewestRelease(
      [
        release('v0.6.0-wip', { assets: [apkAsset(tag, { digest: `sha256:${SHA.toUpperCase()}` })] }),
      ],
      '0.5.0-wip',
    );
    expect(info?.download).toEqual({
      url: `https://github.com/ashdjah/ghidradroid/releases/download/${tag}/GhidraDroid-debug.apk`,
      sha256: SHA,
      size: 3288441,
    });
  });

  it('drops incomplete or invalid download info but keeps the notice', () => {
    const tag = 'v0.6.0-wip';
    const badAssets: Record<string, unknown>[][] = [
      [apkAsset(tag, { digest: null })],
      [apkAsset(tag, { digest: `sha512:${SHA}` })],
      [apkAsset(tag, { digest: 'sha256:abc' })],
      [apkAsset(tag, { browser_download_url: 'https://github.com/ashdjah/other/releases/download/v0.6.0-wip/GhidraDroid-debug.apk' })],
      [apkAsset(tag, { browser_download_url: `http://github.com/ashdjah/ghidradroid/releases/download/${tag}/GhidraDroid-debug.apk` })],
      [apkAsset(tag, { browser_download_url: 'https://github.com/ashdjah/ghidradroid/releases/download/v0.5.0-wip/GhidraDroid-debug.apk' })],
      [apkAsset(tag, { name: 'other.apk' })],
      [apkAsset(tag, { state: 'new' })],
      [apkAsset(tag, { size: 0 })],
      [apkAsset(tag, { size: MAX_UPDATE_APK_BYTES + 1 })],
      [apkAsset(tag, { size: 'big' })],
      [],
    ];
    for (const assets of badAssets) {
      const info = pickNewestRelease([release(tag, { assets })], '0.5.0-wip');
      expect(info?.tag).toBe(tag);
      expect(info?.download).toBeNull();
    }
  });

  it('ignores drafts, foreign URLs and unparseable tags', () => {
    const info = pickNewestRelease(
      [
        release('v9.0.0-wip', { draft: true }),
        release('v8.0.0-wip', { html_url: 'https://evil.example/releases/tag/v8.0.0-wip' }),
        release('nightly'),
        { tag_name: 42, html_url: 'https://github.com/ashdjah/ghidradroid/releases/tag/v7.0.0-wip' },
        release('v7.5.0-wip', { html_url: 'https://github.com/ashdjah/ghidradroid/releases/tag/other' }),
        release('v7.6.0-wip', { html_url: 'https://github.com/ashdjah/ghidradroid/releases/tag/v7.6.0-wip' }),
        null,
        release('v0.5.1-wip'),
      ],
      '0.4.2-wip',
    );
    expect(info?.tag).toBe('v7.6.0-wip');
  });
});

describe('checkForUpdate', () => {
  it('requests the releases list and returns the newest newer release', async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const fakeFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ url: String(input), init });
      return new Response(JSON.stringify([release('v0.5.0-wip')]), { status: 200 });
    }) as typeof fetch;

    const info = await checkForUpdate('0.4.2-wip', fakeFetch);
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(RELEASES_API_URL);
    expect(new Headers(calls[0].init?.headers).get('Accept')).toBe('application/vnd.github+json');
    expect(calls[0].init?.cache).toBe('no-store');
    expect(info?.tag).toBe('v0.5.0-wip');
  });

  it('stays silent on rate limits, server errors, offline failures and bad JSON', async () => {
    const limited = (async () => new Response('rate limited', { status: 403 })) as typeof fetch;
    expect(await checkForUpdate('0.4.2-wip', limited)).toBeNull();

    const offline = (async () => {
      throw new TypeError('Failed to fetch');
    }) as typeof fetch;
    expect(await checkForUpdate('0.4.2-wip', offline)).toBeNull();

    const badJson = (async () => new Response('not json', { status: 200 })) as typeof fetch;
    expect(await checkForUpdate('0.4.2-wip', badJson)).toBeNull();
  });
});

describe('checkForUpdateResult', () => {
  it('reports a successful check with no newer release', async () => {
    const fakeFetch = (async () => new Response(JSON.stringify([release('v0.4.2-wip')]), { status: 200 })) as typeof fetch;
    expect(await checkForUpdateResult('0.4.2-wip', fakeFetch)).toEqual({ ok: true, info: null });
  });

  it('reports a successful check with the newer release', async () => {
    const fakeFetch = (async () => new Response(JSON.stringify([release('v0.5.0-wip')]), { status: 200 })) as typeof fetch;
    const result = await checkForUpdateResult('0.4.2-wip', fakeFetch);
    expect(result.ok).toBe(true);
    expect(result.info?.tag).toBe('v0.5.0-wip');
  });

  it('reports a failed check on rate limits, offline failures and bad JSON', async () => {
    const limited = (async () => new Response('rate limited', { status: 403 })) as typeof fetch;
    expect(await checkForUpdateResult('0.4.2-wip', limited)).toEqual({ ok: false, info: null });

    const offline = (async () => {
      throw new TypeError('Failed to fetch');
    }) as typeof fetch;
    expect(await checkForUpdateResult('0.4.2-wip', offline)).toEqual({ ok: false, info: null });

    const badJson = (async () => new Response('not json', { status: 200 })) as typeof fetch;
    expect(await checkForUpdateResult('0.4.2-wip', badJson)).toEqual({ ok: false, info: null });
  });
});
