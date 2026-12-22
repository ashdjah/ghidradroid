/**
 * Launch-time update check against the public GitHub releases API.
 *
 * The app sends one anonymous HTTPS request (no device or file data). Drafts
 * are ignored; pre-releases are treated like any other release. When a release
 * is newer than the running app, the UI offers a link to its release notes
 * page and, when the release has a valid APK asset entry, an in-app update
 * download. The APK is downloaded by the native Android shell only, verified
 * against this digest and the pinned update certificate; the browser never
 * downloads or installs anything.
 */

export const RELEASES_API_URL = 'https://api.github.com/repos/ashdjah/ghidradroid/releases?per_page=20';
export const RELEASE_PAGE_PREFIX = 'https://github.com/ashdjah/ghidradroid/releases/tag/';
export const RELEASE_DOWNLOAD_PREFIX = 'https://github.com/ashdjah/ghidradroid/releases/download/';
export const UPDATE_APK_NAME = 'GhidraDroid-debug.apk';
export const MAX_UPDATE_APK_BYTES = 64 * 1024 * 1024;
export const UPDATE_CHECK_TIMEOUT_MS = 8000;

export interface ReleaseVersion {
  major: number;
  minor: number;
  patch: number;
}

export interface ParsedVersion {
  version: ReleaseVersion;
  prerelease: boolean;
}

export interface UpdateDownload {
  /** Release asset URL on github.com (exact tag and file name only). */
  url: string;
  /** Lowercase hex SHA-256 from the release asset's `digest` field. */
  sha256: string;
  /** Asset size in bytes. */
  size: number;
}

export interface UpdateInfo {
  /** Release tag, for example `v0.7.0-alpha`. */
  tag: string;
  /** Tag without the leading `v`. */
  version: string;
  /** GitHub release notes page. */
  url: string;
  prerelease: boolean;
  /** Release APK asset info, or null when the release has no valid APK asset entry. */
  download: UpdateDownload | null;
}

/** Parses `X.Y.Z` or `X.Y.Z-suffix` with an optional leading `v`. */
export function parseReleaseVersion(text: string): ParsedVersion | null {
  const match = /^v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})(-[0-9A-Za-z.-]+)?$/.exec(text.trim());
  if (!match) return null;
  return {
    version: { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]) },
    prerelease: match[4] !== undefined,
  };
}

export function compareReleaseVersions(a: ReleaseVersion, b: ReleaseVersion): number {
  return a.major - b.major || a.minor - b.minor || a.patch - b.patch;
}

/** A release with the same numbers is newer only when the current app is a pre-release. */
export function isVersionNewer(candidate: ParsedVersion, current: ParsedVersion): boolean {
  const order = compareReleaseVersions(candidate.version, current.version);
  if (order !== 0) return order > 0;
  return current.prerelease && !candidate.prerelease;
}

/** Only tag pages of this repository's releases are accepted. */
export function isAllowedReleaseUrl(url: string): boolean {
  if (!url.startsWith(RELEASE_PAGE_PREFIX)) return false;
  const tag = url.slice(RELEASE_PAGE_PREFIX.length);
  return /^[0-9A-Za-z][0-9A-Za-z._-]{0,79}$/.test(tag) && !tag.includes('..');
}

/** Only the APK asset of this repository's release downloads is accepted. */
export function isAllowedDownloadUrl(url: string): boolean {
  if (!url.startsWith(RELEASE_DOWNLOAD_PREFIX)) return false;
  const rest = url.slice(RELEASE_DOWNLOAD_PREFIX.length);
  const match = /^([0-9A-Za-z][0-9A-Za-z._-]{0,79})\/(GhidraDroid-debug\.apk)$/.exec(rest);
  return match !== null && !match[1].includes('..');
}

/** Accepts `sha256:<64 hex>` and returns lowercase hex, or null. */
export function parseSha256Digest(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const match = /^sha256:([0-9a-fA-F]{64})$/.exec(value.trim());
  return match ? match[1].toLowerCase() : null;
}

function findUpdateDownload(release: Record<string, unknown>, tag: string): UpdateDownload | null {
  if (!Array.isArray(release.assets)) return null;
  for (const raw of release.assets) {
    if (typeof raw !== 'object' || raw === null) continue;
    const asset = raw as Record<string, unknown>;
    if (asset.name !== UPDATE_APK_NAME) continue;
    if (asset.state !== undefined && asset.state !== 'uploaded') continue;
    const url = typeof asset.browser_download_url === 'string' ? asset.browser_download_url : '';
    const sha256 = parseSha256Digest(asset.digest);
    const size = typeof asset.size === 'number' && Number.isInteger(asset.size) ? asset.size : -1;
    if (!sha256 || size <= 0 || size > MAX_UPDATE_APK_BYTES) continue;
    if (url !== `${RELEASE_DOWNLOAD_PREFIX}${tag}/${UPDATE_APK_NAME}`) continue;
    if (!isAllowedDownloadUrl(url)) continue;
    return { url, sha256, size };
  }
  return null;
}

/** Returns the newest release that is newer than `currentVersion`, or null. */
export function pickNewestRelease(payload: unknown, currentVersion: string): UpdateInfo | null {
  const current = parseReleaseVersion(currentVersion);
  if (!current || !Array.isArray(payload)) return null;
  let best: { info: UpdateInfo; parsed: ParsedVersion } | null = null;
  for (const raw of payload) {
    if (typeof raw !== 'object' || raw === null) continue;
    const release = raw as Record<string, unknown>;
    if (release.draft === true) continue;
    const tag = typeof release.tag_name === 'string' ? release.tag_name.trim() : '';
    const url = typeof release.html_url === 'string' ? release.html_url : '';
    const parsed = parseReleaseVersion(tag);
    if (!parsed || !isAllowedReleaseUrl(url)) continue;
    if (!isVersionNewer(parsed, current)) continue;
    if (best && !isVersionNewer(parsed, best.parsed)) continue;
    best = {
      info: {
        tag,
        version: tag.replace(/^v/, ''),
        url,
        prerelease: parsed.prerelease || release.prerelease === true,
        download: findUpdateDownload(release, tag),
      },
      parsed,
    };
  }
  return best ? best.info : null;
}

export interface UpdateCheckResult {
  /** False when the request failed (offline, rate limit, timeout, bad JSON). */
  ok: boolean;
  /** Newer release, or null when the app is current or the check failed. */
  info: UpdateInfo | null;
}

/** Like `checkForUpdate`, but tells a failed request apart from "no newer release". */
export async function checkForUpdateResult(
  currentVersion: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<UpdateCheckResult> {
  try {
    const response = await fetchImpl(RELEASES_API_URL, {
      method: 'GET',
      headers: { Accept: 'application/vnd.github+json' },
      cache: 'no-store',
      signal,
    });
    if (!response.ok) return { ok: false, info: null };
    const payload: unknown = await response.json();
    return { ok: true, info: pickNewestRelease(payload, currentVersion) };
  } catch {
    // Offline, blocked, timed out or bad JSON.
    return { ok: false, info: null };
  }
}

/** Offline, rate-limited, aborted or malformed responses give no notice (null), not an error. */
export async function checkForUpdate(
  currentVersion: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<UpdateInfo | null> {
  return (await checkForUpdateResult(currentVersion, fetchImpl, signal)).info;
}
