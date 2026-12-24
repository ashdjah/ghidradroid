/**
 * Launch-time update check against the public GitHub releases API.
 *
 * The app sends one anonymous HTTPS request (no device or file data). Drafts
 * are ignored; pre-releases are treated like any other release. When a release
 * is newer than the running app, the UI offers in-app release notes fetched
 * from the same GitHub releases API (never a browser redirect) and, when the
 * release has a valid APK asset entry, an in-app update download. The APK is
 * downloaded by the native Android shell only, verified against this digest
 * and the pinned update certificate; the browser never downloads or installs
 * anything.
 */

import type { Locale } from '../i18n/locale';

export const RELEASES_API_URL = 'https://api.github.com/repos/ashdjah/smaliatlas/releases?per_page=20';
export const RELEASE_PAGE_PREFIX = 'https://github.com/ashdjah/smaliatlas/releases/tag/';
export const RELEASE_DOWNLOAD_PREFIX = 'https://github.com/ashdjah/smaliatlas/releases/download/';
export const UPDATE_APK_NAME = 'SmaliAtlas-debug.apk';
export const MAX_UPDATE_APK_BYTES = 64 * 1024 * 1024;
export const UPDATE_CHECK_TIMEOUT_MS = 8000;
export const MAX_UPDATE_NOTES_CHARS = 20_000;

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
  /** GitHub release notes page (kept for the download/update flow; not opened by the notes button). */
  url: string;
  prerelease: boolean;
  /** Release notes markdown from the update check, clipped to MAX_UPDATE_NOTES_CHARS. */
  body: string;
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
  const match = /^([0-9A-Za-z][0-9A-Za-z._-]{0,79})\/(SmaliAtlas-debug\.apk)$/.exec(rest);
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
        body: typeof release.body === 'string' ? release.body.slice(0, MAX_UPDATE_NOTES_CHARS) : '',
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

export interface ReleaseNotesResult {
  /** False when the request failed (offline, rate limit, timeout, bad JSON) or the tag is invalid. */
  ok: boolean;
  /** Release body markdown (clipped), '' for an empty body, or null when the release was not found. */
  notes: string | null;
}

/** Fetches the current GitHub release body for `tag` from the same public releases API. */
export async function fetchReleaseNotes(
  tag: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<ReleaseNotesResult> {
  const wanted = typeof tag === 'string' ? tag.trim() : '';
  if (!parseReleaseVersion(wanted)) return { ok: false, notes: null };
  try {
    const response = await fetchImpl(RELEASES_API_URL, {
      method: 'GET',
      headers: { Accept: 'application/vnd.github+json' },
      cache: 'no-store',
      signal,
    });
    if (!response.ok) return { ok: false, notes: null };
    const payload: unknown = await response.json();
    if (!Array.isArray(payload)) return { ok: false, notes: null };
    for (const raw of payload) {
      if (typeof raw !== 'object' || raw === null) continue;
      const release = raw as Record<string, unknown>;
      if (release.draft === true) continue;
      if (typeof release.tag_name !== 'string' || release.tag_name.trim() !== wanted) continue;
      const url = typeof release.html_url === 'string' ? release.html_url : '';
      if (!isAllowedReleaseUrl(url)) continue;
      return {
        ok: true,
        notes: typeof release.body === 'string' ? release.body.slice(0, MAX_UPDATE_NOTES_CHARS) : '',
      };
    }
    return { ok: true, notes: null };
  } catch {
    // Offline, blocked, timed out or bad JSON.
    return { ok: false, notes: null };
  }
}

export interface ReleaseNotesSections {
  added: string[];
  removed: string[];
  upgraded: string[];
}

const NOTES_MAX_BULLETS_PER_SECTION = 60;
const NOTES_MAX_BULLET_CHARS = 800;
const TURKISH_SUMMARY_HEADING_RE = /^\s{0,3}#{2}\s+(?:türkçe özet|türkçe|turkish summary)\b/i;
const NOTES_ANY_H2_RE = /^\s{0,3}##\s+/;
const NOTES_HEADING_RE = /^\s{0,3}(#{2,6})\s+(.+?)\s*#*\s*$/;
const NOTES_BULLET_RE = /^[-*+]\s+(.+)$/;

type NoteCategory = keyof ReleaseNotesSections;
type NoteSection = NoteCategory | 'skip' | null;

function countNotes(sections: ReleaseNotesSections): number {
  return sections.added.length + sections.removed.length + sections.upgraded.length;
}

function cleanNoteText(value: string): string {
  const collapsed = value.replace(/\s+/g, ' ').trim();
  return collapsed.length > NOTES_MAX_BULLET_CHARS
    ? `${collapsed.slice(0, NOTES_MAX_BULLET_CHARS - 1)}…`
    : collapsed;
}

function isMetaNote(text: string): boolean {
  return /^(doğrulama|doğrulanmayan|doğrulanmadı|verification|not verified|not checked|unverified)/i.test(text.trim());
}

function headingCategory(heading: string): NoteSection {
  const h = heading.toLowerCase();
  if (/verification|verified|doğrulama|doğrulanmayan|doğrulanmadı|not checked|known issues?|bilinen sorun/.test(h)) return 'skip';
  if (/removed|removal|deleted|kaldırıl|silin|kaldırma/.test(h)) return 'removed';
  if (/upgrad|updated|changed|changes|improved|fixed|enhancement|değiş|değişiklik|yükselt|güncel|iyileştir|düzelt/.test(h)) return 'upgraded';
  if (/added|new|eklen|yeni/.test(h)) return 'added';
  return null;
}

function bulletCategory(text: string): NoteCategory | 'skip' {
  if (isMetaNote(text)) return 'skip';
  const lower = text.toLowerCase();
  if (/\b(removed?|removal|deleted?|drops?|dropped)\b|\bno longer\b|kaldırıldı|kaldırılan|silindi|artık .*yok/.test(lower)) return 'removed';
  if (/\b(upgraded?|updated?|improved?|fixe[sd]?|fix|changed|increased|raised|faster|larger|now)\b|yükselt|güncellendi|güncellenen|iyileştir|düzelt|artık|daha hızlı|daha büyük/.test(lower)) return 'upgraded';
  return 'added';
}

/**
 * Turns a GitHub release body into Added / Removed / Upgraded bullet lists.
 * Explicit changelog headings win; other bullets fall back to keyword hints.
 * When the body has a `## Türkçe özet` section, Turkish readers get that part
 * and English readers get the part before it, so notes are never duplicated.
 * Verification/meta sections and bullets are skipped.
 */
export function parseReleaseNotes(body: string, locale: Locale = 'en'): ReleaseNotesSections {
  const empty = (): ReleaseNotesSections => ({ added: [], removed: [], upgraded: [] });
  if (typeof body !== 'string' || !body.trim()) return empty();
  const lines = body.slice(0, MAX_UPDATE_NOTES_CHARS).replace(/\r\n?/g, '\n').split('\n');

  const parseLines = (segment: string[]): ReleaseNotesSections => {
    const sections = empty();
    const seen = new Map<string, number>();
    const pushItem = (category: NoteCategory, raw: string): number => {
      const text = cleanNoteText(raw);
      if (!text) return -1;
      const key = `${category}:${text.toLowerCase()}`;
      const existing = seen.get(key);
      if (existing !== undefined) return existing;
      const list = sections[category];
      if (list.length >= NOTES_MAX_BULLETS_PER_SECTION) return -1;
      list.push(text);
      const index = list.length - 1;
      seen.set(key, index);
      return index;
    };
    let currentHeading: NoteSection = null;
    let lastCategory: NoteCategory | null = null;
    let lastIndex = -1;
    const appendToLast = (extra: string, separator: string): void => {
      if (!lastCategory || lastIndex < 0) return;
      const list = sections[lastCategory];
      if (list[lastIndex] !== undefined) {
        list[lastIndex] = cleanNoteText(`${list[lastIndex]}${separator}${extra}`);
      }
    };
    for (const line of segment) {
      const heading = NOTES_HEADING_RE.exec(line);
      if (heading) {
        currentHeading = headingCategory(heading[2]);
        lastCategory = null;
        lastIndex = -1;
        continue;
      }
      const nested = /^\s{2,}[-*+]\s+(.+)$/.exec(line);
      if (nested) {
        appendToLast(nested[1].trim(), ' — ');
        continue;
      }
      const bullet = NOTES_BULLET_RE.exec(line);
      if (bullet) {
        const raw = bullet[1];
        // Under an explicit changelog heading every bullet counts; meta bullets are skipped only outside them.
        const category = currentHeading ?? bulletCategory(raw);
        if (category === 'skip') {
          lastCategory = null;
          lastIndex = -1;
        } else {
          lastCategory = category;
          lastIndex = pushItem(category, raw);
        }
        continue;
      }
      const trimmed = line.trim();
      if (
        trimmed && lastCategory && lastIndex >= 0
        && !/^```/.test(trimmed) && !/^(?:[-*_]\s*){3,}$/.test(trimmed)
        && !/^#{1,6}\s+/.test(trimmed) && !isMetaNote(trimmed)
      ) {
        // Wrapped release-note lines at column 0 belong to the previous bullet.
        appendToLast(trimmed, ' ');
      } else if (isMetaNote(trimmed)) {
        lastCategory = null;
        lastIndex = -1;
      }
    }
    if (countNotes(sections) === 0) {
      // Paragraph-only release bodies: treat each non-empty line as one note.
      let heading: NoteSection = null;
      for (const line of segment) {
        const match = NOTES_HEADING_RE.exec(line);
        if (match) {
          heading = headingCategory(match[2]);
          continue;
        }
        const trimmed = line.trim();
        if (!trimmed || heading === 'skip' || /^```/.test(trimmed) || /^(?:[-*_]\s*){3,}$/.test(trimmed)) continue;
        if (/^#{1,6}\s+/.test(trimmed)) continue;
        const text = trimmed.replace(/^[-*+]\s+/, '');
        if (heading === null && isMetaNote(text)) continue;
        const category = heading ?? bulletCategory(text);
        if (category === 'skip') continue;
        pushItem(category, text);
      }
    }
    return sections;
  };

  const trIndex = lines.findIndex((line) => TURKISH_SUMMARY_HEADING_RE.test(line));
  if (trIndex >= 0) {
    if (locale === 'tr') {
      let end = lines.length;
      for (let i = trIndex + 1; i < lines.length; i++) {
        if (NOTES_ANY_H2_RE.test(lines[i])) {
          end = i;
          break;
        }
      }
      const turkish = parseLines(lines.slice(trIndex + 1, end));
      if (countNotes(turkish) > 0) return turkish;
    }
    const primary = parseLines(lines.slice(0, trIndex));
    if (countNotes(primary) > 0) return primary;
  }
  return parseLines(lines);
}
