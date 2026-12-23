/**
 * Per-file rename and note annotations. The map is stored on the device:
 * through the Android bridge (filesDir/annotations.json) or localStorage in
 * the browser build. Keys are the original file name and size, not content
 * hashes, so no extra hashing pass is needed for large files.
 */

export interface FileAnnotation {
  title: string;
  note: string;
}

export type AnnotationMap = Record<string, FileAnnotation>;

export const MAX_ANNOTATION_TITLE = 120;
export const MAX_ANNOTATION_NOTE = 8000;
export const MAX_ANNOTATION_ENTRIES = 500;
export const ANNOTATIONS_STORAGE_KEY = 'smaliatlas.annotations';

/** Stable key for a file: its original name and byte size. */
export function annotationKey(name: string, size: number): string {
  return `${name}:${size}`;
}

/** Clamps and cleans user input; returns null when both fields are empty. */
export function normalizeAnnotation(title: string, note: string): FileAnnotation | null {
  const cleanTitle = String(title ?? '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, MAX_ANNOTATION_TITLE);
  const cleanNote = String(note ?? '').replace(/\r\n?/g, '\n').trim().slice(0, MAX_ANNOTATION_NOTE);
  if (cleanTitle.length === 0 && cleanNote.length === 0) return null;
  return { title: cleanTitle, note: cleanNote };
}

/** Returns a new map with one file's annotation replaced (or removed when empty). */
export function upsertAnnotation(map: AnnotationMap, key: string, title: string, note: string): AnnotationMap {
  const next: AnnotationMap = { ...map };
  const annotation = normalizeAnnotation(title, note);
  if (annotation) next[key] = annotation;
  else delete next[key];
  return next;
}

/** Parses stored JSON; bad or foreign values are dropped, never thrown. */
export function parseAnnotationMap(raw: string | null | undefined): AnnotationMap {
  if (typeof raw !== 'string' || raw.length === 0) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {};
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return {};
  const out: AnnotationMap = {};
  let count = 0;
  for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (count >= MAX_ANNOTATION_ENTRIES) break;
    if (key.length === 0 || key.length > 512) continue;
    if (typeof value !== 'object' || value === null) continue;
    const obj = value as Record<string, unknown>;
    if (typeof obj.title !== 'string' && typeof obj.note !== 'string') continue;
    const annotation = normalizeAnnotation(typeof obj.title === 'string' ? obj.title : '', typeof obj.note === 'string' ? obj.note : '');
    if (annotation) {
      out[key] = annotation;
      count++;
    }
  }
  return out;
}

export function serializeAnnotationMap(map: AnnotationMap): string {
  const out: AnnotationMap = {};
  let count = 0;
  for (const [key, value] of Object.entries(map)) {
    if (count >= MAX_ANNOTATION_ENTRIES) break;
    const annotation = normalizeAnnotation(value.title, value.note);
    if (annotation) {
      out[key] = annotation;
      count++;
    }
  }
  return JSON.stringify(out);
}

/** Reads the browser fallback store; returns null when storage is unavailable. */
export function readStoredAnnotations(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    return window.localStorage.getItem(ANNOTATIONS_STORAGE_KEY);
  } catch {
    return null;
  }
}

/** Writes the browser fallback store; returns false when storage is unavailable. */
export function writeStoredAnnotations(json: string): boolean {
  if (typeof window === 'undefined') return false;
  try {
    window.localStorage.setItem(ANNOTATIONS_STORAGE_KEY, json);
    return true;
  } catch {
    return false;
  }
}
