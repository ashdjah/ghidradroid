/** Launcher icon choices supported by the Android activity-alias switcher (IconSwitcher.kt). */
export type IconStyle = 'default' | 'classic';

/** Accepts only the two known bridge values; missing or unexpected values give null. */
export function normalizeIconStyle(raw: unknown): IconStyle | null {
  return raw === 'default' || raw === 'classic' ? raw : null;
}
