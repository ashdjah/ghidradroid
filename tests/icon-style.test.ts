import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { normalizeIconStyle } from '../src/core/icon-style';

const manifest = readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8');
const switcher = readFileSync('android/app/src/main/java/com/smaliatlas/app/IconSwitcher.kt', 'utf8');
const launcher = readFileSync('android/app/src/main/java/com/smaliatlas/app/LauncherActivity.kt', 'utf8');

describe('icon style bridge values', () => {
  it('accepts only the two activity-alias styles', () => {
    expect(normalizeIconStyle('default')).toBe('default');
    expect(normalizeIconStyle('classic')).toBe('classic');
  });

  it('rejects missing or unexpected bridge values', () => {
    expect(normalizeIconStyle(undefined)).toBeNull();
    expect(normalizeIconStyle(null)).toBeNull();
    expect(normalizeIconStyle('')).toBeNull();
    expect(normalizeIconStyle('Default')).toBeNull();
    expect(normalizeIconStyle('classic ')).toBeNull();
    expect(normalizeIconStyle(true)).toBeNull();
  });

  it('routes both launcher aliases through the invisible trampoline, not MainActivity', () => {
    const aliases = [...manifest.matchAll(/<activity-alias[\s\S]*?<\/activity-alias>/g)].map((m) => m[0]);
    expect(aliases.length).toBe(2);
    expect(aliases.map((a) => a.match(/android:name="([^"]+)"/)?.[1]).sort()).toEqual(['.LauncherClassic', '.LauncherDefault']);
    for (const alias of aliases) {
      expect(alias).toContain('android:targetActivity=".LauncherActivity"');
      expect(alias).not.toContain('MainActivity');
      expect(alias).toContain('android.intent.category.LAUNCHER');
    }
    const main = manifest.match(/<activity\s+android:name="\.MainActivity"[\s\S]*?\/>/)?.[0] ?? '';
    expect(main).toContain('android:launchMode="singleTop"');
    expect(main).not.toContain('LAUNCHER');
    const trampoline = manifest.match(/<activity\s+android:name="\.LauncherActivity"[\s\S]*?\/>/)?.[0] ?? '';
    expect(trampoline).toContain('android:exported="false"');
    expect(trampoline).toContain('android:noHistory="true"');
    expect(trampoline).toContain('android:theme="@style/LauncherTheme"');
    expect(launcher).toContain('MainActivity::class.java');
    expect(launcher).toContain('FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED');
    expect(switcher).toContain('".LauncherDefault"');
    expect(switcher).toContain('".LauncherClassic"');
    expect(switcher.replace(/\/\*[\s\S]*?\*\//g, '')).not.toContain('MainActivity');
  });
});
