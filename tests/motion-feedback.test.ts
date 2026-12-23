import { readFileSync, statSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { sinkScaleFor } from '../src/ui/motion';

const mainActivity = readFileSync('android/app/src/main/java/com/smaliatlas/app/MainActivity.kt', 'utf8');
const manifest = readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8');
const wavPath = 'android/app/src/main/res/raw/touch_drop.wav';

describe('Miuix sink press scale', () => {
  it('uses 0.94 on compact targets and sinks less on large surfaces', () => {
    expect(sinkScaleFor(38, 38)).toBeCloseTo(0.94, 4);
    expect(sinkScaleFor(120, 36)).toBeCloseTo(0.94, 4);
    expect(sinkScaleFor(320, 48)).toBeGreaterThan(0.95);
    expect(sinkScaleFor(320, 48)).toBeLessThan(0.965);
    expect(sinkScaleFor(900, 600)).toBeGreaterThan(0.97);
    expect(sinkScaleFor(900, 600)).toBeLessThan(1);
  });

  it('does not change size for invalid rectangles', () => {
    expect(sinkScaleFor(0, 0)).toBe(1);
    expect(sinkScaleFor(Number.NaN, 40)).toBe(1);
  });
});

describe('touch drop sound asset', () => {
  it('is a small original mono 16-bit WAV', () => {
    const buf = readFileSync(wavPath);
    expect(buf.toString('ascii', 0, 4)).toBe('RIFF');
    expect(buf.toString('ascii', 8, 12)).toBe('WAVE');
    expect(buf.readUInt16LE(22)).toBe(1);
    expect(buf.readUInt32LE(24)).toBe(44100);
    expect(buf.readUInt16LE(34)).toBe(16);
    const dataBytes = buf.readUInt32LE(40);
    const duration = dataBytes / 2 / 44100;
    expect(duration).toBeGreaterThan(0.1);
    expect(duration).toBeLessThanOrEqual(0.25);
    expect(statSync(wavPath).size).toBeLessThan(40 * 1024);
  });
});

describe('touch feedback bridge', () => {
  it('exposes touchFeedback with sound and haptic that follow system switches', () => {
    expect(mainActivity).toContain('@JavascriptInterface\nfun touchFeedback(sound: Boolean, haptic: Boolean)');
    expect(mainActivity).toContain('@JavascriptInterface\nfun loadSettings(): String');
    expect(mainActivity).toContain('@JavascriptInterface\nfun saveSettings(json: String): Boolean');
    expect(mainActivity).toContain('"settings.json"');
    expect(mainActivity).toContain('MAX_SETTINGS_BYTES');
    expect(mainActivity).toContain('listOf(".txt", ".md", ".json", ".html")');
    expect(mainActivity).toContain('lowerName.endsWith(".md") -> "text/markdown"');
    expect(mainActivity).toContain('lowerName.endsWith(".json") -> "application/json"');
    expect(mainActivity).toContain('lowerName.endsWith(".html") -> "text/html"');
    expect(mainActivity).toContain('HapticFeedbackConstants.VIRTUAL_KEY');
    expect(mainActivity).toContain('Settings.System.SOUND_EFFECTS_ENABLED');
    expect(mainActivity).toContain('Settings.System.HAPTIC_FEEDBACK_ENABLED');
    expect(mainActivity).toContain('R.raw.touch_drop');
    expect(mainActivity).toContain('touchSoundPool?.release()');
    expect(mainActivity).toContain('root.setOnApplyWindowInsetsListener');
    expect(mainActivity).toContain('WindowInsets.Type.displayCutout()');
    expect(mainActivity).toContain('maxOf(bars.top, cutout.top)');
    expect(mainActivity).toContain('safeInsetTop');
  });

  it('adds no new Android permissions', () => {
    const permissions = [...manifest.matchAll(/<uses-permission[^>]*android:name="([^"]+)"/g)].map((m) => m[1]);
    expect(permissions.sort()).toEqual(['android.permission.INTERNET', 'android.permission.REQUEST_INSTALL_PACKAGES']);
  });
});
