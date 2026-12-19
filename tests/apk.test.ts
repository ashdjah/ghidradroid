import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { inspectApk, looksLikeApk } from '../src/core/apk';

const bytes = new Uint8Array(fs.readFileSync('samples/demo.apk'));

describe('APK inspection', () => {
  it('reads the demo APK', () => {
    expect(looksLikeApk(bytes)).toBe(true);
    const apk = inspectApk(bytes, 'demo.apk');
    console.log(JSON.stringify({ manifest: { ...apk.manifest, rawXml: undefined }, entries: apk.entries, dexes: apk.dexes.length, warnings: apk.warnings }, null, 1).slice(0, 1800));
    console.log('--- manifest xml ---\n' + apk.manifest?.rawXml);
    expect(apk.manifest?.packageName).toBe('com.ghidradroid.demo');
    expect(apk.manifest?.appLabel).toBe('Demo Vault');
    expect(apk.manifest?.versionName).toBe('2.4.1');
    expect(apk.manifest?.versionCode).toBe(7);
    expect(apk.manifest?.minSdk).toBe(24);
    expect(apk.manifest?.targetSdk).toBe(34);
    expect(apk.manifest?.permissions).toEqual(expect.arrayContaining(['android.permission.INTERNET', 'android.permission.VIBRATE']));
    expect(apk.manifest?.mainActivity).toBe('com.ghidradroid.demo.MainActivity');
    const vault = apk.manifest?.components.find((c) => c.name.endsWith('VaultActivity'));
    expect(vault?.exported).toBe(false);
    expect(apk.dexes.length).toBe(1);
  });
});
