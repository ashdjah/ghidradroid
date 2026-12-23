import { describe, expect, it } from 'vitest';
import { analyzeManifestLines } from '../src/core/manifest-audit';
import { parseAxml, extractManifest } from '../src/core/axml';
import { inspectApk } from '../src/core/apk';
import { unzipSync } from 'fflate';
import fs from 'node:fs';

const rawXml = [
  '<manifest',
  '  xmlns:android="http://schemas.android.com/apk/res/android"',
  '  package="com.example.test"',
  '  android:sharedUserId="com.example.shared">',
  '  <uses-permission',
  '    android:name="android.permission.INTERNET" />',
  '  <uses-permission',
  '    android:name="android.permission.SEND_SMS" />',
  '  <application',
  '    android:allowBackup="true"',
  '    android:debuggable="true">',
  '    <activity',
  '      android:name=".MainActivity"',
  '      android:exported="true">',
  '      <intent-filter>',
  '        <action',
  '          android:name="android.intent.action.MAIN" />',
  '        <category',
  '          android:name="android.intent.category.LAUNCHER" />',
  '      </intent-filter>',
  '    </activity>',
  '    <activity',
  '      android:name=".OpenActivity"',
  '      android:exported="true" />',
  '    <service',
  '      android:name=".A11yService"',
  '      android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"',
  '      android:exported="false" />',
  '    <receiver',
  '      android:name=".AdminReceiver"',
  '      android:exported="true">',
  '      <intent-filter>',
  '        <action',
  '          android:name="android.app.action.DEVICE_ADMIN_ENABLED" />',
  '      </intent-filter>',
  '    </receiver>',
  '    <service',
  '      android:name=".NotifService"',
  '      android:permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"',
  '      android:exported="true">',
  '      <intent-filter>',
  '        <action',
  '          android:name="android.service.notification.NotificationListenerService" />',
  '      </intent-filter>',
  '    </service>',
  '  </application>',
  '</manifest>',
].join('\n');

describe('manifest line audit', () => {
  it('flags serious manifest lines with exact line numbers and skips benign/launcher lines', () => {
    const findings = analyzeManifestLines(rawXml);
    expect(findings.map((f) => [f.rule, f.severity, f.line, f.subject])).toEqual([
      ['sharedUserId', 'high', 4, 'com.example.shared'],
      ['permission', 'high', 8, 'android.permission.SEND_SMS'],
      ['debuggable', 'high', 11, 'android:debuggable="true"'],
      ['exported', 'high', 24, 'activity: .OpenActivity'],
      ['accessibility', 'critical', 27, '.A11yService'],
      ['exported', 'high', 31, 'receiver: .AdminReceiver'],
      ['deviceAdmin', 'high', 34, '.AdminReceiver'],
      ['notificationListener', 'high', 43, '.NotifService'],
    ]);
    expect(findings.some((f) => f.subject === '.MainActivity')).toBe(false);
    expect(findings.some((f) => f.subject === 'android.permission.INTERNET')).toBe(false);
  });

  it('does not warn when an exported component has a component-level permission', () => {
    const xml = [
      '<manifest>',
      '  <application>',
      '    <service',
      '      android:name=".ProtectedService"',
      '      android:permission="com.example.PERMISSION"',
      '      android:exported="true" />',
      '  </application>',
      '</manifest>',
    ].join('\n');
    expect(analyzeManifestLines(xml)).toEqual([]);
  });

  it('flags implicit exports via intent-filter and skips disabled or launcher components', () => {
    const xml = [
      '<manifest>',
      '  <application>',
      '    <service',
      '      android:name=".ImplicitService">',
      '      <intent-filter>',
      '        <action android:name="com.example.ACTION" />',
      '      </intent-filter>',
      '    </service>',
      '    <service',
      '      android:name=".DisabledService"',
      '      android:exported="true"',
      '      android:enabled="false" />',
      '    <activity',
      '      android:name=".MainActivity">',
      '      <intent-filter>',
      '        <action android:name="android.intent.action.MAIN" />',
      '        <category android:name="android.intent.category.LAUNCHER" />',
      '      </intent-filter>',
      '    </activity>',
      '  </application>',
      '</manifest>',
    ].join('\n');
    expect(analyzeManifestLines(xml)).toEqual([
      expect.objectContaining({ rule: 'exported', severity: 'high', line: 3, subject: 'service: .ImplicitService' }),
    ]);
  });

  it('ignores comments and handles single-line tags with exact line numbers', () => {
    const xml = [
      '<!--',
      '<uses-permission android:name="android.permission.SEND_SMS" />',
      '-->',
      '<manifest><application android:debuggable="true">',
      '<activity android:name=".Open" android:exported="true" /></application></manifest>',
    ].join('\n');
    expect(analyzeManifestLines(xml).map((f) => [f.rule, f.line])).toEqual([
      ['debuggable', 4],
      ['exported', 5],
    ]);
  });

  it('attaches line findings when a manifest is parsed from an APK', () => {
    const bytes = new Uint8Array(fs.readFileSync('samples/demo.apk'));
    const apk = inspectApk(bytes, 'demo.apk');
    expect(Array.isArray(apk.manifest?.lineFindings)).toBe(true);
    expect(apk.manifest?.lineFindings).toEqual([]);
    const manifestBytes = unzipSync(bytes)['AndroidManifest.xml'];
    const axml = parseAxml(manifestBytes);
    const parsed = extractManifest(axml.root, new Map(), axml.pretty);
    expect(parsed.lineFindings).toEqual([]);
  });
});
