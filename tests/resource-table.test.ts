import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { unzipSync } from 'fflate';
import { parseResourceTable } from '../src/core/resource-table';

function demoArsc(): Uint8Array {
  const files = unzipSync(new Uint8Array(fs.readFileSync('samples/demo.apk')));
  return files['resources.arsc'];
}

describe('resource table browser', () => {
  it('parses the demo APK resource table', () => {
    const report = parseResourceTable(demoArsc());
    expect(report.packages.length).toBe(1);
    expect(report.packages[0].name.length).toBeGreaterThan(0);
    expect(report.packages[0].types.length).toBeGreaterThan(0);
    expect(report.packages[0].configCount).toBeGreaterThan(0);
    expect(report.entries.length).toBeGreaterThan(0);
    expect(report.truncated).toBe(false);
    expect(report.totalEntries).toBe(report.entries.length);

    const appName = report.entries.find((e) => e.name === 'app_name' && e.kind === 'string');
    expect(appName).toBeDefined();
    expect(appName?.value.length).toBeGreaterThan(0);
    expect(appName?.type).toBe('string');
    expect(appName?.packageName).toBe(report.packages[0].name);
    expect(appName?.config).toBe('default');

    for (const entry of report.entries) {
      expect(entry.id).toBeGreaterThan(0);
      expect(entry.packageName).toBe(report.packages[0].name);
      expect(entry.name.length).toBeGreaterThan(0);
      expect(entry.type.length).toBeGreaterThan(0);
      expect(entry.config.length).toBeGreaterThan(0);
    }
  });

  it('caps the entries and marks the report truncated', () => {
    const full = parseResourceTable(demoArsc());
    const capped = parseResourceTable(demoArsc(), 1);
    expect(full.entries.length).toBeGreaterThan(1);
    expect(capped.entries.length).toBe(1);
    expect(capped.truncated).toBe(true);
    expect(capped.totalEntries).toBe(1);
    expect(capped.warnings.some((w) => w.includes('Entry limit reached'))).toBe(true);
    expect(capped.packages.length).toBe(1);
    expect(capped.entries[0]).toEqual(full.entries[0]);
  });

  it('returns an empty report with warnings for empty and garbage input', () => {
    const empty = parseResourceTable(new Uint8Array(0));
    expect(empty.packages).toEqual([]);
    expect(empty.entries).toEqual([]);
    expect(empty.totalEntries).toBe(0);
    expect(empty.truncated).toBe(false);
    expect(empty.warnings.length).toBeGreaterThan(0);

    const garbage = parseResourceTable(new Uint8Array(64).fill(0xab));
    expect(garbage.packages).toEqual([]);
    expect(garbage.entries).toEqual([]);
    expect(garbage.warnings.length).toBeGreaterThan(0);

    const shortTable = new Uint8Array(12);
    shortTable[0] = 0x02;
    shortTable[1] = 0x00;
    shortTable[2] = 12;
    shortTable[4] = 12;
    expect(() => parseResourceTable(shortTable)).not.toThrow();
    expect(parseResourceTable(shortTable).warnings.length).toBeGreaterThan(0);
  });

  it('never throws on a truncated table', () => {
    const arsc = demoArsc();
    for (const cut of [16, 40, 100, 300, Math.floor(arsc.length / 2)]) {
      const partial = arsc.slice(0, cut);
      expect(() => parseResourceTable(partial)).not.toThrow();
    }
    const report = parseResourceTable(arsc.slice(0, Math.floor(arsc.length / 2)));
    expect(report.warnings.length).toBeGreaterThan(0);
  });
});
