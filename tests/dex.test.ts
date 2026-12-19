import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { unzipSync } from 'fflate';
import { buildMethodListing, getMethodCode, parseDex, scanDexRefs } from '../src/core/dex';

const apk = fs.readFileSync('samples/demo.apk');
const zip = unzipSync(new Uint8Array(apk));
const dex = parseDex(zip['classes.dex'], 'classes.dex', 0);

function listingFor(methodName: string): string[] {
  const m = dex.methods.find((x) => x.name === methodName)!;
  const l = buildMethodListing(dex, m);
  return [...l.header, ...l.lines.map((x) => (x.kind === 'label' ? x.text : x.kind === 'directive' ? `    ${x.text}` : `${x.text}${x.comment ? '  # ' + x.comment : ''}`)), ...l.footer];
}

describe('DEX parser on the demo APK', () => {
  it('parses header, classes and methods', () => {
    expect(dex.header.version).toMatch(/^03[5-9]$|^04[01]$/);
    const names = dex.classes.map((c) => c.name).sort();
    expect(names).toContain('com.ghidradroid.demo.Vault');
    expect(names).toContain('com.ghidradroid.demo.MainActivity');
    const vault = dex.classes.find((c) => c.name === 'com.ghidradroid.demo.Vault')!;
    expect(vault.superClass).toBe('Ljava/lang/Object;');
    expect(vault.sourceFile).toBe('Vault.java');
    expect(vault.directMethods.length + vault.virtualMethods.length).toBeGreaterThan(10);
    const staticFields = vault.staticFields.map((f) => f.name);
    expect(staticFields).toContain('secretSeed');
    const inst = vault.instanceFields.map((f) => f.name);
    expect(inst).toEqual(expect.arrayContaining(['owner', 'balance']));
    console.log('classes', names);
    console.log('methods', dex.methods.length, 'strings', dex.strings.length, 'refs', dex.fieldRefs.length);
  });

  it('decodes instructions for factorial and lookup', () => {
    const factorial = dex.methods.find((m) => m.name === 'factorial')!;
    const code = getMethodCode(dex, factorial)!;
    expect(code.registersSize).toBeGreaterThan(0);
    console.log('--- factorial ---\n' + listingFor('factorial').join('\n'));
    console.log('--- lookup ---\n' + listingFor('lookup').join('\n'));
    console.log('--- parseAmount ---\n' + listingFor('parseAmount').join('\n'));
    const lookup = dex.methods.find((m) => m.name === 'lookup')!;
    const lcode = getMethodCode(dex, lookup)!;
    const sw = lcode.insns.find((i) => i.mnemonic === 'packed-switch')!;
    expect(sw.switchCases?.length).toBe(4);
    expect(sw.switchCases?.map((c) => c.key)).toEqual([1, 2, 3, 4]);
    const keypad = dex.methods.find((m) => m.name === 'keypad')!;
    const kcode = getMethodCode(dex, keypad)!;
    const ssw = kcode.insns.find((i) => i.mnemonic === 'sparse-switch')!;
    expect(ssw.switchCases?.map((c) => c.key)).toEqual([10, 42, 100, 101, 999]);
  });

  it('produces xrefs', () => {
    const refs = scanDexRefs(dex);
    expect(refs.some((r) => r.kind === 'call' && r.target.includes('Integer;->parseInt'))).toBe(true);
    expect(refs.some((r) => r.kind === 'string' && r.target === 'invalid')).toBe(true);
    console.log('xrefs', refs.length);
  });
});
