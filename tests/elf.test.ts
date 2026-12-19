import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { analyzeBytes, disassembleElfFunction } from '../src/core/analyze';

describe('ELF + analyze pipeline', () => {
  it('analyzes libdemo.so', async () => {
    const bytes = new Uint8Array(fs.readFileSync('samples/libdemo.so'));
    const p = await analyzeBytes('libdemo.so', bytes);
    console.log(p.formatLabel, p.cards.map((c) => `${c.label}=${c.value}`).join(' | '));
    console.log('functions:', p.elf!.functions.map((f) => `${f.name}@${f.addr.toString(16)}+${f.size}${f.exported ? '*' : ''}`).join(' '));
    console.log('imports:', p.elf!.imports.map((i) => i.name).join(', '));
    console.log('needed:', p.elf!.needed.join(', '), '| sec:', JSON.stringify(p.elf!.security));
    console.log('strings:', p.strings.slice(0, 8).map((s) => s.text).join(' || '));
    console.log('xrefs sample:', p.xrefs.all.slice(0, 6).map((x) => `${x.fromLabel}->${x.targetLabel}`).join(' ; '));
    expect(p.format).toBe('elf');
    const names = p.elf!.functions.map((f) => f.name);
    expect(names).toEqual(expect.arrayContaining(['fib', 'checksum', 'classify', 'banner', 'parse_hex', 'secure_wipe', 'hexdigit']));
    const fib = p.elf!.functions.find((f) => f.name === 'fib')!;
    const insns = await disassembleElfFunction(bytes, p.elf!, fib);
    console.log('fib disasm:\n' + insns.map((i) => `  ${i.address.toString(16)}: ${i.mnemonic} ${i.opStr} ${i.comment ?? ''}`).join('\n'));
    expect(insns.length).toBeGreaterThan(3);
    const banner = p.elf!.functions.find((f) => f.name === 'banner')!;
    const b = await disassembleElfFunction(bytes, p.elf!, banner);
    console.log('banner disasm:\n' + b.map((i) => `  ${i.address.toString(16)}: ${i.mnemonic} ${i.opStr} ${i.comment ?? ''}`).join('\n'));
  });

  it('analyzes the APK and raw data', async () => {
    const apk = await analyzeBytes('demo.apk', new Uint8Array(fs.readFileSync('samples/demo.apk')));
    console.log('APK:', apk.formatLabel, apk.cards.map((c) => `${c.label}=${c.value}`).join(' | '));
    console.log('classes:', apk.classes.map((c) => c.cls.name + '(' + c.methods.length + ')').join(', '));
    expect(apk.format).toBe('apk');
    expect(apk.methods.size).toBe(23);
    const raw = await analyzeBytes('random.bin', new Uint8Array([1, 2, 3, 4, 0, 65, 66, 67, 68, 69, 0]));
    expect(raw.format).toBe('raw');
    expect(raw.strings.map((s) => s.text)).toEqual(['ABCDE']);
  });
});
