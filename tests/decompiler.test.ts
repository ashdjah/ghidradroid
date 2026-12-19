import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { unzipSync } from 'fflate';
import { parseDex } from '../src/core/dex';
import { decompileMethod } from '../src/core/decompiler';

const zip = unzipSync(new Uint8Array(fs.readFileSync('samples/demo.apk')));
const dex = parseDex(zip['classes.dex']);

function text(name: string): string {
  const m = dex.methods.find((x) => x.name === name)!;
  const r = decompileMethod(dex, m);
  return r.signature + '\n' + r.lines.map((l) => '  '.repeat(l.depth) + l.text).join('\n');
}

describe('decompiler on the demo APK', () => {
  it('decompiles the demo methods', () => {
    for (const name of ['add', 'factorial', 'classify', 'lookup', 'keypad', 'join', 'parseAmount', 'deposit', 'withdraw', 'describe', 'checksum', 'isStrong', 'codename']) {
      console.log('=== ' + name + ' ===\n' + text(name));
    }
    expect(text('factorial')).toContain('while');
    expect(text('lookup')).toContain('switch');
    expect(text('lookup')).toContain('case 1:');
    expect(text('classify')).toContain('"invalid"');
    expect(text('join')).toContain('new StringBuilder()');
    expect(text('parseAmount')).toContain('handler for NumberFormatException');
    expect(text('add')).toContain('return p1 + p2;');
  });
});
