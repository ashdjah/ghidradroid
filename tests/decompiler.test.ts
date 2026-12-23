import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { unzipSync } from 'fflate';
import { parseDex } from '../src/core/dex';
import { decompileMethod } from '../src/core/decompiler';
import {
  foldStringBuilders, inlineSingleUse, recoverBooleanLiterals, type PostLine,
} from '../src/core/decompiler-post';

const zip = unzipSync(new Uint8Array(fs.readFileSync('samples/demo.apk')));
const dex = parseDex(zip['classes.dex']);

const DEMO_METHODS = ['add', 'factorial', 'classify', 'lookup', 'keypad', 'join', 'parseAmount', 'deposit', 'withdraw', 'describe', 'checksum', 'isStrong', 'codename'];

function lines(name: string): string[] {
  const m = dex.methods.find((x) => x.name === name)!;
  return decompileMethod(dex, m).lines.map((l) => '  '.repeat(l.depth) + l.text);
}

function text(name: string): string {
  const m = dex.methods.find((x) => x.name === name)!;
  const r = decompileMethod(dex, m);
  return r.signature + '\n' + r.lines.map((l) => '  '.repeat(l.depth) + l.text).join('\n');
}

function postLine(textValue: string, depth = 0, kind: PostLine['kind'] = 'code'): PostLine {
  return { text: textValue, depth, kind };
}

describe('decompiler on the demo APK', () => {
  it('decompiles the demo methods with clean output and no leftover markers', () => {
    for (const name of DEMO_METHODS) {
      const out = text(name);
      expect(out, name).not.toMatch(/[\u0001\u0002\u0003]/);
    }
    expect(text('factorial')).toContain('while');
    expect(text('lookup')).toContain('switch');
    expect(text('lookup')).toContain('case 1:');
    expect(text('classify')).toContain('"invalid"');
    expect(text('join')).toContain('new StringBuilder()');
    expect(text('parseAmount')).toContain('handler for NumberFormatException');
    expect(text('add')).toContain('return p1 + p2;');
  });

  it('folds straight-line StringBuilder chains into string concatenation', () => {
    const describe = text('describe');
    expect(describe).toContain('return this.owner + " holds " + this.balance + " units (" + this.classify(this.balance % 100) + ")";');
    expect(describe).not.toContain('new StringBuilder');
    expect(describe).not.toContain('v1.append');
    expect(lines('describe').some((l) => l.includes('v0 = this.classify'))).toBe(false);

    const amount = text('parseAmount');
    expect(amount).toContain('p1 = "bad amount: " + p1;');
    expect(amount).not.toContain('v2 = new StringBuilder');
    expect(amount).not.toContain('v2.append');

    const join = text('join');
    expect(join).toContain('v0.append(p2);');
    expect(join).toContain('return v0.toString();');
  });

  it('keeps links inside folded expressions intact', () => {
    const m = dex.methods.find((x) => x.name === 'describe')!;
    const result = decompileMethod(dex, m);
    const returnLine = result.lines.find((l) => l.text.startsWith('return this.owner'));
    expect(returnLine).toBeTruthy();
    expect(returnLine!.links.some((l) => l.target.includes('classify'))).toBe(true);
    expect(returnLine!.text).toContain('this.classify(this.balance % 100)');
  });

  it('inlines single-use temporaries', () => {
    const amount = text('parseAmount');
    expect(amount).toContain('v0 = Integer.parseInt(p1.trim());');
    expect(amount).not.toContain('v0 = p1.trim();');
    expect(amount).not.toContain('Integer.parseInt((p1.trim()))');
  });

  it('recovers boolean literals and conditions in boolean methods', () => {
    const strong = text('isStrong');
    expect(strong).toContain('v0 = false;');
    expect(strong).toContain('v5 = true;');
    expect(strong).toContain('if (v2) {');
    expect(strong).toContain('if (v3) {');
    expect(strong).not.toContain('if (v2 != 0)');
    expect(strong).not.toContain('if (v3 != 0)');
    expect(strong).toContain('return v0;');
    // Integer locals in int methods are untouched (checksum has arithmetic only).
    expect(text('checksum')).toContain('v0 = 0;');
  });
});

describe('decompiler post-passes', () => {
  it('parenthesizes arithmetic operands when folding appends', () => {
    const out = foldStringBuilders([
      postLine('v0 = new StringBuilder();'),
      postLine('v0.append("x");'),
      postLine('v0.append(a + b);'),
      postLine('return v0.toString();'),
    ]);
    expect(out.map((l) => l.text)).toEqual(['return "x" + (a + b);']);
  });

  it('forces string concatenation when no append argument is a string literal', () => {
    const out = foldStringBuilders([
      postLine('v0 = new StringBuilder();'),
      postLine('v0.append(a);'),
      postLine('v0.append(b);'),
      postLine('return v0.toString();'),
    ]);
    expect(out.map((l) => l.text)).toEqual(['return "" + a + b;']);
  });

  it('handles linked append and toString methods', () => {
    const open = '\u0001';
    const mid = '\u0002';
    const close = '\u0003';
    const out = foldStringBuilders([
      postLine(`v0 = ${open}Ljava/lang/StringBuilder;-><init>()V${mid}new StringBuilder${close}();`),
      postLine(`v0.${open}Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;${mid}append${close}("a");`),
      postLine(`return v0.${open}Ljava/lang/StringBuilder;->toString()Ljava/lang/String;${mid}toString${close}();`),
    ]);
    expect(out.map((l) => l.text)).toEqual(['return "a";']);
  });

  it('does not fold builders whose appends span a loop or branch', () => {
    const input = [
      postLine('v0 = new StringBuilder();'),
      postLine('v0.append("a");', 1),
      postLine('v0.append(b);', 1),
      postLine('return v0.toString();'),
    ];
    expect(foldStringBuilders(input).map((l) => l.text)).toEqual(input.map((l) => l.text));
  });

  it('keeps argument evaluation safe in non-straight-line builders', () => {
    const input = [
      postLine('v0 = new StringBuilder();'),
      postLine('v1 = 0;'),
      postLine('while (v1 < 3) {'),
      postLine('v0.append(v1);', 1),
      postLine('v1 = v1 + 1;', 1),
      postLine('}'),
      postLine('return v0.toString();'),
    ];
    expect(foldStringBuilders(input).map((l) => l.text)).toEqual(input.map((l) => l.text));
  });

  it('inlines a single-use temp into the next statement', () => {
    const out = inlineSingleUse([
      postLine('v0 = foo(x);'),
      postLine('return v0;'),
    ]);
    expect(out.map((l) => l.text)).toEqual(['return foo(x);']);
  });

  it('parenthesizes a binary expression when inlining', () => {
    const out = inlineSingleUse([
      postLine('v0 = a + b;'),
      postLine('return v0;'),
    ]);
    expect(out.map((l) => l.text)).toEqual(['return (a + b);']);
  });

  it('allows self-assignment inlining and keeps values used elsewhere', () => {
    // Self-assignment inlining cascades into the following return.
    expect(inlineSingleUse([
      postLine('v0 = p1.trim();'),
      postLine('v0 = Integer.parseInt(v0);'),
      postLine('return v0;'),
    ]).map((l) => l.text)).toEqual(['return Integer.parseInt(p1.trim());']);
    expect(inlineSingleUse([
      postLine('v0 = p1.trim();'),
      postLine('v0 = Integer.parseInt(v0);'),
      postLine('if (v0 > 0) {'),
    ]).map((l) => l.text)).toEqual(['if (Integer.parseInt(p1.trim()) > 0) {']);

    const shared = [postLine('v0 = foo();'), postLine('bar(v0);'), postLine('baz(v0);')];
    expect(inlineSingleUse(shared).map((l) => l.text)).toEqual(shared.map((l) => l.text));
  });

  it('never matches identifiers inside link target markers', () => {
    const raw = `v1 = \u0001Lfoo;->v0()V\u0002call\u0003();`;
    const out = inlineSingleUse([postLine('v0 = foo();'), postLine(raw)]);
    expect(out.map((l) => l.text)).toEqual(['v0 = foo();', raw]);
  });

  it('only recovers booleans for methods returning Z', () => {
    const input = [postLine('v0 = 0;'), postLine('v0 = 1;'), postLine('if (v0 != 0) {'), postLine('return v0;')];
    expect(recoverBooleanLiterals(input, 'I').map((l) => l.text)).toEqual(input.map((l) => l.text));
    expect(recoverBooleanLiterals(input, 'Z').map((l) => l.text)).toEqual([
      'v0 = false;', 'v0 = true;', 'if (v0) {', 'return v0;',
    ]);
  });
});
