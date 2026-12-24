import { describe, expect, it } from 'vitest';
import {
  analyzeJni, decodeJniSymbol, encodeJniPart, expectedJniSymbols, findJniBinding, isJniSymbol,
  type JniProjectInput,
} from '../src/core/jni-map';

function nativeMethod(key: string, className: string, name: string, params: string[] = []) {
  return {
    key,
    label: `${className}.${name}`,
    className,
    method: { name, access: 0x109, proto: { params } },
  };
}

describe('JNI symbol mapping', () => {
  it('encodes special characters per JNI rules', () => {
    expect(encodeJniPart('com.example.Foo')).toBe('com_example_Foo');
    expect(encodeJniPart('my_method')).toBe('my_1method');
    expect(encodeJniPart('a;b[c')).toBe('a_2b_3c');
    expect(encodeJniPart('Café')).toBe('Caf_000e9');
  });

  it('builds short and overloaded symbol candidates', () => {
    expect(expectedJniSymbols('com.example.Foo', 'bar')).toEqual(['Java_com_example_Foo_bar']);
    const both = expectedJniSymbols('Lcom/example/Foo;', 'bar', ['I', 'Ljava/lang/String;', '[B']);
    expect(both[0]).toBe('Java_com_example_Foo_bar');
    expect(both[1]).toBe('Java_com_example_Foo_bar__ILjava_lang_String_2_3B');
  });

  it('decodes class, method, package and overload', () => {
    const decoded = decodeJniSymbol('Java_com_example_My_1Class_00024Inner_load_1data__ILjava_lang_String_2');
    expect(decoded).not.toBeNull();
    expect(decoded?.className).toBe('com.example.My_Class$Inner');
    expect(decoded?.packageName).toBe('com.example');
    expect(decoded?.methodName).toBe('load_data');
    expect(decoded?.overload).toBe('ILjava/lang/String;');
    expect(decodeJniSymbol('Java_com_example_Foo_000e9_bar')?.className).toBe('com.example.Fooé');
  });

  it('round-trips encoded names and rejects non-JNI names', () => {
    const symbols = expectedJniSymbols('com.example.My_Class$Inner', 'load_data', ['I']);
    const decoded = decodeJniSymbol(symbols[1]);
    expect(decoded?.className).toBe('com.example.My_Class$Inner');
    expect(decoded?.methodName).toBe('load_data');
    expect(isJniSymbol('JNI_OnLoad')).toBe(false);
    expect(isJniSymbol('Java_')).toBe(false);
    expect(decodeJniSymbol('JNI_OnLoad')).toBeNull();
  });

  it('lists native methods and exported JNI symbols, detecting dynamic registration', () => {
    const input: JniProjectInput = {
      methods: new Map([
        ['m1', nativeMethod('m1', 'com.example.App', 'encrypt', ['Ljava/lang/String;'])],
        ['m2', { key: 'm2', label: 'com.example.App.run', className: 'com.example.App', method: { name: 'run', access: 0x1, proto: { params: [] } } }],
      ]),
      elf: { functions: [{ key: 'f1', name: 'Java_com_example_App_encrypt__Ljava_lang_String_2', exported: true }] },
      xrefs: { all: [{ kind: 'call', targetKey: 'Ljava/lang/reflect/Method;->invoke' }, { kind: 'string', targetKey: 'RegisterNatives' }] },
      strings: [],
    };
    const report = analyzeJni(input);
    expect(report.nativeMethodCount).toBe(1);
    expect(report.jniSymbolCount).toBe(1);
    expect(report.dynamicRegistration).toBe(true);
    expect(report.bindings).toHaveLength(2);
    const dex = findJniBinding(report, 'm1');
    expect(dex?.side).toBe('dex');
    expect(dex?.expectedSymbols[0]).toBe('Java_com_example_App_encrypt');
    const elf = findJniBinding(report, 'f1');
    expect(elf?.side).toBe('elf');
    expect(elf?.className).toBe('com.example.App');
    expect(elf?.methodName).toBe('encrypt');
    expect(elf?.overload).toBe('Ljava/lang/String;');
  });
});
