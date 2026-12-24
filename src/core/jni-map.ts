/**
 * JNI symbol mapping helpers (original implementation).
 *
 * Maps Java native methods to the JNI symbol names an ELF library would export
 * (`Java_pkg_Class_method`) and decodes exported JNI symbols back to Java
 * class/method names. Dynamic registration through `RegisterNatives` is only
 * reported as a possibility, never as proof.
 */

export interface JniDecoded {
  symbol: string;
  className: string;
  packageName: string;
  methodName: string;
  /** Decoded parameter descriptors from the long `__...` form, when present. */
  overload?: string;
}

export interface JniBinding {
  side: 'dex' | 'elf';
  key: string;
  label: string;
  className: string;
  methodName: string;
  symbol?: string;
  expectedSymbols: string[];
  /** Decoded parameter descriptors for an elf-side overloaded symbol. */
  overload?: string;
  /** True for an ELF symbol that literally exports this JNI name. */
  exported: boolean;
}

export interface JniReport {
  bindings: JniBinding[];
  nativeMethodCount: number;
  jniSymbolCount: number;
  dynamicRegistration: boolean;
}

/** Minimal structural view of the project used for JNI mapping. */
export interface JniProjectInput {
  methods: ReadonlyMap<string, {
    key: string;
    label: string;
    className: string;
    method: {
      name: string;
      access: number;
      proto: { params: readonly string[] };
    };
  }>;
  elf?: {
    functions: readonly { key: string; name: string; exported?: boolean }[];
  };
  xrefs?: {
    all: readonly { kind: string; targetKey: string; targetLabel?: string }[];
  };
  strings?: readonly { text: string }[];
}

const ACC_NATIVE = 0x0100;

function isAsciiAlnum(ch: string): boolean {
  return /^[A-Za-z0-9]$/.test(ch);
}

/** Escapes one part of a JNI symbol name (JNI specification, section 2.3). */
export function encodeJniPart(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (isAsciiAlnum(ch)) {
      out += ch;
    } else if (ch === '.') {
      out += '_';
    } else if (ch === '/') {
      out += '_';
    } else if (ch === '_') {
      out += '_1';
    } else if (ch === ';') {
      out += '_2';
    } else if (ch === '[') {
      out += '_3';
    } else {
      out += `_0${value.charCodeAt(i).toString(16).padStart(4, '0')}`;
    }
  }
  return out;
}

function normalizeClassName(className: string): string {
  if (className.startsWith('L') && className.endsWith(';')) {
    return className.slice(1, -1).replace(/\//g, '.');
  }
  return className.replace(/\//g, '.');
}

/** Short and long JNI symbol candidates for a Java native method. */
export function expectedJniSymbols(className: string, methodName: string, params: readonly string[] = []): string[] {
  const dotted = normalizeClassName(className);
  const cls = encodeJniPart(dotted);
  const method = encodeJniPart(methodName);
  const short = `Java_${cls}_${method}`;
  if (params.length === 0) return [short];
  const long = `Java_${cls}_${method}__${params.map(encodeJniPart).join('')}`;
  return [short, long];
}

function decodeJniPart(value: string, separator: string): string {
  let out = '';
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (ch !== '_') {
      out += ch;
      continue;
    }
    const next = value[i + 1];
    if (next === '0' && /^[0-9a-fA-F]{4}$/.test(value.slice(i + 2, i + 6))) {
      out += String.fromCharCode(Number.parseInt(value.slice(i + 2, i + 6), 16));
      i += 5;
    } else if (next === '1') {
      out += '_';
      i += 1;
    } else if (next === '2') {
      out += ';';
      i += 1;
    } else if (next === '3') {
      out += '[';
      i += 1;
    } else {
      out += separator;
    }
  }
  return out;
}

/** True when the symbol name follows the `Java_` JNI convention. */
export function isJniSymbol(name: string): boolean {
  return name.startsWith('Java_') && name.length > 5;
}

/**
 * Decodes a JNI exported symbol into Java class and method names. Returns null
 * when the symbol does not follow the `Java_` convention.
 */
export function decodeJniSymbol(symbol: string): JniDecoded | null {
  if (!isJniSymbol(symbol)) return null;
  const body = symbol.slice('Java_'.length);
  const overloadAt = body.indexOf('__');
  const base = overloadAt >= 0 ? body.slice(0, overloadAt) : body;
  const overloadRaw = overloadAt >= 0 ? body.slice(overloadAt + 2) : '';
  const decodedBase = decodeJniPart(base, '/');
  const lastSlash = decodedBase.lastIndexOf('/');
  const classPath = lastSlash > 0 ? decodedBase.slice(0, lastSlash) : decodedBase;
  const methodName = lastSlash > 0 ? decodedBase.slice(lastSlash + 1) : '';
  const className = classPath.replace(/\//g, '.');
  const dot = className.lastIndexOf('.');
  const packageName = dot >= 0 ? className.slice(0, dot) : '';
  const decoded: JniDecoded = {
    symbol,
    className,
    packageName,
    methodName,
  };
  if (overloadRaw) decoded.overload = decodeJniPart(overloadRaw, '/');
  return decoded;
}

/** Detects a possible RegisterNatives usage in xrefs or strings. */
export function hasDynamicJniRegistration(input: Pick<JniProjectInput, 'xrefs' | 'strings'>): boolean {
  const xrefHit = input.xrefs?.all.some((x) =>
    (x.kind === 'call' || x.kind === 'string') && /RegisterNatives/i.test(x.targetKey),
  ) ?? false;
  if (xrefHit) return true;
  return input.strings?.some((s) => /RegisterNatives/.test(s.text)) ?? false;
}

/** Lists JNI-relevant native methods and exported JNI symbols for a project. */
export function analyzeJni(input: JniProjectInput, limit = 500): JniReport {
  const bindings: JniBinding[] = [];
  const dynamicRegistration = hasDynamicJniRegistration(input);
  let nativeMethodCount = 0;
  let jniSymbolCount = 0;

  for (const info of input.methods.values()) {
    if ((info.method.access & ACC_NATIVE) === 0) continue;
    nativeMethodCount++;
    if (bindings.length >= limit) continue;
    bindings.push({
      side: 'dex',
      key: info.key,
      label: info.label,
      className: normalizeClassName(info.className),
      methodName: info.method.name,
      expectedSymbols: expectedJniSymbols(info.className, info.method.name, info.method.proto.params),
      exported: false,
    });
  }

  if (input.elf) {
    for (const fn of input.elf.functions) {
      if (!isJniSymbol(fn.name)) continue;
      jniSymbolCount++;
      if (bindings.length >= limit) continue;
      const decoded = decodeJniSymbol(fn.name);
      const className = decoded?.className ?? '';
      bindings.push({
        side: 'elf',
        key: fn.key,
        label: fn.name,
        className,
        methodName: decoded?.methodName ?? '',
        symbol: fn.name,
        expectedSymbols: [fn.name],
        ...(decoded?.overload ? { overload: decoded.overload } : {}),
        exported: fn.exported !== false,
      });
    }
  }

  return { bindings, nativeMethodCount, jniSymbolCount, dynamicRegistration };
}

/** Returns the JNI binding row for one method or function key, if present. */
export function findJniBinding(report: JniReport, key: string): JniBinding | undefined {
  return report.bindings.find((b) => b.key === key);
}
