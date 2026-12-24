/**
 * Heuristic "what it does" summary for native ELF functions.
 *
 * The summary uses only facts that are available offline: the function symbol
 * name, call edges from the xref index, module imports, and strings located in
 * the function's address range. It is descriptive, never a verdict.
 */

import type { XrefEntry } from './analyze';
import type { ElfFunction } from './elf';
import { decodeJniSymbol, isJniSymbol, type JniDecoded } from './jni-map';
import type { LocalizedText } from './method-summary-rules';

export type ElfSummarySeverity = 'high' | 'suspicious' | 'caution' | 'info';

export interface ElfSummarySignal {
  id: string;
  severity: ElfSummarySeverity;
  title: LocalizedText;
  detail: LocalizedText;
  evidence: string[];
}

export interface ElfFunctionSummary {
  signals: ElfSummarySignal[];
  facts: {
    size: number;
    section?: string;
    exported: boolean;
    callerCount: number;
    calleeCount: number;
    callees: string[];
    imports: string[];
    strings: string[];
    jni?: JniDecoded;
  };
}

/** Minimal structural view used by the summary; a real Project satisfies it. */
export interface ElfSummaryInput {
  elf?: {
    imports: readonly { name: string }[];
  };
  strings: readonly { text: string; vaddr?: number }[];
  xrefs: {
    byFrom: ReadonlyMap<string, readonly XrefEntry[]>;
    byTarget: ReadonlyMap<string, readonly XrefEntry[]>;
  };
}

const DANGEROUS_IMPORT_RE = /^(system|popen|execv|execve|execvp|execl|fork|posix_spawn|dlopen|dlsym|mprotect|mmap|ptrace|syscall|socket|connect|send|sendto|recv|recvfrom|SSL_|curl_|aes_|EVP_|MD5_|SHA|android_log_print|__android_log_print)/i;
const DANGEROUS_STRING_RE = /https?:\/\/|\/system\/|\/su\b|\bsu\b|frida|magisk|xposed|ptrace|RegisterNatives|chmod|exec|payload|inject|decrypt|root/i;
const SUSPICIOUS_METHOD_RE = /inject|payload|exec|load|decrypt|decrypt|hook|dump|steal|sms|admin|shell/i;

function has(list: readonly string[], re: RegExp): string[] {
  return list.filter((value) => re.test(value));
}

function unique(values: readonly string[], max: number): string[] {
  const out: string[] = [];
  for (const value of values) {
    if (!value || out.includes(value)) continue;
    out.push(value);
    if (out.length >= max) break;
  }
  return out;
}

/** Builds a heuristic behavior summary for one ELF function. */
export function summarizeElfFunction(input: ElfSummaryInput, fn: ElfFunction): ElfFunctionSummary {
  const name = fn.name || `sub_${fn.addr.toString(16)}`;
  const outgoing = (input.xrefs.byFrom.get(fn.key) ?? []).filter((x) => x.kind === 'call');
  const callers = (input.xrefs.byTarget.get(fn.key) ?? []).filter((x) => x.kind === 'call');
  const callees = unique(outgoing.map((x) => x.targetLabel || x.targetKey), 8);
  const inRange = input.strings.filter((s) => s.vaddr !== undefined && s.vaddr >= fn.addr && s.vaddr < fn.end && s.text.length >= 4);
  const strings = unique(inRange.map((s) => s.text), 6);
  const dangerousStrings = unique(inRange.filter((s) => DANGEROUS_STRING_RE.test(s.text)).map((s) => s.text), 4);
  const imports = unique((input.elf?.imports ?? []).map((i) => i.name).filter((n) => DANGEROUS_IMPORT_RE.test(n)), 8);
  const signals: ElfSummarySignal[] = [];
  const jni = isJniSymbol(name) ? decodeJniSymbol(name) ?? undefined : undefined;

  if (jni) {
    const methodRisk = SUSPICIOUS_METHOD_RE.test(jni.methodName);
    signals.push({
      id: 'elf-jni-export',
      severity: methodRisk ? 'suspicious' : 'info',
      title: {
        tr: `JNI giriş noktası: ${jni.className}.${jni.methodName}`,
        en: `JNI entry point: ${jni.className}.${jni.methodName}`,
      },
      detail: methodRisk
        ? {
          tr: 'Bu yerel fonksiyon Java tarafından çağrılan bir JNI metodudur. Metot adı şüpheli bir davranışı çağrıştırıyor; gövdesini ve çağrılarını inceleyin.',
          en: 'This native function is a JNI method called from Java. Its name hints at a suspicious behavior; inspect its body and calls.',
        }
        : {
          tr: 'Bu yerel fonksiyon Java tarafından JNI adıyla dışa aktarılmıştır. Java tarafındaki sınıf ve metot adı sembolden çözüldü.',
          en: 'This native function is exported with a JNI name for Java callers. The Java class and method names are decoded from the symbol.',
        },
      evidence: unique([name, jni.className, jni.methodName], 4),
    });
  } else if (name === 'JNI_OnLoad' || name === 'JNI_OnUnload') {
    signals.push({
      id: 'elf-jni-onload',
      severity: 'caution',
      title: { tr: 'JNI yaşam döngüsü fonksiyonu', en: 'JNI lifecycle function' },
      detail: {
        tr: 'Kütüphane yüklendiğinde Java çalışma zamanı tarafından çağrılır. Yerel metotları dinamik olarak kaydedebilir (RegisterNatives) veya kütüphaneyi başlatabilir.',
        en: 'Called by the Java runtime when the library loads. It can register native methods dynamically (RegisterNatives) or initialize the library.',
      },
      evidence: unique([name, ...(input.strings.some((s) => /RegisterNatives/.test(s.text)) ? ['string: RegisterNatives'] : [])], 3),
    });
  }

  const lower = name.toLowerCase();
  if (/(^|[^a-z])(system|exec|popen|fork|posix_spawn|dlopen|dlsym|mprotect|mmap|ptrace|syscall)([^a-z]|$)/.test(lower)) {
    signals.push({
      id: 'elf-system-call',
      severity: /exec|system|popen|ptrace|fork/.test(lower) ? 'suspicious' : 'caution',
      title: { tr: 'Sistem çağrısı veya bellek/kod yükleme işlemi', en: 'System call or memory/code loading operation' },
      detail: {
        tr: 'Fonksiyon adı komut çalıştırma, bellek koruması değiştirme veya dinamik kod yükleme işlemlerini çağrıştırıyor. Sezgisel bir göstergedir.',
        en: 'The function name hints at command execution, changing memory protection or dynamic code loading. This is a heuristic indicator.',
      },
      evidence: unique([name, ...has(imports, /system|exec|dlopen|dlsym|mprotect|ptrace|mmap|fork/i)], 5),
    });
  }
  if (/frida|magisk|xposed|emulat|debug|tracer|anti|root/i.test(lower)) {
    signals.push({
      id: 'elf-anti-analysis',
      severity: 'suspicious',
      title: { tr: 'Anti-analiz veya kök/emülatör denetimi işareti', en: 'Anti-analysis or root/emulator check sign' },
      detail: {
        tr: 'Fonksiyon adı hata ayıklayıcı, Frida, root veya emülatör denetimini çağrıştırıyor. Zararlı yazılımlar analizi zorlaştırmak için bunları kullanır.',
        en: 'The function name hints at debugger, Frida, root or emulator checks. Malware uses these to make analysis harder.',
      },
      evidence: unique([name, ...has(imports, /ptrace|syscall|fopen|access/i)], 5),
    });
  }
  if (/aes|rc4|chacha|encrypt|decrypt|cipher|xor|base64|md5|sha1|sha256/i.test(lower)) {
    signals.push({
      id: 'elf-crypto',
      severity: 'caution',
      title: { tr: 'Şifreleme veya kod çözme rutini', en: 'Encryption or decoding routine' },
      detail: {
        tr: 'Fonksiyon adı şifreleme, şifre çözme veya kodlama işlemi yapıyor olabileceğini gösterir. Sabitleri ve çağıranları inceleyin.',
        en: 'The function name suggests encryption, decryption or encoding. Inspect its constants and callers.',
      },
      evidence: unique([name], 2),
    });
  }
  if (/socket|connect|http|curl|ssl|tls|dns|send|recv|url/i.test(lower)) {
    signals.push({
      id: 'elf-network',
      severity: 'caution',
      title: { tr: 'Ağ iletişimi rutini', en: 'Network communication routine' },
      detail: {
        tr: 'Fonksiyon adı ağ bağlantısı veya veri gönderme işlemini çağrıştırıyor. Hangi adrese ve hangi verinin gittiğini inceleyin.',
        en: 'The function name hints at network connections or sending data. Check which address receives which data.',
      },
      evidence: unique([name, ...has(imports, /socket|connect|send|recv|SSL_|curl_/i)], 5),
    });
  }
  if (dangerousStrings.length > 0) {
    signals.push({
      id: 'elf-dangerous-strings',
      severity: 'caution',
      title: { tr: 'Fonksiyon içinde dikkat çeken sabitler', en: 'Notable literals inside the function' },
      detail: {
        tr: 'Fonksiyonun adres aralığında URL, komut, root veya analiz karşıtı sözcükler içeren sabitler var.',
        en: 'The function address range contains literals with URLs, commands, root or anti-analysis words.',
      },
      evidence: dangerousStrings.map((s) => (s.length > 48 ? `"${s.slice(0, 47)}…"` : `"${s}"`)),
    });
  }

  return {
    signals,
    facts: {
      size: fn.size,
      ...(fn.section ? { section: fn.section } : {}),
      exported: fn.exported,
      callerCount: callers.length,
      calleeCount: outgoing.length,
      callees,
      imports,
      strings,
      ...(jni ? { jni } : {}),
    },
  };
}
