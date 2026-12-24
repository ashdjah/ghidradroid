import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  ArrowUpRight, Binary, Check, ChevronDown, Code2, Copy, CornerDownRight, Download, ExternalLink, GitBranch, Info, Link2, Loader2,
  MoveRight, Sparkles, SquareFunction, Workflow,
} from 'lucide-react';
import {
  accessFlagNames, buildMethodListing, dexResolver, getMethodCode,
  type DexFile, type DexListingLine, type MethodListing,
} from '../core/dex';
import { computeCfg, decompileMethod, type CfgBlock, type DecompileResult } from '../core/decompiler';
import { formatSmali, labelForPc } from '../core/dalvik';
import {
  disassembleElfFunction,
  type AnnotatedInsn, type MethodInfo, type Project, type XrefEntry,
} from '../core/analyze';
import { elfVaddrToOffset, type ElfFunction } from '../core/elf';
import { exportTextFile } from '../core/export-text';
import { buildElfCfg, elfPseudoCode, type ElfCfgTermKind } from '../core/elf-cfg';
import {
  summarizeMethod, type ActionCategory, type BehaviorChainStepKind, type MethodSummary, type MethodSignal, type SignalSeverity,
  type SummaryCall,
} from '../core/method-summary';
import { buildCallGraph } from '../core/call-graph';
import { traceDecryptFlows } from '../core/decrypt-flow';
import { summarizeElfFunction } from '../core/elf-summary';
import { decodeJniSymbol, expectedJniSymbols, hasDynamicJniRegistration, isJniSymbol } from '../core/jni-map';
import type { ArchKey } from '../core/capstone';
import { useI18n, type MessageKey } from '../i18n';
import RawDisasm from './RawDisasm';
import CallGraphView from './CallGraphView';
import DecryptFlowCard from './DecryptFlowCard';
import ElfSummaryCard from './ElfSummaryCard';
import JniCard from './JniCard';
import CodeAiInsightPanel, { useCodeAiInsight } from './CodeAiInsight';

interface Props {
  project: Project;
  selectedKey: string | null;
  onSelectKey: (key: string) => void;
  onOpenString: (text: string) => void;
  onShowHex: (offset: number, len?: number) => void;
  onOpenSettings: () => void;
}

function copyText(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    return navigator.clipboard.writeText(text).catch(() => { fallbackCopy(text); });
  }
  fallbackCopy(text);
  return Promise.resolve();
}

function fallbackCopy(text: string): void {
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  } catch {
    // Clipboard is unavailable; nothing else to do.
  }
}

function CopyButton({ getText, label }: { getText: () => string; label?: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="btn btn-small"
      onClick={() => {
        void copyText(getText()).then(() => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1400);
        });
      }}
    >
      {copied ? <Check size={13} /> : <Copy size={13} />}
      {copied ? t('code.copied') : (label ?? t('code.copy'))}
    </button>
  );
}

function ExportButton({ getText, fileName, disabled }: { getText: () => string; fileName: string; disabled?: boolean }) {
  const { t } = useI18n();
  const [state, setState] = useState<'idle' | 'dialog' | 'download' | 'failed'>('idle');
  useEffect(() => {
    if (state === 'idle') return undefined;
    const timer = window.setTimeout(() => setState('idle'), 1800);
    return () => window.clearTimeout(timer);
  }, [state]);
  const label = state === 'dialog' ? t('code.exportDialog')
    : state === 'download' ? t('code.exported')
      : state === 'failed' ? t('code.exportFailed')
        : t('code.export');
  return (
    <button
      type="button"
      className="btn btn-small"
      disabled={disabled}
      onClick={() => setState(exportTextFile(fileName, getText()))}
    >
      <Download size={13} />
      {label}
    </button>
  );
}

function labelDomId(text: string): string {
  return 'lbl-' + text.replace(/[^A-Za-z0-9_]/g, '_');
}

function scrollToLabel(text: string): void {
  document.getElementById(labelDomId(text))?.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

function scrollToBlock(pc: number): void {
  document.getElementById(`cfg-${pc.toString(16)}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

const JAVA_KEYWORDS = new Set([
  'if', 'else', 'while', 'for', 'do', 'switch', 'case', 'default', 'break', 'continue', 'return',
  'throw', 'try', 'catch', 'finally', 'new', 'instanceof', 'null', 'true', 'false', 'this', 'super', 'goto',
]);
const JAVA_TYPES = new Set(['int', 'long', 'void', 'boolean', 'byte', 'char', 'short', 'float', 'double']);

function highlightJava(text: string, keyPrefix: string): ReactNode[] {
  if (!text) return [];
  const re = /("(?:\\.|[^"\\])*")|(\/\/[^\n]*)|\b(0x[0-9a-fA-F]+|\d+(?:\.\d+)?[LlFfDd]?|'(?:\\.|[^'\\])*')|([A-Za-z_$][\w$]*)/g;
  const out: ReactNode[] = [];
  let last = 0;
  let k = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    if (m[1]) out.push(<span key={`${keyPrefix}${k++}`} className="tk-str">{m[1]}</span>);
    else if (m[2]) out.push(<span key={`${keyPrefix}${k++}`} className="tk-cmt">{m[2]}</span>);
    else if (m[3]) out.push(<span key={`${keyPrefix}${k++}`} className="tk-num">{m[3]}</span>);
    else if (m[4]) {
      const w = m[4];
      if (JAVA_KEYWORDS.has(w)) out.push(<span key={`${keyPrefix}${k++}`} className="tk-kw">{w}</span>);
      else if (JAVA_TYPES.has(w)) out.push(<span key={`${keyPrefix}${k++}`} className="tk-type">{w}</span>);
      else if (/^[A-Z]/.test(w) && w.length > 1) out.push(<span key={`${keyPrefix}${k++}`} className="tk-cls">{w}</span>);
      else out.push(w);
    }
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function highlightSmali(text: string, keyPrefix: string): ReactNode[] {
  if (!text) return [];
  const re = /("(?:\\.|[^"\\])*")|(L[^;\s]+;)|(0x[0-9a-fA-F]+|-?\b\d+\b)|(\b[vp]\d+\b)/g;
  const out: ReactNode[] = [];
  let last = 0;
  let k = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    if (m[1]) out.push(<span key={`${keyPrefix}${k++}`} className="tk-str">{m[1]}</span>);
    else if (m[2]) out.push(<span key={`${keyPrefix}${k++}`} className="tk-cls">{m[2]}</span>);
    else if (m[3]) out.push(<span key={`${keyPrefix}${k++}`} className="tk-num">{m[3]}</span>);
    else if (m[4]) out.push(<span key={`${keyPrefix}${k++}`} className="tk-reg">{m[4]}</span>);
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function DecompCode({ result, project, onSelectKey }: {
  result: DecompileResult; project: Project; onSelectKey: (key: string) => void;
}) {
  const { t } = useI18n();
  let lineNo = 1;
  const rows: ReactNode[] = [];
  rows.push(
    <div className="code-line code-sig" key="sig">
      <span className="ln">{lineNo}</span>
      <span className="lc">{highlightJava(result.signature, 'sig')}</span>
    </div>,
  );

  result.lines.forEach((line, idx) => {
    lineNo++;
    const text = line.text;
    const nodes: ReactNode[] = [];
    const links = [...line.links].sort((a, b) => a.start - b.start);
    let pos = 0;
    let k = 0;
    for (const l of links) {
      if (l.start < pos || l.start > text.length) continue;
      if (l.start > pos) nodes.push(...highlightJava(text.slice(pos, l.start), `p${idx}-${k}-`));
      const label = text.slice(l.start, l.end);
      const resolved = project.methods.has(l.target) || !!project.elf?.functionByKey.has(l.target);
      nodes.push(
        <button
          type="button"
          key={`lk${k++}`}
          className={`clink${resolved ? '' : ' unresolved'}`}
          onClick={() => onSelectKey(l.target)}
          title={resolved ? t('code.gotoDefTitle', { target: l.target }) : t('code.notDefinedTitle', { target: l.target })}
        >
          {label}{resolved && <ArrowUpRight size={11} />}
        </button>,
      );
      pos = l.end;
    }
    if (pos < text.length) nodes.push(...highlightJava(text.slice(pos), `t${idx}-`));

    const cls = `code-line${line.kind === 'comment' ? ' cmt-line' : ''}${line.kind === 'label' ? ' lbl-line' : ''}`;
    rows.push(
      <div className={cls} key={idx}>
        <span className="ln">{lineNo}</span>
        <span className="lc">
          {line.depth > 0 && <span className="ind">{'\u00a0\u00a0'.repeat(line.depth)}</span>}
          {nodes}
        </span>
      </div>,
    );
  });

  return <div className="code-block">{rows}</div>;
}

function InsnLine({ n, line, project, onSelectKey, onOpenString }: {
  n: number; line: DexListingLine; project: Project;
  onSelectKey: (key: string) => void; onOpenString: (text: string) => void;
}) {
  const { t } = useI18n();
  const text = line.text ?? '';
  const raw = text.trimStart();
  const lead = text.length - raw.length;
  const mm = /^(\S+)(?:\s(.*))?$/.exec(raw);
  const mnemonic = mm?.[1] ?? raw;
  const rest = mm?.[2] ?? '';
  const nodes: ReactNode[] = [];
  const ref = line.ref;
  const refText = ref?.text ?? '';
  const at = ref && rest ? rest.indexOf(refText) : -1;

  if (ref && at >= 0) {
    if (at > 0) nodes.push(...highlightSmali(rest.slice(0, at), `p${n}a`));
    const mid = rest.slice(at, at + refText.length);
    const after = rest.slice(at + refText.length);
    if (ref.kind === 'method' && project.methods.has(ref.target)) {
      nodes.push(
        <button type="button" key="rl" className="clink" onClick={() => onSelectKey(ref.target)} title={t('code.gotoMethod')}>
          {mid}<ArrowUpRight size={11} />
        </button>,
      );
    } else if (ref.kind === 'string') {
      nodes.push(
        <button type="button" key="rl" className="clink str" onClick={() => onOpenString(ref.target)} title={t('code.openStringUses')}>
          {mid}
        </button>,
      );
    } else if (ref.kind === 'label') {
      nodes.push(
        <button type="button" key="rl" className="clink lbl" onClick={() => scrollToLabel(ref.target)} title={t('code.gotoLabel')}>
          {mid}
        </button>,
      );
    } else {
      nodes.push(<span key="rl" className="tk-ref">{mid}</span>);
    }
    if (after) nodes.push(...highlightSmali(after, `p${n}b`));
  } else if (rest) {
    nodes.push(...highlightSmali(rest, `p${n}c`));
  }

  return (
    <div className="code-line">
      <span className="ln">{n}</span>
      <span className="lc">
        {lead > 0 && <span className="ind">{'\u00a0'.repeat(lead)}</span>}
        <span className="tk-mn">{mnemonic}</span>
        {rest && ' '}
        {nodes}
        {line.comment && <span className="tk-cmt">{'  # '}{line.comment}</span>}
      </span>
    </div>
  );
}

function Listing({ listing, project, onSelectKey, onOpenString }: {
  listing: MethodListing; project: Project;
  onSelectKey: (key: string) => void; onOpenString: (text: string) => void;
}) {
  const rows: ReactNode[] = [];
  let n = 0;
  listing.header.forEach((h, i) => {
    n++;
    rows.push(
      <div className="code-line" key={`h${i}`}>
        <span className="ln">{n}</span>
        <span className="lc"><span className="tk-dir">{h}</span></span>
      </div>,
    );
  });
  listing.lines.forEach((line, idx) => {
    n++;
    if (line.kind === 'label') {
      rows.push(
        <div className="code-line lbl-line" id={labelDomId(line.text)} key={`l${idx}`}>
          <span className="ln">{n}</span>
          <span className="lc"><span className="tk-lbl">{line.text}</span></span>
        </div>,
      );
    } else if (line.kind === 'directive') {
      const raw = line.text.trimStart();
      const lead = line.text.length - raw.length;
      rows.push(
        <div className="code-line" key={`d${idx}`}>
          <span className="ln">{n}</span>
          <span className="lc">
            {lead > 0 && <span className="ind">{'\u00a0'.repeat(lead)}</span>}
            <span className="tk-dir">{raw}</span>
          </span>
        </div>,
      );
    } else {
      rows.push(
        <InsnLine key={`i${idx}`} n={n} line={line} project={project} onSelectKey={onSelectKey} onOpenString={onOpenString} />,
      );
    }
  });
  listing.footer.forEach((f, i) => {
    n++;
    rows.push(
      <div className="code-line" key={`f${i}`}>
        <span className="ln">{n}</span>
        <span className="lc"><span className="tk-dir">{f}</span></span>
      </div>,
    );
  });
  return <div className="code-block">{rows}</div>;
}

function CfgView({ blocks, dex }: { blocks: CfgBlock[]; dex: DexFile }) {
  const { t } = useI18n();
  const res = useMemo(() => dexResolver(dex), [dex]);
  if (blocks.length === 0) {
    return (
      <div className="empty-panel">
        <Workflow size={22} />
        <p>{t('code.cfgEmpty')}</p>
      </div>
    );
  }
  return (
    <div className="cfg-wrap">
      <div className="cfg-legend">
        <span className="cfg-lg cfg-t-if">{t('code.cfgCondition')}</span>
        <span className="cfg-lg cfg-t-switch">switch</span>
        <span className="cfg-lg cfg-t-return">{t('code.cfgReturnThrow')}</span>
        <span className="cfg-lg cfg-t-goto">{t('code.cfgJump')}</span>
        <span className="cfg-lg cfg-t-fall">{t('code.cfgFallthrough')}</span>
      </div>
      <div className="cfg-grid">
        {blocks.map((b) => (
          <article id={`cfg-${b.pc.toString(16)}`} key={b.pc} className={`cfg-block cfg-t-${b.termKind}`}>
            <header className="cfg-block-head">
              <span className="cfg-label mono">{labelForPc(b.pc)}</span>
              <span className="cfg-range mono">0x{b.pc.toString(16).padStart(4, '0')}–0x{b.pcEnd.toString(16).padStart(4, '0')}</span>
              <span className="cfg-term" lang="en">{b.termKind}</span>
            </header>
            <div className="cfg-insns">
              {b.insns.map((insn, k) => (
                <div className="cfg-insn" key={k}>
                  <span className="cfg-pc mono">{insn.pc.toString(16).padStart(4, '0')}</span>
                  <span className="cfg-txt mono">{highlightSmali(formatSmali(insn, res), `c${b.pc}-${k}-`)}</span>
                </div>
              ))}
            </div>
            <footer className="cfg-foot">
              {b.pred.length > 0 && (
                <span className="cfg-preds">
                  <span className="cfg-arrow">←</span>
                  {b.pred.map((p, k) => (
                    <button type="button" key={k} className="cfg-chip pred" onClick={() => scrollToBlock(blocks[p].pc)}>
                      {labelForPc(blocks[p].pc)}
                    </button>
                  ))}
                </span>
              )}
              {b.succ.length > 0 ? (
                <span className="cfg-succs">
                  <span className="cfg-arrow">→</span>
                  {b.succ.map((s, k) => (
                    <button type="button" key={k} className="cfg-chip" onClick={() => scrollToBlock(blocks[s].pc)}>
                      {labelForPc(blocks[s].pc)}
                    </button>
                  ))}
                </span>
              ) : (
                <span className="cfg-succs none">{t('code.cfgExit')}</span>
              )}
            </footer>
          </article>
        ))}
      </div>
    </div>
  );
}

function XrefPanel({ project, callers, outgoing, onSelectKey, onOpenString, mode }: {
  project: Project; callers: XrefEntry[]; outgoing: XrefEntry[];
  onSelectKey: (key: string) => void; onOpenString: (text: string) => void; mode: 'method' | 'elf';
}) {
  const { t, n } = useI18n();
  const can = (key: string) => project.methods.has(key) || !!project.elf?.functionByKey.has(key);
  const callList = callers.filter((x) => x.kind === 'call');
  const outs = outgoing.filter((x) => x.kind === 'call');
  const fields = outgoing.filter((x) => x.kind === 'field');
  const strs = outgoing.filter((x) => x.kind === 'string');
  const fieldGroups = new Map<string, { label: string; count: number; addr: number }>();
  for (const x of fields) {
    const cur = fieldGroups.get(x.targetKey);
    if (cur) cur.count++;
    else fieldGroups.set(x.targetKey, { label: x.targetLabel, count: 1, addr: x.addr });
  }
  const stringGroups = new Map<string, { text: string; count: number; addr: number }>();
  for (const x of strs) {
    const cur = stringGroups.get(x.targetKey);
    if (cur) cur.count++;
    else stringGroups.set(x.targetKey, { text: x.targetKey, count: 1, addr: x.addr });
  }
  const fieldList = [...fieldGroups.values()].sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
  const stringList = [...stringGroups.values()].sort((a, b) => b.count - a.count || a.text.localeCompare(b.text));
  const totalRefs = callList.length + outs.length + fields.length + strs.length;

  return (
    <aside className="xrefs">
      <div className="xrefs-head">
        <Link2 size={14} />
        <span>{t('code.xrefTitle')}</span>
        {totalRefs > 0 && <span className="xrefs-total mono">{n(totalRefs)}</span>}
      </div>
      <div className="xrefs-scroll">
        <div className="xrefs-summary" role="note">
          <span className="xrefs-summary-label">{t('code.xrefSummary')}</span>
          <span className="xrefs-summary-grid">
            <span><b>{n(callList.length)}</b> {t('code.xrefCallers')}</span>
            <span><b>{n(outs.length)}</b> {t('code.xrefOutgoing')}</span>
            <span><b>{n(fields.length)}</b> {t('code.xrefFields')}</span>
            <span><b>{n(strs.length)}</b> {t('code.xrefStrings')}</span>
          </span>
        </div>
        <section className="xref-sec">
          <h4>{t('code.xrefCallers')} <span>{callList.length}</span></h4>
          {callList.length === 0 && (
            <p className="xref-empty">
              {mode === 'elf' ? t('code.xrefNoCallersElf') : t('code.xrefNoCallersMethod')}
            </p>
          )}
          {callList.map((x, i) => can(x.fromKey) ? (
            <button type="button" className="xref-row clickable" key={i} onClick={() => onSelectKey(x.fromKey)} title={x.fromKey}>
              <CornerDownRight size={13} className="xr-ico" />
              <span className="xr-label">{x.fromLabel}</span>
              <span className="xr-addr mono">0x{x.addr.toString(16)}</span>
            </button>
          ) : (
            <div className="xref-row" key={i} title={x.fromKey}>
              <CornerDownRight size={13} className="xr-ico" />
              <span className="xr-label">{x.fromLabel}</span>
              <span className="xr-addr mono">0x{x.addr.toString(16)}</span>
            </div>
          ))}
        </section>

        <section className="xref-sec">
          <h4>{t('code.xrefOutgoing')} <span>{outs.length}</span></h4>
          {outs.length === 0 && <p className="xref-empty">{t('code.xrefNoCalls')}</p>}
          {outs.map((x, i) => x.targetInProject ? (
            <button type="button" className="xref-row clickable" key={i} onClick={() => onSelectKey(x.targetKey)} title={x.targetKey}>
              <MoveRight size={13} className="xr-ico" />
              <span className="xr-label">{x.targetLabel}</span>
              <span className="xr-addr mono">0x{x.addr.toString(16)}</span>
            </button>
          ) : (
            <div className="xref-row ext" key={i} title={x.targetKey}>
              <MoveRight size={13} className="xr-ico" />
              <span className="xr-label">{x.targetLabel}</span>
              <ExternalLink size={11} className="xr-ext" />
            </div>
          ))}
        </section>

        {fieldList.length > 0 && (
          <section className="xref-sec">
            <h4>{t('code.xrefFields')} <span>{fields.length}</span></h4>
            {fieldList.map((x, i) => (
              <div className="xref-row static" key={i} title={x.label}>
                <span className="xr-kind">F</span>
                <span className="xr-label">{x.label}</span>
                {x.count > 1 && <span className="xr-count">×{x.count}</span>}
                <span className="xr-addr mono">0x{x.addr.toString(16)}</span>
              </div>
            ))}
          </section>
        )}

        {stringList.length > 0 && (
          <section className="xref-sec">
            <h4>{t('code.xrefStrings')} <span>{strs.length}</span></h4>
            {stringList.map((x, i) => (
              <button type="button" className="xref-row str clickable" key={i} onClick={() => onOpenString(x.text)} title={x.text}>
                <span className="xr-str mono">{`"${x.text}"`}</span>
                {x.count > 1 && <span className="xr-count">×{x.count}</span>}
                <span className="xr-addr mono">0x{x.addr.toString(16)}</span>
              </button>
            ))}
          </section>
        )}
      </div>
    </aside>
  );
}

const ACTION_KEYS: Record<ActionCategory, MessageKey> = {
  webview: 'code.action.webview',
  network: 'code.action.network',
  fileRead: 'code.action.fileRead',
  fileWrite: 'code.action.fileWrite',
  prefs: 'code.action.prefs',
  database: 'code.action.database',
  crypto: 'code.action.crypto',
  reflection: 'code.action.reflection',
  shell: 'code.action.shell',
  deviceId: 'code.action.deviceId',
  location: 'code.action.location',
  clipboard: 'code.action.clipboard',
  logging: 'code.action.logging',
  intent: 'code.action.intent',
  threading: 'code.action.threading',
  serialization: 'code.action.serialization',
  native: 'code.action.native',
  ui: 'code.action.ui',
  convert: 'code.action.convert',
  text: 'code.action.text',
  collection: 'code.action.collection',
  time: 'code.action.time',
};

function compactList(values: string[], limit: number): string {
  if (values.length <= limit) return values.join(' · ');
  return `${values.slice(0, limit).join(' · ')} +${values.length - limit}`;
}

function formatCallList(calls: SummaryCall[]): string {
  return compactList(calls.map((c) => (c.count > 1 ? `${c.label} ×${c.count}` : c.label)), 4);
}

function snippet(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

const SEVERITY_KEYS: Record<SignalSeverity, MessageKey> = {
  high: 'code.summary.severity.high',
  suspicious: 'code.summary.severity.suspicious',
  caution: 'code.summary.severity.caution',
};

const LEAD_KEYS: Record<SignalSeverity, MessageKey> = {
  high: 'code.summary.leadHigh',
  suspicious: 'code.summary.leadSuspicious',
  caution: 'code.summary.leadCaution',
};

const CHAIN_STEP_KEYS: Record<BehaviorChainStepKind, MessageKey> = {
  source: 'code.chain.source',
  decode: 'code.chain.decode',
  network: 'code.chain.network',
  file: 'code.chain.file',
  execute: 'code.chain.execute',
  persist: 'code.chain.persist',
  exfil: 'code.chain.exfil',
  ui: 'code.chain.ui',
};

export function MethodSummaryCard({ summary, onJumpEvidence }: {
  summary: MethodSummary;
  onJumpEvidence?: (evidence: string) => Promise<boolean> | boolean;
}) {
  const { t, n, locale } = useI18n();
  const signals = summary.signals;
  const [jumpNote, setJumpNote] = useState<{ key: string; ok: boolean; token: string } | null>(null);
  const jumpTimerRef = useRef<number | null>(null);
  useEffect(() => () => {
    if (jumpTimerRef.current !== null) window.clearTimeout(jumpTimerRef.current);
  }, []);
  const runEvidenceJump = (key: string, evidence: string) => {
    if (!onJumpEvidence || !evidence) return;
    void Promise.resolve(onJumpEvidence(evidence)).then((ok) => {
      setJumpNote({ key, ok, token: evidence });
      if (jumpTimerRef.current !== null) window.clearTimeout(jumpTimerRef.current);
      jumpTimerRef.current = window.setTimeout(() => setJumpNote(null), 2600);
    });
  };
  const topSeverity: SignalSeverity | null = signals[0]?.severity ?? null;
  const covered = new Set(signals.flatMap((signal) => signal.covers));
  const otherCategories = summary.categories.filter((category) => !covered.has(category));
  const otherPhrases = otherCategories.slice(0, 6).map((category) => t(ACTION_KEYS[category]));
  const otherText = compactList(otherPhrases, 6);

  let lead: string;
  if (topSeverity) {
    const group: MethodSignal[] = signals.filter((signal) => signal.severity === topSeverity);
    const titles = group.slice(0, 3).map((signal) => signal.title[locale]);
    const titleText = group.length > 3 ? `${titles.join(', ')} +${n(group.length - 3)}` : titles.join(', ');
    lead = t(LEAD_KEYS[topSeverity], { count: n(group.length), titles: titleText });
    if (summary.kind === 'constructor') lead = `${t('code.summary.leadCtor', { className: summary.className })} ${lead}`;
    else if (summary.kind === 'static-init') lead = `${t('code.summary.leadStatic')} ${lead}`;
  } else if (summary.categories.length > 0) {
    const phrases = summary.categories.slice(0, 6).map((category) => t(ACTION_KEYS[category]));
    const actions = phrases.length <= 1
      ? (phrases[0] ?? '')
      : `${phrases.slice(0, -1).join(', ')}${locale === 'tr' ? ' ve ' : ' and '}${phrases[phrases.length - 1]}`;
    if (summary.kind === 'constructor') lead = t('code.summary.leadCtorActions', { className: summary.className, actions });
    else if (summary.kind === 'static-init') lead = t('code.summary.leadStaticActions', { actions });
    else lead = t('code.summary.leadActions', { actions });
  } else if (summary.kind === 'constructor') {
    lead = t('code.summary.leadCtor', { className: summary.className });
  } else if (summary.kind === 'static-init') {
    lead = t('code.summary.leadStatic');
  } else {
    lead = t('code.summary.leadFallback');
  }

  const returns = summary.returnType === 'void'
    ? t('code.summary.returnVoid')
    : summary.returnPoints === 1 && summary.returnValues.length === 1
      ? t('code.summary.returnExpr', { type: summary.returnType, expr: summary.returnValues[0] })
      : summary.returnPoints > 0
        ? t('code.summary.returnTypeCount', { type: summary.returnType, count: n(summary.returnPoints) })
        : t('code.summary.returnTypeNone', { type: summary.returnType });

  const flowParts: string[] = [];
  if (summary.branches > 0) flowParts.push(`if ×${summary.branches}`);
  if (summary.loops > 0) flowParts.push(`while ×${summary.loops}`);
  if (summary.switches > 0) flowParts.push(`switch ×${summary.switches}`);
  if (summary.handlers > 0) flowParts.push(`catch ×${summary.handlers}`);
  if (summary.throws > 0) flowParts.push(`throw ×${summary.throws}`);
  if (summary.returnPoints > 0) flowParts.push(`return ×${summary.returnPoints}`);
  const flow = flowParts.length > 0 ? flowParts.join(' · ') : t('code.summary.flowLinear');

  const usesApi = summary.apiCalls.length > 0;
  const calls = usesApi ? summary.apiCalls : summary.projectCalls;
  const callLabel = usesApi ? t('code.summary.factApi') : t('code.summary.factCalls');
  const fields = compactList(summary.fields.map((field) => field.label), 4);
  const unusedParams = compactList(
    summary.params.filter((param) => !param.used).map((param) => `${param.type} ${param.name}`), 3,
  );
  const literals = compactList(summary.literals.map((literal) => `"${snippet(literal, 28)}"`), 3);

  return (
    <details className="method-summary" open>
      <summary className="method-summary-head">
        <Sparkles size={13} />
        <span>{t('code.summary.title')}</span>
        <span className="method-summary-tag">{t('code.summary.tag')}</span>
        {topSeverity && (
          <span className={`method-summary-risk sev-${topSeverity}`}>{t(SEVERITY_KEYS[topSeverity])}</span>
        )}
        <ChevronDown size={14} className="method-summary-chev" />
      </summary>
      <p className="method-summary-lead">{lead}</p>
      {summary.chains.length > 0 && (
        <div className="method-chains">
          <div className="method-chains-title">{t('code.summary.chains')}</div>
          {summary.chains.map((chain) => (
            <div className={`method-chain sev-${chain.severity}`} key={chain.id}>
              <div className="method-chain-head">
                <span className={`method-signal-badge sev-${chain.severity}`}>{t(SEVERITY_KEYS[chain.severity])}</span>
                <span className="method-chain-title">{chain.title[locale]}</span>
              </div>
              <ol className="method-chain-steps">
                {chain.steps.map((step, i) => (
                  <li className={`method-chain-step kind-${step.kind}`} key={i}>
                    <span className="method-chain-kind">{t(CHAIN_STEP_KEYS[step.kind])}</span>
                    <span className="method-chain-step-main">
                      <span className="method-chain-step-label">{step.label[locale]}</span>
                      {step.evidence.length > 0 && (
                        <span className="method-chain-step-evidence mono">{compactList(step.evidence, 2)}</span>
                      )}
                    </span>
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </div>
      )}
      {signals.length > 0 && (
        <ul className="method-signals">
          {signals.map((signal) => (
            <li className={`method-signal sev-${signal.severity}`} key={signal.id}>
              <div className="method-signal-head">
                <span className={`method-signal-badge sev-${signal.severity}`}>{t(SEVERITY_KEYS[signal.severity])}</span>
                <span className="method-signal-title">{signal.title[locale]}</span>
              </div>
              <p className="method-signal-detail">{signal.detail[locale]}</p>
              {signal.evidence.length > 0 && (
                <div className="method-signal-evidence mono">
                  {signal.evidence.map((item, i) => {
                    const key = `${signal.id}:${i}`;
                    return (
                      <span className="evidence-item" key={key}>
                        {i > 0 && <span className="evidence-sep"> · </span>}
                        {onJumpEvidence ? (
                          <button
                            type="button"
                            className="evidence-token"
                            title={t('code.summary.jumpHint')}
                            onClick={() => runEvidenceJump(key, item)}
                          >
                            {item}
                          </button>
                        ) : item}
                      </span>
                    );
                  })}
                  {jumpNote && jumpNote.key.startsWith(`${signal.id}:`) && (
                    <span className={`evidence-jump-note ${jumpNote.ok ? 'ok' : 'missing'}`}>
                      {jumpNote.ok ? t('code.summary.jumped') : t('code.summary.jumpMissing', { token: snippet(jumpNote.token, 26) })}
                    </span>
                  )}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      <dl className="method-summary-facts">
        <div><dt>{t('code.summary.factReturns')}</dt><dd className="mono">{returns}</dd></div>
        <div><dt>{t('code.summary.factFlow')}</dt><dd className="mono">{flow}</dd></div>
        {otherText && <div><dt>{t('code.summary.factAlso')}</dt><dd>{otherText}</dd></div>}
        {calls.length > 0 && <div><dt>{callLabel}</dt><dd className="mono">{formatCallList(calls)}</dd></div>}
        {fields && <div><dt>{t('code.summary.factFields')}</dt><dd className="mono">{fields}</dd></div>}
        {unusedParams && <div><dt>{t('code.summary.factUnusedParams')}</dt><dd className="mono">{unusedParams}</dd></div>}
        {literals && <div><dt>{t('code.summary.factLiterals')}</dt><dd className="mono">{literals}</dd></div>}
      </dl>
      <p className="method-summary-note">{t('code.summary.note')}</p>
    </details>
  );
}

function MethodCode({ project, info, onSelectKey, onOpenString, onOpenSettings }: {
  project: Project; info: MethodInfo; onSelectKey: (key: string) => void; onOpenString: (text: string) => void; onOpenSettings: () => void;
}) {
  const { t, n } = useI18n();
  const aiInsight = useCodeAiInsight(project, info.key);
  const dex = project.dexes.find((d) => d.index === info.dexIndex) ?? project.dexes[0];
  const [tab, setTab] = useState<'decompiler' | 'disasm' | 'cfg' | 'graph'>('decompiler');
  const decomp = useMemo(() => decompileMethod(dex, info.method), [dex, info.method]);
  const listing = useMemo(() => buildMethodListing(dex, info.method), [dex, info.method]);
  const code = useMemo(() => getMethodCode(dex, info.method), [dex, info.method]);
  const blocks = useMemo(() => (tab === 'cfg' && code ? computeCfg(code) : []), [tab, code]);
  const flags = accessFlagNames(info.method.access, 'method').filter((f) => f !== 'constructor');
  const summary = useMemo(() => {
    if (!info.hasCode) return null;
    return summarizeMethod(dex, info.method, decomp, project.xrefs.byFrom.get(info.key) ?? []);
  }, [dex, info.method, decomp, info.hasCode, info.key, project.xrefs]);
  const decryptFlows = useMemo(
    () => (info.hasCode ? traceDecryptFlows(dex, info.method) : []),
    [dex, info.method, info.hasCode],
  );
  const isNative = (info.method.access & 0x100) !== 0;
  const jniDynamic = isNative ? hasDynamicJniRegistration({ xrefs: project.xrefs, strings: project.strings }) : false;
  const expectedSymbols = useMemo(
    () => (isNative ? expectedJniSymbols(info.className, info.method.name, info.method.proto.params) : []),
    [isNative, info.className, info.method],
  );

  const plainDecomp = useMemo(
    () => [decomp.signature, ...decomp.lines.map((l) => `${'  '.repeat(l.depth)}${l.text}`)].join('\n'),
    [decomp],
  );
  const plainListing = useMemo(
    () => [...listing.header, ...listing.lines.map((l) => l.text), ...listing.footer].join('\n'),
    [listing],
  );
  const getCopyText = (): string => {
    if (tab === 'decompiler') return plainDecomp;
    if (tab === 'disasm') return plainListing;
    if (tab === 'graph') {
      const graph = buildCallGraph(project.xrefs, info.key, info.label, { depth: 2 });
      return [
        `Call graph: ${graph.root.label}`,
        ...graph.edges.map((e) => `${e.from} -> ${e.to}${e.count > 1 ? ` x${e.count}` : ''}`),
      ].join('\n');
    }
    const res = dexResolver(dex);
    return blocks.map((b) => {
      const succ = b.succ.map((s) => labelForPc(blocks[s].pc)).join(', ');
      return `${labelForPc(b.pc)}:\n${b.insns.map((i) => `    ${formatSmali(i, res)}`).join('\n')}\n    -> [${succ}]`;
    }).join('\n\n');
  };

  const highlightEvidenceLine = (token: string): boolean => {
    const needle = token.trim().toLowerCase();
    if (needle.length < 2) return false;
    const lines = document.querySelectorAll<HTMLElement>('.code-main .code-line');
    for (const line of lines) {
      const text = (line.textContent ?? '').toLowerCase();
      if (!text.includes(needle)) continue;
      line.classList.add('evidence-hit');
      line.scrollIntoView({ behavior: 'smooth', block: 'center' });
      window.setTimeout(() => line.classList.remove('evidence-hit'), 2400);
      return true;
    }
    return false;
  };

  const evidenceTokens = (evidence: string): string[] => {
    const raw = evidence.trim();
    const out: string[] = [];
    const push = (value: string) => {
      const token = value.trim().replace(/^"+|"+$/g, '').replace(/…$/, '').trim();
      if (token.length >= 2 && !out.includes(token)) out.push(token);
    };
    for (const part of raw.split('→')) push(part);
    push(raw);
    const paren = raw.indexOf('(');
    if (paren > 1) push(raw.slice(0, paren));
    return out;
  };

  const jumpToEvidence = async (evidence: string): Promise<boolean> => {
    const tokens = evidenceTokens(evidence);
    if (tokens.length === 0) return false;
    for (const token of tokens) if (highlightEvidenceLine(token)) return true;
    const anyToken = (text: string): boolean => {
      const lower = text.toLowerCase();
      return tokens.some((token) => lower.includes(token.toLowerCase()));
    };
    const waitForView = (): Promise<void> => new Promise((resolve) => window.setTimeout(resolve, 90));
    if (anyToken(plainDecomp)) {
      if (tab !== 'decompiler') { setTab('decompiler'); await waitForView(); }
      return tokens.some((token) => highlightEvidenceLine(token));
    }
    if (anyToken(plainListing)) {
      if (tab !== 'disasm') { setTab('disasm'); await waitForView(); }
      return tokens.some((token) => highlightEvidenceLine(token));
    }
    return false;
  };

  const callers = project.xrefs.byTarget.get(info.key) ?? [];
  const outgoing = project.xrefs.byFrom.get(info.key) ?? [];

  return (
    <>
      <div className="code-header">
        <div className="code-head-main">
          <div className="crumbs">
            <span>{info.packageName || '—'}</span>
            <span className="crumb-sep">/</span>
            <span className="mono">{info.className}</span>
            <span className="crumb-sep">/</span>
            <span className="mono crumb-cur">{info.method.name}</span>
          </div>
          <h2 className="code-title mono">{highlightJava(decomp.signature, 'title')}</h2>
          <div className="badge-row">
            <span className="badge badge-violet"><SquareFunction size={11} /> {t('code.badgeMethod')}</span>
            {flags.map((f) => <span className="badge badge-dim" key={f}>{f}</span>)}
            <span className="badge badge-dim">{info.dexName}</span>
            {info.hasCode && <span className="badge badge-dim">{t('code.badgeArgs', { count: n(info.argCount) })}</span>}
            {!info.hasCode && <span className="badge badge-warn">{t('code.noCode')}</span>}
          </div>
        </div>
        <div className="code-actions">
          <ExportButton getText={getCopyText} fileName={`${info.className}.${info.method.name}`} />
          <CopyButton getText={getCopyText} />
        </div>
      </div>

      <div className="tabs code-tabs" role="tablist" aria-label={t('code.codeTabsLabel')}>
        <button type="button" role="tab" aria-selected={tab === 'decompiler'} className={`tab${tab === 'decompiler' ? ' active' : ''}`} onClick={() => setTab('decompiler')}>
          <Sparkles size={14} /> {t('code.tabDecompiled')}
        </button>
        <button type="button" role="tab" aria-selected={tab === 'disasm'} className={`tab${tab === 'disasm' ? ' active' : ''}`} onClick={() => setTab('disasm')}>
          <Binary size={14} /> Disassembly
        </button>
        <button type="button" role="tab" aria-selected={tab === 'cfg'} className={`tab${tab === 'cfg' ? ' active' : ''}`} onClick={() => setTab('cfg')} disabled={!code}>
          <Workflow size={14} /> CFG
          {code && <span className="tab-count">{computeCfgSafe(code).length}</span>}
        </button>
        <button type="button" role="tab" aria-selected={tab === 'graph'} className={`tab${tab === 'graph' ? ' active' : ''}`} onClick={() => setTab('graph')}>
          <GitBranch size={14} /> {t('code.graph.tab')}
          <span className="tab-count">{n(new Set([...(project.xrefs.byTarget.get(info.key) ?? []), ...(project.xrefs.byFrom.get(info.key) ?? [])].filter((x) => x.kind === 'call').map((x) => (x.fromKey === info.key ? x.targetKey : x.fromKey))).size)}</span>
        </button>
      </div>

      <div className="code-layout">
        <div className="code-main">
          {tab === 'decompiler' && (
            <div className="code-scroll">
              {isNative && (
                <JniCard side="dex" className={info.className} methodName={info.method.name} expectedSymbols={expectedSymbols} dynamicRegistration={jniDynamic} />
              )}
              {summary && <MethodSummaryCard key={info.key} summary={summary} onJumpEvidence={jumpToEvidence} />}
              {info.hasCode && <CodeAiInsightPanel ai={aiInsight} onOpenSettings={onOpenSettings} />}
              <DecryptFlowCard flows={decryptFlows} />
              {decomp.warnings.length > 0 && (
                <div className="code-note"><Info size={13} /> {decomp.warnings.join(' ')}</div>
              )}
              <DecompCode result={decomp} project={project} onSelectKey={onSelectKey} />
            </div>
          )}
          {tab === 'disasm' && (
            <div className="code-scroll">
              {isNative && (
                <JniCard side="dex" className={info.className} methodName={info.method.name} expectedSymbols={expectedSymbols} dynamicRegistration={jniDynamic} />
              )}
              {info.hasCode && <CodeAiInsightPanel ai={aiInsight} onOpenSettings={onOpenSettings} />}
              <Listing listing={listing} project={project} onSelectKey={onSelectKey} onOpenString={onOpenString} />
            </div>
          )}
          {tab === 'cfg' && (
            <div className="code-scroll cfg-scroll">
              <CfgView blocks={blocks} dex={dex} />
            </div>
          )}
          {tab === 'graph' && (
            <div className="code-scroll">
              <CallGraphView project={project} rootKey={info.key} rootLabel={info.label} onSelectKey={onSelectKey} />
            </div>
          )}
        </div>
        <XrefPanel
          project={project}
          callers={callers}
          outgoing={outgoing}
          onSelectKey={onSelectKey}
          onOpenString={onOpenString}
          mode="method"
        />
      </div>
    </>
  );
}

function computeCfgSafe(code: NonNullable<ReturnType<typeof getMethodCode>>): CfgBlock[] {
  try { return computeCfg(code); } catch { return []; }
}

const ELF_TERM_CLASS: Record<ElfCfgTermKind, string> = {
  return: 'cfg-t-return',
  jump: 'cfg-t-goto',
  cond: 'cfg-t-if',
  fall: 'cfg-t-fall',
  exit: 'cfg-t-switch',
};

function scrollToElfBlock(addr: number): void {
  document.getElementById(`elfcfg-${addr.toString(16)}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

function ElfCode({ project, fn, onSelectKey, onShowHex, onOpenSettings }: {
  project: Project; fn: ElfFunction; onSelectKey: (key: string) => void; onShowHex: (offset: number, len?: number) => void; onOpenSettings: () => void;
}) {
  const { t, n } = useI18n();
  const aiInsight = useCodeAiInsight(project, fn.key);
  const elf = project.elf!;
  const [lines, setLines] = useState<AnnotatedInsn[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [tab, setTab] = useState<'disasm' | 'cfg' | 'pseudo' | 'graph'>('disasm');

  useEffect(() => {
    let alive = true;
    setLines(null);
    setFailed(false);
    setTab('disasm');
    disassembleElfFunction(project.bytes, elf, fn)
      .then((r) => { if (alive) setLines(r); })
      .catch(() => { if (alive) { setLines([]); setFailed(true); } });
    return () => { alive = false; };
  }, [project.bytes, elf, fn]);

  const arch: ArchKey = fn.thumb ? 'thumb' : (elf.arch ?? 'x86-64');
  const blocks = useMemo(
    () => (lines && lines.length > 0 ? buildElfCfg(lines, arch, 2000) : []),
    [lines, arch],
  );
  const pseudo = useMemo(
    () => elfPseudoCode(fn.name || `sub_${fn.addr.toString(16)}`, blocks),
    [fn, blocks],
  );

  const elfSummary = useMemo(() => summarizeElfFunction(project, fn), [project, fn]);
  const jni = useMemo(() => (isJniSymbol(fn.name) ? decodeJniSymbol(fn.name) : null), [fn.name]);
  const jniDynamic = jni ? hasDynamicJniRegistration({ xrefs: project.xrefs, strings: project.strings }) : false;
  const extras = (
    <>
      <ElfSummaryCard summary={elfSummary} />
      <CodeAiInsightPanel ai={aiInsight} onOpenSettings={onOpenSettings} />
      {jni && (
        <JniCard
          side="elf"
          className={jni.className}
          methodName={jni.methodName}
          expectedSymbols={[fn.name]}
          {...(jni.overload ? { overload: jni.overload } : {})}
          dynamicRegistration={jniDynamic}
        />
      )}
    </>
  );

  const callers = project.xrefs.byTarget.get(fn.key) ?? [];
  const outgoing = project.xrefs.byFrom.get(fn.key) ?? [];
  const codeOff = elfVaddrToOffset(elf, fn.addr);
  const addrHex = (value: number) => value.toString(16).padStart(4, '0');
  const disasmText = (): string => (lines ?? []).map((l) =>
    `${addrHex(l.address)}  ${l.bytesHex.padEnd(26)}  ${l.mnemonic} ${l.opStr}${l.comment ? `  ${l.comment}` : ''}`).join('\n');
  const cfgText = (): string => blocks.map((b) => {
    const succ = b.succ.map((idx) => (blocks[idx] ? `L_${blocks[idx].addr.toString(16)}` : '?')).join(', ');
    return `L_${b.addr.toString(16)}:\n${b.insns.map((i) => `    ${addrHex(i.address)}  ${i.mnemonic} ${i.opStr}`).join('\n')}\n    -> [${succ}]`;
  }).join('\n\n');
  const rootLabel = fn.name || `sub_${fn.addr.toString(16)}`;
  const getCopyText = (): string => {
    if (tab === 'disasm') return disasmText();
    if (tab === 'cfg') return cfgText();
    if (tab === 'graph') {
      const graph = buildCallGraph(project.xrefs, fn.key, rootLabel, { depth: 2 });
      return [
        `Call graph: ${graph.root.label}`,
        ...graph.edges.map((e) => `${e.from} -> ${e.to}${e.count > 1 ? ` x${e.count}` : ''}`),
      ].join('\n');
    }
    return pseudo.join('\n');
  };
  const baseName = rootLabel.replace(/[^A-Za-z0-9._-]+/g, '_');

  return (
    <>
      <div className="code-header">
        <div className="code-head-main">
          <div className="crumbs">
            <span>{project.formatLabel}</span>
            <span className="crumb-sep">/</span>
            <span className="mono">{fn.section ?? '.text'}</span>
            <span className="crumb-sep">/</span>
            <span className="mono crumb-cur">{fn.name || `sub_${fn.addr.toString(16)}`}</span>
          </div>
          <h2 className="code-title mono">{fn.name || `sub_${fn.addr.toString(16)}`}</h2>
          <div className="badge-row">
            <span className="badge badge-green"><Code2 size={11} /> {t('code.badgeFunction')}</span>
            {fn.exported ? <span className="badge badge-amber">exported</span> : <span className="badge badge-dim">local</span>}
            <span className="badge badge-dim">{fn.source === 'both' ? '.symtab + .dynsym' : fn.source === 'dynsym' ? '.dynsym' : '.symtab'}</span>
            <span className="badge badge-dim mono">0x{fn.addr.toString(16)}</span>
            <span className="badge badge-dim">{fn.size} B</span>
            <span className="badge badge-dim">{elfArchLabel(elf, fn)}</span>
          </div>
        </div>
        <div className="code-actions">
          {codeOff !== undefined && (
            <button type="button" className="btn btn-small" onClick={() => onShowHex(codeOff, fn.size)}>
              <Binary size={13} /> Hex
            </button>
          )}
          <ExportButton getText={getCopyText} fileName={baseName} disabled={lines === null || lines.length === 0} />
          <CopyButton getText={getCopyText} />
        </div>
      </div>

      <div className="tabs code-tabs" role="tablist" aria-label={t('code.codeTabsLabel')}>
        <button type="button" role="tab" aria-selected={tab === 'disasm'} className={`tab${tab === 'disasm' ? ' active' : ''}`} onClick={() => setTab('disasm')}>
          <Binary size={14} /> {t('code.tabDisasm')}
        </button>
        <button type="button" role="tab" aria-selected={tab === 'cfg'} className={`tab${tab === 'cfg' ? ' active' : ''}`} onClick={() => setTab('cfg')} disabled={lines === null || lines.length === 0}>
          <Workflow size={14} /> {t('code.tabCfg')}
          {lines !== null && blocks.length > 0 && <span className="tab-count">{n(blocks.length)}</span>}
        </button>
        <button type="button" role="tab" aria-selected={tab === 'pseudo'} className={`tab${tab === 'pseudo' ? ' active' : ''}`} onClick={() => setTab('pseudo')} disabled={lines === null || lines.length === 0}>
          <Sparkles size={14} /> {t('code.tabPseudo')}
        </button>
        <button type="button" role="tab" aria-selected={tab === 'graph'} className={`tab${tab === 'graph' ? ' active' : ''}`} onClick={() => setTab('graph')}>
          <GitBranch size={14} /> {t('code.graph.tab')}
        </button>
      </div>

      <div className="code-layout">
        <div className="code-main">
          {tab === 'disasm' && (
            <div className="code-scroll asm-scroll">
              {extras}
              {lines === null && (
                <div className="loading-box">
                  <Loader2 size={18} className="spin" />
                  <span>{t('code.elfLoading')}</span>
                </div>
              )}
              {lines !== null && failed && (
                <div className="warn-box in-code">
                  <Info size={15} />
                  <div>
                    <strong>{t('code.elfFailedTitle')}</strong>
                    <p>{t('code.elfFailedBody')}</p>
                  </div>
                </div>
              )}
              {lines !== null && !failed && lines.length === 0 && (
                <div className="empty-panel">
                  <Info size={22} />
                  <p>{t('code.elfEmptyTitle')}</p>
                  <span>{t('code.elfEmptyBody')}</span>
                </div>
              )}
              {lines !== null && lines.length > 0 && (
                <div className="asm-block">
                  {lines.map((l, i) => (
                    <div className="asm-row" key={i}>
                      <span className="asm-addr">{addrHex(l.address)}</span>
                      <span className="asm-bytes">{l.bytesHex}</span>
                      <span className="asm-mn">{l.mnemonic}</span>
                      <span className="asm-ops">{l.opStr}</span>
                      {l.comment && (l.targetKey ? (
                        <span className="asm-cmt">
                          <span className="cmt-semi">;</span>{' '}
                          <button type="button" className="clink" onClick={() => onSelectKey(l.targetKey!)} title={t('code.gotoFunction')}>
                            {l.targetLabel ?? l.comment.replace(/^;\s*/, '')}<ArrowUpRight size={11} />
                          </button>
                        </span>
                      ) : (
                        <span className="asm-cmt">{l.comment}</span>
                      ))}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
          {tab === 'cfg' && (
            <div className="code-scroll cfg-scroll">
              {extras}
              {blocks.length === 0 ? (
                <div className="empty-panel">
                  <Info size={22} />
                  <p>{t('code.elfCfgEmpty')}</p>
                </div>
              ) : (
                <div className="cfg-grid">
                  {blocks.map((b) => (
                    <article id={`elfcfg-${b.addr.toString(16)}`} key={b.addr} className={`cfg-block ${ELF_TERM_CLASS[b.termKind]}`}>
                      <header className="cfg-block-head">
                        <span className="cfg-label mono">L_{b.addr.toString(16)}</span>
                        <span className="cfg-range mono">0x{b.addr.toString(16)}–0x{b.endAddr.toString(16)}</span>
                        <span className="cfg-term" lang="en">{b.termKind}</span>
                      </header>
                      <div className="cfg-insns">
                        {b.insns.map((insn, k) => (
                          <div className="cfg-insn" key={k}>
                            <span className="cfg-pc mono">{insn.address.toString(16).padStart(4, '0')}</span>
                            <span className="cfg-txt mono">{insn.mnemonic} {insn.opStr}</span>
                          </div>
                        ))}
                      </div>
                      <footer className="cfg-foot">
                        {b.preds.length > 0 && (
                          <span className="cfg-preds">
                            <span className="cfg-arrow">←</span>
                            {b.preds.slice(0, 6).map((p) => (
                              <button type="button" key={p} className="cfg-chip pred" onClick={() => scrollToElfBlock(blocks[p].addr)}>L_{blocks[p].addr.toString(16)}</button>
                            ))}
                          </span>
                        )}
                        {b.succ.length > 0 ? (
                          <span className="cfg-succs">
                            <span className="cfg-arrow">→</span>
                            {b.succ.slice(0, 6).map((s) => (
                              <button type="button" key={s} className="cfg-chip" onClick={() => scrollToElfBlock(blocks[s].addr)}>L_{blocks[s].addr.toString(16)}</button>
                            ))}
                          </span>
                        ) : <span className="cfg-succs none">{t('code.cfgExit')}</span>}
                      </footer>
                    </article>
                  ))}
                </div>
              )}
            </div>
          )}
          {tab === 'graph' && (
            <div className="code-scroll">
              <CallGraphView project={project} rootKey={fn.key} rootLabel={rootLabel} onSelectKey={onSelectKey} />
            </div>
          )}
          {tab === 'pseudo' && (
            <div className="code-scroll">
              {extras}
              <p className="muted-note"><Info size={13} /> {t('code.elfPseudoNote')}</p>
              <pre className="pseudo-pre">{pseudo.join('\n')}</pre>
            </div>
          )}
        </div>
        <XrefPanel
          project={project}
          callers={callers}
          outgoing={outgoing}
          onSelectKey={onSelectKey}
          onOpenString={() => undefined}
          mode="elf"
        />
      </div>
    </>
  );
}

function elfArchLabel(elf: NonNullable<Project['elf']>, fn: ElfFunction): string {
  if (fn.thumb) return 'Thumb';
  const machine = elf.machineLabel;
  return `${machine} · ${elf.bits}-bit`;
}

function CodeEmpty({ project }: { project: Project }) {
  const { t } = useI18n();
  if (project.format === 'raw') {
    return (
      <div className="view code-empty-view">
        <div className="empty-panel big">
          <Binary size={26} />
          <h2>{t('code.emptyRawTitle')}</h2>
          <p>{t('code.emptyRawBody')}</p>
        </div>
      </div>
    );
  }
  const isElf = project.format === 'elf';
  return (
    <div className="view code-empty-view">
      <div className="empty-panel big">
        <Code2 size={26} />
        <h2>{isElf ? t('code.emptySelectFunction') : t('code.emptySelectMethod')}</h2>
        <p>
          {t('code.emptyHintIntro')} <strong>{t('code.emptyHintTree')}</strong>{isElf ? t('code.emptyHintOpenFunction') : t('code.emptyHintOpenMethod')}{' '}
          <strong>{t('code.emptyHintSearch')}</strong> {t('code.emptyHintAfterSearch')} <kbd>Ctrl</kbd> + <kbd>K</kbd>).
        </p>
        <ul className="empty-tips">
          {isElf ? (
            <>
              <li>{t('code.emptyTipElfCalls')}</li>
              <li>{t('code.emptyTipElfRip')}</li>
              <li>{t('code.emptyTipElfOverview')}</li>
            </>
          ) : (
            <>
              <li>{t('code.emptyTipDexDecomp')}</li>
              <li>{t('code.emptyTipDexDisasm')}</li>
              <li>{t('code.emptyTipDexXrefs')}</li>
            </>
          )}
        </ul>
      </div>
    </div>
  );
}

export default function CodeView({ project, selectedKey, onSelectKey, onOpenString, onShowHex, onOpenSettings }: Props) {
  const info = selectedKey ? project.methods.get(selectedKey) : undefined;
  if (info) {
    return (
      <div className="view code-view">
        <MethodCode key={info.key} project={project} info={info} onSelectKey={onSelectKey} onOpenString={onOpenString} onOpenSettings={onOpenSettings} />
      </div>
    );
  }
  const fn = selectedKey ? project.elf?.functionByKey.get(selectedKey) : undefined;
  if (fn && project.elf) {
    return (
      <div className="view code-view">
        <ElfCode key={fn.key} project={project} fn={fn} onSelectKey={onSelectKey} onShowHex={onShowHex} onOpenSettings={onOpenSettings} />
      </div>
    );
  }
  if (project.format === 'raw') {
    return (
      <div className="view code-view">
        <RawDisasm key={project.id} project={project} />
      </div>
    );
  }
  return <CodeEmpty project={project} />;
}
