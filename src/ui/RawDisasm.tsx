import { useEffect, useState } from 'react';
import { Binary, Info } from 'lucide-react';
import type { Project } from '../core/analyze';
import { formatBytes } from '../core/analyze';
import { disasm, type ArchKey } from '../core/capstone';
import { useI18n } from '../i18n';

const ARCHS: ArchKey[] = ['x86-64', 'x86', 'arm64', 'arm', 'thumb', 'riscv64', 'riscv32', 'mips32', 'mips64'];
const DEFAULT_LENGTH = 256;
const MAX_LENGTH = 4096;

interface DisasmRow {
  address: number;
  size: number;
  bytes: Uint8Array;
  mnemonic: string;
  opStr: string;
}

function parseHexOrNull(text: string): number | null {
  const cleaned = text.trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{1,8}$/.test(cleaned)) return null;
  const value = Number.parseInt(cleaned, 16);
  return Number.isFinite(value) && value >= 0 ? value : null;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0') + ' ';
  return out.trim();
}

/** Manual architecture selection and Capstone disassembly for files analyzed as raw data. */
export default function RawDisasm({ project }: { project: Project }) {
  const { t, n } = useI18n();
  const [arch, setArch] = useState<ArchKey>('x86-64');
  const [offsetText, setOffsetText] = useState('0');
  const [lengthText, setLengthText] = useState(String(DEFAULT_LENGTH));
  const [rows, setRows] = useState<DisasmRow[] | null>(null);
  const [failed, setFailed] = useState(false);
  const bytes = project.bytes;
  const offset = parseHexOrNull(offsetText);
  const parsedLength = Number.parseInt(lengthText, 10);
  const length = Number.isFinite(parsedLength) ? Math.min(MAX_LENGTH, Math.max(1, parsedLength)) : DEFAULT_LENGTH;
  const invalid = offset === null;

  useEffect(() => {
    if (offset === null) {
      setRows(null);
      setFailed(false);
      return undefined;
    }
    let alive = true;
    const start = Math.min(bytes.length, offset);
    const len = Math.max(0, Math.min(length, bytes.length - start));
    setRows(null);
    setFailed(false);
    if (len === 0) {
      setRows([]);
      return () => { alive = false; };
    }
    disasm(bytes.subarray(start, start + len), start, arch, 400)
      .then((insns) => {
        if (alive) {
          setRows(insns.map((i) => ({ address: i.address, size: i.size, bytes: i.bytes, mnemonic: i.mnemonic, opStr: i.opStr })));
        }
      })
      .catch(() => {
        if (alive) {
          setRows([]);
          setFailed(true);
        }
      });
    return () => { alive = false; };
  }, [bytes, arch, offset, length]);

  const startAddr = offset ?? 0;
  return (
    <>
      <div className="code-header">
        <div className="code-head-main">
          <div className="crumbs">
            <span>{project.formatLabel}</span>
            <span className="crumb-sep">/</span>
            <span className="mono crumb-cur">{t('code.raw.title')}</span>
          </div>
          <h2 className="code-title"><Binary size={18} /> {t('code.raw.title')}</h2>
          <p className="muted-note">
            {t('code.raw.note', { loaded: formatBytes(bytes.length), total: formatBytes(project.size) })}
          </p>
        </div>
      </div>
      <div className="raw-tools">
        <label className="raw-field">
          <span>{t('code.raw.arch')}</span>
          <select value={arch} onChange={(e) => setArch(e.target.value as ArchKey)}>
            {ARCHS.map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
        </label>
        <label className="raw-field">
          <span>{t('code.raw.offset')}</span>
          <input
            className="mono"
            value={offsetText}
            onChange={(e) => setOffsetText(e.target.value)}
            spellCheck={false}
            inputMode="text"
            aria-invalid={invalid}
          />
        </label>
        <label className="raw-field">
          <span>{t('code.raw.length')}</span>
          <input
            className="mono"
            value={lengthText}
            onChange={(e) => setLengthText(e.target.value)}
            spellCheck={false}
            inputMode="numeric"
          />
        </label>
      </div>
      <div className="code-main raw-main">
        <div className="code-scroll asm-scroll">
          {invalid && <div className="warn-box in-code"><Info size={15} /><div>{t('code.raw.invalid')}</div></div>}
          {!invalid && rows === null && <div className="loading-box"><span>{t('code.raw.loading')}</span></div>}
          {!invalid && rows !== null && failed && (
            <div className="warn-box in-code"><Info size={15} /><div>{t('code.raw.failed')}</div></div>
          )}
          {!invalid && rows !== null && !failed && rows.length === 0 && (
            <div className="empty-panel">
              <Info size={22} />
              <p>{t('code.raw.empty')}</p>
            </div>
          )}
          {!invalid && rows !== null && !failed && rows.length > 0 && (
            <>
              <p className="muted-note raw-summary">
                {t('code.raw.showing', { count: n(rows.length), offset: startAddr.toString(16) })}
              </p>
              <div className="asm-block">
                {rows.map((row, i) => (
                  <div className="asm-row" key={i}>
                    <span className="asm-addr">{row.address.toString(16).padStart(8, '0')}</span>
                    <span className="asm-bytes">{bytesToHex(row.bytes)}</span>
                    <span className="asm-mn">{row.mnemonic}</span>
                    <span className="asm-ops">{row.opStr}</span>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </div>
    </>
  );
}
