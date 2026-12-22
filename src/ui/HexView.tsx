import { useEffect, useMemo, useState } from 'react';
import { ArrowLeft, ArrowRight, Binary, Crosshair, X } from 'lucide-react';
import { elfOffsetToVaddr } from '../core/elf';
import { formatBytes, type Project } from '../core/analyze';
import { useI18n } from '../i18n';

interface Props {
  project: Project;
  target: { offset: number; len?: number; nonce: number } | null;
}

const BYTES_PER_ROW = 16;
const ROWS_PER_PAGE = 24;
const PAGE_BYTES = BYTES_PER_ROW * ROWS_PER_PAGE;

function parseJump(text: string): number | null {
  const t = text.trim();
  if (!t) return null;
  if (/^0x[0-9a-f]+$/i.test(t)) return parseInt(t.slice(2), 16);
  if (/^[0-9]+$/.test(t)) return parseInt(t, 10);
  if (/^[0-9a-f]+$/i.test(t) && /[a-f]/i.test(t)) return parseInt(t, 16);
  return null;
}

export default function HexView({ project, target }: Props) {
  const { t } = useI18n();
  const total = Math.max(project.size, project.bytes.length);
  const lazy = project.bytes.length === 0 && typeof project.readRange === 'function';
  const [base, setBase] = useState(0);
  const [jump, setJump] = useState('');
  const [range, setRange] = useState<{ offset: number; len: number } | null>(null);
  const [jumpError, setJumpError] = useState(false);
  const [page, setPage] = useState<{ base: number; bytes: Uint8Array } | null>(null);
  const [pageLoading, setPageLoading] = useState(false);
  const [pageError, setPageError] = useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  const lastRowBase = Math.max(0, Math.floor(Math.max(0, total - 1) / BYTES_PER_ROW) * BYTES_PER_ROW);
  const maxBase = Math.max(0, Math.floor(Math.max(0, lastRowBase) / PAGE_BYTES) * PAGE_BYTES);

  useEffect(() => {
    if (!target) return;
    const clamped = Math.min(Math.max(0, target.offset), Math.max(0, total - 1));
    setBase(Math.floor(clamped / PAGE_BYTES) * PAGE_BYTES);
    setRange({ offset: clamped, len: Math.max(1, target.len ?? 1) });
    setJumpError(false);
  }, [target, total]);

  useEffect(() => {
    if (!lazy) {
      setPageLoading(false);
      setPageError(null);
      return undefined;
    }
    const readRange = project.readRange;
    if (!readRange) return undefined;
    let cancelled = false;
    setPageLoading(true);
    setPageError(null);
    const length = Math.min(PAGE_BYTES, Math.max(0, total - base));
    readRange(base, length)
      .then((bytes) => {
        if (cancelled) return;
        setPage({ base, bytes });
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setPage(null);
        setPageError(err instanceof Error ? err.message : t('hex.readFailed'));
      })
      .finally(() => {
        if (!cancelled) setPageLoading(false);
      });
    return () => { cancelled = true; };
  }, [lazy, project, base, total, reloadNonce, t]);

  const pageBytes = useMemo<Uint8Array>(() => {
    if (!lazy) return project.bytes.subarray(base, Math.min(total, base + PAGE_BYTES));
    if (page && page.base === base) return page.bytes;
    return new Uint8Array(0);
  }, [lazy, project.bytes, base, total, page]);

  const rows = useMemo(() => {
    const out: { offset: number; bytes: number[]; vaddr?: number }[] = [];
    const end = base + pageBytes.length;
    for (let off = base; off < end; off += BYTES_PER_ROW) {
      const startIdx = off - base;
      const rowLen = Math.min(BYTES_PER_ROW, end - off);
      const bytes: number[] = [];
      for (let i = 0; i < rowLen; i++) bytes.push(pageBytes[startIdx + i]);
      const vaddr = project.elf ? elfOffsetToVaddr(project.elf, off) : undefined;
      out.push({ offset: off, bytes, vaddr });
    }
    return out;
  }, [base, pageBytes, project.elf]);

  const goToBase = (b: number) => {
    setBase(Math.min(maxBase, Math.max(0, Math.floor(b / PAGE_BYTES) * PAGE_BYTES)));
  };

  const applyJump = () => {
    const off = parseJump(jump);
    if (off === null || off < 0 || off >= Math.max(1, total)) {
      setJumpError(true);
      return;
    }
    setJumpError(false);
    setRange({ offset: off, len: 1 });
    setBase(Math.floor(off / PAGE_BYTES) * PAGE_BYTES);
    setJump('');
  };

  const isHit = (off: number): boolean => !!range && off >= range.offset && off < range.offset + range.len;
  const pageEnd = Math.min(total, base + PAGE_BYTES);
  const noPrev = base <= 0;
  const noNext = base + PAGE_BYTES >= total;

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h2 className="view-title">{t('hex.title')}</h2>
          <p className="view-sub">
            {t('hex.subtitle', { size: formatBytes(total) })}
            {project.format === 'apk' ? t('hex.apkNote') : ''}
          </p>
        </div>
        <div className="view-tools hex-tools">
          <div className="hex-nav">
            <button
              type="button"
              className="icon-btn"
              onClick={() => goToBase(base - PAGE_BYTES)}
              disabled={noPrev}
              aria-label={t('hex.prevPage')}
            >
              <ArrowLeft size={16} />
            </button>
            <button
              type="button"
              className="icon-btn"
              onClick={() => goToBase(base + PAGE_BYTES)}
              disabled={noNext}
              aria-label={t('hex.nextPage')}
            >
              <ArrowRight size={16} />
            </button>
          </div>
          <div className={`field hex-jump${jumpError ? ' error' : ''}`}>
            <Crosshair size={14} />
            <input
              value={jump}
              onChange={(e) => { setJump(e.target.value); setJumpError(false); }}
              onKeyDown={(e) => { if (e.key === 'Enter') applyJump(); }}
              placeholder={t('hex.jumpPlaceholder')}
              spellCheck={false}
              aria-label={t('hex.jumpLabel')}
            />
            <button type="button" className="field-go" onClick={applyJump}>{t('hex.go')}</button>
          </div>
        </div>
      </div>

      <div className="view-body hex-body">
        <div className="hex-status">
          <span className="mono">0x{base.toString(16).padStart(8, '0')} – 0x{Math.max(base, pageEnd - 1).toString(16).padStart(8, '0')}</span>
          <span className="dim">/ {formatBytes(total)}</span>
          {range && (
            <span className="hex-target">
              <Binary size={12} /> {t('hex.target')} <b className="mono">0x{range.offset.toString(16)}</b>
              {range.len > 1 && <span className="dim"> {t('hex.plusBytes', { count: range.len })}</span>}
              <button type="button" className="hex-target-clear" onClick={() => setRange(null)} aria-label={t('hex.clearHighlight')}>
                <X size={12} />
              </button>
            </span>
          )}
          {jumpError && <span className="hex-error">{t('hex.invalidOffset', { max: Math.max(0, total - 1).toString(16) })}</span>}
          {pageError && <span className="hex-error">{t('hex.pageError', { error: pageError })}</span>}
        </div>
        <div className="hex-scroll">
          <div className="hex-table">
            <div className="hex-row hex-header">
              <span className="hex-off">OFFSET</span>
              {project.elf && <span className="hex-va">VA</span>}
              <span className="hex-bytes-head">
                {Array.from({ length: BYTES_PER_ROW }, (_, i) => (
                  <span key={i} className={i === 8 ? 'gap' : ''}>{i.toString(16).padStart(2, '0')}</span>
                ))}
              </span>
              <span className="hex-ascii">ASCII</span>
            </div>
            {pageLoading && rows.length === 0 && (
              <div className="hex-empty">
                {t('hex.pageLoading')} <span className="mono dim">0x{base.toString(16).padStart(8, '0')}</span>
              </div>
            )}
            {pageError && rows.length === 0 && (
              <div className="hex-empty">
                {pageError}{' '}
                <button type="button" className="btn btn-small" onClick={() => setReloadNonce((n) => n + 1)}>{t('hex.retry')}</button>
              </div>
            )}
            {!pageLoading && !pageError && rows.length === 0 && total === 0 && (
              <div className="hex-empty">{t('hex.emptyFile')}</div>
            )}
            {rows.map((r) => (
              <div className={`hex-row${range && r.offset <= range.offset && range.offset < r.offset + BYTES_PER_ROW ? ' hit-row' : ''}`} key={r.offset}>
                <span className="hex-off">0x{r.offset.toString(16).padStart(8, '0')}</span>
                {project.elf && (
                  <span className="hex-va">{r.vaddr !== undefined ? `0x${r.vaddr.toString(16)}` : ''}</span>
                )}
                <span className="hex-bytes">
                  {Array.from({ length: BYTES_PER_ROW }, (_, i) => {
                    const off = r.offset + i;
                    const b = i < r.bytes.length ? r.bytes[i] : null;
                    return (
                      <span key={i} className={`${i === 8 ? 'gap ' : ''}${b === null ? 'empty' : ''}${b !== null && isHit(off) ? 'hit' : ''}`}>
                        {b === null ? '  ' : b.toString(16).padStart(2, '0')}
                      </span>
                    );
                  })}
                </span>
                <span className="hex-ascii">
                  {Array.from({ length: BYTES_PER_ROW }, (_, i) => {
                    const off = r.offset + i;
                    const b = i < r.bytes.length ? r.bytes[i] : null;
                    if (b === null) return <span key={i} className="empty"> </span>;
                    const ch = b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
                    return <span key={i} className={isHit(off) ? 'hit' : ''}>{ch}</span>;
                  })}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
