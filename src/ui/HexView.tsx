import { useEffect, useMemo, useState } from 'react';
import { ArrowLeft, ArrowRight, Binary, Crosshair, X } from 'lucide-react';
import { elfOffsetToVaddr } from '../core/elf';
import { formatBytes, type Project } from '../core/analyze';

interface Props {
  project: Project;
  target: { offset: number; len?: number; nonce: number } | null;
}

const BYTES_PER_ROW = 16;
const ROWS_PER_PAGE = 24;

function parseJump(text: string): number | null {
  const t = text.trim();
  if (!t) return null;
  if (/^0x[0-9a-f]+$/i.test(t)) return parseInt(t.slice(2), 16);
  if (/^[0-9]+$/.test(t)) return parseInt(t, 10);
  if (/^[0-9a-f]+$/i.test(t) && /[a-f]/i.test(t)) return parseInt(t, 16);
  return null;
}

export default function HexView({ project, target }: Props) {
  const total = project.bytes.length;
  const [base, setBase] = useState(0);
  const [jump, setJump] = useState('');
  const [range, setRange] = useState<{ offset: number; len: number } | null>(null);
  const [jumpError, setJumpError] = useState(false);

  const lastRowBase = Math.max(0, Math.floor(Math.max(0, total - 1) / BYTES_PER_ROW) * BYTES_PER_ROW);
  const pageBytes = BYTES_PER_ROW * ROWS_PER_PAGE;
  const maxBase = Math.max(0, Math.floor(Math.max(0, lastRowBase) / pageBytes) * pageBytes);

  useEffect(() => {
    if (!target) return;
    const clamped = Math.min(Math.max(0, target.offset), Math.max(0, total - 1));
    setBase(Math.floor(clamped / pageBytes) * pageBytes);
    setRange({ offset: clamped, len: Math.max(1, target.len ?? 1) });
    setJumpError(false);
  }, [target, total, pageBytes]);

  const rows = useMemo(() => {
    const out: { offset: number; bytes: number[]; vaddr?: number }[] = [];
    const end = Math.min(total, base + pageBytes);
    for (let off = base; off < end; off += BYTES_PER_ROW) {
      const bytes: number[] = [];
      for (let i = off; i < Math.min(end, off + BYTES_PER_ROW); i++) bytes.push(project.bytes[i]);
      const vaddr = project.elf ? elfOffsetToVaddr(project.elf, off) : undefined;
      out.push({ offset: off, bytes, vaddr });
    }
    return out;
  }, [project, base, pageBytes, total]);

  const goToBase = (b: number) => {
    setBase(Math.min(maxBase, Math.max(0, Math.floor(b / pageBytes) * pageBytes)));
  };

  const applyJump = () => {
    const off = parseJump(jump);
    if (off === null || off < 0 || off >= Math.max(1, total)) {
      setJumpError(true);
      return;
    }
    setJumpError(false);
    setRange({ offset: off, len: 1 });
    setBase(Math.floor(off / pageBytes) * pageBytes);
    setJump('');
  };

  const isHit = (off: number): boolean => !!range && off >= range.offset && off < range.offset + range.len;
  const pageEnd = Math.min(total, base + rows.length * BYTES_PER_ROW);
  const noPrev = base <= 0;
  const noNext = base + pageBytes >= total;

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h2 className="view-title">Hex Görünümü</h2>
          <p className="view-sub">
            Ham baytlar · 16 bayt / satır · {formatBytes(total)}
            {project.format === 'apk' ? ' · APK içeriği sıkıştırılmıştır; ofsetler ZIP dosyasına aittir.' : ''}
          </p>
        </div>
        <div className="view-tools hex-tools">
          <div className="hex-nav">
            <button
              type="button"
              className="icon-btn"
              onClick={() => goToBase(base - pageBytes)}
              disabled={noPrev}
              aria-label="Önceki sayfa"
            >
              <ArrowLeft size={16} />
            </button>
            <button
              type="button"
              className="icon-btn"
              onClick={() => goToBase(base + pageBytes)}
              disabled={noNext}
              aria-label="Sonraki sayfa"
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
              placeholder="0x1040 veya 4160"
              spellCheck={false}
              aria-label="Ofsete git"
            />
            <button type="button" className="field-go" onClick={applyJump}>Git</button>
          </div>
        </div>
      </div>

      <div className="view-body hex-body">
        <div className="hex-status">
          <span className="mono">0x{base.toString(16).padStart(8, '0')} – 0x{Math.max(base, pageEnd - 1).toString(16).padStart(8, '0')}</span>
          <span className="dim">/ {formatBytes(total)}</span>
          {range && (
            <span className="hex-target">
              <Binary size={12} /> hedef: <b className="mono">0x{range.offset.toString(16)}</b>
              {range.len > 1 && <span className="dim"> (+{range.len} bayt)</span>}
              <button type="button" className="hex-target-clear" onClick={() => setRange(null)} aria-label="Vurguyu temizle">
                <X size={12} />
              </button>
            </span>
          )}
          {jumpError && <span className="hex-error">Geçersiz ofset — dosya 0x0 ile 0x{Math.max(0, total - 1).toString(16)} arasında.</span>}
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
            {rows.length === 0 && <div className="hex-empty">Dosya boş.</div>}
          </div>
        </div>
      </div>
    </div>
  );
}
