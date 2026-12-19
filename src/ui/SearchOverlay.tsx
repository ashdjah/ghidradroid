import { useEffect, useMemo, useRef, useState } from 'react';
import { Braces, CornerDownLeft, FileCode, Search, X } from 'lucide-react';
import type { Project } from '../core/analyze';

interface Props {
  project: Project | null;
  open: boolean;
  onClose: () => void;
  onSelectKey: (key: string) => void;
  onOpenString: (text: string) => void;
}

interface Hit {
  id: string;
  group: 'Metotlar' | 'Fonksiyonlar' | 'Sınıflar' | 'Dizeler';
  title: string;
  sub: string;
  run: () => void;
}

export default function SearchOverlay({ project, open, onClose, onSelectKey, onOpenString }: Props) {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  const allHits = useMemo<Hit[]>(() => {
    if (!project) return [];
    const hits: Hit[] = [];
    for (const info of project.methods.values()) {
      hits.push({
        id: `m:${info.key}`, group: 'Metotlar', title: info.label,
        sub: `${info.className} · ${info.dexName}${info.hasCode ? '' : ' · kod yok'}`,
        run: () => onSelectKey(info.key),
      });
    }
    if (project.elf) {
      for (const fn of project.elf.functions) {
        hits.push({
          id: `f:${fn.key}`, group: 'Fonksiyonlar', title: fn.name || `sub_${fn.addr.toString(16)}`,
          sub: `0x${fn.addr.toString(16)} · ${fn.size} B${fn.exported ? ' · exported' : ''}`,
          run: () => onSelectKey(fn.key),
        });
      }
    }
    for (const g of project.classes) {
      const first = g.methods.find((m) => m.hasCode) ?? g.methods[0];
      if (!first) continue;
      hits.push({
        id: `c:${g.cls.descriptor}`, group: 'Sınıflar', title: g.cls.name,
        sub: `${g.methods.length} metot · ${g.dexName}`,
        run: () => onSelectKey(first.key),
      });
    }
    for (const s of project.strings) {
      hits.push({
        id: `s:${s.text}`, group: 'Dizeler', title: s.text,
        sub: `${s.source}${s.xrefs ? ` · ${s.xrefs} kullanım` : ''}${s.vaddr !== undefined ? ` · 0x${s.vaddr.toString(16)}` : ''}`,
        run: () => onOpenString(s.text),
      });
    }
    return hits;
  }, [project, onSelectKey, onOpenString]);

  const results = useMemo<Hit[]>(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allHits.slice(0, 40);
    const terms = q.split(/\s+/).filter(Boolean);
    const matched = allHits.filter((h) => {
      const hay = `${h.title} ${h.sub}`.toLowerCase();
      return terms.every((t) => hay.includes(t));
    });
    // Prefer shorter titles (closer matches) and drop per-group overflow.
    const counts: Record<string, number> = {};
    const out: Hit[] = [];
    for (const h of matched) {
      counts[h.group] = (counts[h.group] ?? 0) + 1;
      if (counts[h.group] <= 18) out.push(h);
      if (out.length >= 60) break;
    }
    return out;
  }, [allHits, query]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActive(0);
      const t = window.setTimeout(() => inputRef.current?.focus(), 30);
      return () => window.clearTimeout(t);
    }
    return undefined;
  }, [open]);

  useEffect(() => { setActive(0); }, [query]);

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { e.preventDefault(); onClose(); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  useEffect(() => {
    const el = listRef.current?.querySelector<HTMLElement>('[data-active="true"]');
    el?.scrollIntoView({ block: 'nearest' });
  }, [active]);

  if (!open || !project) return null;

  const runHit = (h: Hit | undefined) => {
    if (!h) return;
    onClose();
    h.run();
  };

  const onInputKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActive((a) => (results.length ? (a + 1) % results.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActive((a) => (results.length ? (a - 1 + results.length) % results.length : 0));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      runHit(results[active]);
    }
  };

  let lastGroup = '';
  return (
    <div className="modal-backdrop palette-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="palette" role="dialog" aria-modal="true" aria-label="Her şeyde ara">
        <div className="palette-input">
          <Search size={17} />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={onInputKey}
            placeholder="Metot, fonksiyon, sınıf, dize ara…"
            spellCheck={false}
            autoComplete="off"
          />
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Aramayı kapat"><X size={16} /></button>
        </div>
        <div className="palette-results" ref={listRef}>
          {results.length === 0 && (
            <div className="palette-empty">
              <p>Sonuç yok</p>
              <span>Farklı bir ad, adres (0x…) veya dize parçası dene.</span>
            </div>
          )}
          {results.map((h, i) => {
            const showGroup = h.group !== lastGroup;
            lastGroup = h.group;
            return (
              <div key={h.id}>
                {showGroup && <div className="palette-group">{h.group}</div>}
                <button
                  type="button"
                  className={`palette-row${i === active ? ' active' : ''}`}
                  data-active={i === active ? 'true' : 'false'}
                  onMouseEnter={() => setActive(i)}
                  onClick={() => runHit(h)}
                >
                  <span className={`palette-icon ${h.group === 'Dizeler' ? 'pi-dize' : h.group === 'Metotlar' ? 'pi-metot' : h.group === 'Fonksiyonlar' ? 'pi-fonksiyon' : 'pi-sinif'}`}>
                    {h.group === 'Dizeler' ? <Braces size={14} /> : <FileCode size={14} />}
                  </span>
                  <span className="palette-text">
                    <span className="palette-title">{h.title}</span>
                    <span className="palette-sub">{h.sub}</span>
                  </span>
                  {i === active && <CornerDownLeft size={14} className="palette-enter" />}
                </button>
              </div>
            );
          })}
        </div>
        <div className="palette-foot">
          <span><kbd>↑</kbd><kbd>↓</kbd> gez</span>
          <span><kbd>Enter</kbd> aç</span>
          <span><kbd>Esc</kbd> kapat</span>
          <span className="palette-count">{results.length} sonuç</span>
        </div>
      </div>
    </div>
  );
}
