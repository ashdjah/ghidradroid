import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Braces, CornerDownLeft, FileCode, Search, X } from 'lucide-react';
import type { Project } from '../core/analyze';
import { useI18n, type MessageKey } from '../i18n';
import { morphIn } from './motion';

interface Props {
  project: Project | null;
  open: boolean;
  onClose: () => void;
  onSelectKey: (key: string) => void;
  onOpenString: (text: string) => void;
}

type HitGroup = 'methods' | 'functions' | 'classes' | 'strings';

interface Hit {
  id: string;
  group: HitGroup;
  title: string;
  sub: string;
  run: () => void;
}

const GROUP_LABEL_KEYS: Record<HitGroup, MessageKey> = {
  methods: 'search.groupMethods',
  functions: 'search.groupFunctions',
  classes: 'search.groupClasses',
  strings: 'search.groupStrings',
};

const GROUP_ICON_CLASS: Record<HitGroup, string> = {
  methods: 'pi-metot',
  functions: 'pi-fonksiyon',
  classes: 'pi-sinif',
  strings: 'pi-dize',
};

export default function SearchOverlay({ project, open, onClose, onSelectKey, onOpenString }: Props) {
  const { t, n } = useI18n();
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (!open || !project) return;
    const anchor = document.querySelector<HTMLElement>('.search-btn')?.getBoundingClientRect() ?? null;
    if (panelRef.current) morphIn(panelRef.current, anchor, { origin: 'top', durationMs: 340 });
  }, [open, project]);

  // Build only the hits that can be shown: large projects keep hundreds of
  // thousands of strings, so materializing every candidate up front wastes memory.
  const results = useMemo<Hit[]>(() => {
    if (!open || !project) return [];
    const q = query.trim().toLowerCase();
    const searching = q.length > 0;
    const terms = searching ? q.split(/\s+/).filter(Boolean) : [];
    const limit = searching ? 60 : 40;
    const groupCap = searching ? 18 : Number.POSITIVE_INFINITY;
    const out: Hit[] = [];
    const counts: Record<HitGroup, number> = { methods: 0, functions: 0, classes: 0, strings: 0 };
    const full = (): boolean => out.length >= limit;
    const groupFull = (group: HitGroup): boolean => counts[group] >= groupCap;
    const matches = (title: string, sub: string): boolean => {
      if (!searching) return true;
      const hay = `${title} ${sub}`.toLowerCase();
      return terms.every((term) => hay.includes(term));
    };
    const push = (hit: Hit): void => {
      counts[hit.group]++;
      out.push(hit);
    };

    for (const info of project.methods.values()) {
      if (full() || groupFull('methods')) break;
      const title = info.label;
      const sub = `${info.className} · ${info.dexName}${info.hasCode ? '' : t('search.noCodeSuffix')}`;
      if (!matches(title, sub)) continue;
      push({ id: `m:${info.key}`, group: 'methods', title, sub, run: () => onSelectKey(info.key) });
    }
    if (project.elf && !full() && !groupFull('functions')) {
      for (const fn of project.elf.functions) {
        if (full() || groupFull('functions')) break;
        const title = fn.name || `sub_${fn.addr.toString(16)}`;
        const sub = `0x${fn.addr.toString(16)} · ${fn.size} B${fn.exported ? ' · exported' : ''}`;
        if (!matches(title, sub)) continue;
        push({ id: `f:${fn.key}`, group: 'functions', title, sub, run: () => onSelectKey(fn.key) });
      }
    }
    if (!full() && !groupFull('classes')) {
      for (const g of project.classes) {
        if (full() || groupFull('classes')) break;
        const first = g.methods.find((m) => m.hasCode) ?? g.methods[0];
        if (!first) continue;
        const title = g.cls.name;
        const sub = t('search.classMeta', { count: n(g.methods.length), dex: g.dexName });
        if (!matches(title, sub)) continue;
        push({ id: `c:${g.cls.descriptor}`, group: 'classes', title, sub, run: () => onSelectKey(first.key) });
      }
    }
    if (!full() && !groupFull('strings')) {
      for (const s of project.strings) {
        if (full() || groupFull('strings')) break;
        const title = s.text;
        const sub = `${s.source}${s.xrefs ? t('search.usesSuffix', { count: n(s.xrefs) }) : ''}${s.vaddr !== undefined ? ` · 0x${s.vaddr.toString(16)}` : ''}`;
        if (!matches(title, sub)) continue;
        push({ id: `s:${s.text}`, group: 'strings', title, sub, run: () => onOpenString(s.text) });
      }
    }
    return out;
  }, [project, open, query, onSelectKey, onOpenString, t, n]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActive(0);
      const timer = window.setTimeout(() => inputRef.current?.focus(), 30);
      return () => window.clearTimeout(timer);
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

  let lastGroup: HitGroup | '' = '';
  return (
    <div className="modal-backdrop palette-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div ref={panelRef} className="palette" role="dialog" aria-modal="true" aria-label={t('search.ariaLabel')}>
        <div className="palette-input">
          <Search size={17} />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={onInputKey}
            placeholder={t('search.placeholder')}
            spellCheck={false}
            autoComplete="off"
          />
          <button type="button" className="icon-btn" onClick={onClose} aria-label={t('search.closeAria')}><X size={16} /></button>
        </div>
        <div className="palette-results" ref={listRef}>
          {results.length === 0 && (
            <div className="palette-empty">
              <p>{t('search.emptyTitle')}</p>
              <span>{t('search.emptyHint')}</span>
            </div>
          )}
          {results.map((h, i) => {
            const showGroup = h.group !== lastGroup;
            lastGroup = h.group;
            return (
              <div key={h.id}>
                {showGroup && <div className="palette-group">{t(GROUP_LABEL_KEYS[h.group])}</div>}
                <button
                  type="button"
                  className={`palette-row${i === active ? ' active' : ''}`}
                  data-active={i === active ? 'true' : 'false'}
                  onMouseEnter={() => setActive(i)}
                  onClick={() => runHit(h)}
                >
                  <span className={`palette-icon ${GROUP_ICON_CLASS[h.group]}`}>
                    {h.group === 'strings' ? <Braces size={14} /> : <FileCode size={14} />}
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
          <span><kbd>↑</kbd><kbd>↓</kbd> {t('search.footNav')}</span>
          <span><kbd>Enter</kbd> {t('search.footOpen')}</span>
          <span><kbd>Esc</kbd> {t('search.footClose')}</span>
          <span className="palette-count">{t('search.resultCount', { count: n(results.length) })}</span>
        </div>
      </div>
    </div>
  );
}
