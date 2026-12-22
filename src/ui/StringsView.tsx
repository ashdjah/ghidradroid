import { useEffect, useMemo, useRef, useState } from 'react';
import { Binary, Check, ChevronDown, ChevronRight, Copy, CornerDownRight, Search, X } from 'lucide-react';
import type { Project, ProjectString } from '../core/analyze';
import { useI18n } from '../i18n';

interface Props {
  project: Project;
  focus: { text: string; nonce: number } | null;
  onOpenHex: (offset: number, len?: number) => void;
  onSelectKey: (key: string) => void;
}

const PAGE_ROWS = 400;

function Highlighted({ text, query }: { text: string; query: string }) {
  const q = query.trim();
  if (!q) return <>{text}</>;
  const lower = text.toLowerCase();
  const ql = q.toLowerCase();
  const parts: React.ReactNode[] = [];
  let i = 0;
  let k = 0;
  while (i < text.length) {
    const idx = lower.indexOf(ql, i);
    if (idx < 0) { parts.push(text.slice(i)); break; }
    if (idx > i) parts.push(text.slice(i, idx));
    parts.push(<mark key={k++}>{text.slice(idx, idx + ql.length)}</mark>);
    i = idx + ql.length;
  }
  return <>{parts}</>;
}

export default function StringsView({ project, focus, onOpenHex, onSelectKey }: Props) {
  const { t, n } = useI18n();
  const [query, setQuery] = useState('');
  const [expanded, setExpanded] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const [visibleCount, setVisibleCount] = useState(PAGE_ROWS);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!focus) return;
    setQuery(focus.text);
    setExpanded(focus.text);
    setVisibleCount(PAGE_ROWS);
    window.setTimeout(() => inputRef.current?.focus(), 30);
  }, [focus]);

  useEffect(() => {
    setVisibleCount(PAGE_ROWS);
  }, [query]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return project.strings;
    return project.strings.filter((s) => s.text.toLowerCase().includes(q));
  }, [project.strings, query]);

  const rows = filtered.slice(0, visibleCount);

  const copy = (s: ProjectString) => {
    void navigator.clipboard?.writeText(s.text).then(() => {
      setCopied(s.text);
      window.setTimeout(() => setCopied((c) => (c === s.text ? null : c)), 1400);
    }).catch(() => undefined);
  };

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h2 className="view-title">{t('strings.title')}</h2>
          <p className="view-sub">
            {query.trim()
              ? t('strings.subMatches', { filtered: n(filtered.length), total: n(project.strings.length) })
              : t('strings.subCount', { total: n(project.strings.length) })}
            {project.format === 'apk' || project.format === 'dex' ? t('strings.sourceDex') : project.format === 'elf' ? t('strings.sourceElf') : t('strings.sourceRaw')}
            {t('strings.clickHint')}
          </p>
        </div>
        <div className="view-tools">
          <div className="field">
            <Search size={14} />
            <input
              ref={inputRef}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t('strings.searchPlaceholder')}
              spellCheck={false}
              aria-label={t('strings.searchAria')}
            />
            {query && (
              <button type="button" className="field-clear" onClick={() => setQuery('')} aria-label={t('strings.clearAria')}>
                <X size={13} />
              </button>
            )}
          </div>
        </div>
      </div>

      <div className="view-body">
        {filtered.length === 0 ? (
          <div className="empty-panel">
            <Search size={22} />
            <p>{t('strings.emptyTitle')}</p>
            <span>{t('strings.emptyHint')}</span>
          </div>
        ) : (
          <div className="str-list">
            {rows.map((s, i) => {
              const open = expanded === s.text;
              const uses = project.xrefs.stringUses.get(s.text) ?? [];
              return (
                <div key={s.text} className={`str-item${open ? ' open' : ''}`}>
                  <button
                    type="button"
                    className="str-row"
                    onClick={() => setExpanded(open ? null : s.text)}
                    aria-expanded={open}
                  >
                    <span className="str-idx">{i + 1}</span>
                    <span className="str-chev">{open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</span>
                    <span className="str-text"><Highlighted text={s.text} query={query} /></span>
                    <span className="str-meta">
                      {uses.length > 0 && <span className="badge badge-cyan">{t('strings.usesBadge', { count: n(uses.length) })}</span>}
                      {s.source === 'dex' && s.count > 1 && <span className="badge badge-dim">{t('strings.poolBadge', { count: n(s.count) })}</span>}
                      {s.vaddr !== undefined && <span className="mono dim">0x{s.vaddr.toString(16)}</span>}
                    </span>
                  </button>
                  {open && (
                    <div className="str-detail">
                      <div className="str-detail-text">{s.text}</div>
                      <div className="str-detail-meta">
                        <span className="chip">{t('strings.detailSource')} <b>{s.source === 'dex' ? 'DEX string_ids' : s.source === 'elf' ? (s.section ?? 'ELF') : t('strings.srcRaw')}</b></span>
                        <span className="chip">{t('strings.detailSize')} <b>{s.size} B</b></span>
                        {s.vaddr !== undefined && <span className="chip">{t('strings.detailAddress')} <b className="mono">0x{s.vaddr.toString(16)}</b></span>}
                        {s.hexOffset !== undefined && <span className="chip">{t('strings.detailFileOffset')} <b className="mono">0x{s.hexOffset.toString(16)}</b></span>}
                        {s.hexOffset === undefined && s.offset !== undefined && <span className="chip">{t('strings.detailDexOffset')} <b className="mono">0x{s.offset.toString(16)}</b></span>}
                        {uses.length > 0 && <span className="chip">{t('strings.detailUsage')} <b>{uses.length}</b></span>}
                      </div>
                      <div className="str-actions">
                        {s.hexOffset !== undefined && (
                          <button type="button" className="btn btn-small" onClick={() => onOpenHex(s.hexOffset!, s.size)}>
                            <Binary size={13} /> {t('strings.showHex')}
                          </button>
                        )}
                        <button type="button" className="btn btn-small" onClick={() => copy(s)}>
                          {copied === s.text ? <Check size={13} /> : <Copy size={13} />}
                          {copied === s.text ? t('strings.copied') : t('strings.copy')}
                        </button>
                      </div>
                      {uses.length > 0 ? (
                        <div className="str-uses">
                          <div className="str-uses-title">{t('strings.usesTitle')}</div>
                          {uses.map((u, k) => {
                            const can = project.methods.has(u.fromKey) || !!project.elf?.functionByKey.has(u.fromKey);
                            return can ? (
                              <button type="button" key={k} className="use-row clickable" onClick={() => onSelectKey(u.fromKey)}>
                                <CornerDownRight size={13} />
                                <span className="use-label">{u.fromLabel}</span>
                                <span className="use-addr mono">0x{u.addr.toString(16)}</span>
                              </button>
                            ) : (
                              <div key={k} className="use-row">
                                <CornerDownRight size={13} />
                                <span className="use-label">{u.fromLabel}</span>
                                <span className="use-addr mono">0x{u.addr.toString(16)}</span>
                              </div>
                            );
                          })}
                        </div>
                      ) : (
                        <p className="str-nouse">
                          {project.format === 'apk' || project.format === 'dex'
                            ? t('strings.noUseDex')
                            : t('strings.noUseOther')}
                        </p>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
            {filtered.length > rows.length && (
              <div className="list-note">
                {t('strings.listNote', { total: n(filtered.length), shown: n(rows.length) })}{' '}
                <button
                  type="button"
                  className="btn btn-small"
                  onClick={() => setVisibleCount((c) => c + PAGE_ROWS)}
                >
                  {t('strings.showMore', { count: n(Math.min(PAGE_ROWS, filtered.length - rows.length)) })}
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
