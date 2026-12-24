import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { BookOpen, Search, X } from 'lucide-react';
import {
  buildRuleDictionary, filterRules, summarizeRules, RULE_SEVERITY_ORDER,
  type RuleDictionaryEntry, type RuleSeverityFilter,
} from '../core/rule-dictionary';
import { useI18n, type MessageKey } from '../i18n';
import { morphIn } from './motion';
import '../styles-rules.css';

interface Props {
  open: boolean;
  onClose: () => void;
}

const SEVERITY_KEYS: Record<RuleDictionaryEntry['severity'], MessageKey> = {
  high: 'rules.severity.high',
  suspicious: 'rules.severity.suspicious',
  caution: 'rules.severity.caution',
};

const FILTER_KEYS: Record<RuleSeverityFilter, MessageKey> = {
  all: 'rules.filter.all',
  high: 'rules.filter.high',
  suspicious: 'rules.filter.suspicious',
  caution: 'rules.filter.caution',
};

const FILTER_ORDER: readonly RuleSeverityFilter[] = ['all', ...RULE_SEVERITY_ORDER];

export default function RuleDictionaryDialog({ open, onClose }: Props) {
  const { t, n, locale } = useI18n();
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState<RuleSeverityFilter>('all');
  const panelRef = useRef<HTMLDivElement>(null);

  const entries = useMemo(() => buildRuleDictionary(locale), [locale]);
  const summary = useMemo(() => summarizeRules(entries), [entries]);
  const visible = useMemo(() => filterRules(entries, query, severity), [entries, query, severity]);

  useLayoutEffect(() => {
    if (open && panelRef.current) morphIn(panelRef.current, null);
  }, [open]);

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) {
      setQuery('');
      setSeverity('all');
    }
  }, [open]);

  if (!open) return null;

  const grouped = severity === 'all'
    ? RULE_SEVERITY_ORDER.map((level) => ({
      severity: level,
      items: visible.filter((entry) => entry.severity === level),
    })).filter((group) => group.items.length > 0)
    : [{ severity, items: visible }];

  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div ref={panelRef} className="modal rules-modal" role="dialog" aria-modal="true" aria-labelledby="rules-title">
        <div className="modal-head">
          <div className="about-title">
            <BookOpen size={18} />
            <div>
              <h2 id="rules-title">{t('rules.title')}</h2>
              <p>{t('rules.intro')}</p>
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label={t('rules.closeAria')}><X size={18} /></button>
        </div>

        <div className="rules-toolbar">
          <label className="rules-search">
            <Search size={15} />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.currentTarget.value)}
              placeholder={t('rules.searchPlaceholder')}
              aria-label={t('rules.searchAria')}
              autoComplete="off"
              spellCheck={false}
            />
            {query && (
              <button type="button" className="rules-search-clear" onClick={() => setQuery('')} aria-label={t('rules.clearSearch')}>
                <X size={14} />
              </button>
            )}
          </label>
          <div className="rules-filters" role="group" aria-label={t('rules.filterAria')}>
            {FILTER_ORDER.map((option) => {
              const count = option === 'all' ? summary.total : summary[option];
              return (
                <button
                  key={option}
                  type="button"
                  className={`rules-filter rules-filter-${option}${severity === option ? ' active' : ''}`}
                  aria-pressed={severity === option}
                  onClick={() => setSeverity(option)}
                >
                  <span>{t(FILTER_KEYS[option])}</span>
                  <b>{n(count)}</b>
                </button>
              );
            })}
          </div>
          <div className="rules-count" role="status" aria-live="polite">
            {visible.length === summary.total && query.trim() === '' && severity === 'all'
              ? t('rules.count', { count: n(summary.total) })
              : t('rules.countFiltered', { shown: n(visible.length), total: n(summary.total) })}
          </div>
        </div>

        <div className="modal-body rules-body">
          {visible.length === 0 ? (
            <div className="rules-empty">
              <Search size={22} />
              <strong>{t('rules.empty.title')}</strong>
              <span>{t('rules.empty.body')}</span>
            </div>
          ) : (
            grouped.map((group) => (
              <section className="rules-group" key={group.severity} aria-labelledby={`rules-group-${group.severity}`}>
                <h3 id={`rules-group-${group.severity}`} className="rules-group-head">
                  <span className={`rules-sev rules-sev-${group.severity}`}>{t(SEVERITY_KEYS[group.severity])}</span>
                  <span className="rules-group-count">{n(group.items.length)}</span>
                </h3>
                <ul className="rules-list">
                  {group.items.map((entry) => (
                    <li key={entry.id} className={`rules-card rules-card-${entry.severity}`}>
                      <div className="rules-card-head">
                        <span className={`rules-sev rules-sev-${entry.severity}`}>{t(SEVERITY_KEYS[entry.severity])}</span>
                        <strong className="rules-card-title">{entry.title}</strong>
                      </div>
                      <p className="rules-card-detail">{entry.detail}</p>
                      <div className="rules-card-meta">
                        <code className="rules-id mono">{entry.id}</code>
                        {entry.covers.length > 0 && (
                          <span className="rules-covers">{t('rules.covers', { list: entry.covers.join(', ') })}</span>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              </section>
            ))
          )}
          <p className="rules-note">{t('rules.note')}</p>
        </div>
      </div>
    </div>
  );
}
