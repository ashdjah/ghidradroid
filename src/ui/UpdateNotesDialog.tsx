import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { AlertTriangle, ArrowUp, FileText, Loader2, Minus, Plus, RefreshCw, X } from 'lucide-react';
import { fetchReleaseNotes, parseReleaseNotes, UPDATE_CHECK_TIMEOUT_MS, type UpdateInfo } from '../core/update-check';
import { useI18n } from '../i18n';
import { AiInlineMarkdown } from './Markdown';
import { morphIn } from './motion';

interface Props {
  open: boolean;
  update: UpdateInfo | null;
  onClose: () => void;
}

function NoteSection({ category, label, icon, items, emptyLabel }: {
  category: 'added' | 'removed' | 'upgraded';
  label: string;
  icon: ReactNode;
  items: string[];
  emptyLabel: string;
}) {
  const headingId = `update-notes-${category}`;
  return (
    <section className={`update-notes-section ${category}`} aria-labelledby={headingId}>
      <h3 id={headingId} className="update-notes-heading">
        <span className="update-notes-icon" aria-hidden="true">{icon}</span>
        {label}
        {items.length > 0 && <span className="update-notes-count">{items.length}</span>}
      </h3>
      {items.length === 0 ? (
        <p className="update-notes-none">{emptyLabel}</p>
      ) : (
        <ul className="update-notes-list">
          {items.map((item, index) => (
            <li key={`${index}-${item}`}><AiInlineMarkdown text={item} /></li>
          ))}
        </ul>
      )}
    </section>
  );
}

/**
 * In-app release notes. It shows the body already fetched by the update check
 * and refreshes it from the GitHub releases API when opened. Nothing is opened
 * in a browser; a failed refresh keeps any cached notes and offers a retry.
 */
export default function UpdateNotesDialog({ open, update, onClose }: Props) {
  const { t, locale } = useI18n();
  const panelRef = useRef<HTMLDivElement>(null);
  const [attempt, setAttempt] = useState(0);
  const openKey = open && update ? `${update.tag}:${attempt}` : null;
  const [lastKey, setLastKey] = useState<string | null>(openKey);
  const [notes, setNotes] = useState<string | null>(() => (open && update?.body ? update.body : null));
  const [loading, setLoading] = useState(() => Boolean(open && update));
  const [failed, setFailed] = useState(false);

  // Sync state during render so the first open frame never flashes "no notes" before the fetch starts.
  if (openKey !== lastKey) {
    setLastKey(openKey);
    if (openKey && update) {
      setNotes(update.body || null);
      setFailed(false);
      setLoading(true);
    } else {
      setLoading(false);
    }
  }

  useLayoutEffect(() => {
    if (open && panelRef.current) morphIn(panelRef.current, null);
  }, [open]);

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) return undefined;
    const previous = typeof document !== 'undefined' && document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;
    panelRef.current?.focus();
    return () => { previous?.focus?.(); };
  }, [open]);

  useEffect(() => {
    if (!open || !update) return undefined;
    let active = true;
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), UPDATE_CHECK_TIMEOUT_MS);
    const cached = update.body || null;
    void fetchReleaseNotes(update.tag, fetch, controller.signal)
      .then((result) => {
        if (!active) return;
        if (result.ok) {
          if (result.notes !== null) {
            setNotes(result.notes);
            setFailed(false);
          } else if (!cached) {
            setNotes(null);
            setFailed(true);
          }
        } else if (!cached) {
          setFailed(true);
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [open, update, attempt]);

  const sections = useMemo(() => parseReleaseNotes(notes ?? '', locale), [notes, locale]);

  if (!open || !update) return null;

  const hasNotes = notes !== null && notes.trim().length > 0;
  const total = sections.added.length + sections.removed.length + sections.upgraded.length;

  return (
    <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <div
        ref={panelRef}
        className="modal update-notes-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="update-notes-title"
        tabIndex={-1}
      >
        <div className="modal-head">
          <div className="about-title">
            <FileText size={18} />
            <div>
              <h2 id="update-notes-title">
                {t('app.notes.title')} <span className="update-notes-tag">{update.tag}</span>
              </h2>
              <p>{t('app.notes.subtitle', { tag: update.tag })}</p>
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label={t('app.notes.closeAria')}>
            <X size={18} />
          </button>
        </div>
        <div className="modal-body update-notes-body">
          {loading && (
            <div className="update-notes-status" role="status">
              <Loader2 size={14} className="spin" /> {t('app.notes.loading')}
            </div>
          )}
          {failed && !hasNotes && (
            <div className="update-notes-error" role="alert">
              <AlertTriangle size={15} aria-hidden="true" />
              <span>{t('app.notes.loadFailed')}</span>
              <button type="button" className="btn btn-small" onClick={() => setAttempt((value) => value + 1)}>
                <RefreshCw size={13} /> {t('app.notes.retry')}
              </button>
            </div>
          )}
          {hasNotes && total === 0 && <p className="update-notes-empty">{t('app.notes.empty')}</p>}
          {hasNotes && total > 0 && (
            <>
              <NoteSection
                category="added"
                label={t('app.notes.added')}
                icon={<Plus size={13} />}
                items={sections.added}
                emptyLabel={t('app.notes.none')}
              />
              <NoteSection
                category="removed"
                label={t('app.notes.removed')}
                icon={<Minus size={13} />}
                items={sections.removed}
                emptyLabel={t('app.notes.none')}
              />
              <NoteSection
                category="upgraded"
                label={t('app.notes.upgraded')}
                icon={<ArrowUp size={13} />}
                items={sections.upgraded}
                emptyLabel={t('app.notes.none')}
              />
              <p className="update-notes-source">{t('app.notes.source')}</p>
            </>
          )}
          {!loading && !failed && !hasNotes && <p className="update-notes-empty">{t('app.notes.empty')}</p>}
        </div>
      </div>
    </div>
  );
}
