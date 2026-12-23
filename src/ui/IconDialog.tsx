import { useEffect, useLayoutEffect, useRef } from 'react';
import { Check, X } from 'lucide-react';
import type { IconStyle } from '../core/icon-style';
import { useI18n, type MessageKey } from '../i18n';
import { BrandClassicMark, BrandMark } from './Brand';
import { morphIn } from './motion';

interface Props {
  open: boolean;
  onClose: () => void;
  current: IconStyle;
  onSelect: (style: IconStyle) => void;
}

const OPTIONS: { style: IconStyle; nameKey: MessageKey; descKey: MessageKey }[] = [
  { style: 'default', nameKey: 'app.icon.defaultName', descKey: 'app.icon.defaultDesc' },
  { style: 'classic', nameKey: 'app.icon.classicName', descKey: 'app.icon.classicDesc' },
];

export default function IconDialog({ open, onClose, current, onSelect }: Props) {
  const { t } = useI18n();
  const panelRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (open && panelRef.current) morphIn(panelRef.current, null);
  }, [open]);
  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div ref={panelRef} className="modal icon-modal" role="dialog" aria-modal="true" aria-labelledby="icon-title">
        <div className="modal-head">
          <div className="about-title">
            <div>
              <h2 id="icon-title">{t('app.icon.title')}</h2>
              <p>{t('app.icon.intro')}</p>
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label={t('app.icon.closeAria')}><X size={18} /></button>
        </div>
        <div className="modal-body">
          <div className="icon-options" role="radiogroup" aria-label={t('app.icon.optionsAria')}>
            {OPTIONS.map((opt) => {
              const selected = current === opt.style;
              return (
                <button
                  key={opt.style}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  className={`icon-option${selected ? ' selected' : ''}`}
                  onClick={() => { if (!selected) onSelect(opt.style); }}
                >
                  {opt.style === 'classic' ? <BrandClassicMark size={64} /> : <BrandMark size={64} />}
                  <span className="icon-option-text">
                    <strong>{t(opt.nameKey)}</strong>
                    <span>{t(opt.descKey)}</span>
                  </span>
                  <span className="icon-option-check" aria-hidden="true">{selected && <Check size={15} />}</span>
                </button>
              );
            })}
          </div>
          <p className="icon-hint">{t('app.icon.hint')}</p>
        </div>
      </div>
    </div>
  );
}
