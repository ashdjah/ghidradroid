import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { Check, Download, FileText, X } from 'lucide-react';
import type { Project } from '../core/analyze';
import type { FileAnnotation } from '../core/annotations';
import { buildAnalysisReport, reportFileName, type ReportFormat } from '../core/report';
import { exportTextFile, type ExportResult } from '../core/export-text';
import { useI18n, type MessageKey } from '../i18n';
import { morphIn } from './motion';

interface Props {
  open: boolean;
  project: Project;
  annotation: FileAnnotation;
  onClose: () => void;
  onDone?: (result: ExportResult, format: ReportFormat) => void;
}

const FORMATS: { format: ReportFormat; nameKey: MessageKey; descKey: MessageKey }[] = [
  { format: 'markdown', nameKey: 'report.format.markdown', descKey: 'report.format.markdownDesc' },
  { format: 'json', nameKey: 'report.format.json', descKey: 'report.format.jsonDesc' },
  { format: 'html', nameKey: 'report.format.html', descKey: 'report.format.htmlDesc' },
];

const MIME: Record<ReportFormat, string> = {
  markdown: 'text/markdown;charset=utf-8',
  json: 'application/json;charset=utf-8',
  html: 'text/html;charset=utf-8',
};

export default function ReportDialog({ open, project, annotation, onClose, onDone }: Props) {
  const { t, locale } = useI18n();
  const [format, setFormat] = useState<ReportFormat>('markdown');
  const [failed, setFailed] = useState(false);
  const panelRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    if (open && panelRef.current) morphIn(panelRef.current, null);
  }, [open]);

  useEffect(() => {
    if (open) setFailed(false);
  }, [open]);

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const onExport = () => {
    const text = buildAnalysisReport(project, format, {
      locale,
      ...(annotation.title.trim() ? { title: annotation.title.trim() } : {}),
      ...(annotation.note.trim() ? { note: annotation.note.trim() } : {}),
    });
    const result = exportTextFile(reportFileName(project.name, format), text, MIME[format]);
    setFailed(result === 'failed');
    onDone?.(result, format);
  };

  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div ref={panelRef} className="modal report-modal" role="dialog" aria-modal="true" aria-labelledby="report-title">
        <div className="modal-head">
          <div className="about-title">
            <FileText size={18} />
            <div>
              <h2 id="report-title">{t('report.title')}</h2>
              <p>{t('report.intro')}</p>
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label={t('report.closeAria')}><X size={18} /></button>
        </div>
        <div className="modal-body">
          <div className="report-formats" role="radiogroup" aria-label={t('report.formatsAria')}>
            {FORMATS.map((opt) => {
              const selected = format === opt.format;
              return (
                <button
                  key={opt.format}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  className={`report-format${selected ? ' selected' : ''}`}
                  onClick={() => { setFormat(opt.format); if (failed) setFailed(false); }}
                >
                  <span className="report-format-text">
                    <strong>{t(opt.nameKey)}</strong>
                    <span>{t(opt.descKey)}</span>
                  </span>
                  <span className="report-format-check" aria-hidden="true">{selected && <Check size={14} />}</span>
                </button>
              );
            })}
          </div>
          <p className="report-hint">{t('report.hint')}</p>
          {failed && <p className="report-error" role="alert">{t('report.failed')}</p>}
          <div className="report-actions">
            <button type="button" className="btn btn-primary report-export-btn" onClick={onExport}>
              <Download size={15} />
              {t('report.export')}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
