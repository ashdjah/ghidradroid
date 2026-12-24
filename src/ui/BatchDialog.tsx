import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { Check, Download, FileText, Info, Loader2, ShieldAlert, Upload, X } from 'lucide-react';
import { formatBytes } from '../core/analyze';
import { fileSource } from '../core/platform-source';
import {
  batchReportFileName, buildBatchReport, runBatchScan,
  type BatchFormat, type BatchItemResult, type BatchProgress,
} from '../core/batch';
import { exportTextFile } from '../core/export-text';
import { useI18n, type MessageKey } from '../i18n';
import { morphIn } from './motion';
import '../styles-batch.css';

interface Props {
  open: boolean;
  onClose: () => void;
  onDone?: (message: string) => void;
}

const ACCEPT = '.apk,.apks,.xapk,.apkm,.dex,.so,.elf,.zip,.o,.bin,.dat,.img,.text,application/vnd.android.package-archive,application/zip,application/octet-stream';

const MIME: Record<BatchFormat, string> = {
  markdown: 'text/markdown;charset=utf-8',
  json: 'application/json;charset=utf-8',
  html: 'text/html;charset=utf-8',
};

const FORMATS: { format: BatchFormat; nameKey: MessageKey }[] = [
  { format: 'markdown', nameKey: 'report.format.markdown' },
  { format: 'json', nameKey: 'report.format.json' },
  { format: 'html', nameKey: 'report.format.html' },
];

const VERDICT_KEYS: Record<string, MessageKey> = {
  clean: 'scan.verdict.clean',
  low: 'scan.verdict.low',
  suspicious: 'scan.verdict.suspicious',
  dangerous: 'scan.verdict.dangerous',
};

const SEVERITY_KEYS: Record<string, MessageKey> = {
  critical: 'scan.sev.critical',
  high: 'scan.sev.high',
  medium: 'scan.sev.medium',
  low: 'scan.sev.low',
  info: 'scan.sev.info',
};

function riskLabel(item: BatchItemResult, notScanned: string): string {
  return item.riskScore === undefined ? notScanned : `${item.riskScore}/100`;
}

export default function BatchDialog({ open, onClose, onDone }: Props) {
  const { t, locale } = useI18n();
  const [files, setFiles] = useState<File[]>([]);
  const [running, setRunning] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [finished, setFinished] = useState(false);
  const [results, setResults] = useState<BatchItemResult[]>([]);
  const [progress, setProgress] = useState<BatchProgress | null>(null);
  const [runError, setRunError] = useState(false);
  const [exportFailed, setExportFailed] = useState(false);
  const cancelRef = useRef(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    if (open && panelRef.current) morphIn(panelRef.current, null);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    cancelRef.current = false;
    setFiles([]);
    setRunning(false);
    setCancelling(false);
    setFinished(false);
    setResults([]);
    setProgress(null);
    setRunError(false);
    setExportFailed(false);
  }, [open]);

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (running) {
        cancelRef.current = true;
        setCancelling(true);
      } else {
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, running, onClose]);

  if (!open) return null;

  const pickFiles = () => {
    if (running) return;
    fileInputRef.current?.click();
  };

  const onFilesChosen = (e: React.ChangeEvent<HTMLInputElement>) => {
    const input = e.currentTarget;
    const picked = Array.from(input.files ?? []);
    input.value = '';
    if (picked.length === 0) return;
    setFiles(picked);
    setResults([]);
    setFinished(false);
    setProgress(null);
    setRunError(false);
    setExportFailed(false);
  };

  const requestClose = () => {
    if (running) {
      cancelRef.current = true;
      setCancelling(true);
      return;
    }
    onClose();
  };

  const cancelScan = () => {
    if (!running) return;
    cancelRef.current = true;
    setCancelling(true);
  };

  const start = async () => {
    if (files.length === 0 || running) return;
    cancelRef.current = false;
    setCancelling(false);
    setRunError(false);
    setExportFailed(false);
    setResults([]);
    setFinished(false);
    setRunning(true);
    setProgress({ index: 0, total: files.length, completed: 0, currentName: files[0]?.name ?? '' });
    await new Promise<void>((resolve) => { window.setTimeout(resolve, 20); });
    try {
      const inputs = files.map((file) => ({ name: file.name, source: fileSource(file) }));
      const out = await runBatchScan(inputs, {
        concurrency: 1,
        shouldCancel: () => cancelRef.current,
        onProgress: (next) => setProgress(next),
      });
      setResults(out);
      const cancelled = cancelRef.current && out.length < files.length;
      onDone?.(cancelled ? t('batch.cancelledToast') : t('batch.doneToast', { count: out.length }));
    } catch {
      setRunError(true);
    } finally {
      setRunning(false);
      setCancelling(false);
      setFinished(true);
    }
  };

  const onExport = (format: BatchFormat) => {
    if (results.length === 0) return;
    const text = buildBatchReport(results, format, { locale });
    const result = exportTextFile(batchReportFileName(format), text, MIME[format]);
    if (result === 'failed') {
      setExportFailed(true);
      return;
    }
    setExportFailed(false);
    // On Android `dialog` only means the SAF save picker opened; the user may still cancel.
    if (result === 'download') onDone?.(t('batch.exported'));
  };

  const okCount = results.filter((item) => item.status === 'ok').length;
  const errorCount = results.length - okCount;
  const totalSelectedSize = files.reduce((sum, file) => sum + file.size, 0);
  const percent = progress && progress.total > 0
    ? Math.max(0, Math.min(100, Math.round((progress.completed * 100) / progress.total)))
    : 0;

  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) requestClose(); }}>
      <div ref={panelRef} className="modal batch-modal" role="dialog" aria-modal="true" aria-labelledby="batch-title">
        <div className="modal-head">
          <div className="about-title">
            <ShieldAlert size={18} />
            <div>
              <h2 id="batch-title">{t('batch.title')}</h2>
              <p>{t('batch.intro')}</p>
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={requestClose} aria-label={t('batch.closeAria')} disabled={running && cancelling}>
            <X size={18} />
          </button>
        </div>
        <div className="modal-body">
          <input
            ref={fileInputRef}
            type="file"
            className="hidden-input"
            multiple
            accept={ACCEPT}
            onChange={onFilesChosen}
            aria-hidden="true"
            tabIndex={-1}
          />
          <div className="batch-pick-row">
            <button type="button" className="btn btn-primary batch-pick-btn" onClick={pickFiles} disabled={running}>
              <FileText size={15} /> {t('batch.pick')}
            </button>
            <span className="batch-pick-hint">{files.length > 0 ? t('batch.selectedCount', { count: files.length }) : t('batch.pickHint')}</span>
          </div>
          {files.length > 0 && (
            <div className="batch-file-box">
              <ul className="batch-file-list">
                {files.map((file, index) => (
                  <li key={`${file.name}:${file.size}:${index}`}>
                    <span className="batch-file-name mono">{file.name}</span>
                    <span className="batch-file-size mono">{formatBytes(file.size)}</span>
                  </li>
                ))}
              </ul>
              <span className="batch-file-total">{t('batch.selectedCount', { count: files.length })} · {formatBytes(totalSelectedSize)}</span>
            </div>
          )}
          {files.length === 0 && <p className="batch-empty">{t('batch.noFiles')}</p>}

          <div className="batch-run-row">
            <button type="button" className="btn btn-primary batch-start-btn" onClick={() => { void start(); }} disabled={files.length === 0 || running}>
              {running ? <Loader2 size={15} className="spin" /> : <Upload size={15} />}
              {t('batch.start')}
            </button>
            {running && (
              <button type="button" className="btn batch-cancel-btn" onClick={cancelScan} disabled={cancelling}>
                <X size={14} /> {cancelling ? t('batch.cancelling') : t('batch.cancel')}
              </button>
            )}
          </div>

          {running && progress && (
            <div className="batch-progress" role="status" aria-live="polite">
              <div className="batch-progress-head">
                <span>{progress.index > 0 ? t('batch.running', { index: progress.index, total: progress.total, name: progress.currentName }) : t('batch.start')}</span>
                <span className="mono">{percent}%</span>
              </div>
              <div className="batch-progress-track" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent}>
                <div className="batch-progress-fill" style={{ width: `${percent}%` }} />
              </div>
              <span className="batch-progress-sub">{t('batch.progress', { done: progress.completed, total: progress.total })}</span>
            </div>
          )}
          {runError && <p className="batch-error" role="alert">{t('batch.runFailed')}</p>}

          {results.length > 0 && (
            <section className="batch-results" aria-label={t('batch.resultsTitle')}>
              <div className="batch-results-head">
                <h3>{t('batch.resultsTitle')}</h3>
                <span className="batch-results-count">{t('batch.summary', { total: results.length, ok: okCount, error: errorCount })}</span>
              </div>
              <div className="batch-table-wrap">
                <table className="batch-table">
                  <thead>
                    <tr>
                      <th>{t('batch.col.file')}</th>
                      <th>{t('batch.col.format')}</th>
                      <th>{t('batch.col.verdict')}</th>
                      <th>{t('batch.col.risk')}</th>
                      <th>{t('batch.col.findings')}</th>
                      <th>{t('batch.col.status')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {results.map((item, index) => (
                      <tr key={`${item.name}:${index}`} className={`batch-row ${item.status}`}>
                        <td data-label={t('batch.col.file')} className="batch-cell-file">
                          <span className="batch-file-name mono">{item.name}</span>
                          {item.topFindings.length > 0 && (
                            <ul className="batch-top-findings">
                              {item.topFindings.map((finding, k) => (
                                <li key={k} className={`sev-${finding.severity}`}>
                                  <span className={`batch-sev-badge sev-${finding.severity}`}>
                                    {SEVERITY_KEYS[finding.severity] ? t(SEVERITY_KEYS[finding.severity]) : finding.severity}
                                  </span>
                                  {finding.title}
                                </li>
                              ))}
                            </ul>
                          )}
                        </td>
                        <td data-label={t('batch.col.format')}>{item.formatLabel ?? t('batch.notScanned')}</td>
                        <td data-label={t('batch.col.verdict')}>
                          {item.verdict
                            ? (VERDICT_KEYS[item.verdict] ? t(VERDICT_KEYS[item.verdict]) : item.verdict)
                            : t('batch.notScanned')}
                        </td>
                        <td data-label={t('batch.col.risk')} className="mono">{riskLabel(item, t('batch.notScanned'))}</td>
                        <td data-label={t('batch.col.findings')} className="mono">{item.findingCount ?? t('batch.notScanned')}</td>
                        <td data-label={t('batch.col.status')}>
                          {item.status === 'ok' ? (
                            <span className="batch-status ok"><Check size={12} /> {t('batch.status.ok')}</span>
                          ) : (
                            <span className="batch-status error"><X size={12} /> {t('batch.status.error')}</span>
                          )}
                          {item.status === 'error' && item.error && (
                            <span className="batch-error-text">{t('batch.error', { message: item.error })}</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="batch-export-row">
                <span className="batch-export-label"><Download size={14} /> {t('batch.export')}</span>
                {FORMATS.map((opt) => (
                  <button key={opt.format} type="button" className="btn btn-small" onClick={() => onExport(opt.format)}>
                    {t(opt.nameKey)}
                  </button>
                ))}
              </div>
              {exportFailed && <p className="batch-error" role="alert">{t('batch.exportFailed')}</p>}
            </section>
          )}

          {finished && !running && results.length === 0 && !runError && (
            <div className="batch-empty-state">
              <Info size={18} />
              <span>{t('batch.noResults')}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

