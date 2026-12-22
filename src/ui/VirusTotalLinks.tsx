import type { MouseEvent } from 'react';
import { ExternalLink, Info, LoaderCircle, Search } from 'lucide-react';
import { VIRUSTOTAL_UPLOAD_URL, virustotalFileUrl } from '../core/virustotal';
import { useI18n } from '../i18n';

export interface VirusTotalLinkState {
  /** Lowercase hex SHA-256 of the current file, or null until requested. */
  sha256: string | null;
  hashing: boolean;
  /** Hash progress from 0 to 100 while `hashing` is true. */
  progress: number;
  error: string | null;
  onHashSearch: () => void;
}

function openExternal(event: MouseEvent<HTMLAnchorElement>, url: string): void {
  const bridge = window.AndroidBridge;
  if (bridge?.openExternal) {
    event.preventDefault();
    bridge.openExternal(url);
  }
}

/**
 * Shortcuts to VirusTotal: a hash report link and the upload page. Links stay
 * plain text (no VirusTotal logo) and open in the system browser; the app
 * never uploads the file or calls the VirusTotal API.
 */
export default function VirusTotalLinks({ vt }: { vt: VirusTotalLinkState }) {
  const { t, n } = useI18n();
  const url = vt.sha256 ? virustotalFileUrl(vt.sha256) : null;
  return (
    <section className="vt-box" aria-label={t('app.vt.title')}>
      <div className="vt-head">
        <Info size={15} />
        <div>
          <strong>{t('app.vt.title')}</strong>
          <p>{t('app.vt.note')}</p>
        </div>
      </div>
      <div className="vt-actions">
        {url ? (
          <a
            className="btn btn-primary"
            href={url}
            target="_blank"
            rel="noopener noreferrer"
            onClick={(e) => openExternal(e, url)}
          >
            <Search size={15} />
            {t('app.vt.hash')}
            <ExternalLink size={13} />
          </a>
        ) : (
          <button type="button" className="btn btn-primary" onClick={vt.onHashSearch} disabled={vt.hashing}>
            {vt.hashing ? <LoaderCircle className="vt-spin" size={15} /> : <Search size={15} />}
            {vt.hashing ? t('app.vt.hashing', { percent: n(vt.progress) }) : t('app.vt.hash')}
          </button>
        )}
        <a
          className="btn"
          href={VIRUSTOTAL_UPLOAD_URL}
          target="_blank"
          rel="noopener noreferrer"
          onClick={(e) => openExternal(e, VIRUSTOTAL_UPLOAD_URL)}
        >
          <ExternalLink size={15} />
          {t('app.vt.upload')}
        </a>
      </div>
      {vt.error && <p className="vt-error" role="alert">{vt.error}</p>}
    </section>
  );
}
