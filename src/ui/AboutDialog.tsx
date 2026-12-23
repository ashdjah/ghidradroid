import { useEffect, useLayoutEffect, useRef } from 'react';
import { ExternalLink, X } from 'lucide-react';
import { useI18n, type MessageKey } from '../i18n';
import { BrandMark } from './Brand';
import { morphIn } from './motion';

interface Props {
  open: boolean;
  onClose: () => void;
}

const COMPONENTS: { name?: string; nameKey?: MessageKey; license: string; noteKey: MessageKey }[] = [
  { name: 'Capstone 5.0.9 (@alexaltea/capstone-js)', license: 'BSD-3-Clause', noteKey: 'about.useDisassembly' },
  { name: 'React / React DOM', license: 'MIT', noteKey: 'about.useUi' },
  { name: 'fflate', license: 'MIT', noteKey: 'about.useZip' },
  { name: 'lucide-react', license: 'ISC', noteKey: 'about.useIcons' },
  { name: 'Inter', license: 'OFL-1.1', noteKey: 'about.useUiFont' },
  { name: 'JetBrains Mono', license: 'OFL-1.1', noteKey: 'about.useCodeFont' },
  { name: 'Vite, TypeScript, Vitest', license: 'MIT', noteKey: 'about.useDevTools' },
  { name: 'AndroidX / Kotlin', license: 'Apache-2.0', noteKey: 'about.useAndroidShell' },
  { nameKey: 'about.ownApp', license: 'Apache-2.0', noteKey: 'about.useOwnLicense' },
];

export default function AboutDialog({ open, onClose }: Props) {
  const { t } = useI18n();
  const panelRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (open && panelRef.current) morphIn(panelRef.current, null);
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div ref={panelRef} className="modal about-modal" role="dialog" aria-modal="true" aria-labelledby="about-title">
        <div className="modal-head">
          <div className="about-title">
            <BrandMark size={26} />
            <div>
              <h2 id="about-title">SmaliAtlas <span className="wip-badge">ALPHA</span></h2>
              <p>{t('about.subtitle')}</p>
              <p className="about-version">{t('about.version', { version: __APP_VERSION__ })}</p>
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label={t('about.closeAria')}><X size={18} /></button>
        </div>
        <div className="modal-body">
          <div className="notice-box">
            <strong>{t('about.noticeTitle')}</strong>
            <p>{t('about.noticePara1')}</p>
            <p>
              {t('about.privacyP2a')}<code>INTERNET</code>{t('about.privacyP2b')}
            </p>
            <p>{t('about.noticePara3')}</p>
          </div>

          <h3>{t('about.componentsTitle')}</h3>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>{t('about.tableComponent')}</th><th>{t('about.tableLicense')}</th><th>{t('about.tableUse')}</th></tr>
              </thead>
              <tbody>
                {COMPONENTS.map((c) => (
                  <tr key={c.name ?? c.nameKey}>
                    <td>{c.name ?? (c.nameKey ? t(c.nameKey) : '')}</td>
                    <td><span className="lic-badge">{c.license}</span></td>
                    <td className="dim">{t(c.noteKey)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="about-note">
            {t('about.licensesIn')} <code>licenses/</code> {t('about.licensesAnd')}{' '}
            <code>THIRD_PARTY_NOTICES.md</code> {t('about.licensesFile')}{' '}
            <code>docs/LICENSE_AUDIT.md</code>.
          </p>
          <a
            className="repo-link"
            href="https://github.com/ashdjah/smaliatlas"
            target="_blank"
            rel="noreferrer noopener"
            onClick={(e) => {
              const bridge = window.AndroidBridge;
              if (bridge?.openExternal) {
                e.preventDefault();
                bridge.openExternal('https://github.com/ashdjah/smaliatlas');
              }
            }}
          >
            github.com/ashdjah/smaliatlas <ExternalLink size={13} />
          </a>
        </div>
      </div>
    </div>
  );
}
