import { BookOpen, Cpu, Lock, ShieldAlert, ShieldCheck, Smartphone, Upload, WifiOff } from 'lucide-react';
import type { AnalysisProgress } from '../core/source';
import { useI18n } from '../i18n';
import { BrandMark } from './Brand';

interface Props {
  busy: boolean;
  progress?: AnalysisProgress | null;
  dragging: boolean;
  onOpenFile: () => void;
  onOpenDemo: (kind: 'apk' | 'so') => void;
  onAbout: () => void;
}

export default function Landing({ busy, progress, dragging, onOpenFile, onOpenDemo, onAbout }: Props) {
  const { t } = useI18n();
  const percent = progress ? Math.round(Math.max(0, Math.min(100, progress.percent))) : 0;
  return (
    <div className="landing">
      <div className="landing-inner">
        <div className="landing-head">
          <div className="landing-logo">
            <BrandMark size={44} />
            <span className="wip-badge">ALPHA</span>
          </div>
          <h1>
            Ghidra<span>Droid</span>
          </h1>
          <p className="landing-tagline">
            {t('landing.tagline')}
          </p>
        </div>

        <div className={`dropzone${dragging ? ' dragging' : ''}${busy ? ' busy' : ''}`}>
          <div className="dropzone-icon">
            <Upload size={22} />
          </div>
          <div className="dropzone-text">
            <strong>{t('landing.dropTitle')}</strong>
            <span>{t('landing.dropSub')}</span>
          </div>
          <button type="button" className="btn btn-primary btn-lg landing-open-btn" onClick={onOpenFile} disabled={busy} title={progress?.label}>
            {busy && progress ? t('landing.analyzingPercent', { percent }) : busy ? t('landing.analyzing') : t('landing.openButton')}
          </button>
        </div>
        <p className="dropzone-hint">{t('landing.dropHint')}</p>

        <div className="landing-section-title">
          <span>{t('landing.samplesTitle')}</span>
        </div>
        <div className="sample-grid">
          <button type="button" className="sample-card" onClick={() => onOpenDemo('apk')} disabled={busy}>
            <span className="sample-icon sample-icon-apk">
              <Smartphone size={20} />
            </span>
            <span className="sample-body">
              <span className="sample-kicker">demo.apk</span>
              <strong>Demo Vault</strong>
              <span className="sample-desc">
                {t('landing.demoApkDesc')}
              </span>
              <span className="sample-tags">
                <em>APK</em>
                <em>DEX v037</em>
                <em>pseudo-Java</em>
              </span>
            </span>
          </button>
          <button type="button" className="sample-card" onClick={() => onOpenDemo('so')} disabled={busy}>
            <span className="sample-icon sample-icon-elf">
              <Cpu size={20} />
            </span>
            <span className="sample-body">
              <span className="sample-kicker">libdemo.so</span>
              <strong>{t('landing.demoElfTitle')}</strong>
              <span className="sample-desc">
                {t('landing.demoElfDesc')}
              </span>
              <span className="sample-tags">
                <em>ELF64</em>
                <em>x86-64</em>
                <em>Capstone</em>
              </span>
            </span>
          </button>
        </div>

        <ul className="landing-features">
          <li>
            <span className="feature-icon"><WifiOff size={15} /></span>
            <span><strong>{t('landing.featOfflineTitle')}</strong>{t('landing.featOfflineDesc')}</span>
          </li>
          <li>
            <span className="feature-icon"><ShieldCheck size={15} /></span>
            <span><strong>{t('landing.featValidTitle')}</strong>{t('landing.featValidDesc')}</span>
          </li>
          <li>
            <span className="feature-icon"><Lock size={15} /></span>
            <span><strong>{t('landing.featDeviceTitle')}</strong>{t('landing.featDeviceDesc')}</span>
          </li>
          <li>
            <span className="feature-icon"><ShieldAlert size={15} /></span>
            <span><strong>{t('landing.featScanTitle')}</strong>{t('landing.featScanDesc')}</span>
          </li>
        </ul>

        <footer className="landing-foot">
          <p>
            {t('landing.footer')}
          </p>
          <button type="button" className="link-btn" onClick={onAbout}>
            <BookOpen size={13} /> {t('landing.about')}
          </button>
        </footer>
      </div>
    </div>
  );
}
