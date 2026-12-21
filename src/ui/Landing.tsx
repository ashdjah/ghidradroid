import { BookOpen, Cpu, Lock, ShieldAlert, ShieldCheck, Smartphone, Upload, WifiOff } from 'lucide-react';
import type { AnalysisProgress } from '../core/source';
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
  const percent = progress ? Math.round(Math.max(0, Math.min(100, progress.percent))) : 0;
  return (
    <div className="landing">
      <div className="landing-inner">
        <div className="landing-head">
          <div className="landing-logo">
            <BrandMark size={44} />
            <span className="wip-badge">WIP</span>
          </div>
          <h1>
            Ghidra<span>Droid</span>
          </h1>
          <p className="landing-tagline">
            Android için çevrimdışı tersine mühendislik tezgahı. APK, DEX ve ELF dosyalarını
            cihazından çıkmadan aç, çözümle, oku.
          </p>
        </div>

        <div className={`dropzone${dragging ? ' dragging' : ''}${busy ? ' busy' : ''}`}>
          <div className="dropzone-icon">
            <Upload size={22} />
          </div>
          <div className="dropzone-text">
            <strong>APK, DEX, ELF veya ham veri bırak</strong>
            <span>veya cihazından bir dosya seç</span>
          </div>
          <button type="button" className="btn btn-primary btn-lg landing-open-btn" onClick={onOpenFile} disabled={busy} title={progress?.label}>
            {busy && progress ? `%${percent} · Çözümleniyor` : busy ? 'Çözümleniyor…' : 'Dosya Aç'}
          </button>
        </div>
        <p className="dropzone-hint">Sürükle-bırak da çalışır. Dosyalar yalnızca bu cihazda işlenir.</p>

        <div className="landing-section-title">
          <span>Örneklerle dene</span>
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
                5 sınıf · 23 metot · AXML manifest + resources.arsc. Döngüler, if/else zinciri,
                packed &amp; sparse switch, try/catch ve StringBuilder.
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
              <strong>Native kütüphane</strong>
              <span className="sample-desc">
                x86-64 ELF paylaşımlı kütüphane · 13 fonksiyon. Capstone disassembly, RIP-relative
                dize annotasyonu, çağrı grafiği ve sertleştirme özeti.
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
            <span><strong>Analiz çevrimdışı</strong>Dosyaların cihazdan çıkmaz. Uygulama açılışta yalnızca GitHub'da yeni sürüm var mı diye bakar.</span>
          </li>
          <li>
            <span className="feature-icon"><ShieldCheck size={15} /></span>
            <span><strong>Geçerli dosya, net sonuç</strong>Manifest, izinler, bileşenler ve kaynaklar çözülür.</span>
          </li>
          <li>
            <span className="feature-icon"><Lock size={15} /></span>
            <span><strong>Senin cihazın, senin verin</strong>Analiz WebView içinde, bellekte yapılır.</span>
          </li>
          <li>
            <span className="feature-icon"><ShieldAlert size={15} /></span>
            <span><strong>Zararlı yazılım göstergesi taraması</strong>İzinler, bileşenler, API çağrıları ve dizeler özgün sezgisel kurallarla denetlenir. Antivirüs değildir.</span>
          </li>
        </ul>

        <footer className="landing-foot">
          <p>
            GhidraDroid erken aşamada bir WIP projesidir. Bağımsız bir çalışmadır; NSA Ghidra ile
            bağlantılı değildir ve Ghidra kodu içermez.
          </p>
          <button type="button" className="link-btn" onClick={onAbout}>
            <BookOpen size={13} /> Hakkında &amp; lisanslar
          </button>
        </footer>
      </div>
    </div>
  );
}
