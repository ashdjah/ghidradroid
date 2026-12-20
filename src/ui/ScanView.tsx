import { useState } from 'react';
import { ChevronDown, ChevronRight, Info, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import type { Project } from '../core/analyze';
import {
  SCAN_DISCLAIMER, SEVERITY_LABELS, VERDICT_LABELS,
  type ScanFinding, type ScanSeverity,
} from '../core/scan';

interface Props {
  project: Project;
}

const SEV_ORDER: ScanSeverity[] = ['critical', 'high', 'medium', 'low', 'info'];
const CATEGORY_LABELS: Record<string, string> = {
  permissions: 'İzin', components: 'Bileşen', manifest: 'Manifest', code: 'Kod',
  native: 'Yerel kod', strings: 'Dize', network: 'Ağ', obfuscation: 'Karartma', hardening: 'Sertleştirme',
};
const TONE: Record<string, 'ok' | 'low' | 'warn' | 'danger'> = {
  clean: 'ok', low: 'low', suspicious: 'warn', dangerous: 'danger',
};
const HERO_TEXT: Record<string, string> = {
  clean: 'Sezgisel kurallara göre belirgin bir zararlı yazılım göstergesi yok.',
  low: 'Yalnızca düşük önemli göstergeler var. Çoğu uygulamada görülebilir; tek başına zararlı anlamına gelmez.',
  suspicious: 'Birkaç riskli gösterge birlikte görülüyor. Dosyayı çalıştırmadan önce bulguları inceleyin.',
  dangerous: 'Kritik veya çok sayıda yüksek riskli gösterge var. Dosyayı güvenilmeyen bir kaynaktan aldıysanız çalıştırmayın.',
};

function FindingCard({ finding }: { finding: ScanFinding }) {
  const [open, setOpen] = useState(true);
  const total = finding.evidenceTotal ?? finding.evidence.length;
  return (
    <article className={`scan-finding sev-${finding.severity}`}>
      <div className="scan-finding-head">
        <span className={`scan-sev sev-${finding.severity}`}>{SEVERITY_LABELS[finding.severity]}</span>
        <span className="scan-cat">{CATEGORY_LABELS[finding.category] ?? finding.category}</span>
        <h3>{finding.title}</h3>
      </div>
      <p className="scan-finding-detail">{finding.detail}</p>
      {finding.evidence.length > 0 && (
        <div className="scan-evidence-block">
          <button type="button" className="scan-ev-toggle" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
            {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
            Kanıt ({total.toLocaleString('tr-TR')})
          </button>
          {open && (
            <ul className="scan-evidence">
              {finding.evidence.map((e, i) => <li key={i} className="mono">{e}</li>)}
            </ul>
          )}
          {open && total > finding.evidence.length && (
            <span className="scan-more">+{(total - finding.evidence.length).toLocaleString('tr-TR')} eşleşme daha</span>
          )}
        </div>
      )}
    </article>
  );
}

export default function ScanView({ project }: Props) {
  const report = project.scan;
  const [filter, setFilter] = useState<ScanSeverity | 'all'>('all');
  const visible = filter === 'all' ? report.findings : report.findings.filter((f) => f.severity === filter);
  const tone = TONE[report.verdict] ?? 'low';
  const VerdictIcon = tone === 'ok' ? ShieldCheck : tone === 'danger' ? ShieldAlert : ShieldQuestion;
  return (
    <div className="view scan-view">
      <div className="view-head">
        <div>
          <h2 className="view-title">Zararlı Yazılım Taraması</h2>
          <p className="view-sub">
            {project.name} · {project.formatLabel} · sezgisel göstergeler · {report.findings.length} bulgu
          </p>
        </div>
        <div className="view-tools">
          <span className="viewbar-chip">risk {report.riskScore}/100</span>
        </div>
      </div>
      <div className="view-body scan-body">
        <section className={`scan-hero scan-hero-${tone}`}>
          <span className="scan-hero-icon"><VerdictIcon size={26} /></span>
          <div className="scan-hero-main">
            <span className="scan-hero-kicker">Sezgisel sonuç</span>
            <strong>{VERDICT_LABELS[report.verdict]}</strong>
            <p>{HERO_TEXT[report.verdict]}</p>
          </div>
          <div className="scan-score" aria-label={`Risk puanı ${report.riskScore} / 100`}>
            <span className="scan-score-num">{report.riskScore}</span>
            <span className="scan-score-label">/ 100 risk</span>
          </div>
        </section>

        <div className="scan-counts" role="group" aria-label="Önem düzeyine göre filtrele">
          {SEV_ORDER.map((sev) => (
            <button
              key={sev}
              type="button"
              className={`scan-count sev-${sev}${filter === sev ? ' active' : ''}`}
              onClick={() => setFilter((cur) => (cur === sev ? 'all' : sev))}
              aria-pressed={filter === sev}
            >
              <span>{SEVERITY_LABELS[sev]}</span>
              <b>{report.stats[sev]}</b>
            </button>
          ))}
        </div>

        <div className="scan-disclaimer">
          <Info size={15} />
          <div>
            <strong>Bu bir antivirüs değildir</strong>
            <p>{SCAN_DISCLAIMER}</p>
          </div>
        </div>

        {report.findings.length === 0 ? (
          <div className="scan-empty">
            <ShieldCheck size={28} />
            <strong>Belirgin bir zararlı yazılım göstergesi bulunamadı.</strong>
            <p>Bu sonuç dosyanın güvenli olduğunu kanıtlamaz. Sezgisel kurallar yalnızca bilinen izin, bileşen, API ve dize kalıplarını arar.</p>
          </div>
        ) : visible.length === 0 ? (
          <p className="muted-note">Bu önem düzeyinde bulgu yok.</p>
        ) : (
          <div className="scan-list">
            {visible.map((f) => <FindingCard key={f.id} finding={f} />)}
          </div>
        )}

        <section className="panel">
          <header className="panel-head">
            <h3><Info size={15} />Tarama kapsamı</h3>
          </header>
          <div className="panel-body">
            <dl className="kv-grid">
              <dt>Taranan DEX</dt><dd>{report.scanned.dexes}</dd>
              <dt>Metot başvurusu</dt><dd>{report.scanned.methodRefs.toLocaleString('tr-TR')}</dd>
              <dt>Taranan dize</dt><dd>{report.scanned.strings.toLocaleString('tr-TR')}</dd>
              {project.format === 'apk' && <><dt>Yerel kütüphane</dt><dd>{report.scanned.nativeLibs}</dd></>}
            </dl>
            <ul className="scan-notes">
              {report.notes.map((n, i) => <li key={i}>{n}</li>)}
            </ul>
          </div>
        </section>
      </div>
    </div>
  );
}
