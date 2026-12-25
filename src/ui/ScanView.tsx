import { useState } from 'react';
import { ChevronDown, ChevronRight, Fingerprint, Info, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import type { Project } from '../core/analyze';
import { scanDisclaimer, type ScanFinding, type ScanSeverity } from '../core/scan';
import { useI18n, type MessageKey } from '../i18n';
import VirusTotalLinks, { type VirusTotalLinkState } from './VirusTotalLinks';

interface Props {
  project: Project;
  vt: VirusTotalLinkState;
}

const SEV_ORDER: ScanSeverity[] = ['critical', 'high', 'medium', 'low', 'info'];
const TONE: Record<string, 'ok' | 'low' | 'warn' | 'danger'> = {
  clean: 'ok', low: 'low', suspicious: 'warn', dangerous: 'danger',
};

function FindingCard({ finding }: { finding: ScanFinding }) {
  const { t, n } = useI18n();
  const [open, setOpen] = useState(true);
  const total = finding.evidenceTotal ?? finding.evidence.length;
  return (
    <article className={`scan-finding sev-${finding.severity}`}>
      <div className="scan-finding-head">
        <span className={`scan-sev sev-${finding.severity}`}>{t(`scan.sev.${finding.severity}` as MessageKey)}</span>
        <span className="scan-cat">{t(`scan.cat.${finding.category}` as MessageKey)}</span>
        <h3>{finding.title}</h3>
      </div>
      <p className="scan-finding-detail">{finding.detail}</p>
      {finding.evidence.length > 0 && (
        <div className="scan-evidence-block">
          <button type="button" className="scan-ev-toggle" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
            {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
            {t('scan.evidence', { count: n(total) })}
          </button>
          {open && (
            <ul className="scan-evidence">
              {finding.evidence.map((e, i) => <li key={i} className="mono">{e}</li>)}
            </ul>
          )}
          {open && total > finding.evidence.length && (
            <span className="scan-more">{t('scan.moreMatches', { count: n(total - finding.evidence.length) })}</span>
          )}
        </div>
      )}
    </article>
  );
}

export default function ScanView({ project, vt }: Props) {
  const { t, n, locale } = useI18n();
  const report = project.scan;
  const [filter, setFilter] = useState<ScanSeverity | 'all'>('all');
  const visible = filter === 'all' ? report.findings : report.findings.filter((f) => f.severity === filter);
  const score = report.score;
  const sig = report.signatureScan;
  const isCapped = score.raw > score.cap;
  const tone = TONE[report.verdict] ?? 'low';
  const VerdictIcon = tone === 'ok' ? ShieldCheck : tone === 'danger' ? ShieldAlert : ShieldQuestion;
  return (
    <div className="view scan-view">
      <div className="view-head">
        <div>
          <h2 className="view-title">{t('scan.title')}</h2>
          <p className="view-sub">
            {t('scan.subtitle', { name: project.name, format: project.formatLabel, count: n(report.findings.length) })}
          </p>
        </div>
        <div className="view-tools">
          <span className="viewbar-chip">{t('scan.riskChip', { score: n(report.riskScore) })}</span>
        </div>
      </div>
      <div className="view-body scan-body">
        <section className={`scan-hero scan-hero-${tone}`}>
          <span className="scan-hero-icon"><VerdictIcon size={26} /></span>
          <div className="scan-hero-main">
            <span className="scan-hero-kicker">{t('scan.kicker')}</span>
            <strong>{t(`scan.verdict.${report.verdict}` as MessageKey)}</strong>
            <p>{t(`scan.hero.${report.verdict}` as MessageKey)}</p>
          </div>
          <div className="scan-score" aria-label={t('scan.scoreAria', { score: n(report.riskScore) })}>
            <span className="scan-score-num">{n(report.riskScore)}</span>
            <span className="scan-score-label">{t('scan.scoreLabel')}</span>
          </div>
        </section>

        <details className="scan-score-explain">
          <summary className="scan-score-summary">
            <ChevronRight size={14} className="scan-score-chev" />
            <span>{t('scan.score.title')}</span>
            <span className="scan-score-summary-score mono">{n(score.capped)} / {n(score.cap)}</span>
          </summary>
          <div className="scan-score-body">
            <dl className="scan-score-grid">
              <div><dt>{t('scan.score.raw')}</dt><dd className="mono">{n(score.raw)}</dd></div>
              <div><dt>{t('scan.score.cap')}</dt><dd className="mono">{n(score.cap)}</dd></div>
              <div><dt>{t('scan.score.effective')}</dt><dd className="mono">{n(score.capped)}</dd></div>
              <div>
                <dt>{t('scan.score.thresholds')}</dt>
                <dd>{t('scan.score.thresholdsValue', { suspicious: n(score.verdictThresholds.suspicious), dangerous: n(score.verdictThresholds.dangerous) })}</dd>
              </div>
            </dl>
            {isCapped && <p className="scan-score-note">{t('scan.score.cappedNote')}</p>}
            {score.breakdown.length === 0 ? (
              <p className="scan-score-empty muted-note">{t('scan.score.empty')}</p>
            ) : (
              <div className="scan-score-table-wrap">
                <table className="scan-score-table">
                  <thead>
                    <tr>
                      <th scope="col">{t('scan.score.finding')}</th>
                      <th scope="col">{t('scan.score.points')}</th>
                      <th scope="col">{t('scan.score.counted')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {score.breakdown.map((item) => (
                      <tr key={item.findingId} className={`scan-score-row sev-${item.severity}`}>
                        <td>
                          <span className={`scan-sev sev-${item.severity}`}>{t(`scan.sev.${item.severity}` as MessageKey)}</span>
                          <span className="scan-score-finding-title">{item.title}</span>
                        </td>
                        <td className="mono scan-score-points">{n(item.points)}</td>
                        <td className="mono scan-score-counted">{n(item.counted)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <p className="scan-score-note">{t('scan.score.formulaNote')}</p>
          </div>
        </details>

        <div className="scan-counts" role="group" aria-label={t('scan.filterAria')}>
          {SEV_ORDER.map((sev) => (
            <button
              key={sev}
              type="button"
              className={`scan-count sev-${sev}${filter === sev ? ' active' : ''}`}
              onClick={() => setFilter((cur) => (cur === sev ? 'all' : sev))}
              aria-pressed={filter === sev}
            >
              <span>{t(`scan.sev.${sev}` as MessageKey)}</span>
              <b>{n(report.stats[sev])}</b>
            </button>
          ))}
        </div>

        <div className="scan-disclaimer">
          <Info size={15} />
          <div>
            <strong>{t('scan.disclaimerTitle')}</strong>
            <p>{scanDisclaimer(locale)}</p>
          </div>
        </div>

        <section className="scan-signatures">
          <div className="scan-signatures-head">
            <Fingerprint size={15} />
            <strong>{t('scan.sig.title')}</strong>
            <span className="scan-signatures-count mono">
              {t('scan.sig.count', { matches: n(sig.matches), indicators: n(sig.indicators) })}
            </span>
          </div>
          <p>{t('scan.sig.desc', { families: n(sig.families), indicators: n(sig.indicators) })}</p>
          {sig.matchedFamilies.length > 0 && (
            <p className="scan-signatures-hit">{t('scan.sig.matched', { families: sig.matchedFamilies.join(', ') })}</p>
          )}
          <p className="scan-signatures-note">
            {t('scan.sig.exact')}{' '}
            {sig.hashChecked && sig.sha256
              ? t('scan.sig.hashChecked', { sha256: sig.sha256 })
              : t('scan.sig.hashSkipped')}
          </p>
        </section>

        <VirusTotalLinks vt={vt} />

        {report.findings.length === 0 ? (
          <div className="scan-empty">
            <ShieldCheck size={28} />
            <strong>{t('scan.empty.title')}</strong>
            <p>{t('scan.empty.desc')}</p>
          </div>
        ) : visible.length === 0 ? (
          <p className="muted-note">{t('scan.noneAtLevel')}</p>
        ) : (
          <div className="scan-list">
            {visible.map((f) => <FindingCard key={f.id} finding={f} />)}
          </div>
        )}

        <section className="panel">
          <header className="panel-head">
            <h3><Info size={15} />{t('scan.scope.title')}</h3>
          </header>
          <div className="panel-body">
            <dl className="kv-grid">
              <dt>{t('scan.scope.dexes')}</dt><dd>{n(report.scanned.dexes)}</dd>
              <dt>{t('scan.scope.methodRefs')}</dt><dd>{n(report.scanned.methodRefs)}</dd>
              <dt>{t('scan.scope.strings')}</dt><dd>{n(report.scanned.strings)}</dd>
              {project.format === 'apk' && <><dt>{t('scan.scope.nativeLibs')}</dt><dd>{n(report.scanned.nativeLibs)}</dd></>}
            </dl>
            <ul className="scan-notes">
              {report.notes.map((note, i) => <li key={i}>{note}</li>)}
            </ul>
          </div>
        </section>
      </div>
    </div>
  );
}
