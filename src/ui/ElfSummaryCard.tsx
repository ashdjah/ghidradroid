import { ChevronDown, Info, Sparkles } from 'lucide-react';
import type { ElfFunctionSummary, ElfSummarySeverity } from '../core/elf-summary';
import { useI18n, type MessageKey } from '../i18n';

const SEVERITY_KEYS: Record<ElfSummarySeverity, MessageKey> = {
  high: 'code.summary.severity.high',
  suspicious: 'code.summary.severity.suspicious',
  caution: 'code.summary.severity.caution',
  info: 'code.elfsum.severity.info',
};

/** Collapsible heuristic behavior card for a native ELF function. */
export default function ElfSummaryCard({ summary }: { summary: ElfFunctionSummary }) {
  const { t, n, locale } = useI18n();
  const top = summary.signals[0] ?? null;
  const { facts } = summary;
  const imports = facts.imports.join(' · ');
  const strings = facts.strings.map((s) => `"${s.length > 32 ? `${s.slice(0, 31)}…` : s}"`).join(' · ');
  const jni = facts.jni ? `${facts.jni.className}.${facts.jni.methodName}` : '';

  return (
    <details className="method-summary elf-summary" open>
      <summary className="method-summary-head">
        <Sparkles size={13} />
        <span>{t('code.elfsum.title')}</span>
        <span className="method-summary-tag">{t('code.summary.tag')}</span>
        {top && <span className={`method-summary-risk sev-${top.severity}`}>{t(SEVERITY_KEYS[top.severity])}</span>}
        <ChevronDown size={14} className="method-summary-chev" />
      </summary>
      {summary.signals.length === 0
        ? <p className="method-summary-lead">{t('code.elfsum.empty')}</p>
        : (
          <ul className="method-signals">
            {summary.signals.map((signal) => (
              <li className={`method-signal sev-${signal.severity}`} key={signal.id}>
                <div className="method-signal-head">
                  <span className={`method-signal-badge sev-${signal.severity}`}>{t(SEVERITY_KEYS[signal.severity])}</span>
                  <span className="method-signal-title">{signal.title[locale]}</span>
                </div>
                <p className="method-signal-detail">{signal.detail[locale]}</p>
                {signal.evidence.length > 0 && (
                  <div className="method-signal-evidence mono">{signal.evidence.join(' · ')}</div>
                )}
              </li>
            ))}
          </ul>
        )}
      <dl className="method-summary-facts">
        <div><dt>{t('code.elfsum.facts.size')}</dt><dd className="mono">{n(facts.size)} B</dd></div>
        {facts.section && <div><dt>{t('code.elfsum.facts.section')}</dt><dd className="mono">{facts.section}</dd></div>}
        <div><dt>{t('code.elfsum.facts.exported')}</dt><dd>{facts.exported ? 'true' : 'false'}</dd></div>
        <div>
          <dt>{t('code.elfsum.facts.callers')} / {t('code.elfsum.facts.callees')}</dt>
          <dd className="mono">{n(facts.callerCount)} / {n(facts.calleeCount)}{facts.callees.length > 0 ? ` · ${facts.callees.join(', ')}` : ''}</dd>
        </div>
        {imports && <div><dt>{t('code.elfsum.facts.imports')}</dt><dd className="mono">{imports}</dd></div>}
        {strings && <div><dt>{t('code.elfsum.facts.strings')}</dt><dd className="mono">{strings}</dd></div>}
        {jni && <div><dt>{t('code.elfsum.facts.jni')}</dt><dd className="mono">{jni}</dd></div>}
      </dl>
      <p className="method-summary-note"><Info size={12} /> {t('code.elfsum.note')}</p>
    </details>
  );
}
