import { KeyRound, ShieldQuestion } from 'lucide-react';
import type { DecryptFlow } from '../core/decrypt-flow';
import { useI18n, type MessageKey } from '../i18n';

const KIND_KEYS: Record<DecryptFlow['kind'], MessageKey> = {
  base64: 'code.decrypt.kind.base64',
  hex: 'code.decrypt.kind.hex',
  xor: 'code.decrypt.kind.xor',
  aes: 'code.decrypt.kind.aes',
  rc4: 'code.decrypt.kind.rc4',
  mixed: 'code.decrypt.kind.mixed',
  unknown: 'code.decrypt.kind.unknown',
};

const CONFIDENCE_KEYS: Record<DecryptFlow['confidence'], MessageKey> = {
  high: 'code.decrypt.confidence.high',
  medium: 'code.decrypt.confidence.medium',
  low: 'code.decrypt.confidence.low',
};

function snippet(value: string, max = 220): string {
  const single = value.replace(/\s+/g, ' ').trim();
  return single.length > max ? `${single.slice(0, max - 1)}…` : single;
}

/** Shows inferred decrypt flows for the current method, including recovered text when possible. */
export default function DecryptFlowCard({ flows }: { flows: DecryptFlow[] }) {
  const { t, locale } = useI18n();
  if (flows.length === 0) return null;
  return (
    <section className="decrypt-flows">
      <header className="decrypt-flows-head">
        <KeyRound size={14} />
        <strong>{t('code.decrypt.title')}</strong>
        <span className="method-summary-tag">{t('code.summary.tag')}</span>
      </header>
      {flows.map((flow, index) => (
        <article className={`decrypt-flow conf-${flow.confidence}`} key={`${flow.methodLabel}:${flow.kind}:${index}`}>
          <div className="decrypt-flow-head">
            <span className="decrypt-kind">{t(KIND_KEYS[flow.kind])}</span>
            <span className={`decrypt-conf conf-${flow.confidence}`}>
              {flow.confidence === 'low' && <ShieldQuestion size={12} />}
              {t(CONFIDENCE_KEYS[flow.confidence])}
            </span>
            <span className="decrypt-method mono">{flow.methodLabel}</span>
          </div>
          <ol className="decrypt-steps">
            {flow.steps.map((step, i) => (
              <li key={i} className={`decrypt-step step-${step.kind}`}>
                <span className="decrypt-step-label">{step.label[locale]}</span>
                <span className="decrypt-step-value mono">{snippet(step.value)}</span>
              </li>
            ))}
          </ol>
          {flow.output && (
            <div className="decrypt-output">
              <span className="decrypt-output-label">{t('code.decrypt.recovered')}</span>
              <code className="mono">{snippet(flow.output, 400)}</code>
            </div>
          )}
        </article>
      ))}
      <p className="muted-note decrypt-note">{t('code.decrypt.noteLine')}</p>
    </section>
  );
}
