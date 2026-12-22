import { useEffect, useRef, useState } from 'react';
import { Check, Copy, FileKey2, Info, KeyRound, ShieldAlert } from 'lucide-react';
import type { Project } from '../core/analyze';
import type { DecodedItem } from '../core/decoder';
import { useI18n, type MessageKey } from '../i18n';
import { decoderChain, decoderLabel, decoderNote, decoderReason } from '../i18n/decoder-text';

type Filter = 'all' | 'decoded' | 'hash' | 'encrypted';

function clip(text: string, max = 200): string {
  const clean = text.replace(/\s+/g, ' ').trim();
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

function CopyButton({ text }: { text: string }) {
  const { t } = useI18n();
  const [state, setState] = useState<'idle' | 'ok' | 'err'>('idle');
  const timer = useRef<number | null>(null);
  useEffect(() => () => {
    if (timer.current !== null) window.clearTimeout(timer.current);
  }, []);
  const onCopy = () => {
    const settle = (ok: boolean) => {
      setState(ok ? 'ok' : 'err');
      if (timer.current !== null) window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setState('idle'), 2200);
    };
    const clipApi = navigator.clipboard;
    if (!clipApi?.writeText) {
      settle(false);
      return;
    }
    void clipApi.writeText(text).then(() => settle(true), () => settle(false));
  };
  const label = state === 'ok' ? t('decoder.copied') : state === 'err' ? t('decoder.copyFailed') : t('decoder.copy');
  return (
    <button type="button" className={`decoder-copy${state === 'ok' ? ' ok' : ''}`} onClick={onCopy}>
      {state === 'ok' ? <Check size={12} /> : <Copy size={12} />}
      {label}
    </button>
  );
}

function ItemCard({ item, index }: { item: DecodedItem; index: number }) {
  const { t, locale } = useI18n();
  const kindKey = `decoder.kind.${item.kind}` as MessageKey;
  const sevKey = `scan.sev.${item.severity}` as MessageKey;
  return (
    <article className={`decoder-item kind-${item.kind}${item.suspicious ? ` sev-${item.severity}` : ''}`}>
      <header className="decoder-item-head">
        <span className={`decoder-kind kind-${item.kind}`}>{t(kindKey)}</span>
        {item.suspicious && <span className={`scan-sev sev-${item.severity}`}>{t(sevKey)}</span>}
        <span className="decoder-item-algo">{decoderChain(locale, item.chain)}</span>
        <span className="decoder-item-id mono">#{index + 1}</span>
      </header>

      {item.suspicious && item.reason && (
        <div className="decoder-reason">
          <ShieldAlert size={13} />
          <span>{decoderReason(locale, item.reason)}</span>
          {item.indicators.length > 0 && <code className="mono">{item.indicators.join(', ')}</code>}
        </div>
      )}

      <dl className="decoder-meta">
        {item.method && (
          <>
            <dt>{t('decoder.item.method')}</dt>
            <dd className="mono">{item.method}</dd>
          </>
        )}
        <dt>{t('decoder.item.source')}</dt>
        <dd className="mono decoder-source">{clip(item.source)}</dd>
        {item.kind === 'decoded' && (
          <>
            <dt>{t('decoder.item.key')}</dt>
            <dd className="mono">{item.key ?? '—'}</dd>
          </>
        )}
        {item.kind === 'hash' && (
          <>
            <dt>{t('decoder.item.hashValue')}</dt>
            <dd className="mono decoder-source">{item.value ?? ''}</dd>
            {item.matchedHash && (
              <>
                <dt>{t('decoder.item.matched')}</dt>
                <dd className="mono">{item.matchedHash}</dd>
              </>
            )}
          </>
        )}
      </dl>

      {item.kind === 'decoded' && (
        <div className="decoder-value-block">
          <div className="decoder-value-head">
            <span>{t('decoder.item.value')}</span>
            <CopyButton text={item.value ?? ''} />
          </div>
          <code className="decoder-value mono">{item.value ?? ''}</code>
        </div>
      )}
      {item.kind === 'hash' && !item.matchedHash && (
        <p className="decoder-item-note">{t('decoder.hashNotMatched')}</p>
      )}
      {item.kind === 'encrypted' && (
        <p className="decoder-item-note"><Info size={13} />{t('decoder.item.notDecoded')}</p>
      )}
    </article>
  );
}

export default function DecoderView({ project }: { project: Project }) {
  const { t, n, locale } = useI18n();
  const report = project.decode;
  const [filter, setFilter] = useState<Filter>('all');

  if (!report) {
    return (
      <div className="view decoder-view">
        <div className="view-head">
          <div>
            <h2 className="view-title">{t('decoder.title')}</h2>
            <p className="view-sub">{t('decoder.subtitle', { name: project.name, format: project.formatLabel })}</p>
          </div>
        </div>
        <div className="view-body decoder-body">
          <div className="scan-empty">
            <FileKey2 size={28} />
            <strong>{t('decoder.empty.title')}</strong>
            <p>{t('decoder.empty.desc')}</p>
          </div>
        </div>
      </div>
    );
  }

  const decodedTotal = report.decodedCount + report.matchedHashCount;
  const countFor = (f: Filter): number => {
    if (f === 'all') return report.items.length;
    return report.items.filter((i) => i.kind === f).length;
  };
  const visible = filter === 'all' ? report.items : report.items.filter((i) => i.kind === filter);
  const filters: { key: Filter; labelKey: MessageKey }[] = [
    { key: 'all', labelKey: 'decoder.filter.all' },
    { key: 'decoded', labelKey: 'decoder.filter.decoded' },
    { key: 'hash', labelKey: 'decoder.filter.hash' },
    { key: 'encrypted', labelKey: 'decoder.filter.encrypted' },
  ];
  const stats: { labelKey: MessageKey; value: string; tone?: string }[] = [
    { labelKey: 'decoder.stat.examined', value: n(report.examinedStrings) },
    { labelKey: 'decoder.stat.bytes', value: n(report.examinedBytes) },
    { labelKey: 'decoder.stat.decoded', value: n(decodedTotal), tone: 'ok' },
    { labelKey: 'decoder.stat.threats', value: n(report.threatCount), tone: report.threatCount > 0 ? 'danger' : undefined },
    { labelKey: 'decoder.stat.unresolved', value: n(report.unresolvedCount), tone: report.unresolvedCount > 0 ? 'warn' : undefined },
    { labelKey: 'decoder.stat.hashes', value: `${n(report.matchedHashCount)} / ${n(report.hashCount)}` },
  ];

  return (
    <div className="view decoder-view">
      <div className="view-head">
        <div>
          <h2 className="view-title">{t('decoder.title')}</h2>
          <p className="view-sub">{t('decoder.subtitle', { name: project.name, format: project.formatLabel })}</p>
        </div>
        <div className="view-tools">
          <span className="viewbar-chip">{t('decoder.stat.decoded')} {n(decodedTotal)}</span>
        </div>
      </div>

      <div className="view-body decoder-body">
        <section className="decoder-panel" aria-label={t('decoder.statsAria')}>
          <div className="decoder-detected">
            <span className="decoder-section-label"><KeyRound size={13} />{t('decoder.summary.detected')}</span>
            {report.detected.length === 0 ? (
              <span className="decoder-none">{t('decoder.summary.noneDetected')}</span>
            ) : (
              <div className="decoder-chips">
                {report.detected.map((id) => (
                  <span key={id} className="decoder-chip">{decoderLabel(locale, id)}</span>
                ))}
              </div>
            )}
          </div>
          <div className="decoder-stats">
            {stats.map((s) => (
              <div key={s.labelKey} className={`decoder-stat${s.tone ? ` tone-${s.tone}` : ''}`}>
                <span>{t(s.labelKey)}</span>
                <b>{s.value}</b>
              </div>
            ))}
          </div>
        </section>

        {report.notes.length > 0 && (
          <section className="decoder-panel decoder-notes">
            <span className="decoder-section-label"><Info size={13} />{t('decoder.notes.title')}</span>
            <ul>
              {report.notes.map((code) => <li key={code}>{decoderNote(locale, code)}</li>)}
            </ul>
          </section>
        )}

        <div className="decoder-filters" role="group" aria-label={t('decoder.filterAria')}>
          {filters.map((f) => (
            <button
              key={f.key}
              type="button"
              className={`decoder-filter${filter === f.key ? ' active' : ''}`}
              onClick={() => setFilter(f.key)}
              aria-pressed={filter === f.key}
            >
              {t(f.labelKey)}
              <b>{n(countFor(f.key))}</b>
            </button>
          ))}
        </div>

        {report.items.length === 0 ? (
          <div className="scan-empty">
            <FileKey2 size={28} />
            <strong>{t('decoder.noItems')}</strong>
          </div>
        ) : visible.length === 0 ? (
          <p className="muted-note">{t('decoder.emptyList')}</p>
        ) : (
          <div className="decoder-list" aria-label={t('decoder.itemsAria')}>
            {visible.map((item, i) => <ItemCard key={item.id} item={item} index={i} />)}
          </div>
        )}

        <div className="scan-disclaimer">
          <Info size={15} />
          <div>
            <strong>{t('decoder.disclaimerTitle')}</strong>
            <p>{t('decoder.disclaimer')}</p>
          </div>
        </div>
      </div>
    </div>
  );
}
