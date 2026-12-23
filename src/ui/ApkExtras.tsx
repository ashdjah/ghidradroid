import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { AlertTriangle, Boxes, FileText, Info, KeyRound, Layers, Search, Shield } from 'lucide-react';
import { formatBytes, type Project } from '../core/analyze';
import {
  parseApkSigning, parseApkSigningFromSource, type ApkSigningCertificate, type ApkSigningInfo,
} from '../core/certificate';
import type { ResourceEntry, ResourceTableReport, ResourceValueKind } from '../core/resource-table';
import type { FileAnnotation } from '../core/annotations';
import { useI18n, type MessageKey } from '../i18n';
import Panel from './SectionPanel';

const EMPTY_SIGNING: ApkSigningInfo = { schemes: [], certificates: [], signerCount: 0, warnings: [] };
const RESOURCE_LIMIT = 150;
const RESOURCE_KINDS: (ResourceValueKind | 'all')[] = ['all', 'string', 'reference', 'int', 'bool', 'color', 'float', 'other'];
const KIND_KEYS: Record<ResourceValueKind | 'all', MessageKey> = {
  all: 'overview.resources.kind.all',
  string: 'overview.resources.kind.string',
  reference: 'overview.resources.kind.reference',
  int: 'overview.resources.kind.int',
  bool: 'overview.resources.kind.bool',
  color: 'overview.resources.kind.color',
  float: 'overview.resources.kind.float',
  other: 'overview.resources.kind.other',
};

function schemeKey(scheme: string): MessageKey {
  switch (scheme) {
    case 'v1': return 'overview.signing.schemeV1';
    case 'v2': return 'overview.signing.schemeV2';
    case 'v3': return 'overview.signing.schemeV3';
    case 'v3.1': return 'overview.signing.schemeV31';
    default: return 'overview.signing.schemeV2';
  }
}

function splitRoleKey(role: 'base' | 'feature' | 'config'): MessageKey {
  switch (role) {
    case 'base': return 'overview.split.role.base';
    case 'config': return 'overview.split.role.config';
    default: return 'overview.split.role.feature';
  }
}

/** Split APK container parts (.apks, .xapk, .apkm): base APK plus split APKs. */
export function SplitsPanel({ project }: { project: Project }) {
  const { t, n } = useI18n();
  const splits = project.apk?.splits ?? [];
  if (splits.length === 0) return null;
  const warningRows = splits.flatMap((s) => s.warnings.map((w, i) => ({ key: `${s.name}-${i}`, name: s.name, text: w })));
  return (
    <Panel title={t('overview.split.title')} icon={<Boxes size={15} />} count={n(splits.length)} wide>
      <p className="muted-note">{t('overview.split.baseNote', { base: project.apk?.splitBaseName ?? '—' })}</p>
      <div className="table-wrap">
        <table className="data-table compact split-table">
          <thead>
            <tr>
              <th>{t('overview.split.col.name')}</th>
              <th>{t('overview.split.col.role')}</th>
              <th>{t('overview.split.col.size')}</th>
              <th>{t('overview.split.col.dex')}</th>
              <th>{t('overview.split.col.native')}</th>
            </tr>
          </thead>
          <tbody>
            {splits.map((s) => (
              <tr key={s.name}>
                <td className="mono wrap" title={s.packageName}>{s.name}</td>
                <td><span className={`badge ${s.role === 'base' ? 'badge-violet' : 'badge-dim'}`}>{t(splitRoleKey(s.role))}</span></td>
                <td className="mono dim">{formatBytes(s.size)}</td>
                <td className="mono dim">{n(s.dexCount)}</td>
                <td className="mono dim">{n(s.nativeLibCount)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {warningRows.length > 0 && (
        <div className="warn-box compact">
          <AlertTriangle size={14} />
          <div>
            <strong>{t('overview.split.warnings')}</strong>
            <ul>{warningRows.map((w) => <li key={w.key}>{w.name}: {w.text}</li>)}</ul>
          </div>
        </div>
      )}
      <p className="muted-note">{t('overview.split.note')}</p>
    </Panel>
  );
}

/** APK signing certificates (v1 JAR and v2/v3/v3.1 signing block), loaded lazily from the source. */
export function SigningPanel({ project }: { project: Project }) {
  const { t, n } = useI18n();
  const [info, setInfo] = useState<ApkSigningInfo | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let alive = true;
    setInfo(null);
    setFailed(false);
    const load = project.loadSigning
      ? project.loadSigning()
      : project.readRange
        ? parseApkSigningFromSource({ size: project.size, read: project.readRange })
        : Promise.resolve(parseApkSigning(project.bytes));
    load
      .then((result) => { if (alive) setInfo(result); })
      .catch(() => {
        if (alive) {
          setInfo(EMPTY_SIGNING);
          setFailed(true);
        }
      });
    return () => { alive = false; };
  }, [project]);

  const groups = useMemo(() => {
    if (!info) return [];
    const bySha = new Map<string, { cert: ApkSigningCertificate; schemes: string[] }>();
    for (const cert of info.certificates) {
      const existing = bySha.get(cert.sha256);
      if (existing) {
        if (!existing.schemes.includes(cert.scheme)) existing.schemes.push(cert.scheme);
      } else {
        bySha.set(cert.sha256, { cert, schemes: [cert.scheme] });
      }
    }
    return [...bySha.values()];
  }, [info]);

  return (
    <Panel title={t('overview.signing.title')} icon={<Shield size={15} />} count={info ? n(groups.length) : undefined} wide>
      {info === null && <p className="muted-note">{t('overview.signing.loading')}</p>}
      {info !== null && failed && <p className="muted-note">{t('overview.signing.failed')}</p>}
      {info !== null && !failed && groups.length === 0 && <p className="muted-note">{t('overview.signing.none')}</p>}
      {info !== null && groups.length > 0 && (
        <>
          <div className="signing-summary">
            <span className="sub-title">{t('overview.signing.schemes')}</span>
            <div className="chip-list">
              {info.schemes.map((scheme) => (
                <span className="badge badge-violet" key={scheme}>{t(schemeKey(scheme))}</span>
              ))}
            </div>
            <span className="muted-note">{t('overview.signing.signers', { count: n(info.signerCount) })}</span>
          </div>
          <div className="cert-list">
            {groups.map(({ cert, schemes }) => (
              <article className="cert-card" key={cert.sha256}>
                <header className="cert-head">
                  <KeyRound size={14} />
                  <strong className="mono kv-break">{cert.subject ?? '—'}</strong>
                  <span className="badge badge-dim">{schemes.map((s) => t(schemeKey(s))).join(' · ')}</span>
                </header>
                <dl className="kv-grid">
                  <dt>{t('overview.signing.subject')}</dt>
                  <dd className="mono kv-break">{cert.subject ?? '—'}</dd>
                  <dt>{t('overview.signing.issuer')}</dt>
                  <dd className="mono kv-break">{cert.issuer ?? '—'}</dd>
                  <dt>{t('overview.signing.validity')}</dt>
                  <dd className="mono">{cert.notBefore ?? '?'} → {cert.notAfter ?? '?'}</dd>
                  <dt>{t('overview.signing.key')}</dt>
                  <dd className="mono">{cert.key ?? '—'}</dd>
                  <dt>{t('overview.signing.serial')}</dt>
                  <dd className="mono kv-break">{cert.serial ?? '—'}</dd>
                  <dt>{t('overview.signing.sha256')}</dt>
                  <dd className="mono kv-break">{cert.sha256}</dd>
                </dl>
              </article>
            ))}
          </div>
          {info.warnings.length > 0 && (
            <ul className="cert-warnings">
              {info.warnings.map((w, i) => <li key={i}>{w}</li>)}
            </ul>
          )}
          <p className="muted-note">{t('overview.signing.note')}</p>
        </>
      )}
    </Panel>
  );
}

function formatResourceId(id: number): string {
  return `0x${(id >>> 0).toString(16).padStart(8, '0')}`;
}

/** resources.arsc browser: packages, types, configuration and resolved values. */
export function ResourcesPanel({ project }: { project: Project }) {
  const { t, n } = useI18n();
  const [report, setReport] = useState<ResourceTableReport | null>(null);
  const [failed, setFailed] = useState(false);
  const [query, setQuery] = useState('');
  const [kind, setKind] = useState<ResourceValueKind | 'all'>('all');
  const [limit, setLimit] = useState(RESOURCE_LIMIT);

  useEffect(() => {
    let alive = true;
    setReport(null);
    setFailed(false);
    if (!project.loadResources) {
      setReport({ packages: [], entries: [], totalEntries: 0, truncated: false, warnings: [] });
      return () => { alive = false; };
    }
    project.loadResources()
      .then((result) => { if (alive) setReport(result); })
      .catch(() => {
        if (alive) {
          setReport({ packages: [], entries: [], totalEntries: 0, truncated: false, warnings: [] });
          setFailed(true);
        }
      });
    return () => { alive = false; };
  }, [project]);

  const filtered = useMemo(() => {
    if (!report) return [];
    const q = query.trim().toLowerCase();
    return report.entries.filter((entry: ResourceEntry) => {
      if (kind !== 'all' && entry.kind !== kind) return false;
      if (!q) return true;
      return entry.name.toLowerCase().includes(q) || entry.type.toLowerCase().includes(q)
        || entry.value.toLowerCase().includes(q) || formatResourceId(entry.id).includes(q);
    });
  }, [report, query, kind]);

  const visible = filtered.slice(0, limit);
  const typesCount = report ? report.packages.reduce((sum, p) => sum + p.types.length, 0) : 0;

  return (
    <Panel title={t('overview.resources.title')} icon={<Layers size={15} />} count={report ? n(report.totalEntries) : undefined} wide>
      {report === null && <p className="muted-note">{t('overview.resources.loading')}</p>}
      {report !== null && failed && <p className="muted-note">{t('overview.resources.failed')}</p>}
      {report !== null && !failed && report.totalEntries === 0 && (
        <p className="muted-note">{report.warnings.length > 0 ? t('overview.resources.failed') : t('overview.resources.none')}</p>
      )}
      {report !== null && !failed && report.totalEntries > 0 && (
        <>
          <p className="muted-note">
            {t('overview.resources.packages', {
              packages: n(report.packages.length), types: n(typesCount), entries: n(report.totalEntries),
            })}
          </p>
          <div className="resource-tools">
            <div className="side-search resource-search">
              <Search size={14} />
              <input
                value={query}
                onChange={(e) => { setQuery(e.target.value); setLimit(RESOURCE_LIMIT); }}
                placeholder={t('overview.resources.search')}
                spellCheck={false}
                aria-label={t('overview.resources.searchAria')}
              />
            </div>
            <div className="chip-list resource-kinds" role="group" aria-label={t('overview.resources.kindAria')}>
              {RESOURCE_KINDS.map((k) => (
                <button
                  type="button"
                  key={k}
                  className={`chip chip-btn${kind === k ? ' active' : ''}`}
                  aria-pressed={kind === k}
                  onClick={() => { setKind(k); setLimit(RESOURCE_LIMIT); }}
                >
                  {t(KIND_KEYS[k])}
                </button>
              ))}
            </div>
          </div>
          {visible.length === 0 ? (
            <p className="muted-note">{t('overview.resources.empty')}</p>
          ) : (
            <div className="table-wrap resource-wrap">
              <table className="data-table compact">
                <thead>
                  <tr>
                    <th>{t('overview.resources.col.id')}</th>
                    <th>{t('overview.resources.col.type')}</th>
                    <th>{t('overview.resources.col.name')}</th>
                    <th>{t('overview.resources.col.config')}</th>
                    <th>{t('overview.resources.col.value')}</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((entry, i) => (
                    <tr key={`${entry.id}-${entry.config}-${i}`}>
                      <td className="mono dim">{formatResourceId(entry.id)}</td>
                      <td><span className="badge badge-dim">{entry.type}</span></td>
                      <td className="mono wrap">{entry.name}</td>
                      <td className="mono dim">{entry.config}</td>
                      <td className="mono wrap">{entry.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {filtered.length > visible.length && (
            <button type="button" className="btn btn-small" onClick={() => setLimit((v) => v + RESOURCE_LIMIT)}>
              {t('overview.showMore', { shown: n(visible.length), total: n(filtered.length) })}
            </button>
          )}
          {report.truncated && (
            <p className="muted-note">{t('overview.resources.truncated')}</p>
          )}
        </>
      )}
      {report !== null && report.warnings.length > 0 && (
        <div className="warn-box compact">
          <AlertTriangle size={14} />
          <div>
            <strong>{t('overview.resources.warnings')}</strong>
            <ul>{report.warnings.slice(0, 8).map((w, i) => <li key={i}>{w}</li>)}</ul>
          </div>
        </div>
      )}
    </Panel>
  );
}

/** Per-file displayed name and note; values are kept on the device by App. */
export function NotesPanel({ project, annotation, onSave }: {
  project: Project;
  annotation: FileAnnotation;
  onSave: (title: string, note: string) => void;
}) {
  const { t } = useI18n();
  const [title, setTitle] = useState(annotation.title);
  const [note, setNote] = useState(annotation.note);

  useEffect(() => {
    setTitle(annotation.title);
    setNote(annotation.note);
  }, [project.id, annotation.title, annotation.note]);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    onSave(title, note);
  };

  return (
    <Panel title={t('overview.notes.title')} icon={<FileText size={15} />} wide>
      <form className="notes-form" onSubmit={submit}>
        <p className="muted-note"><Info size={13} /> {t('overview.notes.intro')}</p>
        <label className="notes-field">
          <span>{t('overview.notes.titleLabel')}</span>
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder={t('overview.notes.titlePlaceholder')}
            maxLength={120}
            spellCheck={false}
          />
        </label>
        <label className="notes-field">
          <span>{t('overview.notes.noteLabel')}</span>
          <textarea
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder={t('overview.notes.notePlaceholder')}
            maxLength={8000}
            rows={3}
            spellCheck={false}
          />
        </label>
        <div className="notes-actions">
          <button type="submit" className="btn btn-primary btn-small">{t('overview.notes.save')}</button>
        </div>
      </form>
    </Panel>
  );
}
