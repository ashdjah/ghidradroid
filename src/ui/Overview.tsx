import { Fragment, useMemo } from 'react';
import {
  AlertTriangle, Binary, Boxes, Check, Cpu, FileText, Info, Layers, Minus, Shield,
  Smartphone, SquareFunction, X,
} from 'lucide-react';
import { formatBytes, type Project, type SectionItem, type SectionKind } from '../core/analyze';
import { analyzeManifestLines, type ManifestAuditFinding, type ManifestAuditRule } from '../core/manifest-audit';
import { PERMISSION_RULES, pickText } from '../core/scan-rules';
import { buildPermissionEvidence } from '../core/permission-evidence';
import type { FileAnnotation } from '../core/annotations';
import { useI18n, type MessageKey } from '../i18n';
import VirusTotalLinks, { type VirusTotalLinkState } from './VirusTotalLinks';
import Panel from './SectionPanel';
import { NotesPanel, ResourcesPanel, SigningPanel, SplitsPanel } from './ApkExtras';
import ElfRelocationsPanel from './ElfRelocationsPanel';

interface Props {
  project: Project;
  onSelectKey: (key: string) => void;
  vt: VirusTotalLinkState;
  annotation: FileAnnotation;
  onSaveAnnotation: (title: string, note: string) => void;
}

const SEC_COLORS: Record<SectionKind, string> = {
  header: '#277af7', index: '#60a5fa', code: '#34d399', rodata: '#a78bfa', data: '#f472b6', bss: '#64748b', other: '#475569',
};
const COMPONENT_LIMIT = 300;
const ENTRY_LIMIT = 300;
const CLASS_LIMIT = 200;
const NATIVE_LIB_LIMIT = 300;
const SEC_LABEL_KEYS: Record<SectionKind, MessageKey> = {
  header: 'overview.sec.header', index: 'overview.sec.index', code: 'overview.sec.code',
  rodata: 'overview.sec.readonly', data: 'overview.sec.data', bss: 'overview.sec.bss', other: 'overview.sec.other',
};

function SectionPanels({ sections, elf }: { sections: SectionItem[]; elf: boolean }) {
  const { t, n } = useI18n();
  const total = sections.reduce((acc, s) => acc + s.size, 0) || 1;
  const kinds = [...new Set(sections.map((s) => s.kind))];
  return (
    <Panel title={t('overview.sections.title')} icon={<Layers size={15} />} count={n(sections.length)} wide>
      <div className="sec-bar" role="img" aria-label={t('overview.sections.map')}>
        {sections.filter((s) => s.size > 0).map((s) => (
          <span
            key={s.name}
            style={{ width: `${(s.size / total) * 100}%`, background: SEC_COLORS[s.kind] ?? SEC_COLORS.other }}
            title={t('overview.sections.tooltip', { name: s.name, offset: s.offset.toString(16), size: formatBytes(s.size) })}
          />
        ))}
      </div>
      <div className="sec-legend">
        {kinds.map((k) => (
          <span key={k} className="legend-item"><i style={{ background: SEC_COLORS[k] }} />{t(SEC_LABEL_KEYS[k])}</span>
        ))}
      </div>
      <div className="table-wrap sec-table-wrap">
        <table className="data-table compact">
          <thead>
            <tr>
              <th>{t('overview.sections.col.name')}</th><th>{t('overview.sections.col.type')}</th>{elf && <th>{t('overview.sections.col.address')}</th>}<th>{t('overview.sections.col.offset')}</th><th>{t('overview.sections.col.size')}</th>{elf && <th>{t('overview.sections.col.flags')}</th>}
            </tr>
          </thead>
          <tbody>
            {sections.map((s) => (
              <tr key={s.name}>
                <td className="mono">{s.name}</td>
                <td>
                  <span className="kind-pill" style={{ color: SEC_COLORS[s.kind], borderColor: `${SEC_COLORS[s.kind]}55` }}>
                    {t(SEC_LABEL_KEYS[s.kind])}
                  </span>
                </td>
                {elf && <td className="mono dim">{s.vaddr !== undefined ? `0x${s.vaddr.toString(16)}` : '—'}</td>}
                <td className="mono dim">0x{s.offset.toString(16)}</td>
                <td className="mono dim">{formatBytes(s.size)}</td>
                {elf && <td className="mono dim">{s.flags ?? '—'}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

const MANIFEST_RULE_KEYS: Record<Exclude<ManifestAuditRule, 'permission'>, string> = {
  debuggable: 'debuggable',
  sharedUserId: 'sharedUserId',
  exported: 'exported',
  accessibility: 'accessibility',
  deviceAdmin: 'deviceAdmin',
  notificationListener: 'notificationListener',
};

function ManifestPanel({ rawXml, findings }: { rawXml: string; findings: ManifestAuditFinding[] }) {
  const { t, n, locale } = useI18n();
  const lines = rawXml.split('\n');
  const byLine = new Map<number, ManifestAuditFinding[]>();
  for (const f of findings) {
    const list = byLine.get(f.line);
    if (list) list.push(f);
    else byLine.set(f.line, [f]);
  }
  const describe = (f: ManifestAuditFinding): { title: string; detail: string } => {
    if (f.rule !== 'permission') {
      const key = MANIFEST_RULE_KEYS[f.rule];
      return {
        title: t(`overview.manifest.warn.${key}.title` as MessageKey, { component: f.subject }),
        detail: t(`overview.manifest.warn.${key}.detail` as MessageKey, { component: f.subject }),
      };
    }
    const rule = PERMISSION_RULES[f.subject];
    if (!rule) return { title: f.subject, detail: '' };
    return { title: pickText(rule.title, locale), detail: pickText(rule.detail, locale) };
  };
  return (
    <Panel title={t('overview.manifest.title')} icon={<FileText size={15} />} count={findings.length > 0 ? n(findings.length) : undefined} wide>
      {findings.length > 0 && (
        <div className="manifest-audit-summary" role="status">
          <AlertTriangle size={15} />
          <span>{t('overview.manifest.summary', { count: n(findings.length) })}</span>
        </div>
      )}
      <div className="xml-scroll">
        <div className="xml-code" role="region" aria-label={t('overview.manifest.title')}>
          {lines.map((text, idx) => {
            const lineNo = idx + 1;
            const warns = byLine.get(lineNo) ?? [];
            const severity = warns.some((w) => w.severity === 'critical') ? 'critical' : warns.length > 0 ? 'high' : '';
            return (
              <Fragment key={lineNo}>
                <div className={`xml-line${severity ? ` xml-line-warn-${severity}` : ''}`}>
                  <span className="xml-ln" aria-hidden="true">{n(lineNo)}</span>
                  <span className="xml-marker" aria-hidden="true">{warns.length > 0 ? <AlertTriangle size={12} /> : null}</span>
                  <code className="xml-text">{text || ' '}</code>
                </div>
                {warns.map((w) => {
                  const info = describe(w);
                  return (
                    <div key={w.id} className={`xml-line-alert sev-${w.severity}`} role="note">
                      <AlertTriangle size={13} />
                      <div>
                        <strong>{t('overview.manifest.line', { line: n(w.line) })} · {t(`scan.sev.${w.severity}` as MessageKey)} · {info.title}</strong>
                        {info.detail && <span>{info.detail}</span>}
                      </div>
                    </div>
                  );
                })}
              </Fragment>
            );
          })}
        </div>
      </div>
    </Panel>
  );
}

function DexFilesPanel({ project }: { project: Project }) {
  const { t, n } = useI18n();
  const dexes = project.apk ? project.apk.dexes : project.dexes;
  if (dexes.length === 0) return null;
  return (
    <Panel title={t('overview.dexFiles')} icon={<Binary size={15} />} count={n(dexes.length)}>
      <div className="dex-list">
        {dexes.map((d) => (
          <div className="dex-row" key={d.name}>
            <span className="dex-icon"><Binary size={15} /></span>
            <span className="dex-main">
              <span className="dex-name">{d.name} <span className="badge badge-amber">v{d.header.version}</span></span>
              <span className="dex-meta">
                {t('overview.dex.meta', {
                  classes: n(d.classes.length), methods: n(d.methods.length),
                  strings: n(d.strings.length), fields: n(d.fieldRefs.length),
                })}
              </span>
            </span>
            <span className="mono dim">{formatBytes(d.bytes.length)}</span>
          </div>
        ))}
      </div>
    </Panel>
  );
}

function AppIdentity({ project }: { project: Project }) {
  const { t } = useI18n();
  const m = project.manifest;
  if (!m) return null;
  const title = m.appLabel || m.packageName || project.name;
  return (
    <Panel title={t('overview.app.title')} icon={<Smartphone size={15} />}>
      <div className="app-identity">
        <span className="app-icon" aria-hidden="true">{(title.trim()[0] ?? '?').toUpperCase()}</span>
        <span className="app-names">
          <strong>{title}</strong>
          <span className="mono">{m.packageName ?? t('overview.app.noPackage')}</span>
        </span>
      </div>
      <dl className="kv-grid">
        <dt>{t('overview.app.version')}</dt>
        <dd>{m.versionName ?? '—'}{m.versionCode !== undefined ? ` (${m.versionCode})` : ''}</dd>
        <dt>SDK</dt>
        <dd>min {m.minSdk ?? '?'} → target {m.targetSdk ?? '?'}{m.compileSdk ? ` · compile ${m.compileSdk}` : ''}</dd>
        <dt>{t('overview.app.mainActivity')}</dt>
        <dd className="mono kv-break">{m.mainActivity ?? t('overview.app.notFound')}</dd>
      </dl>
      <div className="flag-row">
        {m.debuggable !== undefined && (
          <span className={`flag ${m.debuggable ? 'on-bad' : ''}`}>debuggable: {String(m.debuggable)}</span>
        )}
        {m.allowBackup !== undefined && (
          <span className={`flag ${m.allowBackup ? 'on-warn' : ''}`}>allowBackup: {String(m.allowBackup)}</span>
        )}
        {m.usesCleartextTraffic !== undefined && (
          <span className={`flag ${m.usesCleartextTraffic ? 'on-bad' : ''}`}>cleartext: {String(m.usesCleartextTraffic)}</span>
        )}
      </div>
    </Panel>
  );
}

const PERMISSION_STATUS_KEYS: Record<string, MessageKey> = {
  found: 'overview.perms.found',
  'not-found': 'overview.perms.notFound',
  'manifest-only': 'overview.perms.manifestOnly',
};

function PermissionsPanel({ project, onSelectKey }: { project: Project; onSelectKey: (key: string) => void }) {
  const { t, n, locale } = useI18n();
  const m = project.manifest;
  const evidenceList = useMemo(
    () => (m ? buildPermissionEvidence(m.permissions, project.xrefs) : []),
    [m, project.xrefs],
  );
  if (!m) return null;
  const evidenceByPerm = new Map(evidenceList.map((e) => [e.permission, e]));
  return (
    <Panel title={t('overview.perms.title')} icon={<Shield size={15} />} count={n(m.permissions.length)}>
      {m.permissions.length === 0 ? (
        <p className="muted-note">{t('overview.perms.none')}</p>
      ) : (
        <>
          <ul className="perm-list">
            {m.permissions.map((p) => {
              const ev = evidenceByPerm.get(p);
              return (
                <li key={p} className="perm-row">
                  <div className="perm-line">
                    <Shield size={13} />
                    <span className="mono perm-name">{p}</span>
                    {ev && (
                      <span className={`perm-status status-${ev.status}`}>{t(PERMISSION_STATUS_KEYS[ev.status] ?? 'overview.perms.notFound')}</span>
                    )}
                  </div>
                  {ev && ev.hits.length > 0 && (
                    <details className="perm-evidence">
                      <summary>
                        {t('overview.perms.evidenceTitle')}
                        <span className="perm-evidence-count">{t('overview.perms.callers', { count: n(ev.totalCallers) })}</span>
                      </summary>
                      <ul className="perm-evidence-list">
                        {ev.hits.map((hit, i) => (
                          <li key={i}>
                            <span className="perm-evidence-api">{hit.api[locale]}</span>
                            <span className="perm-evidence-callers mono">
                              {hit.callers.map((caller, k) => {
                                const clickable = project.methods.has(caller.key);
                                return (
                                  <Fragment key={caller.key}>
                                    {k > 0 && <span className="evidence-sep"> · </span>}
                                    {clickable ? (
                                      <button type="button" className="perm-caller-link mono" onClick={() => onSelectKey(caller.key)}>
                                        {caller.label}
                                      </button>
                                    ) : (
                                      <span>{caller.label}</span>
                                    )}
                                  </Fragment>
                                );
                              })}
                              {ev.totalCallers > hit.callers.length && (
                                <span> {t('overview.perms.moreCallers', { count: n(ev.totalCallers - hit.callers.length) })}</span>
                              )}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </details>
                  )}
                </li>
              );
            })}
          </ul>
          <p className="muted-note perm-evidence-note">{t('overview.perms.note')}</p>
        </>
      )}
      {m.features.length > 0 && (
        <div className="sub-block">
          <span className="sub-title">{t('overview.features')}</span>
          <div className="chip-list">{m.features.map((f) => <span className="chip" key={f}>{f}</span>)}</div>
        </div>
      )}
      {m.usesLibraries.length > 0 && (
        <div className="sub-block">
          <span className="sub-title">{t('overview.libraries')}</span>
          <div className="chip-list">{m.usesLibraries.map((f) => <span className="chip" key={f}>{f}</span>)}</div>
        </div>
      )}
    </Panel>
  );
}

/** Allows line breaks after dots so long class names wrap at package boundaries. */
function ComponentName({ name }: { name: string }) {
  const parts = name.split('.');
  return (
    <>
      {parts.map((part, i) => (
        <span key={i}>{part}{i < parts.length - 1 && <>{'.'}<wbr /></>}</span>
      ))}
    </>
  );
}

function ComponentsPanel({ project }: { project: Project }) {
  const { t, n } = useI18n();
  const m = project.manifest;
  if (!m) return null;
  return (
    <Panel title={t('overview.components.title')} icon={<Boxes size={15} />} count={n(m.components.length)} wide>
      {m.components.length === 0 ? (
        <p className="muted-note">{t('overview.components.none')}</p>
      ) : (
        <div className="table-wrap comp-wrap">
          <table className="data-table compact components-table">
            <colgroup>
              <col className="comp-col-kind" />
              <col className="comp-col-name" />
              <col className="comp-col-export" />
              <col className="comp-col-status" />
            </colgroup>
            <thead>
              <tr><th>{t('overview.components.col.type')}</th><th>{t('overview.components.col.name')}</th><th>{t('overview.components.col.exported')}</th><th>{t('overview.components.col.status')}</th></tr>
            </thead>
            <tbody>
              {m.components.slice(0, COMPONENT_LIMIT).map((c) => {
                const intents = c.intentActions.map((a) => a.replace('android.intent.action.', '')).join(', ');
                return (
                  <tr key={`${c.kind}:${c.name}`}>
                    <td className="comp-cell-kind"><span className="badge badge-dim">{c.kind}</span></td>
                    <td className="mono wrap comp-cell-name"><ComponentName name={c.name} /></td>
                    <td className="comp-cell-export">
                      <div className="pill-row">
                        {c.exported === true && <span className="pill pill-warn">exported</span>}
                        {c.exported === false && <span className="pill pill-dim">private</span>}
                        {c.exported === null && <span className="pill pill-dim">default</span>}
                        {c.isLauncher && <span className="pill pill-accent">LAUNCHER</span>}
                        {c.enabled === false && <span className="pill pill-bad">disabled</span>}
                      </div>
                    </td>
                    <td className="dim small comp-cell-status" title={intents || undefined}>
                      {intents ? (
                        <><span className="comp-intent-label">{t('overview.components.intents')} </span>{intents}</>
                      ) : '—'}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {m.components.length > COMPONENT_LIMIT && (
        <p className="muted-note">{t('overview.components.showing', { shown: n(COMPONENT_LIMIT), total: n(m.components.length) })}</p>
      )}
    </Panel>
  );
}

function ElfPanels({ project, onSelectKey }: { project: Project; onSelectKey: (key: string) => void }) {
  const { t, n } = useI18n();
  const elf = project.elf!;
  const h = elf.security;
  const items: { label: string; state: 'ok' | 'bad' | 'neutral' | 'warn'; note: string }[] = [
    {
      label: 'NX',
      state: h.nx === true ? 'ok' : h.nx === false ? 'bad' : 'neutral',
      note: h.nx === false ? t('overview.elf.nx.exec') : h.nx === null ? t('overview.elf.nx.missing') : t('overview.elf.nx.ok'),
    },
    {
      label: 'Stack Canary',
      state: h.canary ? 'ok' : 'bad',
      note: h.canary ? t('overview.elf.canary.ok') : t('overview.elf.canary.missing'),
    },
    {
      label: 'RELRO',
      state: h.relro === 'full' ? 'ok' : h.relro === 'partial' ? 'warn' : h.relro === 'none' ? 'bad' : 'neutral',
      note: h.relro === 'full' ? 'Full RELRO (BIND_NOW)' : h.relro === 'partial' ? 'Partial RELRO' : h.relro === 'none' ? t('overview.elf.relro.missing') : t('overview.elf.relro.unknown'),
    },
    {
      label: 'PIE',
      state: h.pie === true ? 'ok' : h.pie === false ? 'bad' : 'neutral',
      note: h.pie === true ? t('overview.elf.pie.ok') : h.pie === false ? t('overview.elf.pie.fixed') : t('overview.elf.pie.dso'),
    },
    {
      label: 'Fortify',
      state: h.fortify ? 'ok' : 'neutral',
      note: h.fortify ? t('overview.elf.fortify.ok') : t('overview.elf.fortify.missing'),
    },
    {
      label: t('overview.elf.symbols.label'),
      state: h.stripped ? 'warn' : 'ok',
      note: h.stripped ? t('overview.elf.symbols.stripped') : t('overview.elf.symbols.ok'),
    },
  ];
  const stateIcon = (s: string) => (s === 'ok' ? <Check size={14} /> : s === 'bad' ? <X size={14} /> : s === 'warn' ? <AlertTriangle size={14} /> : <Minus size={14} />);
  return (
    <>
      <Panel title={t('overview.hardening.title')} icon={<Shield size={15} />}>
        <ul className="hard-list">
          {items.map((it) => (
            <li key={it.label} className={`hard-item hard-${it.state}`}>
              <span className="hard-ico">{stateIcon(it.state)}</span>
              <span className="hard-text">
                <strong>{it.label}</strong>
                <span>{it.note}</span>
              </span>
            </li>
          ))}
        </ul>
      </Panel>

      <Panel title={t('overview.elf.deps')} icon={<Cpu size={15} />} count={n(elf.imports.length)}>
        {(elf.soname || elf.needed.length > 0) && (
          <dl className="kv-grid">
            {elf.soname && (<><dt>SONAME</dt><dd className="mono kv-break">{elf.soname}</dd></>)}
            {elf.needed.length > 0 && (<><dt>NEEDED</dt><dd className="mono kv-break">{elf.needed.join(', ')}</dd></>)}
          </dl>
        )}
        <div className="sub-block">
          <span className="sub-title">{t('overview.elf.importedSymbols')}</span>
          {elf.imports.length === 0 ? (
            <p className="muted-note">{t('overview.elf.noUndefined')}</p>
          ) : (
            <div className="chip-list">
              {elf.imports.map((imp) => (
                <span className="chip mono" key={imp.name} title={imp.kind}>{imp.name}</span>
              ))}
            </div>
          )}
        </div>
      </Panel>

      <Panel title={t('overview.elf.functions')} icon={<SquareFunction size={15} />} count={n(elf.functions.length)} wide>
        <div className="table-wrap sec-table-wrap">
          <table className="data-table compact">
            <thead>
              <tr><th>{t('overview.elf.col.name')}</th><th>{t('overview.elf.col.address')}</th><th>{t('overview.elf.col.size')}</th><th>{t('overview.elf.col.source')}</th><th>{t('overview.elf.col.visibility')}</th></tr>
            </thead>
            <tbody>
              {elf.functions.map((fn) => (
                <tr key={fn.key}>
                  <td>
                    <button type="button" className="tbl-link mono" onClick={() => onSelectKey(fn.key)}>
                      {fn.name || `sub_${fn.addr.toString(16)}`}
                    </button>
                  </td>
                  <td className="mono dim">0x{fn.addr.toString(16)}</td>
                  <td className="mono dim">{fn.size} B</td>
                  <td><span className="badge badge-dim">{fn.source === 'both' ? '.symtab + .dynsym' : fn.source === 'dynsym' ? '.dynsym' : '.symtab'}</span></td>
                  <td>{fn.exported ? <span className="pill pill-warn">exported</span> : <span className="pill pill-dim">local</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}

export default function Overview({ project, onSelectKey, vt, annotation, onSaveAnnotation }: Props) {
  const { t, n } = useI18n();
  const m = project.manifest;
  const apkEntries = project.apk?.entries ?? [];
  const visibleEntries = apkEntries.slice(0, ENTRY_LIMIT);
  const visibleClasses = project.classes.slice(0, CLASS_LIMIT);
  const nativeLibs = project.apk?.nativeLibs ?? [];
  const visibleNativeLibs = nativeLibs.slice(0, NATIVE_LIB_LIMIT);
  return (
    <div className="view overview">
      <div className="view-head">
        <div>
          <h2 className="view-title">{t('overview.title')}</h2>
          <p className="view-sub">
            {project.name} · {project.formatLabel} · {formatBytes(project.size)} · {project.arch}
          </p>
        </div>
      </div>
      <div className="view-body overview-body">
        <div className="cards-grid">
          {project.cards.map((c) => (
            <div className="stat-card" key={c.label}>
              <span className="stat-label">{c.label}</span>
              <span className="stat-value" title={c.value}>{c.value}</span>
              {c.hint && <span className="stat-hint" title={c.hint}>{c.hint}</span>}
            </div>
          ))}
        </div>

        {project.warnings.length > 0 && (
          <div className="warn-box">
            <AlertTriangle size={15} />
            <div>
              <strong>{t('overview.warnings')}</strong>
              <ul>{project.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
            </div>
          </div>
        )}

        <VirusTotalLinks vt={vt} />

        <div className="overview-grid">
          <NotesPanel project={project} annotation={annotation} onSave={onSaveAnnotation} />
          {project.format === 'apk' && (
            <>
              <AppIdentity project={project} />
              {project.apk?.splits && project.apk.splits.length > 0 && <SplitsPanel project={project} />}
              <PermissionsPanel project={project} onSelectKey={onSelectKey} />
              <ComponentsPanel project={project} />
              <SigningPanel project={project} />
              {project.apk && project.apk.nativeLibs.length > 0 && (
                <Panel title={t('overview.native.title')} icon={<Cpu size={15} />} count={n(project.apk.nativeLibs.length)} wide>
                  <div className="table-wrap">
                    <table className="data-table compact">
                      <thead><tr><th>{t('overview.native.col.abi')}</th><th>{t('overview.native.col.library')}</th><th>{t('overview.native.col.path')}</th><th>{t('overview.native.col.size')}</th></tr></thead>
                      <tbody>
                        {visibleNativeLibs.map((l) => (
                          <tr key={l.path}>
                            <td><span className="badge badge-dim">{l.abi}</span></td>
                            <td className="mono">{l.name}</td>
                            <td className="mono dim wrap">{l.path}</td>
                            <td className="mono dim">{formatBytes(l.size)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {nativeLibs.length > visibleNativeLibs.length && (
                    <p className="muted-note">{t('overview.native.showing', { shown: n(visibleNativeLibs.length), total: n(nativeLibs.length) })}</p>
                  )}
                  <p className="muted-note">{t('overview.native.note')}</p>
                </Panel>
              )}
              <DexFilesPanel project={project} />
              <ResourcesPanel project={project} />
              {project.apk && (
                <Panel title={t('overview.apk.title')} icon={<FileText size={15} />} count={n(project.apk.entries.length)}>
                  <div className="table-wrap zip-wrap">
                    <table className="data-table compact">
                      <thead><tr><th>{t('overview.apk.col.file')}</th><th>{t('overview.apk.col.size')}</th><th>{t('overview.apk.col.compressed')}</th></tr></thead>
                      <tbody>
                        {visibleEntries.map((e) => (
                          <tr key={e.name}>
                            <td className="mono wrap">{e.name}</td>
                            <td className="mono dim">{formatBytes(e.originalSize)}</td>
                            <td className="mono dim">{formatBytes(e.compressedSize)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {apkEntries.length > visibleEntries.length && (
                    <p className="muted-note">{t('overview.apk.showing', { shown: n(visibleEntries.length), total: n(apkEntries.length) })}</p>
                  )}
                </Panel>
              )}
              {m && <ManifestPanel rawXml={m.rawXml} findings={m.lineFindings ?? analyzeManifestLines(m.rawXml)} />}
            </>
          )}

          {project.format === 'dex' && (
            <>
              <DexFilesPanel project={project} />
              <Panel title={t('overview.classes.title')} icon={<Boxes size={15} />} count={n(project.classes.length)}>
                <div className="class-list">
                  {visibleClasses.map((g) => {
                    const first = g.methods.find((mm) => mm.hasCode) ?? g.methods[0];
                    return (
                      <button
                        type="button"
                        key={g.cls.descriptor}
                        className="class-row"
                        disabled={!first}
                        onClick={() => first && onSelectKey(first.key)}
                      >
                        <span className="class-row-name">{g.cls.name}</span>
                        <span className="class-row-meta">{t('overview.classes.meta', {
                          methods: n(g.methods.length),
                          fields: n(g.cls.staticFields.length + g.cls.instanceFields.length),
                        })}</span>
                      </button>
                    );
                  })}
                  {project.classes.length > visibleClasses.length && (
                    <p className="muted-note">{t('overview.classes.showing', { shown: n(visibleClasses.length), total: n(project.classes.length) })}</p>
                  )}
                </div>
              </Panel>
            </>
          )}

          {project.format === 'elf' && <ElfPanels project={project} onSelectKey={onSelectKey} />}
          {project.format === 'elf' && <ElfRelocationsPanel project={project} />}

          {project.format === 'raw' && (
            <Panel title={t('overview.raw.title')} icon={<Info size={15} />} wide>
              <p className="muted-note">
                {t('overview.raw.note')}
              </p>
            </Panel>
          )}

          {project.sections.length > 0 && <SectionPanels sections={project.sections} elf={project.format === 'elf'} />}
        </div>
      </div>
    </div>
  );
}
