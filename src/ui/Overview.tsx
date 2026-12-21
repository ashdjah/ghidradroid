import type { ReactNode } from 'react';
import {
  AlertTriangle, Binary, Boxes, Check, Cpu, FileText, Info, Layers, Minus, Shield,
  Smartphone, SquareFunction, X,
} from 'lucide-react';
import { formatBytes, type Project, type SectionItem, type SectionKind } from '../core/analyze';

interface Props {
  project: Project;
  onSelectKey: (key: string) => void;
}

const SEC_COLORS: Record<SectionKind, string> = {
  header: '#277af7', index: '#60a5fa', code: '#34d399', rodata: '#a78bfa', data: '#f472b6', bss: '#64748b', other: '#475569',
};
const COMPONENT_LIMIT = 300;
const ENTRY_LIMIT = 300;
const CLASS_LIMIT = 200;
const NATIVE_LIB_LIMIT = 300;
const SEC_LABELS: Record<SectionKind, string> = {
  header: 'başlık', index: 'dizin', code: 'kod', rodata: 'salt-okunur', data: 'veri', bss: 'bss', other: 'diğer',
};

function Panel({ title, icon, count, wide, children }: {
  title: string; icon: ReactNode; count?: number | string; wide?: boolean; children: ReactNode;
}) {
  return (
    <section className={`panel${wide ? ' wide' : ''}`}>
      <header className="panel-head">
        <h3>{icon}{title}{count !== undefined && <span className="panel-count">{count}</span>}</h3>
      </header>
      <div className="panel-body">{children}</div>
    </section>
  );
}

function SectionPanels({ sections, elf }: { sections: SectionItem[]; elf: boolean }) {
  const total = sections.reduce((n, s) => n + s.size, 0) || 1;
  const kinds = [...new Set(sections.map((s) => s.kind))];
  return (
    <Panel title="Bölümler" icon={<Layers size={15} />} count={sections.length} wide>
      <div className="sec-bar" role="img" aria-label="Bölüm haritası">
        {sections.filter((s) => s.size > 0).map((s) => (
          <span
            key={s.name}
            style={{ width: `${(s.size / total) * 100}%`, background: SEC_COLORS[s.kind] ?? SEC_COLORS.other }}
            title={`${s.name} · ofset 0x${s.offset.toString(16)} · ${formatBytes(s.size)}`}
          />
        ))}
      </div>
      <div className="sec-legend">
        {kinds.map((k) => (
          <span key={k} className="legend-item"><i style={{ background: SEC_COLORS[k] }} />{SEC_LABELS[k]}</span>
        ))}
      </div>
      <div className="table-wrap sec-table-wrap">
        <table className="data-table compact">
          <thead>
            <tr>
              <th>Ad</th><th>Tür</th>{elf && <th>Adres</th>}<th>Ofset</th><th>Boyut</th>{elf && <th>Bayrak</th>}
            </tr>
          </thead>
          <tbody>
            {sections.map((s) => (
              <tr key={s.name}>
                <td className="mono">{s.name}</td>
                <td>
                  <span className="kind-pill" style={{ color: SEC_COLORS[s.kind], borderColor: `${SEC_COLORS[s.kind]}55` }}>
                    {SEC_LABELS[s.kind]}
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

function DexFilesPanel({ project }: { project: Project }) {
  const dexes = project.apk ? project.apk.dexes : project.dexes;
  if (dexes.length === 0) return null;
  return (
    <Panel title="DEX dosyaları" icon={<Binary size={15} />} count={dexes.length}>
      <div className="dex-list">
        {dexes.map((d) => (
          <div className="dex-row" key={d.name}>
            <span className="dex-icon"><Binary size={15} /></span>
            <span className="dex-main">
              <span className="dex-name">{d.name} <span className="badge badge-amber">v{d.header.version}</span></span>
              <span className="dex-meta">
                {d.classes.length} sınıf · {d.methods.length} metot · {d.strings.length} dize · {d.fieldRefs.length} alan başvurusu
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
  const m = project.manifest;
  if (!m) return null;
  const title = m.appLabel || m.packageName || project.name;
  return (
    <Panel title="Uygulama" icon={<Smartphone size={15} />}>
      <div className="app-identity">
        <span className="app-icon" aria-hidden="true">{(title.trim()[0] ?? '?').toUpperCase()}</span>
        <span className="app-names">
          <strong>{title}</strong>
          <span className="mono">{m.packageName ?? 'paket adı bulunamadı'}</span>
        </span>
      </div>
      <dl className="kv-grid">
        <dt>Sürüm</dt>
        <dd>{m.versionName ?? '—'}{m.versionCode !== undefined ? ` (${m.versionCode})` : ''}</dd>
        <dt>SDK</dt>
        <dd>min {m.minSdk ?? '?'} → target {m.targetSdk ?? '?'}{m.compileSdk ? ` · compile ${m.compileSdk}` : ''}</dd>
        <dt>Ana etkinlik</dt>
        <dd className="mono kv-break">{m.mainActivity ?? 'bulunamadı'}</dd>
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

function PermissionsPanel({ project }: { project: Project }) {
  const m = project.manifest;
  if (!m) return null;
  return (
    <Panel title="İzinler ve özellikler" icon={<Shield size={15} />} count={m.permissions.length}>
      {m.permissions.length === 0 ? (
        <p className="muted-note">Manifest hiçbir izin istemiyor.</p>
      ) : (
        <ul className="perm-list">
          {m.permissions.map((p) => (
            <li key={p} className="perm-row">
              <Shield size={13} />
              <span className="mono">{p}</span>
            </li>
          ))}
        </ul>
      )}
      {m.features.length > 0 && (
        <div className="sub-block">
          <span className="sub-title">Özellikler</span>
          <div className="chip-list">{m.features.map((f) => <span className="chip" key={f}>{f}</span>)}</div>
        </div>
      )}
      {m.usesLibraries.length > 0 && (
        <div className="sub-block">
          <span className="sub-title">Kütüphaneler</span>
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
  const m = project.manifest;
  if (!m) return null;
  return (
    <Panel title="Bileşenler" icon={<Boxes size={15} />} count={m.components.length} wide>
      {m.components.length === 0 ? (
        <p className="muted-note">Manifestte bileşen tanımı yok.</p>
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
              <tr><th>Tür</th><th>Ad</th><th>Dışa açık</th><th>Durum</th></tr>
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
                        <><span className="comp-intent-label">Niyetler </span>{intents}</>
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
        <p className="muted-note">İlk {COMPONENT_LIMIT} / {m.components.length} bileşen gösteriliyor.</p>
      )}
    </Panel>
  );
}

function ElfPanels({ project, onSelectKey }: { project: Project; onSelectKey: (key: string) => void }) {
  const elf = project.elf!;
  const h = elf.security;
  const items: { label: string; state: 'ok' | 'bad' | 'neutral' | 'warn'; note: string }[] = [
    { label: 'NX', state: h.nx === true ? 'ok' : h.nx === false ? 'bad' : 'neutral', note: h.nx === false ? 'Yığın çalıştırılabilir (PT_GNU_STACK X)' : h.nx === null ? 'PT_GNU_STACK yok' : 'Yığın çalıştırılamaz' },
    { label: 'Stack Canary', state: h.canary ? 'ok' : 'bad', note: h.canary ? '__stack_chk_fail içe aktarılmış' : 'Yığın koruma sembolü yok' },
    { label: 'RELRO', state: h.relro === 'full' ? 'ok' : h.relro === 'partial' ? 'warn' : h.relro === 'none' ? 'bad' : 'neutral', note: h.relro === 'full' ? 'Full RELRO (BIND_NOW)' : h.relro === 'partial' ? 'Partial RELRO' : h.relro === 'none' ? 'PT_GNU_RELRO yok' : 'bilinmiyor' },
    { label: 'PIE', state: h.pie === true ? 'ok' : h.pie === false ? 'bad' : 'neutral', note: h.pie === true ? 'Konumdan bağımsız çalıştırılabilir' : h.pie === false ? 'Sabit adresli çalıştırılabilir' : 'Paylaşımlı kütüphane (DSO)' },
    { label: 'Fortify', state: h.fortify ? 'ok' : 'neutral', note: h.fortify ? '_chk sembolleri var' : 'Denetimli libc sarmalayıcısı yok' },
    { label: 'Semboller', state: h.stripped ? 'warn' : 'ok', note: h.stripped ? 'Soyulmuş (fonksiyon sembolü yok)' : 'Sembol tablosu mevcut' },
  ];
  const stateIcon = (s: string) => (s === 'ok' ? <Check size={14} /> : s === 'bad' ? <X size={14} /> : s === 'warn' ? <AlertTriangle size={14} /> : <Minus size={14} />);
  return (
    <>
      <Panel title="Sertleştirme" icon={<Shield size={15} />}>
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

      <Panel title="Bağımlılıklar ve semboller" icon={<Cpu size={15} />} count={elf.imports.length}>
        {(elf.soname || elf.needed.length > 0) && (
          <dl className="kv-grid">
            {elf.soname && (<><dt>SONAME</dt><dd className="mono kv-break">{elf.soname}</dd></>)}
            {elf.needed.length > 0 && (<><dt>NEEDED</dt><dd className="mono kv-break">{elf.needed.join(', ')}</dd></>)}
          </dl>
        )}
        <div className="sub-block">
          <span className="sub-title">İçe aktarılan semboller</span>
          {elf.imports.length === 0 ? (
            <p className="muted-note">Tanımsız sembol yok.</p>
          ) : (
            <div className="chip-list">
              {elf.imports.map((imp) => (
                <span className="chip mono" key={imp.name} title={imp.kind}>{imp.name}</span>
              ))}
            </div>
          )}
        </div>
      </Panel>

      <Panel title="Fonksiyonlar" icon={<SquareFunction size={15} />} count={elf.functions.length} wide>
        <div className="table-wrap sec-table-wrap">
          <table className="data-table compact">
            <thead>
              <tr><th>Ad</th><th>Adres</th><th>Boyut</th><th>Kaynak</th><th>Görünürlük</th></tr>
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

export default function Overview({ project, onSelectKey }: Props) {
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
          <h2 className="view-title">Genel Bakış</h2>
          <p className="view-sub">
            {project.name} · {project.formatLabel} · {formatBytes(project.size)} · {project.arch}
          </p>
        </div>
      </div>
      <div className="view-body overview-body">
        <div className="cards-grid">
          {project.cards.map((c) => (
            <div className="stat-card" key={c.label}>
              <span className="stat-label" lang="en">{c.label}</span>
              <span className="stat-value" title={c.value}>{c.value}</span>
              {c.hint && <span className="stat-hint" title={c.hint}>{c.hint}</span>}
            </div>
          ))}
        </div>

        {project.warnings.length > 0 && (
          <div className="warn-box">
            <AlertTriangle size={15} />
            <div>
              <strong>Çözümleme uyarıları</strong>
              <ul>{project.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
            </div>
          </div>
        )}

        <div className="overview-grid">
          {project.format === 'apk' && (
            <>
              <AppIdentity project={project} />
              <PermissionsPanel project={project} />
              <ComponentsPanel project={project} />
              {project.apk && project.apk.nativeLibs.length > 0 && (
                <Panel title="Yerel kütüphaneler" icon={<Cpu size={15} />} count={project.apk.nativeLibs.length} wide>
                  <div className="table-wrap">
                    <table className="data-table compact">
                      <thead><tr><th>ABI</th><th>Kütüphane</th><th>Yol</th><th>Boyut</th></tr></thead>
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
                    <p className="muted-note">İlk {visibleNativeLibs.length} / {nativeLibs.length} kütüphane gösteriliyor.</p>
                  )}
                  <p className="muted-note">Yerel kütüphanelerin ayrıntılı analizi için .so dosyasını ayrı bir dosya olarak aç.</p>
                </Panel>
              )}
              <DexFilesPanel project={project} />
              {project.apk && (
                <Panel title="APK içeriği" icon={<FileText size={15} />} count={project.apk.entries.length}>
                  <div className="table-wrap zip-wrap">
                    <table className="data-table compact">
                      <thead><tr><th>Dosya</th><th>Boyut</th><th>Sıkıştırılmış</th></tr></thead>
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
                    <p className="muted-note">İlk {visibleEntries.length} / {apkEntries.length} ZIP girdisi gösteriliyor.</p>
                  )}
                </Panel>
              )}
              {m && (
                <Panel title="Manifest — ikili XML'den çözülmüş" icon={<FileText size={15} />} wide>
                  <pre className="xml-pre">{m.rawXml}</pre>
                </Panel>
              )}
            </>
          )}

          {project.format === 'dex' && (
            <>
              <DexFilesPanel project={project} />
              <Panel title="Sınıflar" icon={<Boxes size={15} />} count={project.classes.length}>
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
                        <span className="class-row-meta">{g.methods.length} metot · {g.cls.staticFields.length + g.cls.instanceFields.length} alan</span>
                      </button>
                    );
                  })}
                  {project.classes.length > visibleClasses.length && (
                    <p className="muted-note">İlk {visibleClasses.length} / {project.classes.length} sınıf gösteriliyor; tamamı için Program Ağacı'ndaki aramayı kullan.</p>
                  )}
                </div>
              </Panel>
            </>
          )}

          {project.format === 'elf' && <ElfPanels project={project} onSelectKey={onSelectKey} />}

          {project.format === 'raw' && (
            <Panel title="Ham veri analizi" icon={<Info size={15} />} wide>
              <p className="muted-note">
                Dosya bilinen bir kapsayıcıya (APK, DEX, ELF) benzemiyor. Ham baytlar için entropi,
                çıkarılan ASCII dizeler ve Hex görünümü sunulur. Kod çözümleme yapılmaz.
              </p>
            </Panel>
          )}

          {project.sections.length > 0 && <SectionPanels sections={project.sections} elf={project.format === 'elf'} />}
        </div>
      </div>
    </div>
  );
}
