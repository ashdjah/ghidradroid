import { useEffect, useMemo, useState } from 'react';
import {
  Box, ChevronDown, ChevronRight, CornerDownLeft, Package, Search, SquareFunction, X,
} from 'lucide-react';
import type { ClassGroup, Project } from '../core/analyze';
import { useI18n } from '../i18n';

interface Props {
  project: Project;
  selectedKey: string | null;
  onSelect: (key: string) => void;
}

const CLASS_LIMIT_BROWSE = 300;
const CLASS_LIMIT_SEARCH = 400;
const METHOD_LIMIT_EXPANDED = 300;
const METHOD_LIMIT_SEARCH = 30;
const FIELD_LIMIT_EXPANDED = 100;

function methodShortLabel(info: ClassGroup['methods'][number], group: ClassGroup): string {
  const prefix = `${group.cls.simpleName}.`;
  return info.label.startsWith(prefix) ? info.label.slice(prefix.length) : info.label;
}

export default function Sidebar({ project, selectedKey, onSelect }: Props) {
  const { t, n } = useI18n();
  const [filter, setFilter] = useState('');
  const [expanded, setExpanded] = useState<Set<string>>(() => {
    const init = new Set<string>();
    if (project.classes.length) {
      let best: ClassGroup | null = null;
      for (const g of project.classes) {
        if (g.methods.length > 0 && (!best || g.methods.length > best.methods.length)) best = g;
      }
      const target = best ?? project.classes[0];
      if (target) init.add(target.cls.descriptor);
    }
    return init;
  });

  // Reveal the class of a method selected from search or an xref link.
  useEffect(() => {
    if (!selectedKey) return;
    const g = project.classes.find((grp) => grp.methods.some((m) => m.key === selectedKey));
    if (g) {
      setExpanded((prev) => {
        if (prev.has(g.cls.descriptor)) return prev;
        const next = new Set(prev);
        next.add(g.cls.descriptor);
        return next;
      });
    }
  }, [selectedKey, project]);

  const q = filter.trim().toLowerCase();

  const groups = useMemo(() => {
    if (project.format === 'elf' || project.format === 'raw') return [];
    const out: { g: ClassGroup; methods: ClassGroup['methods'] }[] = [];
    for (const g of project.classes) {
      const classHit = !q || g.cls.name.toLowerCase().includes(q) || g.cls.simpleName.toLowerCase().includes(q);
      const methods = classHit
        ? g.methods
        : g.methods.filter((m) => m.label.toLowerCase().includes(q) || m.method.name.toLowerCase().includes(q));
      const allFields = [...g.cls.staticFields, ...g.cls.instanceFields];
      const fieldHit = !q || allFields.some((f) => f.name.toLowerCase().includes(q) || f.type.toLowerCase().includes(q));
      if (classHit || methods.length > 0 || fieldHit) out.push({ g, methods });
    }
    return out;
  }, [project, q]);

  const elfFns = useMemo(() => {
    if (!project.elf) return [];
    if (!q) return project.elf.functions;
    return project.elf.functions.filter((f) => f.name.toLowerCase().includes(q) || `0x${f.addr.toString(16)}`.includes(q));
  }, [project.elf, q]);

  const elfImports = useMemo(() => {
    if (!project.elf) return [];
    if (!q) return project.elf.imports;
    return project.elf.imports.filter((i) => i.name.toLowerCase().includes(q));
  }, [project.elf, q]);

  const toggle = (descriptor: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(descriptor)) next.delete(descriptor);
      else next.add(descriptor);
      return next;
    });
  };

  return (
    <div className="sidebar-inner">
      <div className="side-head">
        <div>
          <div className="side-title">{t('sidebar.title')}</div>
          <div className="side-sub">
            {project.format === 'elf' && project.elf
              ? t('sidebar.elfSummary', { functions: n(project.elf.functions.length), imports: n(project.elf.imports.length) })
              : project.format === 'raw'
                ? t('sidebar.rawNoSymbols')
                : t('sidebar.dexSummary', { classes: n(project.classes.length), methods: n(project.methods.size) })}
          </div>
        </div>
      </div>
      {project.format !== 'raw' && (
        <div className="side-search">
          <Search size={14} />
          <input
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder={project.format === 'elf' ? t('sidebar.searchElf') : t('sidebar.searchDex')}
            spellCheck={false}
            aria-label={t('sidebar.searchAria')}
          />
          {filter && (
            <button type="button" className="side-clear" onClick={() => setFilter('')} aria-label={t('sidebar.clearFilter')}>
              <X size={13} />
            </button>
          )}
        </div>
      )}

      <div className="side-scroll">
        {(project.format === 'apk' || project.format === 'dex') && (() => {
          const classLimit = q ? CLASS_LIMIT_SEARCH : CLASS_LIMIT_BROWSE;
          const visibleGroups = groups.slice(0, classLimit);
          return (
          <>
            {groups.length === 0 && <div className="side-empty">{t('sidebar.noClasses')}</div>}
            {visibleGroups.map(({ g, methods }) => {
              const open = q ? true : expanded.has(g.cls.descriptor);
              const visibleMethods = methods.slice(0, q ? METHOD_LIMIT_SEARCH : METHOD_LIMIT_EXPANDED);
              const classHit = !q || g.cls.name.toLowerCase().includes(q) || g.cls.simpleName.toLowerCase().includes(q);
              const allFields = [...g.cls.staticFields, ...g.cls.instanceFields];
              const fields = classHit ? allFields : allFields.filter((f) => f.name.toLowerCase().includes(q) || f.type.toLowerCase().includes(q));
              const visibleFields = fields.slice(0, FIELD_LIMIT_EXPANDED);
              return (
                <div className="tree-class" key={g.cls.descriptor}>
                  <button
                    type="button"
                    className="tree-row tree-class-row"
                    onClick={() => toggle(g.cls.descriptor)}
                    aria-expanded={open}
                  >
                    <span className="tree-chevron">{open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</span>
                    <Package size={14} className="tree-ico ico-class" />
                    <span className="tree-label">
                      <span className="tree-name">{g.cls.simpleName}</span>
                      <span className="tree-pkg">{g.cls.packageName || g.dexName}</span>
                    </span>
                    <span className="tree-count">{n(g.methods.length)}</span>
                  </button>
                  {open && (
                    <div className="tree-methods">
                      {visibleFields.length > 0 && (
                        <div className="tree-fields">
                          <div className="tree-fields-label">{t('sidebar.fields')} <span>{n(allFields.length)}</span></div>
                          {visibleFields.map((f) => (
                            <div className="tree-row tree-field-row" key={`${f.classType}:${f.name}:${f.type}:${f.idx}`} title={`${f.type} ${f.name}`}>
                              <span className="mini-field">{f.isStatic ? 'static' : 'field'}</span>
                              <span className="tree-method-name mono">{f.name}</span>
                              <span className="tree-field-type mono">{f.type}</span>
                            </div>
                          ))}
                          {fields.length > visibleFields.length && (
                            <div className="tree-nomethods">{t('sidebar.firstFields', { shown: n(visibleFields.length), total: n(fields.length) })}</div>
                          )}
                        </div>
                      )}
                      {visibleMethods.map((m) => (
                        <button
                          type="button"
                          key={m.key}
                          className={`tree-row tree-method-row${selectedKey === m.key ? ' selected' : ''}`}
                          onClick={() => onSelect(m.key)}
                          title={`${m.label} — ${m.className}`}
                        >
                          {m.isConstructor
                            ? <Box size={13} className="tree-ico ico-ctor" />
                            : <SquareFunction size={13} className="tree-ico ico-method" />}
                          <span className="tree-method-name">{methodShortLabel(m, g)}</span>
                          {!m.hasCode && <span className="mini-tag">{t('sidebar.abstract')}</span>}
                          {m.isStatic && <span className="mini-dot" title="static" />}
                        </button>
                      ))}
                      {methods.length > visibleMethods.length && (
                        <div className="tree-nomethods">{t('sidebar.firstMethods', { shown: n(visibleMethods.length), total: n(methods.length) })}</div>
                      )}
                      {methods.length === 0 && <div className="tree-nomethods">{t('sidebar.noMethods')}</div>}
                    </div>
                  )}
                </div>
              );
            })}
            {groups.length > visibleGroups.length && (
              <div className="side-empty">
                {q
                  ? t('sidebar.firstResults', { shown: n(visibleGroups.length), total: n(groups.length) })
                  : t('sidebar.firstClasses', { shown: n(visibleGroups.length), total: n(groups.length) })}
              </div>
            )}
          </>
          );
        })()}

        {project.format === 'elf' && project.elf && (
          <>
            <div className="side-group-label">{t('sidebar.functions')} <span>{n(elfFns.length)}</span></div>
            {elfFns.length === 0 && <div className="side-empty">{t('sidebar.noFunctions')}</div>}
            {elfFns.map((fn) => (
              <button
                type="button"
                key={fn.key}
                className={`tree-row tree-elf-row${selectedKey === fn.key ? ' selected' : ''}`}
                onClick={() => onSelect(fn.key)}
                title={`${fn.name} @ 0x${fn.addr.toString(16)}`}
              >
                <SquareFunction size={13} className="tree-ico ico-fn" />
                <span className="tree-method-name">{fn.name || `sub_${fn.addr.toString(16)}`}</span>
                {fn.exported && <span className="mini-dot exported" title={t('sidebar.exportedTitle')} />}
                <span className="tree-addr">0x{fn.addr.toString(16)}</span>
              </button>
            ))}
            <div className="side-group-label">{t('sidebar.imports')} <span>{n(elfImports.length)}</span></div>
            {elfImports.length === 0 && <div className="side-empty">{t('sidebar.noImports')}</div>}
            {elfImports.map((imp) => (
              <div className="tree-row tree-import-row" key={imp.name} title={t('sidebar.importedTitle', { name: imp.name })}>
                <CornerDownLeft size={13} className="tree-ico ico-import" />
                <span className="tree-method-name">{imp.name}</span>
              </div>
            ))}
          </>
        )}

        {project.format === 'raw' && (
          <div className="side-empty raw">
            <Box size={18} />
            <p>{t('sidebar.rawTitle')}</p>
            <span>{t('sidebar.rawSub')}</span>
          </div>
        )}
      </div>
    </div>
  );
}
