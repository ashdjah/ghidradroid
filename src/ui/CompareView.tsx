import { useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  ArrowLeftRight, Boxes, Braces, Check, ChevronDown, FileCode, Layers, Library, ListTree, Shield, Type, Upload, X,
} from 'lucide-react';
import { formatBytes, type Project } from '../core/analyze';
import {
  diffProjects, type ChangedClass, type ComponentDiffItem, type DiffTruncatedList,
  type MethodBodyChange, type MethodDiffItem, type ProjectDiff,
} from '../core/diff';
import { useI18n, type MessageKey } from '../i18n';

interface Props {
  project: Project;
  other: Project;
  onPickOther: () => void;
  onClose: () => void;
}

const DISPLAY_LIMITS = {
  permissions: 300,
  components: 100,
  classes: 200,
  methods: 200,
  strings: 200,
  nativeLibs: 200,
  changedClasses: 100,
  bodyChanges: 100,
} as const;

const KIND_KEYS: Record<string, MessageKey> = {
  activity: 'compare.kind.activity',
  'activity-alias': 'compare.kind.activity-alias',
  service: 'compare.kind.service',
  receiver: 'compare.kind.receiver',
  provider: 'compare.kind.provider',
};

const META_KEYS: Record<string, MessageKey> = {
  package: 'compare.meta.package',
  versionName: 'compare.meta.versionName',
  versionCode: 'compare.meta.versionCode',
  minSdk: 'compare.meta.minSdk',
  targetSdk: 'compare.meta.targetSdk',
  debuggable: 'compare.meta.debuggable',
  format: 'compare.meta.format',
  size: 'compare.meta.size',
};

function asList<T>(items: T[], total?: number): DiffTruncatedList<T> {
  const all = total ?? items.length;
  return { total: all, items, truncated: all > items.length };
}

function DiffColumn<T>({ kind, list, limit, render }: {
  kind: 'added' | 'removed';
  list: DiffTruncatedList<T>;
  limit: number;
  render: (item: T) => ReactNode;
}) {
  const { t, n } = useI18n();
  const shown = list.items.slice(0, limit);
  return (
    <div className={`compare-col compare-col-${kind}`}>
      <div className="compare-col-head">
        <span className={`compare-mark compare-mark-${kind}`} aria-hidden="true">{kind === 'added' ? '+' : '−'}</span>
        <span>{kind === 'added' ? t('compare.added') : t('compare.removed')}</span>
        <span className="compare-col-count">{n(list.total)}</span>
      </div>
      {shown.length === 0 ? (
        <p className="compare-none">{t('compare.noDiff')}</p>
      ) : (
        <ul className="compare-list">
          {shown.map((item, index) => <li key={index} className="compare-item">{render(item)}</li>)}
        </ul>
      )}
      {list.total > shown.length && (
        <p className="compare-more">{t('compare.truncated', { shown: n(shown.length), total: n(list.total) })}</p>
      )}
    </div>
  );
}

function DiffSection<T>({ icon, title, added, removed, limit, render, extra }: {
  icon: ReactNode;
  title: string;
  added: DiffTruncatedList<T>;
  removed: DiffTruncatedList<T>;
  limit: number;
  render: (item: T) => ReactNode;
  extra?: ReactNode;
}) {
  const { t, n } = useI18n();
  const total = added.total + removed.total;
  return (
    <section className="panel compare-section">
      <header className="panel-head">
        <h3>
          {icon}
          {title}
          <span className="panel-count">{n(total)}</span>
        </h3>
      </header>
      <div className="panel-body">
        {total > 0 ? (
          <div className="compare-cols">
            <DiffColumn kind="added" list={added} limit={limit} render={render} />
            <DiffColumn kind="removed" list={removed} limit={limit} render={render} />
          </div>
        ) : (
          <p className="compare-none compare-none-section">{t('compare.noDiff')}</p>
        )}
        {extra}
      </div>
    </section>
  );
}

function ChangedClassCard({ item }: { item: ChangedClass }) {
  const { t, n } = useI18n();
  const addedHidden = item.addedMethods.total - item.addedMethods.items.length;
  const removedHidden = item.removedMethods.total - item.removedMethods.items.length;
  return (
    <li className="compare-changed-item">
      <strong className="mono compare-code compare-changed-name">{item.name}</strong>
      {item.addedMethods.total > 0 && (
        <div className="compare-changed-group compare-col-added">
          <span className="compare-changed-label">
            {t('compare.classAddedMethods')} <b>{n(item.addedMethods.total)}</b>
          </span>
          <ul className="compare-changed-methods">
            {item.addedMethods.items.map((method, index) => (
              <li key={index} className="mono"><span className="compare-mark compare-mark-added" aria-hidden="true">+</span> {method}</li>
            ))}
          </ul>
          {addedHidden > 0 && (
            <p className="compare-more">{t('compare.moreMethods', { count: n(addedHidden) })}</p>
          )}
        </div>
      )}
      {item.removedMethods.total > 0 && (
        <div className="compare-changed-group compare-col-removed">
          <span className="compare-changed-label">
            {t('compare.classRemovedMethods')} <b>{n(item.removedMethods.total)}</b>
          </span>
          <ul className="compare-changed-methods">
            {item.removedMethods.items.map((method, index) => (
              <li key={index} className="mono"><span className="compare-mark compare-mark-removed" aria-hidden="true">−</span> {method}</li>
            ))}
          </ul>
          {removedHidden > 0 && (
            <p className="compare-more">{t('compare.moreMethods', { count: n(removedHidden) })}</p>
          )}
        </div>
      )}
    </li>
  );
}

function MethodBodyRow({ change }: { change: MethodBodyChange }) {
  const { t, n } = useI18n();
  return (
    <li className="compare-body-item">
      <details className="compare-body-details">
        <summary className="compare-body-summary" title={t('compare.bodies.expand')}>
          <span className="compare-mark compare-mark-changed" aria-hidden="true">~</span>
          <span className="compare-body-id">
            <span className="mono compare-code compare-body-name">{change.label}</span>
            <span className="mono compare-body-class">{change.className}</span>
          </span>
          <span className="compare-body-stats">
            <span className="compare-body-stat">{t('compare.bodies.insnCounts', { before: n(change.beforeInstructions), after: n(change.afterInstructions) })}</span>
            <span className="compare-body-stat compare-stat-added">+{n(change.addedLines)}</span>
            <span className="compare-body-stat compare-stat-removed">−{n(change.removedLines)}</span>
          </span>
          <ChevronDown size={14} className="compare-body-chev" />
        </summary>
        {change.diff.length === 0 ? (
          <p className="compare-none compare-body-empty">{t('compare.bodies.noLineDiff')}</p>
        ) : (
          <div className="compare-body-diff mono" role="group" aria-label={t('compare.bodies.diffAria', { label: change.label })}>
            {change.diff.map((line, index) => (
              <div className={`compare-diff-line compare-diff-${line.kind}`} key={index}>
                <span className="compare-diff-mark" aria-hidden="true">{line.kind === 'added' ? '+' : line.kind === 'removed' ? '−' : ' '}</span>
                <span className="compare-diff-text">{line.text || ' '}</span>
              </div>
            ))}
          </div>
        )}
        {change.diffTruncated && (
          <p className="compare-more">
            {t('compare.bodies.diffTruncated', { shown: n(change.diff.length), total: n(change.totalDiffLines) })}
          </p>
        )}
      </details>
    </li>
  );
}

function MethodBodiesSection({ list }: { list: DiffTruncatedList<MethodBodyChange> }) {
  const { t, n } = useI18n();
  const shown = list.items.slice(0, DISPLAY_LIMITS.bodyChanges);
  return (
    <details className="panel compare-section compare-bodies" open>
      <summary className="panel-head compare-bodies-head">
        <h3>
          <FileCode size={15} />
          {t('compare.section.bodies')}
          <span className="panel-count">{n(list.total)}</span>
        </h3>
        <ChevronDown size={15} className="compare-bodies-chev" />
      </summary>
      <div className="panel-body">
        {list.total === 0 ? (
          <p className="compare-none compare-none-section">{t('compare.bodies.none')}</p>
        ) : (
          <>
            <ul className="compare-body-list">
              {shown.map((change) => <MethodBodyRow key={change.key} change={change} />)}
            </ul>
            {list.total > shown.length && (
              <p className="compare-more">
                {t('compare.truncated', { shown: n(shown.length), total: n(list.total) })}
              </p>
            )}
          </>
        )}
      </div>
    </details>
  );
}

function FileCard({ tag, name, formatLabel, size }: { tag: string; name: string; formatLabel: string; size: number }) {
  return (
    <article className="compare-file">
      <span className="compare-file-tag" aria-hidden="true">{tag}</span>
      <div className="compare-file-main">
        <strong className="compare-file-name" title={name}>{name}</strong>
        <span className="compare-file-meta">{formatLabel} · {formatBytes(size)}</span>
      </div>
    </article>
  );
}

function renderComponent(item: ComponentDiffItem, t: (key: MessageKey) => string): ReactNode {
  const kindKey = KIND_KEYS[item.kind];
  return (
    <span className="compare-comp">
      <span className="compare-kind">{kindKey ? t(kindKey) : item.kind}</span>
      <span className="mono compare-code">{item.name}</span>
      {item.exported === true && <span className="compare-pill">{t('compare.exported')}</span>}
    </span>
  );
}

function renderMethod(item: MethodDiffItem): ReactNode {
  return (
    <span className="compare-method">
      <span className="mono compare-code">{item.label}</span>
      <span className="compare-method-class mono">{item.className}</span>
    </span>
  );
}

export default function CompareView({ project, other, onPickOther, onClose }: Props) {
  const { t, n } = useI18n();
  const [swapped, setSwapped] = useState(false);

  useEffect(() => {
    setSwapped(false);
  }, [project.id, other.id]);

  const a = swapped ? other : project;
  const b = swapped ? project : other;
  const diff: ProjectDiff = useMemo(() => diffProjects(a, b), [a, b]);
  // Class, method, permission and component diffs only exist for APK/DEX projects.
  const limited = !((project.format === 'apk' || project.format === 'dex')
    && (other.format === 'apk' || other.format === 'dex'));

  const changedShown = diff.classes.changed.items.slice(0, DISPLAY_LIMITS.changedClasses);
  const classesExtra = diff.classes.changed.total > 0 ? (
    <div className="compare-changed">
      <div className="compare-subhead">
        <span className="compare-mark compare-mark-changed" aria-hidden="true">~</span>
        <span>{t('compare.changedClasses')}</span>
        <span className="compare-col-count">{n(diff.classes.changed.total)}</span>
      </div>
      <ul className="compare-changed-list">
        {changedShown.map((item) => <ChangedClassCard key={item.name} item={item} />)}
      </ul>
      {diff.classes.changed.total > changedShown.length && (
        <p className="compare-more">
          {t('compare.truncated', { shown: n(changedShown.length), total: n(diff.classes.changed.total) })}
        </p>
      )}
    </div>
  ) : undefined;

  return (
    <div className="view compare-view">
      <div className="view-head">
        <div>
          <h2 className="view-title">{t('compare.title')}</h2>
          <p className="view-sub">{t('compare.subtitle', { a: diff.a.name, b: diff.b.name })}</p>
        </div>
        <div className="view-tools">
          <span className={`viewbar-chip compare-count${diff.totalChanges === 0 ? ' is-clean' : ''}`}>
            {t('compare.totalChanges', { count: n(diff.totalChanges) })}
          </span>
          <button type="button" className="btn" onClick={onPickOther}>
            <Upload size={14} /> {t('compare.pickOther')}
          </button>
          <button type="button" className="btn btn-ghost" onClick={onClose}>
            <X size={14} /> {t('compare.close')}
          </button>
        </div>
      </div>

      <div className="view-body compare-body">
        <section className="compare-files">
          <FileCard tag="A" name={diff.a.name} formatLabel={diff.a.formatLabel} size={diff.a.size} />
          <button
            type="button"
            className="icon-btn compare-swap"
            onClick={() => setSwapped((s) => !s)}
            aria-label={t('compare.swap')}
            title={t('compare.swap')}
          >
            <ArrowLeftRight size={16} />
          </button>
          <FileCard tag="B" name={diff.b.name} formatLabel={diff.b.formatLabel} size={diff.b.size} />
        </section>

        {limited && <p className="compare-limited-note">{t('compare.limited.note')}</p>}

        {diff.totalChanges === 0 && diff.metadata.length === 0 ? (
          <div className="compare-identical">
            <span className="compare-identical-icon"><Check size={24} /></span>
            <div>
              <strong>{t(limited ? 'compare.limited.title' : 'compare.identical.title')}</strong>
              <p>{t(limited ? 'compare.limited.desc' : 'compare.identical.desc')}</p>
            </div>
          </div>
        ) : (
          <>
            {diff.metadata.length > 0 && (
              <section className="panel compare-section">
                <header className="panel-head">
                  <h3>
                    <Layers size={15} />
                    {t('compare.metadata.title')}
                    <span className="panel-count">{n(diff.metadata.length)}</span>
                  </h3>
                </header>
                <div className="panel-body">
                  <ul className="compare-meta-list">
                    {diff.metadata.map((change) => (
                      <li key={change.field} className="compare-meta-row">
                        <span className="compare-meta-field">
                          {META_KEYS[change.field] ? t(META_KEYS[change.field]) : change.field}
                        </span>
                        <span className="compare-meta-vals">
                          <span className="compare-meta-a mono">{change.a}</span>
                          <span className="compare-meta-arrow" aria-hidden="true">→</span>
                          <span className="compare-meta-b mono">{change.b}</span>
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              </section>
            )}

            <DiffSection
              icon={<Shield size={15} />}
              title={t('compare.section.permissions')}
              added={asList(diff.permissions.added)}
              removed={asList(diff.permissions.removed)}
              limit={DISPLAY_LIMITS.permissions}
              render={(item) => <span className="mono compare-code">{item}</span>}
            />

            <DiffSection
              icon={<Boxes size={15} />}
              title={t('compare.section.components')}
              added={diff.components.added}
              removed={diff.components.removed}
              limit={DISPLAY_LIMITS.components}
              render={(item) => renderComponent(item, t)}
            />

            <DiffSection
              icon={<Braces size={15} />}
              title={t('compare.section.classes')}
              added={diff.classes.added}
              removed={diff.classes.removed}
              limit={DISPLAY_LIMITS.classes}
              render={(item) => <span className="mono compare-code">{item}</span>}
              extra={classesExtra}
            />

            <DiffSection
              icon={<ListTree size={15} />}
              title={t('compare.section.methods')}
              added={diff.methods.added}
              removed={diff.methods.removed}
              limit={DISPLAY_LIMITS.methods}
              render={renderMethod}
            />

            <MethodBodiesSection list={diff.bodyChanges} />

            <DiffSection
              icon={<Type size={15} />}
              title={t('compare.section.strings')}
              added={diff.strings.added}
              removed={diff.strings.removed}
              limit={DISPLAY_LIMITS.strings}
              render={(item) => <span className="mono compare-string">{item}</span>}
            />

            <DiffSection
              icon={<Library size={15} />}
              title={t('compare.section.nativeLibs')}
              added={diff.nativeLibs.added}
              removed={diff.nativeLibs.removed}
              limit={DISPLAY_LIMITS.nativeLibs}
              render={(item) => <span className="mono compare-code">{item}</span>}
            />
          </>
        )}
      </div>
    </div>
  );
}
