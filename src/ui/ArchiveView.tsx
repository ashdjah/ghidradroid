import { useEffect, useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, File, Folder, FolderOpen, Info, Loader2, RefreshCw } from 'lucide-react';
import { formatBytes, type Project } from '../core/analyze';
import {
  buildArchiveTree, previewKindForEntry, readArchivePreview,
  type ArchivePreview, type ArchiveTreeNode,
} from '../core/archive-browser';
import { useI18n } from '../i18n';
import '../styles-archive.css';

interface Props {
  project: Project;
}

function TreeNode({ node, depth, expanded, selected, onToggle, onSelect }: {
  node: ArchiveTreeNode;
  depth: number;
  expanded: Set<string>;
  selected: string | null;
  onToggle: (path: string) => void;
  onSelect: (node: ArchiveTreeNode) => void;
}) {
  const { t, n } = useI18n();
  const indent = { paddingLeft: `${Math.min(12, depth) * 14 + 8}px` };
  if (node.kind === 'dir') {
    const open = expanded.has(node.path);
    return (
      <li className="archive-node dir">
        <button
          type="button"
          className="archive-row dir-row"
          style={indent}
          onClick={() => onToggle(node.path)}
          aria-expanded={open}
        >
          {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
          {open ? <FolderOpen size={14} className="archive-ico dir" /> : <Folder size={14} className="archive-ico dir" />}
          <span className="archive-name mono">{node.name}</span>
          <span className="archive-meta">{t('overview.archive.files', { count: n(node.fileCount) })}</span>
          <span className="archive-size mono">{formatBytes(node.size)}</span>
        </button>
        {open && node.children && node.children.length > 0 && (
          <ul className="archive-children">
            {node.children.map((child) => (
              <TreeNode
                key={child.path}
                node={child}
                depth={depth + 1}
                expanded={expanded}
                selected={selected}
                onToggle={onToggle}
                onSelect={onSelect}
              />
            ))}
          </ul>
        )}
      </li>
    );
  }
  return (
    <li className="archive-node file">
      <button
        type="button"
        className={`archive-row file-row${selected === node.path ? ' active' : ''}`}
        style={indent}
        onClick={() => onSelect(node)}
        title={node.path}
      >
        <span className="archive-chev spacer" />
        <File size={14} className="archive-ico" />
        <span className="archive-name mono">{node.name}</span>
        <span className="archive-size mono">{formatBytes(node.size)}</span>
      </button>
    </li>
  );
}

/** Zip/APK content browser: entry tree + bounded text/hex preview through the lazy ZIP reader. */
export default function ArchiveView({ project }: Props) {
  const { t, n } = useI18n();
  const entries = project.apk?.entries ?? [];
  const tree = useMemo(() => buildArchiveTree(entries), [entries]);
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());
  const [selected, setSelected] = useState<string | null>(null);
  const [preview, setPreview] = useState<ArchivePreview | null>(null);
  const [mode, setMode] = useState<'text' | 'hex'>('text');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reloadToken, setReloadToken] = useState(0);
  const archive = project.archive;

  useEffect(() => {
    if (!selected || !archive) {
      setPreview(null);
      setError(null);
      setLoading(false);
      return undefined;
    }
    let alive = true;
    setLoading(true);
    setError(null);
    setPreview(null);
    readArchivePreview(archive, selected, 8192)
      .then((result) => {
        if (!alive) return;
        setPreview(result);
        setMode(result.mode);
      })
      .catch((e: unknown) => {
        if (!alive) return;
        setError(e instanceof Error ? e.message : String(e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => { alive = false; };
  }, [archive, selected, reloadToken]);

  const toggle = (path: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const onSelect = (node: ArchiveTreeNode) => {
    setSelected(node.path);
    setMode(previewKindForEntry(node.path) === 'hex' ? 'hex' : 'text');
  };

  return (
    <div className="view archive-view">
      <div className="view-head">
        <div>
          <h2 className="view-title">{t('overview.archive.title')}</h2>
          <p className="view-sub">{t('overview.archive.intro', { name: project.name, count: n(entries.length) })}</p>
        </div>
        <div className="view-tools">
          <span className="viewbar-chip">{t('overview.archive.totalUncompressed', { size: formatBytes(project.apk?.totalUncompressed ?? 0) })}</span>
        </div>
      </div>
      <div className="view-body archive-body">
        {!archive ? (
          <div className="empty-panel big">
            <Info size={24} />
            <h2>{t('overview.archive.noArchiveTitle')}</h2>
            <p>{t('overview.archive.noArchiveBody')}</p>
          </div>
        ) : entries.length === 0 ? (
          <div className="empty-panel big">
            <Folder size={24} />
            <h2>{t('overview.archive.emptyTitle')}</h2>
            <p>{t('overview.archive.emptyBody')}</p>
          </div>
        ) : (
          <div className="archive-layout">
            <aside className="archive-tree-panel" aria-label={t('overview.archive.treeAria')}>
              <div className="archive-tree-head">
                <span>{t('overview.archive.entries', { count: n(entries.length) })}</span>
              </div>
              <ul className="archive-tree">
                {tree.map((node) => (
                  <TreeNode
                    key={node.path}
                    node={node}
                    depth={0}
                    expanded={expanded}
                    selected={selected}
                    onToggle={toggle}
                    onSelect={onSelect}
                  />
                ))}
              </ul>
            </aside>
            <section className="archive-preview-panel" aria-label={t('overview.archive.previewAria')}>
              {!selected ? (
                <div className="empty-panel">
                  <File size={22} />
                  <p>{t('overview.archive.selectFile')}</p>
                  <span>{t('overview.archive.selectHint')}</span>
                </div>
              ) : loading ? (
                <div className="loading-box"><Loader2 size={18} className="spin" /><span>{t('overview.archive.loading')}</span></div>
              ) : error ? (
                <div className="warn-box in-code">
                  <Info size={15} />
                  <div>
                    <strong>{t('overview.archive.errorTitle')}</strong>
                    <p>{t('overview.archive.errorBody', { message: error })}</p>
                    <button type="button" className="btn btn-small" onClick={() => setReloadToken((v) => v + 1)}>
                      <RefreshCw size={13} /> {t('overview.archive.retry')}
                    </button>
                  </div>
                </div>
              ) : preview ? (
                <>
                  <header className="archive-preview-head">
                    <div className="archive-preview-title">
                      <strong className="mono">{preview.name}</strong>
                      <span className="archive-preview-meta">
                        {t('overview.archive.previewMeta', { size: formatBytes(preview.size), compressed: formatBytes(preview.compressedSize) })}
                      </span>
                    </div>
                    <div className="archive-preview-tools">
                      {preview.text !== undefined && (
                        <div className="archive-mode-toggle" role="group" aria-label={t('overview.archive.previewAria')}>
                          <button type="button" className={`btn btn-small${mode === 'text' ? ' active' : ''}`} aria-pressed={mode === 'text'} onClick={() => setMode('text')}>{t('overview.archive.text')}</button>
                          <button type="button" className={`btn btn-small${mode === 'hex' ? ' active' : ''}`} aria-pressed={mode === 'hex'} onClick={() => setMode('hex')}>{t('overview.archive.hex')}</button>
                        </div>
                      )}
                    </div>
                  </header>
                  {preview.truncated && (
                    <p className="muted-note archive-truncated">
                      <Info size={13} /> {t('overview.archive.truncated', { shown: formatBytes(preview.bytesRead), total: formatBytes(preview.size) })}
                    </p>
                  )}
                  {mode === 'text' && preview.text !== undefined ? (
                    <pre className="archive-pre archive-text">{preview.text}</pre>
                  ) : (
                    <pre className="archive-pre archive-hex">{preview.hex}</pre>
                  )}
                </>
              ) : (
                <div className="empty-panel"><File size={22} /><p>{t('overview.archive.selectFile')}</p></div>
              )}
            </section>
          </div>
        )}
        <p className="muted-note archive-note"><Info size={13} /> {t('overview.archive.note')}</p>
      </div>
    </div>
  );
}
