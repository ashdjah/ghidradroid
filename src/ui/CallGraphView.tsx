import { useMemo, useState } from 'react';
import { ArrowLeft, ArrowRight, ExternalLink, GitBranch, Info } from 'lucide-react';
import type { Project } from '../core/analyze';
import { buildCallGraph, type CallGraphNode } from '../core/call-graph';
import { useI18n } from '../i18n';

interface Props {
  project: Project;
  rootKey: string;
  rootLabel: string;
  onSelectKey: (key: string) => void;
}

function GraphNode({ node, side, onSelectKey }: {
  node: CallGraphNode;
  side: 'caller' | 'callee';
  onSelectKey: (key: string) => void;
}) {
  const { t, n } = useI18n();
  const content = (
    <>
      <span className={`callgraph-node-dot depth-${node.depth}`} aria-hidden="true" />
      <span className="callgraph-node-main">
        <span className="callgraph-node-label mono">{node.label}</span>
        <span className="callgraph-node-meta">
          {node.depth > 1 && <span className="callgraph-depth">{t('code.graph.depthBadge', { depth: n(node.depth) })}</span>}
          {node.inProject
            ? <span>{t('code.graph.counts', { callers: n(node.callers), callees: n(node.callees) })}</span>
            : <span className="callgraph-external"><ExternalLink size={11} /> {t('code.graph.external')}</span>}
        </span>
      </span>
      {side === 'caller' ? <ArrowRight size={13} className="callgraph-arrow" /> : <ArrowLeft size={13} className="callgraph-arrow" />}
    </>
  );
  if (!node.inProject) {
    return <div className="callgraph-node external" title={node.key}>{content}</div>;
  }
  return (
    <button
      type="button"
      className={`callgraph-node depth-${node.depth}`}
      onClick={() => onSelectKey(node.key)}
      title={node.key}
    >
      {content}
    </button>
  );
}

/** Interactive caller/callee graph for the selected method or ELF function. */
export default function CallGraphView({ project, rootKey, rootLabel, onSelectKey }: Props) {
  const { t, n } = useI18n();
  const [depth, setDepth] = useState<1 | 2>(1);
  const graph = useMemo(
    () => buildCallGraph(project.xrefs, rootKey, rootLabel, { depth, maxNodes: 14, maxTotalNodes: 40 }),
    [project.xrefs, rootKey, rootLabel, depth],
  );

  return (
    <div className="callgraph">
      <div className="callgraph-toolbar">
        <div className="callgraph-title">
          <GitBranch size={15} />
          <strong>{t('code.graph.title')}</strong>
          <span className="muted-note">{t('code.graph.counts', { callers: n(graph.root.callers), callees: n(graph.root.callees) })}</span>
        </div>
        <div className="callgraph-depth-toggle" role="group" aria-label={t('code.graph.title')}>
          {([1, 2] as const).map((value) => (
            <button
              key={value}
              type="button"
              className={`btn btn-small${depth === value ? ' active' : ''}`}
              aria-pressed={depth === value}
              onClick={() => setDepth(value)}
            >
              {value === 1 ? t('code.graph.depth1') : t('code.graph.depth2')}
            </button>
          ))}
        </div>
      </div>

      <div className="callgraph-grid" role="region" aria-label={t('code.graph.aria', { root: rootLabel })}>
        <section className="callgraph-col" aria-label={t('code.graph.callers')}>
          <header className="callgraph-col-head">
            <span>{t('code.graph.callers')}</span>
            <span className="tab-count">{n(graph.callers.length)}</span>
          </header>
          {graph.callers.length === 0
            ? <p className="callgraph-empty">{t('code.graph.noCallers')}</p>
            : graph.callers.map((node) => <GraphNode key={node.key} node={node} side="caller" onSelectKey={onSelectKey} />)}
        </section>

        <section className="callgraph-center" aria-label={t('code.graph.root')}>
          <span className="callgraph-root-kicker">{t('code.graph.root')}</span>
          <strong className="callgraph-root-label mono">{graph.root.label}</strong>
          <span className="callgraph-root-meta">
            {t('code.graph.counts', { callers: n(graph.root.callers), callees: n(graph.root.callees) })}
          </span>
        </section>

        <section className="callgraph-col" aria-label={t('code.graph.callees')}>
          <header className="callgraph-col-head">
            <span>{t('code.graph.callees')}</span>
            <span className="tab-count">{n(graph.callees.length)}</span>
          </header>
          {graph.callees.length === 0
            ? <p className="callgraph-empty">{t('code.graph.noCallees')}</p>
            : graph.callees.map((node) => <GraphNode key={node.key} node={node} side="callee" onSelectKey={onSelectKey} />)}
        </section>
      </div>

      {graph.truncated && (
        <p className="callgraph-truncated"><Info size={13} /> {t('code.graph.truncated')}</p>
      )}

      {graph.edges.length > 0 && (
        <details className="callgraph-edges">
          <summary>{t('code.graph.edges', { count: n(graph.edges.length) })}</summary>
          <ul>
            {graph.edges.slice(0, 60).map((edge) => (
              <li key={`${edge.from}>${edge.to}`} className="mono">
                {edge.from} → {edge.to}{edge.count > 1 ? ` ×${edge.count}` : ''}
              </li>
            ))}
          </ul>
        </details>
      )}

      <p className="muted-note callgraph-note"><Info size={13} /> {t('code.graph.note')}</p>
    </div>
  );
}
