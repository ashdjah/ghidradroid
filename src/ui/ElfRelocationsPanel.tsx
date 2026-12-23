import { useMemo, useState } from 'react';
import { Layers } from 'lucide-react';
import type { Project } from '../core/analyze';
import { parseElfRelocations } from '../core/relocs';
import { useI18n } from '../i18n';
import Panel from './SectionPanel';

const RELOC_LIMIT = 200;

function hexSigned(value: number | null): string {
  if (value === null) return '—';
  if (value < 0) return `-0x${(-value).toString(16)}`;
  return `0x${value.toString(16)}`;
}

/** ELF relocation tables (.rela.dyn, .rela.plt, .rel.dyn, .rel.plt). */
export default function ElfRelocationsPanel({ project }: { project: Project }) {
  const { t, n } = useI18n();
  const report = useMemo(
    () => (project.elf ? parseElfRelocations(project.bytes, project.elf) : null),
    [project],
  );
  const [limit, setLimit] = useState(RELOC_LIMIT);
  if (!report) return null;
  const visible = report.relocations.slice(0, limit);
  return (
    <Panel title={t('overview.relocs.title')} icon={<Layers size={15} />} count={n(report.total)} wide>
      {report.relocations.length === 0 && report.total === 0 ? (
        <p className="muted-note">{t('overview.relocs.none')}</p>
      ) : (
        <>
          <div className="table-wrap reloc-wrap">
            <table className="data-table compact">
              <thead>
                <tr>
                  <th>{t('overview.relocs.col.section')}</th>
                  <th>{t('overview.relocs.col.offset')}</th>
                  <th>{t('overview.relocs.col.type')}</th>
                  <th>{t('overview.relocs.col.symbol')}</th>
                  <th>{t('overview.relocs.col.addend')}</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((r, i) => (
                  <tr key={`${r.section}-${i}`}>
                    <td className="mono">{r.section}</td>
                    <td className="mono dim">0x{r.offset.toString(16)}</td>
                    <td className="mono" title={`type ${r.type}`}>{r.typeName}</td>
                    <td className="mono wrap">{r.symbol ?? '—'}</td>
                    <td className="mono dim">{hexSigned(r.addend)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {report.relocations.length > visible.length && (
            <button type="button" className="btn btn-small" onClick={() => setLimit((v) => v + RELOC_LIMIT)}>
              {t('overview.showMore', { shown: n(visible.length), total: n(report.relocations.length) })}
            </button>
          )}
          {report.truncated && (
            <p className="muted-note">{t('overview.relocs.truncated', { shown: n(report.relocations.length), total: n(report.total) })}</p>
          )}
          {report.warnings.map((w, i) => <p className="muted-note" key={i}>{w}</p>)}
        </>
      )}
    </Panel>
  );
}
