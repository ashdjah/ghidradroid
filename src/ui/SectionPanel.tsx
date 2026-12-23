import type { ReactNode } from 'react';

/** Shared overview panel frame (title row + body), used by Overview and its extra panels. */
export default function Panel({ title, icon, count, wide, children }: {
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
