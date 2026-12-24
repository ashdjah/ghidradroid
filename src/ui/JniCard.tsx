import { Link2 } from 'lucide-react';
import { useI18n } from '../i18n';

interface Props {
  side: 'dex' | 'elf';
  className: string;
  methodName: string;
  expectedSymbols: string[];
  overload?: string;
  dynamicRegistration: boolean;
}

/** JNI mapping card for a native DEX method or a Java_* ELF export. */
export default function JniCard({ side, className, methodName, expectedSymbols, overload, dynamicRegistration }: Props) {
  const { t } = useI18n();
  if (side === 'dex' && expectedSymbols.length === 0) return null;
  return (
    <section className="jni-card">
      <header className="jni-head">
        <Link2 size={14} />
        <strong>{t('code.jni.title')}</strong>
      </header>
      <p className="jni-lead">{side === 'dex' ? t('code.jni.nativeMethod') : t('code.jni.elfSymbol')}</p>
      <dl className="jni-facts">
        <div><dt>{t('code.jni.className')}</dt><dd className="mono">{className || '—'}</dd></div>
        <div><dt>{t('code.jni.methodName')}</dt><dd className="mono">{methodName || '—'}</dd></div>
        {overload && <div><dt>{t('code.jni.overload')}</dt><dd className="mono">{overload}</dd></div>}
        <div>
          <dt>{side === 'dex' ? t('code.jni.expected') : t('code.jni.symbol')}</dt>
          <dd className="mono jni-symbols">{expectedSymbols.map((s) => <span key={s}>{s}</span>)}</dd>
        </div>
      </dl>
      <p className="jni-dynamic">{dynamicRegistration ? t('code.jni.dynamic') : t('code.jni.noDynamic')}</p>
      {side === 'dex' && <p className="muted-note jni-note">{t('code.jni.openElfHint')}</p>}
      <p className="muted-note jni-note">{t('code.jni.note')}</p>
    </section>
  );
}
