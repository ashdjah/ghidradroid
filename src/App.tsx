import { useCallback, useEffect, useRef, useState, type DragEvent, type ReactNode } from 'react';
import {
  Binary, BookOpen, Code2, Cpu, FileCode, LayoutDashboard, Loader2, Lock, MoreHorizontal,
  PanelLeft, Search, Smartphone, Type, Upload, X,
} from 'lucide-react';
import { demoApkBase64, demoSoBase64 } from 'virtual:demo-samples';
import { analyzeBytes, formatBytes, type Project } from './core/analyze';
import { base64ToBytes } from './core/bytes';
import { BrandMark } from './ui/Brand';
import Landing from './ui/Landing';
import Sidebar from './ui/Sidebar';
import Overview from './ui/Overview';
import CodeView from './ui/CodeView';
import StringsView from './ui/StringsView';
import HexView from './ui/HexView';
import SearchOverlay from './ui/SearchOverlay';
import AboutDialog from './ui/AboutDialog';

type ViewKey = 'overview' | 'code' | 'strings' | 'hex';

const MAX_FILE_BYTES = 64 * 1024 * 1024;
const IS_MAC = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform || '');

interface AndroidBridge {
  openFile?: () => void;
}
interface GhidraDroidBridge {
  onFile?: (name: string, base64: string) => void;
  onError?: (message: string) => void;
}
declare global {
  interface Window {
    AndroidBridge?: AndroidBridge;
    GhidraDroid?: GhidraDroidBridge;
  }
}

function IconTab({ icon, label, count, active, onClick }: {
  icon: ReactNode; label: string; count?: string; active: boolean; onClick: () => void;
}) {
  return (
    <button type="button" role="tab" aria-selected={active} className={`vtab${active ? ' active' : ''}`} onClick={onClick}>
      {icon}
      <span>{label}</span>
      {count !== undefined && <span className="vtab-count">{count}</span>}
    </button>
  );
}

export default function App() {
  const [project, setProject] = useState<Project | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [view, setView] = useState<ViewKey>('overview');
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [hexTarget, setHexTarget] = useState<{ offset: number; len?: number; nonce: number } | null>(null);
  const [stringFocus, setStringFocus] = useState<{ text: string; nonce: number } | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const [aboutOpen, setAboutOpen] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [toast, setToast] = useState<{ msg: string; kind: 'ok' | 'err' } | null>(null);
  const pickerRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    document.title = project ? `${project.name} — GhidraDroid` : 'GhidraDroid — Tersine Mühendislik Tezgahı (WIP)';
  }, [project]);

  useEffect(() => {
    if (!toast) return undefined;
    const t = window.setTimeout(() => setToast(null), 3600);
    return () => window.clearTimeout(t);
  }, [toast]);

  const loadBytes = useCallback(async (name: string, data: Uint8Array) => {
    if (data.length > MAX_FILE_BYTES) {
      setToast({ msg: `Dosya çok büyük (${formatBytes(data.length)}). En fazla 64 MB desteklenir.`, kind: 'err' });
      return;
    }
    setBusy('Dosya çözümleniyor…');
    await new Promise((r) => window.setTimeout(r, 30));
    try {
      const p = await analyzeBytes(name, data);
      setProject(p);
      setSelectedKey(null);
      setHexTarget(null);
      setStringFocus(null);
      setView('overview');
      setSidebarOpen(false);
      setSearchOpen(false);
      setMenuOpen(false);
      setToast({
        msg: p.warnings.length
          ? `${name} açıldı · ${p.formatLabel} · ${p.warnings.length} uyarı`
          : `${name} çözümlendi · ${p.formatLabel}`,
        kind: 'ok',
      });
    } catch (e) {
      setToast({ msg: `Dosya açılamadı: ${(e as Error).message}`, kind: 'err' });
    } finally {
      setBusy(null);
    }
  }, []);

  // Native Android bridge (SAF picker) → onFile(name, base64) / onError(message).
  useEffect(() => {
    window.GhidraDroid = {
      onFile: (name: string, base64: string) => {
        try {
          void loadBytes(name, base64ToBytes(base64));
        } catch (e) {
          setToast({ msg: `Dosya verisi çözülemedi: ${(e as Error).message}`, kind: 'err' });
        }
      },
      onError: (message: string) => setToast({ msg: message || 'Dosya açılamadı', kind: 'err' }),
    };
    return () => { delete window.GhidraDroid; };
  }, [loadBytes]);

  const openPicker = useCallback(() => {
    if (window.AndroidBridge?.openFile) {
      window.AndroidBridge.openFile();
      return;
    }
    pickerRef.current?.click();
  }, []);

  const openDemo = useCallback((kind: 'apk' | 'so') => {
    const b64 = kind === 'apk' ? demoApkBase64 : demoSoBase64;
    void loadBytes(kind === 'apk' ? 'demo.apk' : 'libdemo.so', base64ToBytes(b64));
  }, [loadBytes]);

  const closeProject = useCallback(() => {
    setProject(null);
    setSelectedKey(null);
    setHexTarget(null);
    setStringFocus(null);
    setView('overview');
    setSidebarOpen(false);
    setMenuOpen(false);
  }, []);

  const handleSelectKey = useCallback((key: string) => {
    if (!project) return;
    if (!project.methods.has(key) && !project.elf?.functionByKey.has(key)) return;
    setSelectedKey(key);
    setView('code');
    setSidebarOpen(false);
    setSearchOpen(false);
  }, [project]);

  const handleOpenString = useCallback((text: string) => {
    setStringFocus({ text, nonce: Date.now() });
    setView('strings');
    setSidebarOpen(false);
    setSearchOpen(false);
  }, []);

  const handleShowHex = useCallback((offset: number, len?: number) => {
    setHexTarget({ offset, len, nonce: Date.now() });
    setView('hex');
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        if (!project) return;
        e.preventDefault();
        setSearchOpen(true);
      } else if (e.key === 'Escape') {
        setMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [project]);

  const onFileInput = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const input = e.currentTarget;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      await loadBytes(file.name, bytes);
    } catch (err) {
      setToast({ msg: `Dosya okunamadı: ${(err as Error).message}`, kind: 'err' });
    }
  };

  const onDragOver = (e: DragEvent<HTMLDivElement>) => {
    if (e.dataTransfer?.types?.includes('Files')) {
      e.preventDefault();
      if (!dragging) setDragging(true);
    }
  };
  const onDragLeave = (e: DragEvent<HTMLDivElement>) => {
    if (!e.relatedTarget) setDragging(false);
  };
  const onDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer?.files?.[0];
    if (!file) return;
    void file.arrayBuffer().then((buf) => loadBytes(file.name, new Uint8Array(buf))).catch((err) => {
      setToast({ msg: `Dosya okunamadı: ${(err as Error).message}`, kind: 'err' });
    });
  };

  const codeCount = project
    ? (project.format === 'elf' ? project.elf?.functions.length : project.format === 'raw' ? undefined : project.methods.size)
    : undefined;

  return (
    <div
      className={`app${dragging ? ' is-dragging' : ''}`}
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
    >
      <header className="topbar">
        <div className="topbar-left">
          {project && (
            <button
              type="button"
              className="icon-btn sidebar-toggle"
              onClick={() => setSidebarOpen((o) => !o)}
              aria-label="Program ağacını aç veya kapat"
              aria-expanded={sidebarOpen}
            >
              <PanelLeft size={18} />
            </button>
          )}
          <button
            type="button"
            className="brand"
            onClick={() => { if (project) setView('overview'); }}
            aria-label="GhidraDroid"
          >
            <BrandMark size={26} />
            <span className="brand-name">Ghidra<span>Droid</span></span>
            <span className="wip-badge">WIP</span>
          </button>
          {project && (
            <div className="file-chip" title={project.name}>
              <FileCode size={14} />
              <span className="file-chip-name">{project.name}</span>
              <span className="file-chip-fmt">{project.formatLabel}</span>
            </div>
          )}
        </div>
        <div className="topbar-right">
          {project && (
            <button type="button" className="btn btn-ghost search-btn" onClick={() => setSearchOpen(true)} aria-label="Her şeyde ara">
              <Search size={15} />
              <span className="hide-sm">Ara</span>
              <kbd>{IS_MAC ? '⌘K' : 'Ctrl K'}</kbd>
            </button>
          )}
          <button type="button" className="btn btn-primary" onClick={openPicker} disabled={!!busy} aria-label="Dosya aç">
            <Upload size={15} />
            <span className="hide-sm">Dosya Aç</span>
          </button>
          <div className="menu-wrap">
            <button
              type="button"
              className="icon-btn"
              onClick={() => setMenuOpen((o) => !o)}
              aria-label="Diğer işlemler"
              aria-expanded={menuOpen}
              aria-haspopup="menu"
            >
              <MoreHorizontal size={18} />
            </button>
            {menuOpen && (
              <>
                <div className="menu-backdrop" onClick={() => setMenuOpen(false)} />
                <div className="menu" role="menu">
                  <div className="menu-label">Örnekler</div>
                  <button type="button" className="menu-item" role="menuitem" onClick={() => openDemo('apk')}>
                    <Smartphone size={15} /> Demo APK aç
                  </button>
                  <button type="button" className="menu-item" role="menuitem" onClick={() => openDemo('so')}>
                    <Cpu size={15} /> Demo ELF aç
                  </button>
                  <div className="menu-sep" />
                  <button type="button" className="menu-item" role="menuitem" onClick={() => { setMenuOpen(false); setAboutOpen(true); }}>
                    <BookOpen size={15} /> Hakkında &amp; lisanslar
                  </button>
                  {project && (
                    <>
                      <div className="menu-sep" />
                      <button type="button" className="menu-item danger" role="menuitem" onClick={closeProject}>
                        <X size={15} /> Dosyayı kapat
                      </button>
                    </>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      </header>

      {project && (
        <nav className="viewbar" role="tablist" aria-label="Görünümler">
          <div className="viewbar-tabs">
            <IconTab icon={<LayoutDashboard size={14} />} label="Genel Bakış" active={view === 'overview'} onClick={() => setView('overview')} />
            <IconTab
              icon={<Code2 size={14} />}
              label="Kod"
              count={codeCount !== undefined ? String(codeCount) : undefined}
              active={view === 'code'}
              onClick={() => setView('code')}
            />
            <IconTab
              icon={<Type size={14} />}
              label="Metinler"
              count={project.strings.length.toLocaleString('tr-TR')}
              active={view === 'strings'}
              onClick={() => setView('strings')}
            />
            <IconTab icon={<Binary size={14} />} label="Hex" active={view === 'hex'} onClick={() => setView('hex')} />
          </div>
          <div className="viewbar-info">
            <span className="viewbar-chip">{project.arch}</span>
          </div>
        </nav>
      )}

      {project ? (
        <div className="workspace">
          <aside className={`sidebar${sidebarOpen ? ' open' : ''}`} aria-label="Program ağacı">
            <Sidebar key={project.id} project={project} selectedKey={selectedKey} onSelect={handleSelectKey} />
          </aside>
          {sidebarOpen && <div className="sidebar-backdrop" onClick={() => setSidebarOpen(false)} />}
          <main className="main">
            {view === 'overview' && <Overview project={project} onSelectKey={handleSelectKey} />}
            {view === 'code' && (
              <CodeView
                project={project}
                selectedKey={selectedKey}
                onSelectKey={handleSelectKey}
                onOpenString={handleOpenString}
                onShowHex={handleShowHex}
              />
            )}
            {view === 'strings' && (
              <StringsView
                key={project.id}
                project={project}
                focus={stringFocus}
                onOpenHex={handleShowHex}
                onSelectKey={handleSelectKey}
              />
            )}
            {view === 'hex' && <HexView key={project.id} project={project} target={hexTarget} />}
          </main>
        </div>
      ) : (
        <main className="main landing-wrap">
          <Landing
            busy={!!busy}
            dragging={dragging}
            onOpenFile={openPicker}
            onOpenDemo={openDemo}
            onAbout={() => setAboutOpen(true)}
          />
        </main>
      )}

      <footer className="statusbar">
        <span className="status-item">
          <span className={`dot dot-${project?.format ?? 'idle'}`} />
          {project ? `${project.formatLabel} · ${formatBytes(project.size)}` : 'Hazır'}
        </span>
        <span className="status-right">
          {project && (
            <>
              <span className="status-item hide-sm">
                {project.classes.length > 0 && `${project.classes.length} sınıf · `}
                {project.methods.size > 0 && `${project.methods.size} metot · `}
                {project.elf && `${project.elf.functions.length} fonksiyon · `}
                {project.strings.length} dize
              </span>
              <span className="status-item hide-sm">{project.durationMs} ms</span>
            </>
          )}
          <span className="status-item offline"><Lock size={11} /> çevrimdışı</span>
        </span>
      </footer>

      <input
        ref={pickerRef}
        type="file"
        className="hidden-input"
        onChange={onFileInput}
        accept=".apk,.dex,.so,.elf,.zip,.o,.bin,.dat,.img,.text,application/vnd.android.package-archive,application/octet-stream"
        aria-hidden="true"
        tabIndex={-1}
      />

      {busy && (
        <div className="busy-overlay" role="status" aria-live="polite">
          <div className="busy-card">
            <Loader2 size={20} className="spin" />
            <span>{busy}</span>
          </div>
        </div>
      )}

      {dragging && (
        <div className="drop-overlay">
          <div className="drop-overlay-card">
            <Upload size={26} />
            <strong>Analiz için bırak</strong>
            <span>APK · DEX · ELF · ham veri</span>
          </div>
        </div>
      )}

      {toast && (
        <div className={`toast toast-${toast.kind}`} role="status" aria-live="polite">
          <span className="toast-dot" />
          <span>{toast.msg}</span>
        </div>
      )}

      <SearchOverlay
        project={project}
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        onSelectKey={handleSelectKey}
        onOpenString={handleOpenString}
      />
      <AboutDialog open={aboutOpen} onClose={() => setAboutOpen(false)} />
    </div>
  );
}
