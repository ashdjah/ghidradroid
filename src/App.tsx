import { useCallback, useEffect, useRef, useState, type DragEvent, type ReactNode } from 'react';
import {
  Binary, BookOpen, Code2, Cpu, Download, ExternalLink, FileCode, LayoutDashboard, Lock, MoreHorizontal,
  PanelLeft, Search, ShieldAlert, Smartphone, Type, Upload, X,
} from 'lucide-react';
import { demoApkBase64, demoSoBase64 } from 'virtual:demo-samples';
import { analyzeSource, formatBytes, type Project } from './core/analyze';
import { base64ToBytes } from './core/bytes';
import { fileSource, nativeSource, type AndroidFileBridge } from './core/platform-source';
import { UPDATE_CHECK_TIMEOUT_MS, checkForUpdate, type UpdateInfo } from './core/update-check';
import {
  createUpdateErrorState, formatDownloadProgress, formatVerifySummary, parseInstallResult, parseUpdateState,
  type UpdateState,
} from './core/update-ota';
import { memorySource, type AnalysisProgress, type ByteSource } from './core/source';
import { BrandMark } from './ui/Brand';
import Landing from './ui/Landing';
import Sidebar from './ui/Sidebar';
import Overview from './ui/Overview';
import CodeView from './ui/CodeView';
import StringsView from './ui/StringsView';
import HexView from './ui/HexView';
import ScanView from './ui/ScanView';
import SearchOverlay from './ui/SearchOverlay';
import AboutDialog from './ui/AboutDialog';

type ViewKey = 'overview' | 'scan' | 'code' | 'strings' | 'hex';

const IS_MAC = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform || '');

interface GhidraDroidBridge {
  onFilePicked?: (name: string, size: number) => void;
  onError?: (message: string) => void;
}
declare global {
  interface Window {
    AndroidBridge?: AndroidFileBridge;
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
  const [progress, setProgress] = useState<AnalysisProgress | null>(null);
  const busy = progress !== null;
  const [view, setView] = useState<ViewKey>('overview');
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [hexTarget, setHexTarget] = useState<{ offset: number; len?: number; nonce: number } | null>(null);
  const [stringFocus, setStringFocus] = useState<{ text: string; nonce: number } | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const [aboutOpen, setAboutOpen] = useState(false);
  const [update, setUpdate] = useState<UpdateInfo | null>(null);
  const [updateDismissed, setUpdateDismissed] = useState(false);
  const [otaState, setOtaState] = useState<UpdateState | null>(null);
  const [otaNote, setOtaNote] = useState<string | null>(null);
  const otaAutoInstallRef = useRef(false);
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

  // One GitHub release check per app launch; offline or blocked network shows no notice.
  useEffect(() => {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), UPDATE_CHECK_TIMEOUT_MS);
    void checkForUpdate(__APP_VERSION__, fetch, controller.signal).then((info) => {
      if (info) setUpdate(info);
    });
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, []);

  const launchUpdateInstaller = useCallback(() => {
    const result = parseInstallResult(window.AndroidBridge?.installUpdate?.());
    if (!result) {
      setOtaNote('Kurulum başlatılamadı.');
    } else if (result.status === 'started') {
      setOtaNote('Kurulum ekranı açıldı.');
    } else if (result.status === 'permission') {
      setOtaNote("Kurulum izni gerekli: Ayarlar'da bu uygulamaya izin ver, sonra Kur'a bas.");
    } else {
      setOtaNote(result.error ? `Kurulum açılamadı: ${result.error}` : 'Kurulum açılamadı.');
    }
  }, []);

  const startUpdateDownload = useCallback(() => {
    if (!update?.download) return;
    const b = window.AndroidBridge;
    if (!b?.startUpdateDownload || !b.getUpdateState) return;
    otaAutoInstallRef.current = false;
    setOtaNote(null);
    const first = parseUpdateState(b.startUpdateDownload(update.download.url, update.download.sha256, update.download.size));
    const next = first ?? createUpdateErrorState('İndirme başlatılamadı.');
    setOtaState(next);
    if (next.status === 'error') setOtaNote(next.error);
  }, [update]);

  // Poll the native download state while the APK is fetched or checked.
  const otaBusy = otaState !== null && (otaState.status === 'downloading' || otaState.status === 'verifying');
  useEffect(() => {
    if (!otaBusy || updateDismissed) return undefined;
    const b = window.AndroidBridge;
    if (!b?.getUpdateState) return undefined;
    const timer = window.setInterval(() => {
      const next = parseUpdateState(b.getUpdateState?.() ?? null);
      if (!next) return;
      setOtaState((prev) => (prev && prev.status === next.status && prev.bytes === next.bytes ? prev : next));
    }, 200);
    return () => window.clearInterval(timer);
  }, [otaBusy, updateDismissed]);

  // After the download is checked, open the system installer. The check result is information only.
  useEffect(() => {
    if (otaState?.status !== 'done' || updateDismissed) return;
    if (otaAutoInstallRef.current) return;
    otaAutoInstallRef.current = true;
    launchUpdateInstaller();
  }, [otaState?.status, updateDismissed, launchUpdateInstaller]);

  const loadSource = useCallback(async (name: string, source: ByteSource) => {
    setProgress({ percent: 0, label: 'Dosya hazırlanıyor…' });
    await new Promise((r) => window.setTimeout(r, 30));
    try {
      const p = await analyzeSource(name, source, (next) => {
        const percent = Math.max(0, Math.min(100, next.percent));
        setProgress((prev) => {
          if (prev && prev.percent > percent && prev.label !== next.label) return prev;
          return {
            percent: prev ? Math.max(prev.percent, percent) : percent,
            label: next.label,
            detail: next.detail,
          };
        });
      });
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
      setProgress(null);
    }
  }, []);

  // Native Android bridge (SAF picker) → onFilePicked(name, size) / onError(message).
  // Native keeps the picked file open and serves ranges through AndroidBridge.readChunk.
  useEffect(() => {
    window.GhidraDroid = {
      onFilePicked: (name: string, size: number) => {
        if (!Number.isFinite(size) || size < 0) {
          setToast({ msg: 'Dosya boyutu okunamadı', kind: 'err' });
          return;
        }
        const bridge = window.AndroidBridge;
        if (!bridge?.readChunk) {
          setToast({ msg: 'Native dosya köprüsü kullanılamıyor', kind: 'err' });
          return;
        }
        void loadSource(name || 'file.bin', nativeSource(name || 'file.bin', size, bridge));
      },
      onError: (message: string) => {
        setProgress(null);
        setToast({ msg: message || 'Dosya açılamadı', kind: 'err' });
      },
    };
    return () => { delete window.GhidraDroid; };
  }, [loadSource]);

  const openPicker = useCallback(() => {
    if (window.AndroidBridge?.openFile) {
      window.AndroidBridge.openFile();
      return;
    }
    pickerRef.current?.click();
  }, []);

  const openDemo = useCallback((kind: 'apk' | 'so') => {
    window.AndroidBridge?.closeFile?.();
    const b64 = kind === 'apk' ? demoApkBase64 : demoSoBase64;
    const name = kind === 'apk' ? 'demo.apk' : 'libdemo.so';
    void loadSource(name, memorySource(name, base64ToBytes(b64)));
  }, [loadSource]);

  const closeProject = useCallback(() => {
    window.AndroidBridge?.closeFile?.();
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

  const openBrowserFile = useCallback((file: File) => {
    window.AndroidBridge?.closeFile?.();
    void loadSource(file.name, fileSource(file));
  }, [loadSource]);

  const onFileInput = (e: React.ChangeEvent<HTMLInputElement>) => {
    const input = e.currentTarget;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    openBrowserFile(file);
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
    openBrowserFile(file);
  };

  const codeCount = project
    ? (project.format === 'elf' ? project.elf?.functions.length : project.format === 'raw' ? undefined : project.methods.size)
    : undefined;

  const bridge = window.AndroidBridge;
  const canOta = Boolean(
    update?.download && bridge?.startUpdateDownload && bridge.getUpdateState && bridge.installUpdate,
  );
  let otaButtonLabel = 'İndir ve güncelle';
  let otaStatusText: string | null = null;
  if (otaState) {
    if (otaState.status === 'downloading') {
      otaButtonLabel = 'İndiriliyor…';
      otaStatusText = formatDownloadProgress(otaState);
    } else if (otaState.status === 'verifying') {
      otaButtonLabel = 'Doğrulanıyor…';
      otaStatusText = 'Doğrulanıyor…';
    } else if (otaState.status === 'done') {
      otaButtonLabel = 'Kur';
      otaStatusText = formatVerifySummary(otaState) + (otaNote ? ` · ${otaNote}` : '');
    } else if (otaState.status === 'error') {
      otaButtonLabel = 'Yeniden dene';
      otaStatusText = `İndirme başarısız: ${otaState.error ?? otaNote ?? 'bilinmeyen hata'}`;
    }
  }
  const otaDisabled = otaState !== null && (otaState.status === 'downloading' || otaState.status === 'verifying');
  const onOtaClick = () => {
    if (otaState && otaState.status === 'done') launchUpdateInstaller();
    else startUpdateDownload();
  };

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
              <span className="search-label">Ara</span>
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

      {update && !updateDismissed && (
        <div className="update-banner">
          <div className="update-banner-main">
            <span className="update-banner-text">
              Güncelleme var: <strong className="mono">{update.tag}</strong>
            </span>
            <div className="update-banner-actions">
              {canOta && (
                <button
                  type="button"
                  className="btn btn-primary update-banner-ota"
                  onClick={onOtaClick}
                  disabled={otaDisabled}
                >
                  <Download size={14} />
                  {otaButtonLabel}
                </button>
              )}
              <a
                className={`btn update-banner-link${canOta ? '' : ' btn-primary'}`}
                href={update.url}
                target="_blank"
                rel="noopener noreferrer"
                onClick={(e) => {
                  const b = window.AndroidBridge;
                  if (b?.openExternal) {
                    e.preventDefault();
                    b.openExternal(update.url);
                  }
                }}
              >
                Güncelleme notları
                <ExternalLink size={14} />
              </a>
            </div>
            <button
              type="button"
              className="icon-btn update-banner-close"
              onClick={() => setUpdateDismissed(true)}
              aria-label="Güncelleme bildirimini kapat"
            >
              <X size={16} />
            </button>
          </div>
          {canOta && otaStatusText && (
            <div className="update-banner-status" role="status">{otaStatusText}</div>
          )}
        </div>
      )}

      {project && (
        <nav className="viewbar" role="tablist" aria-label="Görünümler">
          <div className="viewbar-tabs">
            <IconTab icon={<LayoutDashboard size={14} />} label="Genel Bakış" active={view === 'overview'} onClick={() => setView('overview')} />
            <IconTab
              icon={<ShieldAlert size={14} />}
              label="Tarama"
              count={String(project.scan.findings.length)}
              active={view === 'scan'}
              onClick={() => setView('scan')}
            />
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
            {view === 'scan' && <ScanView project={project} />}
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
            busy={busy}
            progress={progress}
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
          <span className="status-item offline" title="Dosyalar cihazdan çıkmaz; açılışta yalnızca GitHub sürüm kontrolü yapılır.">
            <Lock size={11} /> dosyalar cihazda
          </span>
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

      {progress && (
        <div className="busy-overlay" role="status" aria-live="polite">
          <div className="busy-card progress-card">
            <div className="progress-head">
              <span className="progress-label">{progress.label}</span>
              <span className="progress-percent">{Math.round(progress.percent)}%</span>
            </div>
            <div
              className="progress-track"
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={Math.round(progress.percent)}
              aria-label={progress.label}
            >
              <div className="progress-fill" style={{ width: `${Math.max(0, Math.min(100, progress.percent))}%` }} />
            </div>
            {progress.detail && <span className="progress-detail">{progress.detail}</span>}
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
