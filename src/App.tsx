import { useCallback, useEffect, useLayoutEffect, useRef, useState, type DragEvent, type ReactNode } from 'react';
import {
  Archive, ArrowLeftRight, Binary, BookOpen, Bot, Code2, Cpu, Download, FileCode, FileText, KeyRound,
  LayoutDashboard, Lock, MoreHorizontal, PanelLeft, Palette, RefreshCw, Search, Settings as SettingsIcon,
  ShieldAlert, Smartphone, Type, Upload, X,
} from 'lucide-react';
import { demoApkBase64, demoSoBase64 } from 'virtual:demo-samples';
import { analyzeSource, formatBytes, type Project } from './core/analyze';
import { base64ToBytes } from './core/bytes';
import { fileSource, nativeSource, type AndroidFileBridge } from './core/platform-source';
import { UPDATE_CHECK_TIMEOUT_MS, checkForUpdate, checkForUpdateResult, type UpdateInfo } from './core/update-check';
import {
  createUpdateErrorState, formatDownloadProgress, formatVerifySummary, parseInstallResult, parseUninstallResult,
  parseUpdateState, type UpdateState,
} from './core/update-ota';
import { normalizeIconStyle, type IconStyle } from './core/icon-style';
import {
  annotationKey, parseAnnotationMap, readStoredAnnotations, serializeAnnotationMap, upsertAnnotation,
  writeStoredAnnotations, type AnnotationMap, type FileAnnotation,
} from './core/annotations';
import { memorySource, type AnalysisProgress, type ByteSource } from './core/source';
import { sha256SourceHex, virustotalFileUrl } from './core/virustotal';
import type { DecodeProgress } from './core/decoder';
import { useI18n } from './i18n';
import { decoderLabel } from './i18n/decoder-text';
import { BrandMark } from './ui/Brand';
import Landing from './ui/Landing';
import Sidebar from './ui/Sidebar';
import Overview from './ui/Overview';
import CodeView from './ui/CodeView';
import StringsView from './ui/StringsView';
import HexView from './ui/HexView';
import ScanView from './ui/ScanView';
import DecoderView from './ui/DecoderView';
import type { VirusTotalLinkState } from './ui/VirusTotalLinks';
import SearchOverlay from './ui/SearchOverlay';
import AboutDialog from './ui/AboutDialog';
import IconDialog from './ui/IconDialog';
import ReportDialog from './ui/ReportDialog';
import SettingsDialog from './ui/SettingsDialog';
import CompareView from './ui/CompareView';
import ArchiveView from './ui/ArchiveView';
import BatchDialog from './ui/BatchDialog';
import RuleDictionaryDialog from './ui/RuleDictionaryDialog';
import UpdateNotesDialog from './ui/UpdateNotesDialog';
import ChatView from './ui/ChatView';
import type { AiChatMessage } from './core/ai-client';
import { DEVICE_MODEL_PICKED_EVENT, DEVICE_MODEL_PICK_ERROR_EVENT } from './core/ai-device';
import { useSettings } from './ui/settings-context';
import {
  installPressFeedback, installTouchFeedback, morphIn, setMotionEnabled, setTouchFeedbackOptions,
} from './ui/motion';

type ViewKey = 'overview' | 'scan' | 'decoder' | 'code' | 'strings' | 'hex' | 'compare' | 'archive' | 'ai';

const IS_MAC = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform || '');

interface SmaliAtlasBridge {
  onFilePicked?: (name: string, size: number) => void;
  onError?: (message: string) => void;
  onGgufPicked?: (uri: string, name: string, size: number) => void;
  onGgufPickError?: (code: string) => void;
}
declare global {
  interface Window {
    AndroidBridge?: AndroidFileBridge;
    SmaliAtlas?: SmaliAtlasBridge;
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

function DecodeLivePanel({ decode }: { decode: DecodeProgress }) {
  const { t, n, locale } = useI18n();
  const phaseLabel = decode.phase === 'detect'
    ? t('analyze.decodeDetect')
    : decode.phase === 'done' ? t('analyze.decodeDone') : t('analyze.decodeRun');
  return (
    <div className="decode-live">
      <div className="decode-live-head">
        <span className="decode-live-kicker">{t('decoder.title')}</span>
        <span className={`decode-live-phase phase-${decode.phase}`}>{phaseLabel}</span>
      </div>
      <div>
        <span className="decode-live-section-label">{t('decoder.summary.detected')}</span>
        <div className="decode-chips">
          {decode.detected.length === 0 ? (
            <em>{decode.phase === 'detect' ? t('app.decode.scanningTypes') : t('decoder.summary.noneDetected')}</em>
          ) : (
            decode.detected.map((id) => <span key={id} className="decode-chip">{decoderLabel(locale, id)}</span>)
          )}
        </div>
      </div>
      <div className="decode-live-stats">
        <div className={`decode-live-stat threats${decode.threats > 0 ? ' has-threats' : ''}`}>
          <span>{t('app.decode.liveThreats')}</span>
          <b>{n(decode.threats)}</b>
        </div>
        <div className="decode-live-stat"><span>{t('app.decode.decoded')}</span><b>{n(decode.decoded)}</b></div>
        <div className="decode-live-stat"><span>{t('app.decode.unresolved')}</span><b>{n(decode.unresolved)}</b></div>
        {decode.phase !== 'detect' && (
          <div className="decode-live-stat">
            <span>{t('app.decode.progress')}</span>
            <b>{n(decode.done)} / {n(decode.total)}</b>
          </div>
        )}
      </div>
      {decode.phase !== 'done' && <span className="decode-live-wait">{t('app.decode.waiting')}</span>}
    </div>
  );
}

export default function App() {
  const { t, n, locale } = useI18n();
  const { settings } = useSettings();
  const [project, setProject] = useState<Project | null>(null);
  const [progress, setProgress] = useState<AnalysisProgress | null>(null);
  const busy = progress !== null;
  const [view, setView] = useState<ViewKey>('overview');
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [aiMessages, setAiMessages] = useState<AiChatMessage[]>([]);
  const [hexTarget, setHexTarget] = useState<{ offset: number; len?: number; nonce: number } | null>(null);
  const [stringFocus, setStringFocus] = useState<{ text: string; nonce: number } | null>(null);
  const sourceRef = useRef<ByteSource | null>(null);
  const vtTokenRef = useRef(0);
  const [vtHash, setVtHash] = useState<{ projectId: string; sha256: string } | null>(null);
  const [vtHashing, setVtHashing] = useState(false);
  const [vtProgress, setVtProgress] = useState(0);
  const [vtError, setVtError] = useState<string | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const [aboutOpen, setAboutOpen] = useState(false);
  const [iconOpen, setIconOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [reportOpen, setReportOpen] = useState(false);
  const [compareProject, setCompareProject] = useState<Project | null>(null);
  const [iconStyle, setIconStyle] = useState<IconStyle>('default');
  const [annotations, setAnnotations] = useState<AnnotationMap>({});
  const [update, setUpdate] = useState<UpdateInfo | null>(null);
  const [notesOpen, setNotesOpen] = useState(false);
  const [updateDismissed, setUpdateDismissed] = useState(false);
  const [updateClosing, setUpdateClosing] = useState(false);
  const updateCloseTimerRef = useRef<number | null>(null);
  const [updateChecking, setUpdateChecking] = useState(false);
  const [otaState, setOtaState] = useState<UpdateState | null>(null);
  const [otaNote, setOtaNote] = useState<string | null>(null);
  const otaAutoInstallRef = useRef(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [batchOpen, setBatchOpen] = useState(false);
  const [rulesOpen, setRulesOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const [dragging, setDragging] = useState(false);
  const [toast, setToast] = useState<{ msg: string; kind: 'ok' | 'err' } | null>(null);
  const pickerRef = useRef<HTMLInputElement>(null);
  const comparePickerRef = useRef<HTMLInputElement>(null);

  const activeAnnotationKey = project ? annotationKey(project.name, project.size) : null;
  const activeAnnotation: FileAnnotation = (activeAnnotationKey ? annotations[activeAnnotationKey] : undefined) ?? { title: '', note: '' };

  useEffect(() => {
    document.title = project ? `${activeAnnotation.title || project.name} — SmaliAtlas` : t('app.titleHome');
  }, [project, activeAnnotation.title, t]);

  // Per-file notes: read once from the Android bridge (filesDir) or the browser fallback store.
  useEffect(() => {
    const b = window.AndroidBridge;
    if (b?.loadAnnotations) {
      let raw: string | null = null;
      try {
        raw = b.loadAnnotations() ?? null;
      } catch {
        raw = null;
      }
      setAnnotations(parseAnnotationMap(raw));
      return;
    }
    setAnnotations(parseAnnotationMap(readStoredAnnotations()));
  }, []);

  useEffect(() => {
    if (!toast) return undefined;
    const t = window.setTimeout(() => setToast(null), 3600);
    return () => window.clearTimeout(t);
  }, [toast]);

  // Miuix Sink presses and the drop sound + light haptic for every control.
  useEffect(() => {
    const stopPress = installPressFeedback();
    const stopTouch = installTouchFeedback();
    return () => {
      stopPress();
      stopTouch();
    };
  }, []);

  // In-app settings: motion, touch sound and haptics apply immediately.
  useEffect(() => {
    setMotionEnabled(settings.motion);
    setTouchFeedbackOptions({ sound: settings.sound, haptics: settings.haptics });
  }, [settings.motion, settings.sound, settings.haptics]);

  useEffect(() => () => {
    if (updateCloseTimerRef.current !== null) window.clearTimeout(updateCloseTimerRef.current);
  }, []);

  // The "more" menu grows out of its trigger button (glass morph).
  useLayoutEffect(() => {
    if (!menuOpen) return;
    const menu = menuRef.current;
    if (!menu) return;
    const anchor = menuButtonRef.current?.getBoundingClientRect() ?? null;
    morphIn(menu, anchor, { origin: 'top-right', durationMs: 300 });
  }, [menuOpen]);

  const dismissUpdate = useCallback(() => {
    if (updateCloseTimerRef.current !== null) return;
    setUpdateClosing(true);
    updateCloseTimerRef.current = window.setTimeout(() => {
      updateCloseTimerRef.current = null;
      setUpdateClosing(false);
      setUpdateDismissed(true);
    }, 160);
  }, []);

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

  // Manual re-check from the top-right menu; reports the result in a toast.
  const recheckUpdate = useCallback(() => {
    if (updateChecking) return;
    setUpdateChecking(true);
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), UPDATE_CHECK_TIMEOUT_MS);
    void checkForUpdateResult(__APP_VERSION__, fetch, controller.signal).then((result) => {
      window.clearTimeout(timer);
      setUpdateChecking(false);
      setMenuOpen(false);
      if (!result.ok) {
        setToast({ msg: t('app.update.checkFailed'), kind: 'err' });
      } else if (result.info) {
        if (updateCloseTimerRef.current !== null) {
          window.clearTimeout(updateCloseTimerRef.current);
          updateCloseTimerRef.current = null;
        }
        setUpdateClosing(false);
        setUpdate(result.info);
        setUpdateDismissed(false);
        setOtaState(null);
        setOtaNote(null);
        otaAutoInstallRef.current = false;
        setToast({ msg: t('app.update.checkFound', { tag: result.info.tag }), kind: 'ok' });
      } else {
        setToast({ msg: t('app.update.upToDate', { version: __APP_VERSION__ }), kind: 'ok' });
      }
    });
  }, [updateChecking, t]);

  // Launcher icon chooser (Android only): reads the current activity-alias and switches it through the bridge.
  const openIconDialog = useCallback(() => {
    setMenuOpen(false);
    const b = window.AndroidBridge;
    setIconStyle(normalizeIconStyle(b?.getIconStyle?.()) ?? 'default');
    setIconOpen(true);
  }, []);

  const chooseIcon = useCallback((style: IconStyle) => {
    const b = window.AndroidBridge;
    let ok = false;
    try {
      ok = b?.setIconStyle?.(style) === true;
    } catch {
      ok = false;
    }
    if (!ok) {
      setToast({ msg: t('app.icon.failed'), kind: 'err' });
      return;
    }
    const applied = normalizeIconStyle(b?.getIconStyle?.()) ?? style;
    setIconStyle(applied);
    const name = applied === 'classic' ? t('app.icon.classicName') : t('app.icon.defaultName');
    setToast({ msg: t('app.icon.changed', { name }), kind: 'ok' });
  }, [t]);

  const saveAnnotation = useCallback((title: string, note: string) => {
    if (!project) return;
    const key = annotationKey(project.name, project.size);
    const next = upsertAnnotation(annotations, key, title, note);
    setAnnotations(next);
    const json = serializeAnnotationMap(next);
    const b = window.AndroidBridge;
    let ok = false;
    if (b?.saveAnnotations) {
      try {
        ok = b.saveAnnotations(json) === true;
      } catch {
        ok = false;
      }
    }
    if (!ok) ok = writeStoredAnnotations(json);
    setToast({ msg: ok ? t('app.annotation.saved') : t('app.annotation.saveFailed'), kind: ok ? 'ok' : 'err' });
  }, [project, annotations, t]);

  const launchUpdateInstaller = useCallback(() => {
    const result = parseInstallResult(window.AndroidBridge?.installUpdate?.());
    if (!result) {
      setOtaNote(t('app.ota.noteFailed'));
    } else if (result.status === 'started') {
      setOtaNote(t('app.ota.noteStarted'));
    } else if (result.status === 'permission') {
      setOtaNote(t('app.ota.notePermission'));
    } else {
      setOtaNote(result.error ? t('app.ota.noteOpenFailedWith', { error: result.error }) : t('app.ota.noteOpenFailed'));
    }
  }, [t]);

  const launchUninstallAndInstall = useCallback(() => {
    const result = parseUninstallResult(window.AndroidBridge?.uninstallAndInstall?.());
    if (!result) {
      setOtaNote(t('app.ota.noteUninstallFailed'));
    } else if (result.status === 'error') {
      setOtaNote(result.error ? t('app.ota.noteUninstallFailedWith', { error: result.error }) : t('app.ota.noteUninstallFailed'));
    } else if (result.status === 'saving') {
      setOtaNote(t('app.ota.noteUninstallSaving'));
    } else {
      setOtaNote(t('app.ota.noteUninstallStarted', { name: result.savedName ?? 'SmaliAtlas-debug.apk' }));
    }
  }, [t]);

  const startUpdateDownload = useCallback(() => {
    if (!update?.download) return;
    const b = window.AndroidBridge;
    if (!b?.startUpdateDownload || !b.getUpdateState) return;
    otaAutoInstallRef.current = false;
    setOtaNote(null);
    const first = parseUpdateState(b.startUpdateDownload(update.download.url, update.download.sha256, update.download.size));
    const next = first ?? createUpdateErrorState(t('app.ota.noteDownloadStartFailed'));
    setOtaState(next);
    if (next.status === 'error') setOtaNote(next.error);
  }, [update, t]);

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

  const resetVirusTotal = useCallback(() => {
    vtTokenRef.current += 1;
    setVtHash(null);
    setVtHashing(false);
    setVtProgress(0);
    setVtError(null);
  }, []);

  const loadSource = useCallback(async (name: string, source: ByteSource) => {
    resetVirusTotal();
    sourceRef.current = null;
    setProgress({ percent: 0, label: t('app.preparing') });
    await new Promise((r) => window.setTimeout(r, 30));
    try {
      const p = await analyzeSource(name, source, (next) => {
        const percent = Math.max(0, Math.min(100, next.percent));
        setProgress((prev) => {
          if (prev && prev.percent > percent && prev.label !== next.label) return prev;
          const decode = next.decode ?? prev?.decode;
          return {
            percent: prev ? Math.max(prev.percent, percent) : percent,
            label: next.label,
            detail: next.detail,
            ...(decode ? { decode } : {}),
          };
        });
      });
      sourceRef.current = source;
      setProject(p);
      setCompareProject(null);
      setReportOpen(false);
      setAiMessages([]);
      setSelectedKey(null);
      setHexTarget(null);
      setStringFocus(null);
      setView('overview');
      setSidebarOpen(false);
      setSearchOpen(false);
      setMenuOpen(false);
      setToast({
        msg: p.warnings.length
          ? t('app.loadedWarn', { name, format: p.formatLabel, count: n(p.warnings.length) })
          : t('app.loadedOk', { name, format: p.formatLabel }),
        kind: 'ok',
      });
    } catch (e) {
      setToast({ msg: t('app.loadFailedWith', { message: (e as Error).message }), kind: 'err' });
    } finally {
      setProgress(null);
    }
  }, [t, n, resetVirusTotal]);

  // Native Android bridge (SAF picker) → onFilePicked(name, size) / onError(message).
  // Native keeps the picked file open and serves ranges through AndroidBridge.readChunk.
  useEffect(() => {
    window.SmaliAtlas = {
      onFilePicked: (name: string, size: number) => {
        if (!Number.isFinite(size) || size < 0) {
          setToast({ msg: t('app.badFileSize'), kind: 'err' });
          return;
        }
        const bridge = window.AndroidBridge;
        if (!bridge?.readChunk) {
          setToast({ msg: t('core.source.noBridge'), kind: 'err' });
          return;
        }
        void loadSource(name || 'file.bin', nativeSource(name || 'file.bin', size, bridge));
      },
      onError: (message: string) => {
        setProgress(null);
        setToast({ msg: message || t('app.loadFailed'), kind: 'err' });
      },
      onGgufPicked: (uri: string, name: string, size: number) => {
        window.dispatchEvent(new CustomEvent(DEVICE_MODEL_PICKED_EVENT, { detail: { uri, name, size } }));
      },
      onGgufPickError: (code: string) => {
        window.dispatchEvent(new CustomEvent(DEVICE_MODEL_PICK_ERROR_EVENT, { detail: code }));
      },
    };
    return () => { delete window.SmaliAtlas; };
  }, [loadSource, t]);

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
    resetVirusTotal();
    sourceRef.current = null;
    setProject(null);
    setCompareProject(null);
    setReportOpen(false);
    setSettingsOpen(false);
    setAiMessages([]);
    setSelectedKey(null);
    setHexTarget(null);
    setStringFocus(null);
    setView('overview');
    setSidebarOpen(false);
    setMenuOpen(false);
  }, [resetVirusTotal]);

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

  const beginVirusTotalHash = useCallback(() => {
    if (!project || vtHashing) return;
    const source = sourceRef.current;
    if (!source) {
      setVtError(t('app.vt.hashFailed'));
      return;
    }
    const projectId = project.id;
    const token = ++vtTokenRef.current;
    setVtError(null);
    setVtHashing(true);
    setVtProgress(0);
    // Open the tab during the click on the web build so popup blockers allow it.
    const pending = window.AndroidBridge?.openExternal ? null : window.open('about:blank', '_blank');
    void (async () => {
      try {
        const sha256 = await sha256SourceHex(source, (done, total) => {
          if (vtTokenRef.current !== token) return;
          setVtProgress(total > 0 ? Math.min(99, Math.floor((done * 100) / total)) : 0);
        });
        if (vtTokenRef.current !== token) {
          pending?.close();
          return;
        }
        const url = virustotalFileUrl(sha256);
        if (!url) throw new Error('Invalid SHA-256 digest');
        setVtHash({ projectId, sha256 });
        setVtHashing(false);
        setVtProgress(100);
        const bridge = window.AndroidBridge;
        if (bridge?.openExternal) {
          bridge.openExternal(url);
        } else if (pending) {
          pending.opener = null;
          pending.location.href = url;
        } else {
          window.open(url, '_blank', 'noopener,noreferrer');
        }
      } catch {
        pending?.close();
        if (vtTokenRef.current !== token) return;
        setVtHashing(false);
        setVtProgress(0);
        setVtError(t('app.vt.hashFailed'));
      }
    })();
  }, [project, vtHashing, t]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        if (!project) return;
        const target = e.target instanceof HTMLElement ? e.target : null;
        if (target?.closest('input, textarea, select, [contenteditable="true"], [contenteditable=""], [role="dialog"]')) return;
        if (document.querySelector('[role="dialog"], dialog[open]')) return;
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

  // Second file for comparison: read through the browser File source (the native SAF reader
  // stays reserved for the main project), then open the compare tab.
  const loadCompareFile = useCallback(async (file: File) => {
    if (busy) return;
    setProgress({ percent: 0, label: t('app.preparing') });
    await new Promise((r) => window.setTimeout(r, 30));
    try {
      const other = await analyzeSource(file.name, fileSource(file), (next) => {
        const percent = Math.max(0, Math.min(100, next.percent));
        setProgress((prev) => {
          if (prev && prev.percent > percent && prev.label !== next.label) return prev;
          const decode = next.decode ?? prev?.decode;
          return {
            percent: prev ? Math.max(prev.percent, percent) : percent,
            label: next.label,
            detail: next.detail,
            ...(decode ? { decode } : {}),
          };
        });
      });
      setCompareProject(other);
      setView('compare');
      setSidebarOpen(false);
      setSearchOpen(false);
      setMenuOpen(false);
      setToast({
        msg: other.warnings.length
          ? t('app.loadedWarn', { name: file.name, format: other.formatLabel, count: n(other.warnings.length) })
          : t('app.loadedOk', { name: file.name, format: other.formatLabel }),
        kind: 'ok',
      });
    } catch (e) {
      setToast({ msg: t('app.loadFailedWith', { message: (e as Error).message }), kind: 'err' });
    } finally {
      setProgress(null);
    }
  }, [busy, t, n]);

  const openComparePicker = useCallback(() => {
    if (!project || busy) return;
    setMenuOpen(false);
    comparePickerRef.current?.click();
  }, [project, busy]);

  // Stable dialog closers keep the dialogs' reset/key effects from re-running on each render.
  const closeSettings = useCallback(() => setSettingsOpen(false), []);
  const closeReport = useCallback(() => setReportOpen(false), []);

  const onCompareInput = (e: React.ChangeEvent<HTMLInputElement>) => {
    const input = e.currentTarget;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    void loadCompareFile(file);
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
  const canChangeIcon = Boolean(bridge?.getIconStyle && bridge?.setIconStyle);
  let otaButtonLabel = t('app.ota.download');
  let otaStatusText: string | null = null;
  if (otaState) {
    if (otaState.status === 'downloading') {
      otaButtonLabel = t('app.ota.downloading');
      otaStatusText = formatDownloadProgress(otaState, locale);
    } else if (otaState.status === 'verifying') {
      otaButtonLabel = t('app.ota.verifying');
      otaStatusText = t('app.ota.verifying');
    } else if (otaState.status === 'done') {
      otaButtonLabel = t('app.ota.install');
      otaStatusText = formatVerifySummary(otaState, locale) + (otaNote ? ` · ${otaNote}` : '');
    } else if (otaState.status === 'error') {
      otaButtonLabel = t('app.ota.retry');
      otaStatusText = t('app.ota.failed', { error: otaState.error ?? otaNote ?? t('app.ota.unknownError') });
    }
  }
  const otaDisabled = otaState !== null && (otaState.status === 'downloading' || otaState.status === 'verifying');
  const onOtaClick = () => {
    if (otaState && otaState.status === 'done') launchUpdateInstaller();
    else startUpdateDownload();
  };

  const vt: VirusTotalLinkState = {
    sha256: vtHash && project && vtHash.projectId === project.id ? vtHash.sha256 : null,
    hashing: vtHashing,
    progress: vtProgress,
    error: vtError,
    onHashSearch: beginVirusTotalHash,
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
              aria-label={t('app.treeToggle')}
              aria-expanded={sidebarOpen}
            >
              <PanelLeft size={18} />
            </button>
          )}
          <button
            type="button"
            className="brand"
            onClick={() => { if (project) setView('overview'); }}
            aria-label="SmaliAtlas"
          >
            <BrandMark size={26} />
            <span className="brand-name">Smali<span>Atlas</span></span>
            <span className="wip-badge">BETA</span>
          </button>
          {project && (
            <div className="file-chip" title={project.name}>
              <FileCode size={14} />
              <span className="file-chip-name">{activeAnnotation.title || project.name}</span>
              <span className="file-chip-fmt">{project.formatLabel}</span>
            </div>
          )}
        </div>
        <div className="topbar-right">
          {project && (
            <button type="button" className="btn btn-ghost search-btn" onClick={() => setSearchOpen(true)} aria-label={t('app.searchAll')}>
              <Search size={15} />
              <span className="search-label">{t('app.search')}</span>
              <kbd>{IS_MAC ? '⌘K' : 'Ctrl K'}</kbd>
            </button>
          )}
          <button type="button" className="btn btn-primary" onClick={openPicker} disabled={!!busy} aria-label={t('app.openFile')}>
            <Upload size={15} />
            <span className="hide-sm">{t('app.openFile')}</span>
          </button>
          <div className="menu-wrap">
            <button
              ref={menuButtonRef}
              type="button"
              className="icon-btn"
              onClick={() => setMenuOpen((o) => !o)}
              aria-label={t('app.moreActions')}
              aria-expanded={menuOpen}
              aria-haspopup="menu"
            >
              <MoreHorizontal size={18} />
            </button>
            {menuOpen && (
              <>
                <div className="menu-backdrop" onClick={() => setMenuOpen(false)} />
                <div ref={menuRef} className="menu" role="menu">
                  <div className="menu-label">{t('app.menu.samples')}</div>
                  <button type="button" className="menu-item" role="menuitem" onClick={() => openDemo('apk')}>
                    <Smartphone size={15} /> {t('app.menu.demoApk')}
                  </button>
                  <button type="button" className="menu-item" role="menuitem" onClick={() => openDemo('so')}>
                    <Cpu size={15} /> {t('app.menu.demoElf')}
                  </button>
                  <div className="menu-sep" />
                  <button type="button" className="menu-item" role="menuitem" onClick={() => { setMenuOpen(false); setRulesOpen(true); }}>
                    <BookOpen size={15} /> {t('app.menu.rules')}
                  </button>
                  <button type="button" className="menu-item" role="menuitem" onClick={() => { setMenuOpen(false); setBatchOpen(true); }}>
                    <ShieldAlert size={15} /> {t('app.menu.batch')}
                  </button>
                  <div className="menu-sep" />
                  <button type="button" className="menu-item" role="menuitem" onClick={recheckUpdate} disabled={updateChecking}>
                    <RefreshCw size={15} className={updateChecking ? 'spin' : undefined} />
                    {updateChecking ? t('app.menu.checkingUpdate') : t('app.menu.checkUpdate')}
                  </button>
                  {canChangeIcon && (
                    <button type="button" className="menu-item" role="menuitem" onClick={openIconDialog}>
                      <Palette size={15} /> {t('app.menu.icon')}
                    </button>
                  )}
                  <button type="button" className="menu-item" role="menuitem" onClick={() => { setMenuOpen(false); setSettingsOpen(true); }}>
                    <SettingsIcon size={15} /> {t('app.menu.settings')}
                  </button>
                  <div className="menu-sep" />
                  {project && (
                    <>
                      <button type="button" className="menu-item" role="menuitem" onClick={() => { setMenuOpen(false); setReportOpen(true); }}>
                        <FileText size={15} /> {t('report.menu')}
                      </button>
                      <button type="button" className="menu-item" role="menuitem" onClick={openComparePicker}>
                        <ArrowLeftRight size={15} /> {t('app.menu.compare')}
                      </button>
                      <div className="menu-sep" />
                    </>
                  )}
                  <button type="button" className="menu-item" role="menuitem" onClick={() => { setMenuOpen(false); setAboutOpen(true); }}>
                    <BookOpen size={15} /> {t('app.menu.about')}
                  </button>
                  {project && (
                    <>
                      <div className="menu-sep" />
                      <button type="button" className="menu-item danger" role="menuitem" onClick={closeProject}>
                        <X size={15} /> {t('app.menu.closeFile')}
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
        <div className={`update-banner${updateClosing ? ' closing' : ''}`}>
          <div className="update-banner-main">
            <span className="update-banner-text">
              {t('app.banner.updateAvailable')} <strong className="mono">{update.tag}</strong>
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
              {canOta && otaState?.status === 'done' && bridge?.uninstallAndInstall && (
                <>
                  <span className="update-banner-warn">{t('app.ota.uninstallDataWarning')}</span>
                  <button
                    type="button"
                    className="btn update-banner-uninstall"
                    onClick={launchUninstallAndInstall}
                  >
                    <RefreshCw size={14} />
                    {t('app.ota.uninstallAndInstall')}
                  </button>
                </>
              )}
              <button
                type="button"
                className={`btn update-banner-link${canOta ? '' : ' btn-primary'}`}
                onClick={() => setNotesOpen(true)}
              >
                {t('app.banner.notes')}
                <FileText size={14} />
              </button>
            </div>
            <button
              type="button"
              className="icon-btn update-banner-close"
              onClick={dismissUpdate}
              aria-label={t('app.banner.dismiss')}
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
        <nav className="viewbar" role="tablist" aria-label={t('app.viewsAria')}>
          <div className="viewbar-tabs">
            <IconTab icon={<LayoutDashboard size={14} />} label={t('app.tab.overview')} active={view === 'overview'} onClick={() => setView('overview')} />
            <IconTab
              icon={<ShieldAlert size={14} />}
              label={t('app.tab.scan')}
              count={n(project.scan.findings.length)}
              active={view === 'scan'}
              onClick={() => setView('scan')}
            />
            <IconTab icon={<Bot size={14} />} label={t('app.tab.ai')} active={view === 'ai'} onClick={() => setView('ai')} />
            {project.decode && (
              <IconTab
                icon={<KeyRound size={14} />}
                label={t('app.tab.decoder')}
                count={n(project.decode.items.length)}
                active={view === 'decoder'}
                onClick={() => setView('decoder')}
              />
            )}
            {compareProject && (
              <IconTab
                icon={<ArrowLeftRight size={14} />}
                label={t('app.tab.compare')}
                active={view === 'compare'}
                onClick={() => setView('compare')}
              />
            )}
            {project.archive && (
              <IconTab
                icon={<Archive size={14} />}
                label={t('app.tab.archive')}
                count={n(project.archive.entries.length)}
                active={view === 'archive'}
                onClick={() => setView('archive')}
              />
            )}
            <IconTab
              icon={<Code2 size={14} />}
              label={t('app.tab.code')}
              count={codeCount !== undefined ? n(codeCount) : undefined}
              active={view === 'code'}
              onClick={() => setView('code')}
            />
            <IconTab
              icon={<Type size={14} />}
              label={t('app.tab.strings')}
              count={n(project.strings.length)}
              active={view === 'strings'}
              onClick={() => setView('strings')}
            />
            <IconTab icon={<Binary size={14} />} label={t('app.tab.hex')} active={view === 'hex'} onClick={() => setView('hex')} />
          </div>
          <div className="viewbar-info">
            <span className="viewbar-chip">{project.arch}</span>
          </div>
        </nav>
      )}

      {project ? (
        <div className="workspace">
          <aside className={`sidebar${sidebarOpen ? ' open' : ''}`} aria-label={t('sidebar.title')}>
            <Sidebar key={project.id} project={project} selectedKey={selectedKey} onSelect={handleSelectKey} />
          </aside>
          {sidebarOpen && <div className="sidebar-backdrop" onClick={() => setSidebarOpen(false)} />}
          {view !== 'ai' && (
            <main key={view} className="main view-enter">
              {view === 'overview' && (
                <Overview
                  project={project}
                  onSelectKey={handleSelectKey}
                  vt={vt}
                  annotation={activeAnnotation}
                  onSaveAnnotation={saveAnnotation}
                />
              )}
              {view === 'scan' && <ScanView project={project} vt={vt} />}
              {view === 'decoder' && <DecoderView project={project} />}
              {view === 'code' && (
                <CodeView
                  project={project}
                  selectedKey={selectedKey}
                  onSelectKey={handleSelectKey}
                  onOpenString={handleOpenString}
                  onShowHex={handleShowHex}
                  onOpenSettings={() => setSettingsOpen(true)}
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
              {view === 'archive' && project.archive && <ArchiveView project={project} />}
              {view === 'compare' && compareProject && (
                <CompareView
                  key={`${project.id}:${compareProject.id}`}
                  project={project}
                  other={compareProject}
                  onPickOther={openComparePicker}
                  onClose={() => { setCompareProject(null); setView('overview'); }}
                />
              )}
            </main>
          )}
          {/* Kept mounted across tabs so an in-flight answer, draft and error survive tab switches. */}
          <main className="main view-enter ai-view-main" hidden={view !== 'ai'}>
            <ChatView
              project={project}
              view={view}
              selectedKey={selectedKey}
              annotation={activeAnnotation}
              messages={aiMessages}
              setMessages={setAiMessages}
              onOpenSettings={() => setSettingsOpen(true)}
            />
          </main>
        </div>
      ) : (
        <main key="landing" className="main landing-wrap view-enter">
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
          {project ? `${project.formatLabel} · ${formatBytes(project.size)}` : t('app.status.ready')}
        </span>
        <span className="status-right">
          {project && (
            <>
              <span className="status-item hide-sm">
                {[
                  project.classes.length > 0 ? t('app.status.classes', { count: n(project.classes.length) }) : null,
                  project.methods.size > 0 ? t('app.status.methods', { count: n(project.methods.size) }) : null,
                  project.elf ? t('app.status.functions', { count: n(project.elf.functions.length) }) : null,
                  t('app.status.strings', { count: n(project.strings.length) }),
                ].filter(Boolean).join(' · ')}
              </span>
              <span className="status-item hide-sm">{n(project.durationMs)} ms</span>
            </>
          )}
          <span className="status-item offline" title={t('app.status.offlineTitle')}>
            <Lock size={11} /> {t('app.status.offline')}
          </span>
        </span>
      </footer>

      <input
        ref={pickerRef}
        type="file"
        className="hidden-input"
        onChange={onFileInput}
        accept=".apk,.apks,.xapk,.apkm,.dex,.so,.elf,.zip,.o,.bin,.dat,.img,.text,application/vnd.android.package-archive,application/zip,application/octet-stream"
        aria-hidden="true"
        tabIndex={-1}
      />
      <input
        ref={comparePickerRef}
        type="file"
        className="hidden-input"
        onChange={onCompareInput}
        accept=".apk,.apks,.xapk,.apkm,.dex,.so,.elf,.zip,.o,.bin,.dat,.img,.text,application/vnd.android.package-archive,application/zip,application/octet-stream"
        aria-hidden="true"
        tabIndex={-1}
      />

      {progress && (
        <div className="busy-overlay" role="status" aria-live="polite">
          <div className={`busy-card progress-card${progress.decode ? ' has-decode' : ''}`}>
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
            {progress.decode && <DecodeLivePanel decode={progress.decode} />}
          </div>
        </div>
      )}

      {dragging && (
        <div className="drop-overlay">
          <div className="drop-overlay-card">
            <Upload size={26} />
            <strong>{t('app.dropTitle')}</strong>
            <span>{t('app.dropFormats')}</span>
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
      <UpdateNotesDialog open={notesOpen} update={update} onClose={() => setNotesOpen(false)} />
      <AboutDialog open={aboutOpen} onClose={() => setAboutOpen(false)} />
      <IconDialog open={iconOpen} onClose={() => setIconOpen(false)} current={iconStyle} onSelect={chooseIcon} />
      <SettingsDialog open={settingsOpen} onClose={closeSettings} />
      <RuleDictionaryDialog open={rulesOpen} onClose={() => setRulesOpen(false)} />
      <BatchDialog
        open={batchOpen}
        onClose={() => setBatchOpen(false)}
        onDone={(message) => setToast({ msg: message, kind: 'ok' })}
      />
      {project && (
        <ReportDialog
          open={reportOpen}
          project={project}
          annotation={activeAnnotation}
          onClose={closeReport}
          onDone={(result) => {
            // On Android `dialog` only means the SAF save picker opened; the user may still cancel.
            if (result === 'failed') setToast({ msg: t('report.failed'), kind: 'err' });
            else if (result === 'download') setToast({ msg: t('report.exported'), kind: 'ok' });
          }}
        />
      )}
    </div>
  );
}
