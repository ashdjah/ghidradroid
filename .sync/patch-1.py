# Code, UI and build-file patches for v0.4.0-wip (executed by apply.py with `replace`).

# ---- src/core/analyze.ts ----
replace('src/core/analyze.ts', r'''import type { ManifestInfo } from './axml';
import { disasm } from './capstone';''', r'''import type { ManifestInfo } from './axml';
import { scanFile, type ScanReport } from './scan';
import { disasm } from './capstone';''')

replace('src/core/analyze.ts', r'''  xrefs: XrefIndex;
  warnings: string[];
  analyzedAt: number;''', r'''  xrefs: XrefIndex;
  /** Original heuristic malware-indicator scan (not an antivirus engine). */
  scan: ScanReport;
  warnings: string[];
  analyzedAt: number;''')

replace('src/core/analyze.ts', r'''  const fieldCount = dex.classes.reduce((n, c) => n + c.staticFields.length + c.instanceFields.length, 0);
  const h = dex.header;
  const project: Project = {''', r'''  const fieldCount = dex.classes.reduce((n, c) => n + c.staticFields.length + c.instanceFields.length, 0);
  const h = dex.header;
  const scan = scanFile({ format: 'dex', size: bytes.length, dexes: [dex], strings, xrefs });
  const project: Project = {''')

replace('src/core/analyze.ts', r'''    sections,
    xrefs,
    warnings,
    analyzedAt: Date.now(),
    durationMs: 0,
  };
  return project;
}

function yieldToEventLoop(): Promise<void> {''', r'''    sections,
    xrefs,
    scan,
    warnings,
    analyzedAt: Date.now(),
    durationMs: 0,
  };
  return project;
}

function yieldToEventLoop(): Promise<void> {''')

replace('src/core/analyze.ts', r'''  readRange: (offset: number, length: number) => Promise<Uint8Array>;
  report: (percent: number, label: string, detail?: string) => void;
}''', r'''  readRange: (offset: number, length: number) => Promise<Uint8Array>;
  report: (percent: number, label: string, detail?: string) => void;
  forceReport: (percent: number, label: string, detail?: string) => void;
}''')

replace('src/core/analyze.ts', r'''  const multiDex = apk.dexes.length > 1;
  const sections: SectionItem[] = [];''', r'''  opts.forceReport(99, 'Güvenlik taraması', 'Sezgisel göstergeler denetleniyor');
  await yieldToEventLoop();
  const scan = scanFile({
    format: 'apk',
    size: opts.size,
    ...(apk.manifest ? { manifest: apk.manifest } : {}),
    apk,
    dexes: apk.dexes,
    strings,
    xrefs,
  });

  const multiDex = apk.dexes.length > 1;
  const sections: SectionItem[] = [];''')

replace('src/core/analyze.ts', r'''    sections,
    xrefs,
    warnings,
    analyzedAt: Date.now(),
    durationMs: 0,
  };
}

function elfSectionKind''', r'''    sections,
    xrefs,
    scan,
    warnings,
    analyzedAt: Date.now(),
    durationMs: 0,
  };
}

function elfSectionKind''')

replace('src/core/analyze.ts', r'''    { label: 'Hardening', value: hardening, hint: elf.hasSymtab ? 'not stripped' : 'stripped' },
  ];
  return {''', r'''    { label: 'Hardening', value: hardening, hint: elf.hasSymtab ? 'not stripped' : 'stripped' },
  ];
  const scan = scanFile({ format: 'elf', size: bytes.length, elf, dexes: [], strings });
  return {''')

replace('src/core/analyze.ts', r'''    sections,
    xrefs,
    warnings: elf.warnings,
    analyzedAt: Date.now(),''', r'''    sections,
    xrefs,
    scan,
    warnings: elf.warnings,
    analyzedAt: Date.now(),''')

replace('src/core/analyze.ts', r'''    { label: 'Strings', value: String(strings.length), hint: 'ASCII, length ≥ 4' },
  ];
  return {''', r'''    { label: 'Strings', value: String(strings.length), hint: 'ASCII, length ≥ 4' },
  ];
  const scan = scanFile({ format: 'raw', size: bytes.length, dexes: [], strings, entropy });
  return {''')

replace('src/core/analyze.ts', r'''    sections: [{ name: 'raw bytes', offset: 0, size: bytes.length, kind: 'data' }],
    xrefs: { all: [], byTarget: new Map(), byFrom: new Map(), stringUses: new Map() },
    warnings: [],''', r'''    sections: [{ name: 'raw bytes', offset: 0, size: bytes.length, kind: 'data' }],
    xrefs: { all: [], byTarget: new Map(), byFrom: new Map(), stringUses: new Map() },
    scan,
    warnings: [],''')

replace('src/core/analyze.ts', r'''          readRange,
          report: (percent, label, detail) => reporter.report(percent, label, detail),
        });''', r'''          readRange,
          report: (percent, label, detail) => reporter.report(percent, label, detail),
          forceReport: (percent, label, detail) => reporter.force(percent, label, detail),
        });''')

# ---- src/App.tsx ----
replace('src/App.tsx', r'''  Binary, BookOpen, Code2, Cpu, FileCode, LayoutDashboard, Lock, MoreHorizontal,
  PanelLeft, Search, Smartphone, Type, Upload, X,''', r'''  Binary, BookOpen, Code2, Cpu, FileCode, LayoutDashboard, Lock, MoreHorizontal,
  PanelLeft, Search, ShieldAlert, Smartphone, Type, Upload, X,''')

replace('src/App.tsx', r'''import HexView from './ui/HexView';
import SearchOverlay from './ui/SearchOverlay';''', r'''import HexView from './ui/HexView';
import ScanView from './ui/ScanView';
import SearchOverlay from './ui/SearchOverlay';''')

replace('src/App.tsx', r'''type ViewKey = 'overview' | 'code' | 'strings' | 'hex';''', r'''type ViewKey = 'overview' | 'scan' | 'code' | 'strings' | 'hex';''')

replace('src/App.tsx', r'''            <IconTab icon={<LayoutDashboard size={14} />} label="Genel Bakış" active={view === 'overview'} onClick={() => setView('overview')} />
            <IconTab
              icon={<Code2 size={14} />}''', r'''            <IconTab icon={<LayoutDashboard size={14} />} label="Genel Bakış" active={view === 'overview'} onClick={() => setView('overview')} />
            <IconTab
              icon={<ShieldAlert size={14} />}
              label="Tarama"
              count={String(project.scan.findings.length)}
              active={view === 'scan'}
              onClick={() => setView('scan')}
            />
            <IconTab
              icon={<Code2 size={14} />}''')

replace('src/App.tsx', r'''            {view === 'overview' && <Overview project={project} onSelectKey={handleSelectKey} />}
            {view === 'code' && (''', r'''            {view === 'overview' && <Overview project={project} onSelectKey={handleSelectKey} />}
            {view === 'scan' && <ScanView project={project} />}
            {view === 'code' && (''')

# ---- src/ui/Landing.tsx ----
replace('src/ui/Landing.tsx', r'''import { BookOpen, Cpu, Lock, ShieldCheck, Smartphone, Upload, WifiOff } from 'lucide-react';''', r'''import { BookOpen, Cpu, Lock, ShieldAlert, ShieldCheck, Smartphone, Upload, WifiOff } from 'lucide-react';''')

replace('src/ui/Landing.tsx', r'''            <span><strong>Senin cihazın, senin verin</strong>Analiz WebView içinde, bellekte yapılır.</span>
          </li>
        </ul>''', r'''            <span><strong>Senin cihazın, senin verin</strong>Analiz WebView içinde, bellekte yapılır.</span>
          </li>
          <li>
            <span className="feature-icon"><ShieldAlert size={15} /></span>
            <span><strong>Zararlı yazılım göstergesi taraması</strong>İzinler, bileşenler, API çağrıları ve dizeler özgün sezgisel kurallarla denetlenir. Antivirüs değildir.</span>
          </li>
        </ul>''')

# ---- src/ui/AboutDialog.tsx ----
replace('src/ui/AboutDialog.tsx', r'''              Yalnızca sahibi olduğun veya inceleme iznin bulunan dosyaları analiz et.
            </p>
          </div>''', r'''              Yalnızca sahibi olduğun veya inceleme iznin bulunan dosyaları analiz et.
            </p>
            <p>
              Zararlı yazılım taraması projeye özgü sezgisel kurallarla çalışır; ClamAV veya
              başka bir üçüncü taraf tarama motoru ya da imza veritabanı içermez. Bu bir
              antivirüs değildir; sonuçlar yanlış pozitif veya negatif olabilir.
            </p>
          </div>''')

# ---- src/styles.css ----
replace('src/styles.css', r'''.landing-features { list-style: none; margin: 24px 0 0; padding: 0; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px 18px; }''', r'''.landing-features { list-style: none; margin: 24px 0 0; padding: 0; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px 18px; }''')

# ---- src/styles-views.css ----
replace('src/styles-views.css', r'''.hex-empty { padding: 20px; color: var(--dim); }''', r'''.hex-empty { padding: 20px; color: var(--dim); }

/* Zararlı yazılım göstergesi taraması */
.sev-critical { --sev: var(--red); --sev-soft: rgba(255, 93, 87, 0.16); }
.sev-high { --sev: #ff8a84; --sev-soft: rgba(255, 93, 87, 0.09); }
.sev-medium { --sev: var(--yellow); --sev-soft: var(--yellow-soft); }
.sev-low { --sev: var(--cyan); --sev-soft: var(--cyan-soft); }
.sev-info { --sev: rgba(255, 255, 255, 0.62); --sev-soft: rgba(255, 255, 255, 0.06); }

.scan-body { display: flex; flex-direction: column; gap: 12px; max-width: 980px; }
.scan-body > * { flex: none; }

.scan-hero {
  display: flex;
  align-items: center;
  gap: 14px;
  padding: 16px;
  background: var(--panel);
  border: 1px solid var(--border);
  border-left: 3px solid var(--sev, var(--accent));
  border-radius: 16px;
}
.scan-hero-ok { --sev: var(--green); --sev-soft: var(--green-soft); }
.scan-hero-low { --sev: var(--cyan); --sev-soft: var(--cyan-soft); }
.scan-hero-warn { --sev: var(--yellow); --sev-soft: var(--yellow-soft); }
.scan-hero-danger { --sev: var(--red); --sev-soft: var(--red-soft); }
.scan-hero-icon {
  width: 48px;
  height: 48px;
  flex: none;
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: 14px;
  background: var(--sev-soft, var(--accent-soft));
  color: var(--sev, var(--accent-strong));
}
.scan-hero-main { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 2px; }
.scan-hero-kicker { font-size: 10.5px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }
.scan-hero-main strong { font-size: 19px; font-weight: 680; letter-spacing: -0.015em; color: var(--text); }
.scan-hero-main p { margin: 2px 0 0; font-size: 12.5px; line-height: 1.5; color: var(--text-2); }
.scan-score {
  flex: none;
  display: flex;
  flex-direction: column;
  align-items: center;
  min-width: 82px;
  padding: 8px 12px;
  border-radius: 12px;
  background: var(--bg-2);
  border: 1px solid var(--border);
}
.scan-score-num { font-size: 24px; font-weight: 720; line-height: 1.1; color: var(--sev, var(--text)); font-variant-numeric: tabular-nums; }
.scan-score-label { font-size: 10.5px; color: var(--muted); }

.scan-counts { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 8px; }
.scan-count {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-height: 48px;
  padding: 0 12px;
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 12px;
  color: var(--muted);
  font-size: 12px;
  cursor: pointer;
  transition: border-color 0.15s, background-color 0.15s;
}
.scan-count b { font-size: 15px; font-weight: 680; color: var(--sev, var(--text)); font-variant-numeric: tabular-nums; }
.scan-count:hover { border-color: var(--border-strong); background: var(--hover); }
.scan-count.active { border-color: var(--sev, var(--accent)); background: var(--sev-soft, var(--accent-soft)); color: var(--text); }

.scan-disclaimer {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 12px 14px;
  background: var(--panel);
  border: 1px solid var(--border);
  border-left: 3px solid var(--cyan);
  border-radius: 14px;
  color: var(--cyan);
}
.scan-disclaimer > svg { flex: none; margin-top: 2px; }
.scan-disclaimer strong { display: block; font-size: 12.5px; font-weight: 650; color: var(--text); }
.scan-disclaimer p { margin: 3px 0 0; font-size: 12px; line-height: 1.5; color: var(--text-2); }

.scan-list { display: flex; flex-direction: column; gap: 10px; }
.scan-finding {
  padding: 12px 14px;
  background: var(--panel);
  border: 1px solid var(--border);
  border-left: 3px solid var(--sev, var(--border-strong));
  border-radius: 14px;
}
.scan-finding-head { display: flex; align-items: center; flex-wrap: wrap; gap: 6px 8px; }
.scan-finding-head h3 { margin: 0; font-size: 13.5px; font-weight: 640; letter-spacing: -0.01em; color: var(--text); }
.scan-sev {
  flex: none;
  padding: 2px 8px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.03em;
  border-radius: 7px;
  color: var(--sev, var(--text-2));
  background: var(--sev-soft, var(--bg-2));
  border: 1px solid transparent;
}
.scan-cat { flex: none; padding: 2px 7px; font-size: 10px; font-weight: 600; color: var(--muted); border: 1px solid var(--border); border-radius: 7px; }
.scan-finding-detail { margin: 7px 0 0; font-size: 12.5px; line-height: 1.55; color: var(--text-2); overflow-wrap: anywhere; }
.scan-evidence-block { margin-top: 8px; display: flex; flex-direction: column; align-items: flex-start; gap: 6px; }
.scan-ev-toggle {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-height: 32px;
  padding: 0 9px;
  border: 1px solid var(--border);
  border-radius: 9px;
  background: var(--panel-2);
  color: var(--text-2);
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
}
.scan-ev-toggle:hover { background: var(--hover); color: var(--text); }
.scan-evidence {
  list-style: none;
  width: 100%;
  margin: 0;
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-height: 220px;
  overflow: auto;
  background: var(--bg-2);
  border: 1px solid var(--border-soft);
  border-radius: 10px;
  font-size: 11.5px;
  line-height: 1.5;
  color: var(--text-2);
  overflow-wrap: anywhere;
}
.scan-evidence li { padding-left: 11px; position: relative; }
.scan-evidence li::before { content: ''; position: absolute; left: 1px; top: 8px; width: 4px; height: 4px; border-radius: 50%; background: var(--sev, var(--accent)); }
.scan-more { font-size: 11.5px; color: var(--muted); }

.scan-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 26px 20px;
  text-align: center;
  color: var(--green);
  background: var(--panel);
  border: 1px dashed var(--border-strong);
  border-radius: 18px;
}
.scan-empty strong { font-size: 14px; font-weight: 640; color: var(--text); }
.scan-empty p { margin: 0; max-width: 520px; font-size: 12.5px; line-height: 1.55; color: var(--muted); }

.scan-body .kv-grid { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 5px 14px; margin: 0 0 12px; font-size: 12.5px; }
.scan-body .kv-grid dt { color: var(--muted); }
.scan-body .kv-grid dd { margin: 0; color: var(--text); font-variant-numeric: tabular-nums; }
.scan-notes { margin: 0; padding: 0 0 0 16px; display: flex; flex-direction: column; gap: 5px; font-size: 12px; line-height: 1.55; color: var(--muted); }

@media (max-width: 720px) {
  .scan-counts { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .scan-hero { flex-wrap: wrap; }
  .scan-score { flex-direction: row; align-items: baseline; gap: 5px; min-width: 0; padding: 6px 10px; }
}''')

# ---- version bump ----
replace('package.json', r'''  "version": "0.3.1-wip",''', r'''  "version": "0.4.0-wip",''')
replace('android/app/build.gradle.kts', r'''        versionCode = 5
        versionName = "0.3.1-wip"''', r'''        versionCode = 6
        versionName = "0.4.0-wip"''')
