import { useEffect } from 'react';
import { ExternalLink, X } from 'lucide-react';
import { BrandMark } from './Brand';

interface Props {
  open: boolean;
  onClose: () => void;
}

const COMPONENTS: { name: string; license: string; note: string }[] = [
  { name: 'Capstone 5.0.9 (@alexaltea/capstone-js)', license: 'BSD-3-Clause', note: 'Disassembly motoru (WebAssembly)' },
  { name: 'React / React DOM', license: 'MIT', note: 'Arayüz' },
  { name: 'fflate', license: 'MIT', note: 'ZIP / APK açma' },
  { name: 'lucide-react', license: 'ISC', note: 'İkonlar' },
  { name: 'Inter', license: 'OFL-1.1', note: 'Arayüz yazı tipi' },
  { name: 'JetBrains Mono', license: 'OFL-1.1', note: 'Kod yazı tipi' },
  { name: 'Vite, TypeScript, Vitest', license: 'MIT', note: 'Geliştirme araçları' },
  { name: 'AndroidX / Kotlin', license: 'Apache-2.0', note: 'Android kabuğu' },
  { name: 'GhidraDroid uygulaması', license: 'Apache-2.0', note: 'Projenin kendi lisansı' },
];

export default function AboutDialog({ open, onClose }: Props) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="modal about-modal" role="dialog" aria-modal="true" aria-labelledby="about-title">
        <div className="modal-head">
          <div className="about-title">
            <BrandMark size={26} />
            <div>
              <h2 id="about-title">GhidraDroid <span className="wip-badge">WIP</span></h2>
              <p>Bağımsız, cihazda çalışan tersine mühendislik tezgahı</p>
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Kapat"><X size={18} /></button>
        </div>
        <div className="modal-body">
          <div className="notice-box">
            <strong>Bağımsız proje bildirimi</strong>
            <p>
              GhidraDroid, NSA tarafından geliştirilen Ghidra ile bağlantılı değildir; NSA veya
              Ghidra geliştiricileri tarafından desteklenmez, onaylanmaz. Proje, Ghidra kaynak
              kodunu veya ikililerini içermez. "Ghidra" adı yalnızca betimleyici bir gönderme
              olarak kullanılmıştır; proje erken aşamada (WIP) ve deneyseldir.
            </p>
            <p>
              Uygulama <code>INTERNET</code> iznini açılışta GitHub'da yeni sürüm olup olmadığını
              denetlemek, güncelleme notlarını tarayıcıda açmak ve yeni sürüm APK'sını indirmek için
              kullanır; istekler GitHub'a gider ve dosyalarınla ilgili hiçbir veri göndermez.
              İndirilen APK'nın SHA-256 özeti GitHub'daki değerle, imzası da güncelleme anahtarıyla
              karşılaştırılır; sonuç bilgi olarak gösterilir ve kurulum sistem kurulum ekranında
              onayına sunulur. Açtığın dosyalar cihazdan çıkmaz. Yalnızca sahibi olduğun veya inceleme
              iznin bulunan dosyaları analiz et.
            </p>
            <p>
              Zararlı yazılım taraması projeye özgü sezgisel kurallarla çalışır; ClamAV veya
              başka bir üçüncü taraf tarama motoru ya da imza veritabanı içermez. Bu bir
              antivirüs değildir; sonuçlar yanlış pozitif veya negatif olabilir.
            </p>
          </div>

          <h3>Üçüncü taraf bileşenler ve lisanslar</h3>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Bileşen</th><th>Lisans</th><th>Kullanım</th></tr>
              </thead>
              <tbody>
                {COMPONENTS.map((c) => (
                  <tr key={c.name}>
                    <td>{c.name}</td>
                    <td><span className="lic-badge">{c.license}</span></td>
                    <td className="dim">{c.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="about-note">
            Lisans metinleri depodaki <code>licenses/</code> klasöründe ve{' '}
            <code>THIRD_PARTY_NOTICES.md</code> dosyasındadır. Ayrıntılı denetim:{' '}
            <code>docs/LICENSE_AUDIT.md</code>.
          </p>
          <a
            className="repo-link"
            href="https://github.com/ashdjah/ghidradroid"
            target="_blank"
            rel="noreferrer noopener"
            onClick={(e) => {
              const bridge = window.AndroidBridge;
              if (bridge?.openExternal) {
                e.preventDefault();
                bridge.openExternal('https://github.com/ashdjah/ghidradroid');
              }
            }}
          >
            github.com/ashdjah/ghidradroid <ExternalLink size={13} />
          </a>
        </div>
      </div>
    </div>
  );
}
