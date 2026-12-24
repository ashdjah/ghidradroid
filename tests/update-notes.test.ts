import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import UpdateNotesDialog from '../src/ui/UpdateNotesDialog';
import { I18nProvider } from '../src/i18n';
import type { UpdateInfo } from '../src/core/update-check';

const BODY = [
  '## SmaliAtlas v0.20.0-beta',
  '',
  '### Added',
  '- Local AI server support with `/v1/chat/completions`.',
  '- In-app release notes fetched from GitHub.',
  '### Removed',
  '- The notes button no longer opens GitHub.',
  '### Upgraded',
  '- CSP and WebView permissions now allow a local HTTP server.',
  '### Verification',
  '- Build and tests passed.',
  '',
  '## Türkçe özet',
  '',
  '### Eklenenler',
  '- Yerel yapay zekâ sunucu desteği.',
  '- GitHub’dan çekilen uygulama içi güncelleme notları.',
  '### Kaldırılanlar',
  '- Notlar düğmesinin GitHub yönlendirmesi kaldırıldı.',
  '### Yükseltilenler',
  '- Ağ izinleri yerel HTTP sunucusuna izin verecek şekilde güncellendi.',
].join('\n');

function info(body = BODY): UpdateInfo {
  return {
    tag: 'v0.20.0-beta',
    version: '0.20.0-beta',
    url: 'https://github.com/ashdjah/smaliatlas/releases/tag/v0.20.0-beta',
    prerelease: false,
    body,
    download: null,
  };
}

function render(open: boolean, update: UpdateInfo | null, locale: 'tr' | 'en' = 'tr'): string {
  return renderToStaticMarkup(
    createElement(I18nProvider, {
      locale,
      children: createElement(UpdateNotesDialog, { open, update, onClose: () => undefined }),
    }),
  );
}

describe('UpdateNotesDialog', () => {
  it('renders the cached notes in Turkish with the three categories and no GitHub link', () => {
    const html = render(true, info());
    expect(html).toContain('Güncelleme notları GitHub’dan alınıyor');
    expect(html).toContain('Güncelleme notları');
    expect(html).toContain('v0.20.0-beta');
    expect(html).toContain('Eklenenler');
    expect(html).toContain('Kaldırılanlar');
    expect(html).toContain('Yükseltilenler');
    expect(html).toContain('Yerel yapay zekâ sunucu desteği.');
    expect(html).toContain('Notlar düğmesinin GitHub yönlendirmesi kaldırıldı.');
    expect(html).toContain('Ağ izinleri yerel HTTP sunucusuna izin verecek şekilde güncellendi.');
    expect(html).toContain('GitHub sürüm notlarından alındı.');
    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('Güncelleme notlarını kapat');
    expect(html).not.toContain('href=');
    expect(html).not.toContain('In-app release notes fetched from GitHub.');
    expect(html).not.toContain('Build and tests passed.');
  });

  it('renders the English notes without the Turkish summary', () => {
    const html = render(true, info(), 'en');
    expect(html).toContain('Release notes');
    expect(html).toContain('Added');
    expect(html).toContain('Removed');
    expect(html).toContain('Upgraded');
    expect(html).toContain('In-app release notes fetched from GitHub.');
    expect(html).toContain('The notes button no longer opens GitHub.');
    expect(html).not.toContain('Yerel yapay zekâ sunucu desteği.');
    expect(html).not.toContain('Build and tests passed.');
  });

  it('shows an explicit empty-category marker and an empty state when there are no notes', () => {
    const onlyAdded = '### Added\n- One new thing.';
    const html = render(true, info(onlyAdded));
    expect(html).toContain('One new thing.');
    expect(html).toContain('Bu başlıkta kayıt yok.');
    expect(html.match(/Bu başlıkta kayıt yok\./g)).toHaveLength(2);
    const empty = render(true, info(''));
    expect(empty).toContain('Güncelleme notları GitHub’dan alınıyor');
    expect(empty).not.toContain('Bu sürüm için güncelleme notu bulunamadı.');
  });

  it('keeps inline Markdown safe and does not render raw HTML from notes', () => {
    const html = render(true, info('### Added\n- **Bold** and `<script>alert(1)</script>` text.'));
    expect(html).toContain('<strong>Bold</strong>');
    expect(html).toContain('<code class="ai-md-code">&lt;script&gt;alert(1)&lt;/script&gt;</code>');
    expect(html).not.toContain('<script>alert(1)</script>');
  });

  it('renders nothing when closed or without an update', () => {
    expect(render(false, info())).toBe('');
    expect(render(true, null)).toBe('');
  });
});
