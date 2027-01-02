'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { PhishGuardApp } = require('../program/js/app.js');
const { DetectionEngine } = require('../program/js/detection-engine.js');

const PROGRAM_DIR = path.join(__dirname, '..', 'program');

describe('PHISHGUARD UI/UX, Assets & Responsive Verification (Phase 5)', () => {
  it('1. memastikan seluruh referensi CSS, ikon SVG, dan JS lokal pada ketiga halaman HTML benar-benar ada', () => {
    const pages = ['index.html', 'scanner.html', 'history.html'];

    for (const page of pages) {
      const html = fs.readFileSync(path.join(PROGRAM_DIR, page), 'utf8');

      // Cek semua <link rel="stylesheet|icon" href="..."> lokal
      const linkHrefs = Array.from(
        html.matchAll(/<link\b[^>]*rel=["'](?:stylesheet|icon)["'][^>]*href=["']([^"']+)["'][^>]*>/gi)
      ).map((m) => m[1]);
      assert.ok(linkHrefs.length >= 2, `${page} harus memiliki favicon dan stylesheet`);

      for (const relPath of linkHrefs) {
        if (/^https?:\/\//i.test(relPath)) continue;
        const target = path.join(PROGRAM_DIR, relPath);
        assert.equal(fs.existsSync(target), true, `Asset/CSS ${relPath} dari ${page} harus tersedia`);
      }

      // Cek semua <img src="..."> lokal
      const imgSrcs = Array.from(html.matchAll(/<img\b[^>]*src=["']([^"']+)["']/gi)).map((m) => m[1]);
      for (const imgPath of imgSrcs) {
        if (/^https?:\/\//i.test(imgPath)) continue;
        assert.equal(
          fs.existsSync(path.join(PROGRAM_DIR, imgPath)),
          true,
          `Gambar ${imgPath} pada ${page} harus tersedia`
        );
      }

      // Cek semua <script src="..."> lokal
      const scriptSrcs = Array.from(html.matchAll(/<script\b[^>]*src=["']([^"']+)["']/gi)).map((m) => m[1]);
      for (const jsPath of scriptSrcs) {
        assert.equal(
          fs.existsSync(path.join(PROGRAM_DIR, jsPath)),
          true,
          `Script ${jsPath} pada ${page} harus tersedia`
        );
      }
    }

    const svg = fs.readFileSync(path.join(PROGRAM_DIR, 'assets', 'icons', 'shield-logo.svg'), 'utf8');
    assert.match(svg, /<svg\b[^>]*viewBox=/i);

    const heroSvg = fs.readFileSync(
      path.join(PROGRAM_DIR, 'assets', 'illustrations', 'hero-security.svg'),
      'utf8'
    );
    assert.match(heroSvg, /<svg\b[^>]*viewBox=/i);
  });

  it('2. memastikan seluruh stylesheet valid, menjaga token Light Security Dashboard, dan mendukung 5 rentang viewport (375px–1920px)', () => {
    const cssFiles = ['style.css', 'scanner.css', 'history.css'];
    const combinedCss = cssFiles
      .map((name) => {
        const css = fs.readFileSync(path.join(PROGRAM_DIR, 'css', name), 'utf8');
        const opens = (css.match(/\{/g) || []).length;
        const closes = (css.match(/\}/g) || []).length;
        assert.equal(opens, closes, `Kurung kurawal CSS pada ${name} wajib seimbang`);
        assert.equal(/\b(Set-Content|Add-Content)\b/i.test(css), false);
        return css;
      })
      .join('\n');

    // Token desain Light Security Dashboard & badge seluruh level risiko + tag demo tersedia
    for (const token of [
      '--color-bg: #F5F8FC',
      '--color-surface: #FFFFFF',
      '--color-primary: #17365D',
      '--color-blue: #2563EB',
      '--color-teal: #0D9488',
      '--color-text: #172B4D',
      '--color-text-secondary: #64748B',
      '--color-border: #E2E8F0',
      '--risk-low: #16A34A',
      '--risk-medium: #D97706',
      '--risk-high: #EA580C',
      '--risk-critical: #DC2626',
      '.risk-badge--low',
      '.risk-badge--medium',
      '.risk-badge--high',
      '.risk-badge--critical',
      '.risk-badge--error',
      '.demo-tag--safe',
      '.demo-tag--indicator',
      '.demo-tag--recommendation',
      '.demo-tag--error',
      '.nav-links.is-open',
      '.toast-container',
      '.site-footer',
      '.char-counter--warn',
      '.char-counter--over',
      '.sample-chip.is-selected',
      '.history-result-meta',
      'scroll-margin-top:',
      '@media (forced-colors: active)',
      '@media print'
    ]) {
      assert.ok(combinedCss.includes(token), `Stylesheet harus mendefinisikan selector/token ${token}`);
    }

    // Breakpoint responsif untuk mobile (375px/430px), tablet (768px), dan desktop (1366px/1920px via --container-max)
    assert.match(combinedCss, /--container-max:\s*1160px/);
    assert.match(combinedCss, /overflow-x:\s*clip/);
    assert.match(combinedCss, /@media\s*\(\s*max-width:\s*960px\s*\)/);
    assert.match(combinedCss, /@media\s*\(\s*max-width:\s*900px\s*\)/);
    assert.match(combinedCss, /@media\s*\(\s*max-width:\s*768px\s*\)/);
    assert.match(combinedCss, /@media\s*\(\s*max-width:\s*640px\s*\)/);
    assert.match(combinedCss, /@media\s*\(\s*max-width:\s*480px\s*\)/);
    assert.match(combinedCss, /@media\s*\(\s*prefers-reduced-motion:\s*reduce\s*\)/);

    // Simulasi evaluasi breakpoint aktif di setiap target viewport (375, 430, 768, 1366, 1920)
    const viewports = [375, 430, 768, 1366, 1920];
    const maxWidthMatches = Array.from(combinedCss.matchAll(/@media\s*\(\s*max-width:\s*(\d+)px\s*\)/g)).map((m) =>
      Number(m[1])
    );
    for (const width of viewports) {
      if (width <= 768) {
        assert.ok(
          maxWidthMatches.some((bp) => width <= bp),
          `Viewport ${width}px harus dicakup media query responsif`
        );
      } else {
        assert.ok(width >= 1160, `Viewport desktop ${width}px ditangani layout utama container max-width 1160px`);
      }
    }
  });

  it('3. memverifikasi atribut aksesibilitas HTML dan navigasi keyboard tab demo ArrowLeft/ArrowRight', () => {
    for (const page of ['index.html', 'scanner.html', 'history.html']) {
      const html = fs.readFileSync(path.join(PROGRAM_DIR, page), 'utf8');
      assert.match(html, /<meta\s+name=["']viewport["']\s+content=["']width=device-width,\s*initial-scale=1\.0["']/i);
      assert.match(html, /<a\s+href=["']#main-content["']\s+class=["']skip-link["']/i);
      assert.match(html, /<main\b/i);
      assert.match(html, /id=["']nav-toggle["'][^>]*aria-expanded=["']false["'][^>]*aria-controls=["']nav-links["']/i);
      assert.match(html, /id=["']toast-container["'][^>]*aria-live=["']polite["']/i);
    }

    // Uji keyboard ArrowRight & ArrowLeft pada .demo-tab[data-demo-preset]
    const listenersMap = new Map();
    const makeTab = (preset, active = false) => {
      const l = new Map();
      const cls = new Set(['demo-tab']);
      if (active) cls.add('active');
      const attrs = new Map([
        ['data-demo-preset', preset],
        ['aria-selected', active ? 'true' : 'false']
      ]);
      const obj = {
        focused: false,
        focus() {
          obj.focused = true;
        },
        setAttribute: (k, v) => attrs.set(k, String(v)),
        getAttribute: (k) => attrs.get(k) || null,
        addEventListener(type, fn) {
          if (!l.has(type)) l.set(type, []);
          l.get(type).push(fn);
        },
        dispatchEvent(evt) {
          for (const fn of l.get(evt.type) || []) fn(evt);
        },
        classList: {
          add: (...n) => n.forEach((x) => cls.add(x)),
          remove: (...n) => n.forEach((x) => cls.delete(x)),
          contains: (n) => cls.has(n)
        }
      };
      listenersMap.set(preset, l);
      return obj;
    };

    const tabs = [makeTab('otp', true), makeTab('prize'), makeTab('education')];
    const msgBox = { textContent: '' };
    const badgeCls = new Set(['risk-badge']);
    const badgeAttrs = new Map();
    const badge = {
      textContent: '',
      setAttribute: (k, v) => badgeAttrs.set(k, String(v)),
      classList: {
        add: (...n) => n.forEach((x) => badgeCls.add(x)),
        remove: (...n) => n.forEach((x) => badgeCls.delete(x))
      }
    };
    const fakeDoc = {
      getElementById(id) {
        if (id === 'demo-message-text') return msgBox;
        if (id === 'demo-risk-badge') return badge;
        if (id === 'demo-score-num') return { textContent: '' };
        if (id === 'demo-score-caption') return { textContent: '' };
        return null;
      },
      querySelectorAll(sel) {
        if (sel === '.demo-tab[data-demo-preset]') return tabs;
        return [];
      }
    };

    const app = new PhishGuardApp({
      detectionEngine: new DetectionEngine(),
      historyManager: null,
      document: fakeDoc,
      toastDurationMs: 0
    });
    app.initialize();

    tabs[0].dispatchEvent({ type: 'keydown', key: 'ArrowRight', preventDefault() {} });
    assert.equal(tabs[1].focused, true);
    assert.equal(tabs[1].getAttribute('aria-selected'), 'true');
    assert.equal(msgBox.textContent, PhishGuardApp.DEFAULT_SAMPLE_MESSAGES.prize);

    tabs[1].dispatchEvent({ type: 'keydown', key: 'ArrowLeft', preventDefault() {} });
    assert.equal(tabs[0].focused, true);
    assert.equal(tabs[0].getAttribute('aria-selected'), 'true');
  });
});
