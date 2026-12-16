'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const EXPECTED_SCRIPT_ORDER = Object.freeze([
  'js/risk-calculator.js',
  'js/detector.js',
  'js/detection-engine.js',
  'js/history.js',
  'js/app.js'
]);

const REQUIRED_JS_MODULES = Object.freeze([
  'risk-calculator.js',
  'detector.js',
  'detection-engine.js',
  'history.js',
  'app.js'
]);

const REQUIRED_HTML_PAGES = Object.freeze(['index.html', 'scanner.html', 'history.html']);
const REQUIRED_CSS_FILES = Object.freeze(['style.css', 'scanner.css', 'history.css']);

const PAGE_REQUIRED_MARKERS = Object.freeze({
  'index.html': ['demo-tab', 'demo-message-text', 'demo-score-num', 'demo-risk-badge', 'demo-tags'],
  'scanner.html': ['scanner-form', 'message-input', 'scan-btn', 'result-section', 'save-result-btn'],
  'history.html': [
    'history-search',
    'history-tbody',
    'detail-modal',
    'confirm-clear-modal',
    'clear-all-history-btn'
  ]
});

/**
 * Menjalankan pemeriksaan kualitas struktur proyek, integrasi halaman HTML-JS-CSS,
 * keamanan statis dasar, serta kelengkapan test dan workflow CI PHISHGUARD.
 * @param {string} [rootDir]
 * @returns {{ ok: boolean, checks: Array<{ name: string, passed: boolean, detail: string }>, errors: Array<string> }}
 */
function runQualityChecks(rootDir = path.resolve(__dirname, '..')) {
  const checks = [];
  const errors = [];

  const record = (name, passed, detail) => {
    checks.push({ name, passed, detail });
    if (!passed) {
      errors.push(`[${name}] ${detail}`);
    }
  };

  const programDir = path.join(rootDir, 'program');
  const jsDir = path.join(programDir, 'js');
  const cssDir = path.join(programDir, 'css');
  const testsDir = path.join(rootDir, 'tests');

  // 1. Pemeriksaan keberadaan file & sintaks modul JavaScript utama
  const missingJs = REQUIRED_JS_MODULES.filter((file) => !fs.existsSync(path.join(jsDir, file)));
  const syntaxErrors = [];
  if (missingJs.length === 0) {
    for (const file of REQUIRED_JS_MODULES) {
      const fullPath = path.join(jsDir, file);
      try {
        const src = fs.readFileSync(fullPath, 'utf8');
        if (!src.trim()) {
          syntaxErrors.push(`${file}: kosong`);
        } else {
          new vm.Script(src, { filename: file });
        }
      } catch (err) {
        syntaxErrors.push(`${file}: ${err.message}`);
      }
    }
  }
  record(
    'core-js-modules',
    missingJs.length === 0 && syntaxErrors.length === 0,
    missingJs.length > 0
      ? `File JS utama hilang: ${missingJs.join(', ')}`
      : syntaxErrors.length > 0
        ? `Kesalahan sintaks JS: ${syntaxErrors.join('; ')}`
        : `${REQUIRED_JS_MODULES.length} modul JavaScript utama tersedia dan valid.`
  );

  // 2. Pemeriksaan urutan pemuatan script (defer), aset relatif, tautan navigasi & ID DOM pada 3 HTML
  const htmlIssues = [];
  for (const page of REQUIRED_HTML_PAGES) {
    const pagePath = path.join(programDir, page);
    if (!fs.existsSync(pagePath)) {
      htmlIssues.push(`${page} tidak ditemukan`);
      continue;
    }

    const html = fs.readFileSync(pagePath, 'utf8');
    const scripts = Array.from(
      html.matchAll(/<script\b([^>]*)src=["']([^"']+)["'][^>]*><\/script>/gi)
    );
    const srcs = scripts.map((m) => m[2]);

    if (
      srcs.length !== EXPECTED_SCRIPT_ORDER.length ||
      srcs.some((src, idx) => src !== EXPECTED_SCRIPT_ORDER[idx])
    ) {
      htmlIssues.push(`${page}: urutan script [${srcs.join(', ')}] tidak sesuai standar`);
    }

    for (const m of scripts) {
      if (!/\bdefer\b/i.test(m[1])) {
        htmlIssues.push(`${page}: script ${m[2]} wajib memakai atribut defer`);
      }
      if (!fs.existsSync(path.join(programDir, m[2]))) {
        htmlIssues.push(`${page}: referensi script hilang (${m[2]})`);
      }
    }

    const localRefs = Array.from(
      html.matchAll(/(?:href|src)=["'](?!https?:\/\/|#|mailto:|tel:)([^"']+)["']/gi)
    ).map((m) => m[1]);
    for (const ref of localRefs) {
      if (!fs.existsSync(path.join(programDir, ref))) {
        htmlIssues.push(`${page}: aset/tautan lokal hilang (${ref})`);
      }
    }

    for (const targetPage of REQUIRED_HTML_PAGES) {
      if (!new RegExp(`href=["']${targetPage}["']`, 'i').test(html)) {
        htmlIssues.push(`${page}: tautan navigasi ke ${targetPage} tidak ditemukan`);
      }
    }

    for (const marker of PAGE_REQUIRED_MARKERS[page] || []) {
      if (!html.includes(marker)) {
        htmlIssues.push(`${page}: hook DOM "${marker}" tidak ditemukan`);
      }
    }

    if (/href\s*=\s*["']\s*javascript:/i.test(html) || /\bon(?:click|load|error|submit|input)\s*=/i.test(html)) {
      htmlIssues.push(`${page}: terdeteksi atribut/skrip inline berbahaya`);
    }
  }
  record(
    'html-scripts-and-assets',
    htmlIssues.length === 0,
    htmlIssues.length === 0
      ? 'Urutan 5 script defer, aset lokal, navigasi, dan DOM hooks valid pada 3 halaman.'
      : htmlIssues.join(' | ')
  );

  // 3. Pemeriksaan integritas CSS (keberadaan, keseimbangan kurung, bebas BOM & artefak PowerShell)
  const cssIssues = [];
  for (const cssFile of REQUIRED_CSS_FILES) {
    const cssPath = path.join(cssDir, cssFile);
    if (!fs.existsSync(cssPath)) {
      cssIssues.push(`${cssFile} tidak ditemukan`);
      continue;
    }
    const css = fs.readFileSync(cssPath, 'utf8');
    if (css.charCodeAt(0) === 0xfeff) {
      cssIssues.push(`${cssFile}: masih mengandung UTF-8 BOM di awal berkas`);
    }
    if (/\b(Set-Content|Add-Content)\b/i.test(css)) {
      cssIssues.push(`${cssFile}: mengandung artefak skrip PowerShell`);
    }
    const opens = (css.match(/\{/g) || []).length;
    const closes = (css.match(/\}/g) || []).length;
    if (opens === 0 || opens !== closes) {
      cssIssues.push(`${cssFile}: kurung kurawal CSS tidak seimbang (${opens}/${closes})`);
    }
  }
  record(
    'css-integrity',
    cssIssues.length === 0,
    cssIssues.length === 0
      ? `${REQUIRED_CSS_FILES.length} berkas CSS valid, bebas BOM, dan kurung kurawal seimbang.`
      : cssIssues.join(' | ')
  );

  // 4. Pemeriksaan keamanan statis JavaScript (tanpa eval, innerHTML, document.write)
  const securityIssues = [];
  if (fs.existsSync(jsDir)) {
    for (const file of fs.readdirSync(jsDir).filter((f) => f.endsWith('.js'))) {
      const code = fs.readFileSync(path.join(jsDir, file), 'utf8');
      if (/\beval\s*\(/.test(code)) securityIssues.push(`${file}: eval()`);
      if (/\bnew\s+Function\b/.test(code)) securityIssues.push(`${file}: new Function()`);
      if (/\.innerHTML\s*=/.test(code)) securityIssues.push(`${file}: innerHTML =`);
      if (/\.outerHTML\s*=/.test(code)) securityIssues.push(`${file}: outerHTML =`);
      if (/\.insertAdjacentHTML\b/.test(code)) securityIssues.push(`${file}: insertAdjacentHTML`);
      if (/document\.write\b/.test(code)) securityIssues.push(`${file}: document.write`);
    }
  }
  record(
    'static-dom-security',
    securityIssues.length === 0,
    securityIssues.length === 0
      ? 'Tidak ditemukan eval(), innerHTML =, outerHTML =, atau document.write pada program/js/.'
      : `Pola terlarang ditemukan: ${securityIssues.join(', ')}`
  );

  // 5. Pemeriksaan kelengkapan test suite dan workflow CI
  const testFiles = fs.existsSync(testsDir)
    ? fs.readdirSync(testsDir).filter((f) => f.endsWith('.test.js'))
    : [];
  const ciPath = path.join(rootDir, '.github', 'workflows', 'ci.yml');
  const ciExists = fs.existsSync(ciPath);
  const ciContent = ciExists ? fs.readFileSync(ciPath, 'utf8') : '';
  const ciValid =
    ciExists &&
    ciContent.includes('node --test') &&
    ciContent.includes('git diff --check') &&
    ciContent.includes('feature/gian-javascript') &&
    ciContent.includes('main');

  record(
    'tests-and-ci',
    testFiles.length >= 10 && ciValid,
    testFiles.length < 10
      ? `Jumlah berkas test kurang dari 10 (ditemukan ${testFiles.length}).`
      : !ciValid
        ? 'Workflow .github/workflows/ci.yml tidak ditemukan atau belum lengkap.'
        : `${testFiles.length} berkas test dan workflow .github/workflows/ci.yml siap dijalankan.`
  );

  return {
    ok: errors.length === 0,
    checks,
    errors
  };
}

if (require.main === module) {
  const result = runQualityChecks(path.resolve(__dirname, '..'));
  console.log('PHISHGUARD Project Quality Assurance Checks');
  console.log('===========================================');
  for (const check of result.checks) {
    const label = check.passed ? 'PASS' : 'FAIL';
    console.log(`[${label}] ${check.name}: ${check.detail}`);
  }
  if (!result.ok) {
    console.error(`\nQuality checks failed (${result.errors.length} issue(s)).`);
    process.exitCode = 1;
  } else {
    console.log(`\nAll ${result.checks.length} quality check groups passed.`);
  }
}

module.exports = {
  EXPECTED_SCRIPT_ORDER,
  REQUIRED_JS_MODULES,
  REQUIRED_HTML_PAGES,
  REQUIRED_CSS_FILES,
  runQualityChecks
};
