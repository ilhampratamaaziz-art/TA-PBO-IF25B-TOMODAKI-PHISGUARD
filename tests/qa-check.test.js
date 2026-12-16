'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { runQualityChecks, EXPECTED_SCRIPT_ORDER } = require('../scripts/qa-check.js');

function copyDirRecursive(srcDir, destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const srcPath = path.join(srcDir, entry.name);
    const destPath = path.join(destDir, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

describe('PHISHGUARD Project Quality Assurance Script (qa-check.js)', () => {
  it('1. lulus seluruh pemeriksaan struktur, urutan script defer, CSS, keamanan statis, test, dan CI pada repository aktual', () => {
    const repoRoot = path.resolve(__dirname, '..');
    const result = runQualityChecks(repoRoot);

    assert.equal(result.ok, true, `Error tak terduga: ${result.errors.join(' | ')}`);
    assert.equal(result.checks.length, 5);
    assert.deepEqual(
      result.checks.every((c) => c.passed),
      true
    );
  });

  it('2. mendeteksi ketidaksesuaian nyata tanpa false positive: script tertukar, modul hilang, BOM CSS, dan innerHTML', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'phishguard-qa-'));
    try {
      const repoRoot = path.resolve(__dirname, '..');
      copyDirRecursive(path.join(repoRoot, 'program'), path.join(tmpRoot, 'program'));
      copyDirRecursive(path.join(repoRoot, 'tests'), path.join(tmpRoot, 'tests'));
      copyDirRecursive(path.join(repoRoot, '.github'), path.join(tmpRoot, '.github'));

      // Skenario A: Urutan script scanner.html diacak
      const scannerPath = path.join(tmpRoot, 'program', 'scanner.html');
      const brokenScannerHtml = fs
        .readFileSync(scannerPath, 'utf8')
        .replace(
          '<script defer src="js/detector.js"></script>\n',
          ''
        )
        .replace(
          '<script defer src="js/detector.js"></script>\r\n',
          ''
        );
      fs.writeFileSync(scannerPath, brokenScannerHtml, 'utf8');

      // Skenario B: Sisipkan innerHTML = di app.js
      const appPath = path.join(tmpRoot, 'program', 'js', 'app.js');
      fs.appendFileSync(appPath, '\n// dummy probe\nfunction probe(el){ el.innerHTML = "x"; }\n', 'utf8');

      // Skenario C: Tambah BOM di awal style.css
      const stylePath = path.join(tmpRoot, 'program', 'css', 'style.css');
      fs.writeFileSync(stylePath, `\uFEFF${fs.readFileSync(stylePath, 'utf8')}`, 'utf8');

      // Skenario D: Hapus salah satu modul JS wajib
      fs.unlinkSync(path.join(tmpRoot, 'program', 'js', 'history.js'));

      const failedResult = runQualityChecks(tmpRoot);
      assert.equal(failedResult.ok, false);

      const failedNames = new Set(failedResult.checks.filter((c) => !c.passed).map((c) => c.name));
      assert.equal(failedNames.has('core-js-modules'), true);
      assert.equal(failedNames.has('html-scripts-and-assets'), true);
      assert.equal(failedNames.has('css-integrity'), true);
      assert.equal(failedNames.has('static-dom-security'), true);
      assert.equal(EXPECTED_SCRIPT_ORDER[0], 'js/risk-calculator.js');
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
