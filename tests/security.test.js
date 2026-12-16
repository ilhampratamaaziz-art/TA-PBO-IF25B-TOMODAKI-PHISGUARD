'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { PhishGuardApp } = require('../program/js/app.js');
const { DetectionEngine } = require('../program/js/detection-engine.js');
const { HistoryManager } = require('../program/js/history.js');
const { RiskCalculator, ScanResult } = require('../program/js/risk-calculator.js');

const PROGRAM_DIR = path.join(__dirname, '..', 'program');

function createMemoryStorage() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k)
  };
}

describe('PHISHGUARD Security & Privacy Hardening Audit (Phase 4)', () => {
  it('1. Input Security: menolak input kontrol/Bidi/invisible-only serta membatasi panjang pesan maksimum', () => {
    const app = new PhishGuardApp({ toastDurationMs: 0 });
    assert.equal(app.validateInput('\u200B\u2066\u2069\x00\x07\uFEFF   ').valid, false);
    assert.equal(app.validateInput('A'.repeat(5001)).valid, false);
    assert.equal(app.validateInput(null).valid, false);
    assert.equal(app.validateInput('Pesan valid biasa').valid, true);
  });

  it('2. DOM & Source Security: nol eval, Function, innerHTML assignment, document.write, maupun inline event handler HTML', () => {
    const jsFiles = fs
      .readdirSync(path.join(PROGRAM_DIR, 'js'))
      .filter((f) => f.endsWith('.js'));
    assert.ok(jsFiles.length >= 5);

    for (const file of jsFiles) {
      const code = fs.readFileSync(path.join(PROGRAM_DIR, 'js', file), 'utf8');
      assert.equal(/\beval\s*\(/.test(code), false, `${file} dilarang memakai eval()`);
      assert.equal(/\bnew\s+Function\b/.test(code), false, `${file} dilarang memakai new Function`);
      assert.equal(/\.innerHTML\s*=/.test(code), false, `${file} dilarang memakai innerHTML =`);
      assert.equal(/\.outerHTML\s*=/.test(code), false, `${file} dilarang memakai outerHTML =`);
      assert.equal(/\.insertAdjacentHTML\b/.test(code), false, `${file} dilarang memakai insertAdjacentHTML`);
      assert.equal(/document\.write\b/.test(code), false, `${file} dilarang memakai document.write`);
    }

    for (const page of ['index.html', 'scanner.html', 'history.html']) {
      const html = fs.readFileSync(path.join(PROGRAM_DIR, page), 'utf8');
      assert.equal(/href\s*=\s*["']\s*javascript:/i.test(html), false, `${page} tidak boleh memuat javascript: href`);
      assert.equal(/\bon(?:click|load|error|submit|input)\s*=/i.test(html), false, `${page} tidak boleh memakai inline DOM handler`);
    }
  });

  it('3. Data Privacy: menyensor kredensial user:pass@, OTP/PIN/password/token pada UI result, demo snapshot, dan localStorage', () => {
    const engineWithSensitiveStrings = {
      analyzeDetailed() {
        return {
          status: 'success',
          ok: true,
          result: {
            score: 88,
            category: 'Critical Risk',
            categoryKey: 'critical',
            summary: 'Ditemukan https://alice:SuperSecretPass@evil.xyz OTP: 991122 PIN=4455',
            indicators: [
              {
                id: 'otp_request',
                name: 'Permintaan password: SecretPassword123',
                category: 'Kredensial',
                severity: 'Critical',
                reason: 'Token: abcdef9988 harus dirahasiakan'
              }
            ],
            urls: [
              {
                hostname: 'alice:SuperSecretPass@evil.xyz',
                protocol: 'https',
                flags: [],
                note: 'Tautan mengandung PIN: 123456'
              }
            ],
            recommendations: ['Jangan kirim password: RahasiaSaya']
          }
        };
      }
    };

    const storage = createMemoryStorage();
    const history = new HistoryManager({ storage });
    const app = new PhishGuardApp({
      detectionEngine: engineWithSensitiveStrings,
      historyManager: history,
      autoSave: true,
      toastDurationMs: 0
    });

    const scanRes = app.scan('Kirim OTP 991122 ke https://alice:SuperSecretPass@evil.xyz');
    assert.equal(scanRes.ok, true);
    const uiJson = JSON.stringify(scanRes.result);
    assert.equal(uiJson.includes('SuperSecretPass'), false);
    assert.equal(uiJson.includes('991122'), false);
    assert.equal(uiJson.includes('SecretPassword123'), false);
    assert.equal(uiJson.includes('abcdef9988'), false);
    assert.equal(uiJson.includes('RahasiaSaya'), false);
    assert.equal(scanRes.result.urls[0].hostname, 'evil.xyz');

    const demoOut = app.runDashboardDemo('otp');
    const demoJson = JSON.stringify(demoOut.snapshot);
    assert.equal(demoJson.includes('SuperSecretPass'), false);
    assert.equal(demoJson.includes('991122'), false);
    assert.equal(demoJson.includes('SecretPassword123'), false);

    const savedRaw = storage.getItem(HistoryManager.DEFAULT_STORAGE_KEY);
    assert.ok(savedRaw);
    assert.equal(savedRaw.includes('SuperSecretPass'), false);
    assert.equal(savedRaw.includes('991122'), false);
    assert.equal(savedRaw.includes('Kirim OTP'), false);
  });

  it('4. Storage & Prototype Pollution Security: kebal JSON.parse __proto__ dan kunci Object.prototype (toString/constructor)', () => {
    const storage = createMemoryStorage();
    const pollutedPayload = JSON.stringify([
      {
        id: '__proto__',
        score: 70,
        riskLevel: 'High',
        indicators: [
          {
            id: 'constructor',
            name: 'Indikator prototype-test',
            category: 'toString',
            severity: 'High',
            weight: 30
          },
          {
            id: 'otp_request',
            name: 'Permintaan OTP',
            category: 'toString',
            severity: 'Critical',
            weight: 45
          }
        ],
        urls: [
          {
            hostname: 'user:rahasia@contoh.xyz\x00',
            protocol: 'http:',
            flags: []
          }
        ]
      }
    ]).replace('"score":70', '"score":70,"__proto__":{"polluted":true}');

    storage.setItem(HistoryManager.DEFAULT_STORAGE_KEY, pollutedPayload);
    const history = new HistoryManager({ storage });

    const all = history.getAll();
    assert.equal(all.length, 1);
    assert.notEqual(all[0].id, '__proto__');
    assert.equal(({}).polluted, undefined);
    assert.equal(all[0].urls[0].hostname, 'contoh.xyz');

    // Statistik kategori 'toString' wajib berupa angka 1, bukan string concatenation function Object.prototype.toString
    const stats = history.getStatistics();
    assert.equal(typeof stats.categoryCounts.toString, 'number');
    assert.equal(stats.categoryCounts.toString, 1);

    // PhishGuardApp menolak kunci prototype pada demo & sample messages
    const app = new PhishGuardApp({ historyManager: history, toastDurationMs: 0 });
    assert.equal(app.applySampleMessage('__proto__'), false);
    assert.equal(app.applySampleMessage('toString'), false);
    assert.equal(app.applySampleMessage('constructor'), false);
    assert.equal(app.runDashboardDemo('constructor').status, 'invalid_preset');
    assert.equal(app.runDashboardDemo('toString').status, 'invalid_preset');
  });

  it('5. Detection & Calculation Security: isolasi kegagalan detector, anti-NaN/Infinity, serta konsistensi deduplikasi & edukasi', () => {
    const calc = new RiskCalculator();
    const dirtyCalc = calc.calculate([
      { id: 'otp_request', weight: Infinity },
      { id: 'otp_request', weight: NaN },
      { id: '__proto__', weight: 99 },
      null
    ]);
    assert.equal(Number.isFinite(dirtyCalc.score), true);
    assert.ok(dirtyCalc.score >= 0 && dirtyCalc.score <= 100);
    assert.equal(dirtyCalc.breakdown.length, 1);

    const engine = new DetectionEngine();
    const eduRes = engine.analyze(
      'Edukasi Keamanan: Jangan pernah membagikan kode OTP atau PIN kepada siapa pun.'
    );
    assert.ok(eduRes instanceof ScanResult);
    assert.equal(eduRes.categoryKey, 'low');
    assert.equal(eduRes.indicators.length, 0);
  });
});
