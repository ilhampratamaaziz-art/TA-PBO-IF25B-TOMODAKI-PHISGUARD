'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const { PhishGuardApp } = require('../program/js/app.js');
const { DetectionEngine } = require('../program/js/detection-engine.js');
const { HistoryManager } = require('../program/js/history.js');

function createFakeStorage() {
  const store = new Map();
  return {
    getItem(k) {
      return store.has(k) ? store.get(k) : null;
    },
    setItem(k, v) {
      store.set(k, String(v));
    },
    removeItem(k) {
      store.delete(k);
    }
  };
}

function createMockElement(tagName = 'div') {
  const listeners = new Map();
  const classes = new Set();
  const children = [];
  const attributes = new Map();

  const el = {
    tagName: tagName.toUpperCase(),
    value: '',
    textContent: '',
    disabled: false,
    children,
    get firstChild() {
      return children[0] || null;
    },
    appendChild(child) {
      children.push(child);
      return child;
    },
    removeChild(child) {
      const idx = children.indexOf(child);
      if (idx >= 0) children.splice(idx, 1);
      return child;
    },
    addEventListener(type, handler) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(handler);
    },
    getListenerCount(type) {
      return listeners.has(type) ? listeners.get(type).length : 0;
    },
    dispatchEvent(event) {
      const handlers = listeners.get(event.type) || [];
      for (const h of handlers) {
        h(event);
      }
    },
    setAttribute(k, v) {
      attributes.set(k, String(v));
    },
    getAttribute(k) {
      return attributes.has(k) ? attributes.get(k) : null;
    },
    classList: {
      add: (...names) => names.forEach((n) => classes.add(n)),
      remove: (...names) => names.forEach((n) => classes.delete(n)),
      toggle: (name, force) => {
        if (force === undefined) {
          if (classes.has(name)) {
            classes.delete(name);
            return false;
          }
          classes.add(name);
          return true;
        }
        if (force) classes.add(name);
        else classes.delete(name);
        return Boolean(force);
      },
      contains: (name) => classes.has(name)
    }
  };
  return el;
}

function createFakeScannerDocument() {
  const ids = [
    'scanner-form',
    'message-input',
    'char-counter',
    'clear-btn',
    'scan-btn',
    'validation-alert',
    'validation-message',
    'scan-loading',
    'result-section',
    'result-score-value',
    'detail-score-text',
    'result-category-badge',
    'detail-category-badge',
    'result-summary-text',
    'detail-indicator-count',
    'indicator-count',
    'detail-url-count',
    'url-count',
    'indicators-container',
    'urls-container',
    'recommendations-list',
    'score-breakdown',
    'save-btn-text',
    'stat-total',
    'stat-high-risk',
    'stat-avg-score'
  ];
  const map = new Map();
  for (const id of ids) {
    map.set(id, createMockElement());
  }
  const badge = createMockElement('span');

  return {
    getElementById(id) {
      return map.get(id) || null;
    },
    createElement(tag) {
      return createMockElement(tag);
    },
    querySelectorAll(selector) {
      if (selector === '[data-history-count]') return [badge];
      return [];
    },
    _elements: map,
    _badge: badge
  };
}

function createValidEngineResult(overrides = {}) {
  return {
    id: 'scan_101',
    score: 77,
    category: 'High Risk',
    categoryKey: 'high',
    summary: 'Terdeteksi 2 indikator risiko tinggi (skor 77/100).',
    indicators: [
      {
        id: 'otp_request',
        name: 'Permintaan Kode OTP',
        category: 'Kredensial & Data Sensitif',
        detector: 'OTPDetector',
        severity: 'Critical',
        weight: 45,
        description: 'Meminta kode OTP.',
        reason: 'Ditemukan permintaan OTP.',
        recommendation: 'Jangan bagikan OTP kepada siapa pun.'
      }
    ],
    urls: [
      {
        raw: 'https://contoh-phish.xyz/login?otp=999999',
        hostname: 'contoh-phish.xyz',
        protocol: 'https',
        flags: [{ id: 'url_suspicious_pattern', label: 'Pola mencurigakan', severity: 'Medium' }],
        note: 'Perlu verifikasi'
      }
    ],
    recommendations: ['Jangan bagikan OTP kepada siapa pun.'],
    scoreBreakdown: [{ id: 'otp_request', label: 'Permintaan Kode OTP', baseWeight: 45, appliedWeight: 45, note: 'Bobot penuh' }],
    timestamp: '2026-12-16T07:00:00.000Z',
    ...overrides
  };
}

describe('PhishGuardApp (Application Layer)', () => {
  describe('Inisialisasi, Dependency Injection, dan Dual Export', () => {
    it('1. menginisialisasi aplikasi beserta komponen default/injeksi', () => {
      const storage = createFakeStorage();
      const engine = new DetectionEngine();
      const history = new HistoryManager({ storage });

      const app = new PhishGuardApp({
        detectionEngine: engine,
        historyManager: history,
        document: null
      });

      assert.equal(app.getState().initialized, false);
      const initStatus = app.initialize();

      assert.equal(initStatus.ok, true);
      assert.equal(initStatus.initialized, true);
      assert.equal(initStatus.alreadyInitialized, false);
      assert.equal(initStatus.domBound, false);
      assert.deepEqual(initStatus.dependencies, {
        detectionEngine: true,
        historyManager: true
      });
      assert.equal(initStatus.error, null);
      assert.equal(app.getState().initialized, true);
    });

    it('2. mencegah inisialisasi ganda dan pendaftaran event listener berulang', () => {
      const fakeDoc = createFakeScannerDocument();
      const history = new HistoryManager({ storage: createFakeStorage() });
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: history,
        document: fakeDoc
      });

      const firstInit = app.initialize();
      const secondInit = app.initialize();

      assert.equal(firstInit.alreadyInitialized, false);
      assert.equal(firstInit.domBound, true);
      assert.equal(secondInit.alreadyInitialized, true);
      assert.equal(secondInit.initialized, true);
      assert.equal(fakeDoc._elements.get('scanner-form').getListenerCount('submit'), 1);
      assert.equal(fakeDoc._elements.get('message-input').getListenerCount('input'), 1);
      assert.equal(fakeDoc._elements.get('clear-btn').getListenerCount('click'), 1);
    });

    it('3. mendukung dependency injection dan memvalidasi parameter konstruktor', () => {
      assert.throws(() => new PhishGuardApp('invalid'), TypeError);
      assert.throws(() => new PhishGuardApp([]), TypeError);
      assert.throws(() => new PhishGuardApp({ maxLength: 0 }), RangeError);
      assert.throws(() => new PhishGuardApp({ autoSave: 'yes' }), TypeError);
      assert.throws(() => new PhishGuardApp({ detectionEngine: {} }), TypeError);
      assert.throws(() => new PhishGuardApp({ historyManager: {} }), TypeError);

      let engineCalls = 0;
      let savedCount = 0;
      const fakeEngine = {
        analyzeDetailed(msg) {
          engineCalls += 1;
          return {
            ok: true,
            status: 'success',
            result: createValidEngineResult({ score: 50, category: 'Medium Risk', categoryKey: 'medium' }),
            calculation: { score: 50, breakdown: [] },
            urls: [],
            errors: [],
            echoCheck: msg.length
          };
        }
      };
      const fakeHistory = {
        save(result) {
          savedCount += 1;
          return { id: `h_${savedCount}`, score: result.score };
        },
        getAll: () => [],
        getStatistics: () => ({
          totalScans: savedCount,
          averageScore: 50,
          highAndCriticalCount: 0,
          riskLevelCounts: { Low: 0, Medium: savedCount, High: 0, Critical: 0 },
          categoryCounts: {}
        }),
        clear: () => true
      };

      const app = new PhishGuardApp({
        detectionEngine: fakeEngine,
        historyManager: fakeHistory,
        document: null
      });
      const res = app.scan('Pesan uji DI');
      assert.equal(engineCalls, 1);
      assert.equal(savedCount, 1);
      assert.equal(res.ok, true);
      assert.equal(res.result.score, 50);
    });

    it('20. mengekspor PhishGuardApp ke window browser melalui vm dan Node module.exports', () => {
      const storage = createFakeStorage();
      const windowMock = { localStorage: storage };
      const sandbox = {
        window: windowMock,
        globalThis: windowMock,
        URL,
        Set,
        Map,
        Object,
        Array,
        String,
        Number,
        Boolean,
        Math,
        Date,
        JSON,
        RegExp,
        Error,
        TypeError,
        RangeError,
        console
      };
      vm.createContext(sandbox);

      const files = ['risk-calculator.js', 'detector.js', 'detection-engine.js', 'history.js', 'app.js'];
      for (const f of files) {
        const code = fs.readFileSync(path.join(__dirname, '..', 'program', 'js', f), 'utf8');
        vm.runInContext(code, sandbox);
      }

      assert.equal(typeof windowMock.PhishGuardApp, 'function');
      const browserApp = new windowMock.PhishGuardApp();
      const init = browserApp.initialize();
      assert.equal(init.ok, true);

      const scanRes = browserApp.scan('Kirim kode OTP 6 digit ke http://192.168.1.5/verify sekarang.');
      assert.equal(scanRes.ok, true);
      assert.equal(scanRes.historySaved, true);
      assert.equal(scanRes.result.score >= 80, true);
      assert.equal(browserApp.getHistory().length, 1);
    });
  });

  describe('Alur Scanning & Penanganan Status DetectionEngine', () => {
    it('4 & 10. menjalankan scan berhasil end-to-end dan menyimpan hasil ke HistoryManager tanpa pesan asli', () => {
      const storage = createFakeStorage();
      const engine = new DetectionEngine();
      const history = new HistoryManager({ storage });
      const app = new PhishGuardApp({
        detectionEngine: engine,
        historyManager: history,
        document: null
      });
      app.initialize();

      const rawSecretMsg =
        'Akun Anda akan diblokir! Kirim kode OTP 849201 ke http://bca-verifikasi.xyz/login';
      const scanRes = app.scan(rawSecretMsg);

      assert.equal(scanRes.ok, true);
      assert.equal(scanRes.status, 'success');
      assert.equal(scanRes.historySaved, true);
      assert.equal(scanRes.historyError, null);
      assert.ok(scanRes.savedRecord && scanRes.savedRecord.id);
      assert.equal(scanRes.result.score >= 80, true);
      assert.equal(scanRes.result.urls.length, 1);

      // Pastikan privasi terjaga: tidak ada field message maupun angka OTP rahasia
      assert.equal(Object.prototype.hasOwnProperty.call(scanRes.result, 'message'), false);
      const rawStored = storage.getItem(history.getStorageKey());
      assert.equal(rawStored.includes(rawSecretMsg), false);
      assert.equal(rawStored.includes('849201'), false);
    });

    it('5. menangani status partial_success saat sebagian detector gagal', () => {
      const engine = {
        analyzeDetailed() {
          return {
            ok: true,
            status: 'partial_success',
            result: createValidEngineResult(),
            calculation: { score: 77, breakdown: [] },
            urls: [],
            errors: [
              {
                detector: 'BrokenStubDetector',
                errorType: 'Error',
                message: 'Internal error D:\\Users\\dev\\secret.js token=abc123'
              }
            ]
          };
        }
      };
      const history = new HistoryManager({ storage: createFakeStorage() });
      const app = new PhishGuardApp({ detectionEngine: engine, historyManager: history, document: null });

      const res = app.scan('Kirim OTP Anda.');
      assert.equal(res.ok, true);
      assert.equal(res.status, 'partial_success');
      assert.equal(res.historySaved, true);
      assert.equal(res.errors.length, 1);
      assert.equal(res.errors[0].detector, 'BrokenStubDetector');
      // Pesan internal path / secret tidak dibocorkan
      assert.equal(res.errors[0].message.includes('secret.js'), false);
      assert.equal(res.errors[0].message.includes('token=abc123'), false);
    });

    it('6. menangani status failed dari DetectionEngine tanpa menyimpan ke riwayat', () => {
      let saveCalled = false;
      const engine = {
        analyzeDetailed() {
          return {
            ok: false,
            status: 'failed',
            result: null,
            calculation: null,
            urls: [],
            errors: [{ detector: 'OTPDetector', errorType: 'Error', message: 'Boom' }]
          };
        }
      };
      const history = {
        save() {
          saveCalled = true;
        },
        getAll: () => [],
        getStatistics: () => ({ totalScans: 0 })
      };

      const app = new PhishGuardApp({ detectionEngine: engine, historyManager: history, document: null });
      const res = app.scan('Pesan gagal deteksi');

      assert.equal(res.ok, false);
      assert.equal(res.status, 'failed');
      assert.equal(res.result, null);
      assert.equal(res.historySaved, false);
      assert.equal(saveCalled, false);
      assert.equal(app.getLastResult(), null);
    });

    it('7, 8 & 9. menangani validation_error dari input kosong, non-string, melebihi maxLength, dan engine validation_error', () => {
      let saveCalled = false;
      const history = {
        save() {
          saveCalled = true;
        },
        getAll: () => [],
        getStatistics: () => ({ totalScans: 0 })
      };
      const engineFromReal = new DetectionEngine({ maxLength: 20 });
      const app = new PhishGuardApp({
        detectionEngine: engineFromReal,
        historyManager: history,
        maxLength: 20,
        document: null
      });

      for (const badInput of ['', '   \n\t', '\u200B\uFEFF', null, 12345, 'A'.repeat(21)]) {
        const res = app.scan(badInput);
        assert.equal(res.ok, false);
        assert.equal(res.status, 'validation_error');
        assert.equal(res.result, null);
        assert.equal(res.historySaved, false);
        assert.ok(res.error && res.error.message.length > 0);
      }

      // Simulasi validation_error datang dari DetectionEngine sendiri (mis. maxLength engine < app)
      const strictEngineApp = new PhishGuardApp({
        detectionEngine: {
          analyzeDetailed() {
            return {
              ok: false,
              status: 'validation_error',
              result: null,
              validationError: { errorType: 'length', message: 'Melebihi batas engine.' }
            };
          }
        },
        historyManager: history,
        maxLength: 100,
        document: null
      });
      const engValRes = strictEngineApp.scan('Pesan yang ditolak engine');
      assert.equal(engValRes.ok, false);
      assert.equal(engValRes.status, 'validation_error');
      assert.equal(saveCalled, false);
    });
  });

  describe('Ketahanan Error, Storage Gagal, Concurrency, dan Defensive Copy', () => {
    it('11. tetap menyediakan hasil scan jika penyimpanan HistoryManager gagal', () => {
      const failingHistory = {
        save() {
          const err = new Error('QuotaExceededError: Storage full');
          err.code = 'QUOTA_EXCEEDED';
          throw err;
        },
        getAll: () => [],
        getStatistics: () => ({
          totalScans: 0,
          averageScore: 0,
          highAndCriticalCount: 0,
          riskLevelCounts: { Low: 0, Medium: 0, High: 0, Critical: 0 },
          categoryCounts: {}
        })
      };

      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: failingHistory,
        document: null
      });

      const res = app.scan('Kirim kode OTP Anda sekarang juga!');
      assert.equal(res.ok, true);
      assert.equal(res.status, 'success');
      assert.ok(res.result && res.result.score >= 45);
      // Status penyimpanan harus dilaporkan gagal
      assert.equal(res.historySaved, false);
      assert.equal(res.savedRecord, null);
      assert.equal(res.historyError.code, 'QUOTA_EXCEEDED');
      assert.ok(app.getLastResult());
      assert.equal(app.getLastResult().score, res.result.score);
    });

    it('12 & 18. menangkap exception dari DetectionEngine dan memastikan state scanning kembali false', () => {
      const throwingEngine = {
        analyzeDetailed() {
          throw new Error('Crash di D:\\Users\\secret\\detector.js password: TopSecret99');
        }
      };

      const app = new PhishGuardApp({
        detectionEngine: throwingEngine,
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: null
      });

      const res = app.scan('Pesan uji crash engine');
      assert.equal(res.ok, false);
      assert.equal(res.status, 'failed');
      assert.equal(res.historySaved, false);
      assert.equal(res.error.code, 'ENGINE_EXCEPTION');
      assert.equal(res.error.message.includes('TopSecret99'), false);
      assert.equal(res.error.message.includes('detector.js'), false);
      // State scanning wajib kembali false
      assert.equal(app.getState().scanning, false);
      assert.equal(app.getHistory().length, 0);
    });

    it('13. tetap beroperasi aman saat HistoryManager atau DetectionEngine tidak tersedia', () => {
      const noHistoryApp = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: null,
        document: null
      });
      noHistoryApp.initialize();

      const res = noHistoryApp.scan('Akun Anda akan diblokir hari ini!');
      assert.equal(res.ok, true);
      assert.equal(res.historySaved, false);
      assert.equal(res.historyError.code, 'HISTORY_UNAVAILABLE');
      assert.deepEqual(noHistoryApp.getHistory(), []);
      assert.equal(noHistoryApp.getStatistics().totalScans, 0);
      assert.equal(noHistoryApp.clearHistory().ok, false);

      const noEngineApp = new PhishGuardApp({
        detectionEngine: null,
        historyManager: null,
        document: null
      });
      const initRes = noEngineApp.initialize();
      assert.equal(initRes.ok, false);
      const scanNoEngine = noEngineApp.scan('Halo dunia');
      assert.equal(scanNoEngine.ok, false);
      assert.equal(scanNoEngine.status, 'engine_unavailable');
      assert.equal(noEngineApp.getState().scanning, false);
    });

    it('14. mencegah pemanggilan scan bersamaan saat pemindaian masih berlangsung', () => {
      let duringScanFlag = false;
      let concurrentResponse = null;

      const reentrantEngine = {
        analyzeDetailed() {
          duringScanFlag = app.getState().scanning;
          concurrentResponse = app.scan('Pemindaian kedua yang mencoba menyela');
          return {
            ok: true,
            status: 'success',
            result: createValidEngineResult(),
            calculation: { score: 77, breakdown: [] },
            urls: [],
            errors: []
          };
        }
      };

      const app = new PhishGuardApp({
        detectionEngine: reentrantEngine,
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: null
      });

      const primary = app.scan('Pemindaian pertama');
      assert.equal(duringScanFlag, true);
      assert.equal(concurrentResponse.ok, false);
      assert.equal(concurrentResponse.status, 'scan_in_progress');
      assert.equal(concurrentResponse.busy, true);
      assert.equal(primary.ok, true);
      assert.equal(app.getState().scanning, false);
    });

    it('15. menjamin defensive copying pada getLastResult() dan getState()', () => {
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: null
      });

      app.scan('Akun Anda akan diblokir, segera kirim kode OTP di http://192.168.0.9/auth');

      const lastCopy = app.getLastResult();
      const origScore = lastCopy.score;
      lastCopy.score = 1;
      lastCopy.indicators[0].name = 'Dimutasi';
      lastCopy.recommendations.push('Rekomendasi palsu');

      const stateCopy = app.getState();
      stateCopy.initialized = true;
      stateCopy.scanning = true;
      stateCopy.lastResult.score = 0;

      assert.equal(app.getLastResult().score, origScore);
      assert.notEqual(app.getLastResult().indicators[0].name, 'Dimutasi');
      assert.equal(app.getLastResult().recommendations.includes('Rekomendasi palsu'), false);
      assert.equal(app.getState().scanning, false);
    });

    it('16 & 17. mengambil getHistory(), getStatistics(), dan menjalankan clearHistory() secara akurat', () => {
      const storage = createFakeStorage();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage }),
        document: null
      });

      app.scan('Rapat besok jam 10 pagi di kampus.');
      app.scan('Kirim kode OTP 6 digit ke http://192.168.1.50/verify sekarang.');

      const all = app.getHistory();
      assert.equal(all.length, 2);

      const otpOnly = app.getHistory('Kredensial');
      assert.equal(otpOnly.length, 1);

      const stats = app.getStatistics();
      assert.equal(stats.totalScans, 2);
      assert.equal(stats.riskLevelCounts.Critical >= 1 || stats.riskLevelCounts.High >= 1, true);

      const cleared = app.clearHistory();
      assert.equal(cleared.ok, true);
      assert.equal(cleared.cleared, true);
      assert.deepEqual(app.getHistory(), []);
      assert.equal(app.getStatistics().totalScans, 0);
    });
  });

  describe('Pengujian Headless & Integrasi DOM Aman (Tanpa innerHTML)', () => {
    it('19. berjalan penuh tanpa DOM browser dan merender DOM secara aman saat fake document disediakan', () => {
      // 1. Mode tanpa DOM (document null)
      const headlessApp = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: null
      });
      assert.equal(headlessApp.initialize().domBound, false);
      assert.equal(headlessApp.scan('Kirim OTP Anda sekarang').ok, true);

      // 2. Mode fake DOM: uji form submit, counter, error validation, loading cleanup, dan textContent anti-XSS
      const fakeDoc = createFakeScannerDocument();
      const domApp = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc
      });
      domApp.initialize();

      const msgInput = fakeDoc._elements.get('message-input');
      const form = fakeDoc._elements.get('scanner-form');
      const validationAlert = fakeDoc._elements.get('validation-alert');
      const resultSection = fakeDoc._elements.get('result-section');

      // Submit kosong memunculkan validation-alert dan loading kembali nonaktif
      msgInput.value = '   ';
      form.dispatchEvent({ type: 'submit', preventDefault() {} });
      assert.equal(validationAlert.classList.contains('is-visible'), true);
      assert.equal(fakeDoc._elements.get('scan-loading').classList.contains('is-visible'), false);
      assert.equal(fakeDoc._elements.get('scan-btn').disabled, false);

      // Submit pesan berisi tag XSS <img src=x onerror=alert(1)> tetap aman (tidak masuk innerHTML)
      msgInput.value =
        '<img src=x onerror=alert(1)> Akun diblokir! Kirim kode OTP ke http://192.168.1.9/login';
      form.dispatchEvent({ type: 'submit', preventDefault() {} });

      assert.equal(resultSection.classList.contains('is-visible'), true);
      assert.equal(validationAlert.classList.contains('is-visible'), false);
      assert.equal(fakeDoc._elements.get('save-btn-text').textContent, 'Tersimpan');
      assert.equal(fakeDoc._badge.textContent, '1');
      assert.ok(fakeDoc._elements.get('indicators-container').children.length >= 2);
      // Pastikan file app.js tidak mengandung penggunaan innerHTML sama sekali
      const appSource = fs.readFileSync(
        path.join(__dirname, '..', 'program', 'js', 'app.js'),
        'utf8'
      );
      assert.equal(/\.innerHTML\s*=/.test(appSource), false);
    });
  });
});
