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
    focused: false,
    open: false,
    parentNode: null,
    style: {},
    children,
    focus() {
      el.focused = true;
    },
    showModal() {
      el.open = true;
    },
    close() {
      el.open = false;
    },
    get firstChild() {
      return children[0] || null;
    },
    appendChild(child) {
      if (child && typeof child === 'object') {
        child.parentNode = el;
      }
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
    'paste-btn',
    'scan-btn',
    'validation-alert',
    'validation-message',
    'scan-loading',
    'scan-loading-step',
    'result-section',
    'gauge-progress',
    'result-score-value',
    'detail-score-text',
    'result-category-badge',
    'detail-category-badge',
    'result-heading',
    'result-summary-text',
    'detail-indicator-count',
    'indicator-count',
    'detail-url-count',
    'url-count',
    'indicators-container',
    'urls-container',
    'recommendations-list',
    'score-breakdown',
    'rescan-btn',
    'save-result-btn',
    'save-btn-text',
    'toast-container',
    'stat-total',
    'stat-high-risk',
    'stat-avg-score'
  ];
  const map = new Map();
  for (const id of ids) {
    map.set(id, createMockElement());
  }
  map.get('gauge-progress').setAttribute('r', '54');

  const badge = createMockElement('span');
  const sampleChips = ['otp', 'prize', 'threat', 'education', 'normal'].map((key) => {
    const chip = createMockElement('button');
    chip.setAttribute('data-sample', key);
    return chip;
  });

  return {
    readyState: 'complete',
    getElementById(id) {
      return map.get(id) || null;
    },
    createElement(tag) {
      return createMockElement(tag);
    },
    querySelectorAll(selector) {
      if (selector === '[data-history-count]') return [badge];
      if (selector === '.sample-chip[data-sample]') return sampleChips;
      return [];
    },
    _elements: map,
    _badge: badge,
    _sampleChips: sampleChips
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
      // Pemindaian dari UI tidak auto-save hingga tombol Simpan Hasil diklik eksplisit
      msgInput.value =
        '<img src=x onerror=alert(1)> Akun diblokir! Kirim kode OTP ke http://192.168.1.9/login';
      form.dispatchEvent({ type: 'submit', preventDefault() {} });

      assert.equal(resultSection.classList.contains('is-visible'), true);
      assert.equal(validationAlert.classList.contains('is-visible'), false);
      assert.equal(fakeDoc._elements.get('save-btn-text').textContent, 'Simpan Hasil');
      assert.equal(domApp.getHistory().length, 0);

      // Klik eksplisit tombol Simpan Hasil baru menyimpan ke riwayat & badge
      fakeDoc._elements.get('save-result-btn').dispatchEvent({ type: 'click' });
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

  describe('Integrasi Halaman Scanner UI & Bootstrap Browser (TASK #9C)', () => {
    it('1. melakukan bootstrap browser strictly sekali per document dan mencegah inisialisasi ganda', () => {
      const storage = createFakeStorage();
      const fakeDoc = createFakeScannerDocument();
      const domListeners = [];
      fakeDoc.readyState = 'loading';
      fakeDoc.addEventListener = (type, fn) => {
        if (type === 'DOMContentLoaded') domListeners.push(fn);
      };

      const windowMock = {
        localStorage: storage,
        document: fakeDoc
      };
      const sandbox = {
        window: windowMock,
        globalThis: windowMock,
        document: fakeDoc,
        URL,
        Set,
        Map,
        WeakMap,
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
        console,
        setTimeout
      };
      vm.createContext(sandbox);

      const files = ['risk-calculator.js', 'detector.js', 'detection-engine.js', 'history.js', 'app.js'];
      for (const f of files) {
        const code = fs.readFileSync(path.join(__dirname, '..', 'program', 'js', f), 'utf8');
        vm.runInContext(code, sandbox);
      }

      assert.equal(domListeners.length, 1);
      // Panggil DOMContentLoaded dan bootstrap() berulang kali -> hanya satu instance terinisialisasi
      domListeners[0]();
      const firstInstance = windowMock.phishGuardApp;
      assert.ok(firstInstance);
      assert.equal(firstInstance.getState().initialized, true);
      assert.equal(firstInstance.getState().autoSave, false);

      const secondRef = windowMock.PhishGuardApp.bootstrap({ document: fakeDoc });
      assert.equal(secondRef, firstInstance);
      assert.equal(fakeDoc._elements.get('scanner-form').getListenerCount('submit'), 1);
      assert.equal(fakeDoc._elements.get('save-result-btn').getListenerCount('click'), 1);
    });

    it('2. memastikan program/scanner.html memuat script dependency sesuai urutan dengan atribut defer', () => {
      const scannerHtml = fs.readFileSync(
        path.join(__dirname, '..', 'program', 'scanner.html'),
        'utf8'
      );
      const scriptMatches = Array.from(
        scannerHtml.matchAll(/<script\b([^>]*)src=["']([^"']+)["'][^>]*><\/script>/gi)
      );

      assert.deepEqual(
        scriptMatches.map((m) => m[2]),
        [
          'js/risk-calculator.js',
          'js/detector.js',
          'js/detection-engine.js',
          'js/history.js',
          'js/app.js'
        ]
      );
      for (const match of scriptMatches) {
        assert.match(match[1], /\bdefer\b/i, `Script ${match[2]} wajib menggunakan defer`);
      }
    });

    it('3, 4, 5, 6, 7, 8 & 15. menjalankan submit form, loading state, SVG gauge, risk badge, detail indikator aman XSS, dan reset', () => {
      const fakeDoc = createFakeScannerDocument();
      const history = new HistoryManager({ storage: createFakeStorage() });

      let seenLoadingDuringScan = false;
      let seenScanBtnDisabledDuringScan = false;
      const realEngine = new DetectionEngine();
      const spiedEngine = {
        analyzeDetailed(msg) {
          seenLoadingDuringScan = fakeDoc._elements.get('scan-loading').classList.contains('is-visible');
          seenScanBtnDisabledDuringScan = fakeDoc._elements.get('scan-btn').disabled;
          return realEngine.analyzeDetailed(msg);
        }
      };

      const app = new PhishGuardApp({
        detectionEngine: spiedEngine,
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const msgInput = fakeDoc._elements.get('message-input');
      const form = fakeDoc._elements.get('scanner-form');
      const gauge = fakeDoc._elements.get('gauge-progress');
      const mainBadge = fakeDoc._elements.get('result-category-badge');
      const detailBadge = fakeDoc._elements.get('detail-category-badge');
      const toasts = fakeDoc._elements.get('toast-container');

      msgInput.value =
        'Akun Anda diblokir! Kirim kode OTP dan PIN ke http://paypa1-login.xyz/verify sekarang.';
      form.dispatchEvent({ type: 'submit', preventDefault() {} });

      // Loading aktif selama proses berlangsung & kembali normal sesudahnya
      assert.equal(seenLoadingDuringScan, true);
      assert.equal(seenScanBtnDisabledDuringScan, true);
      assert.equal(fakeDoc._elements.get('scan-loading').classList.contains('is-visible'), false);
      assert.equal(fakeDoc._elements.get('scan-btn').disabled, false);

      // Verifikasi skor, badge, SVG gauge stroke, indikator, rekomendasi, dan URL tanpa innerHTML
      const res = app.getLastResult();
      assert.equal(res.score, 100);
      assert.equal(res.categoryKey, 'critical');
      assert.equal(fakeDoc._elements.get('result-score-value').textContent, '100');
      assert.equal(fakeDoc._elements.get('detail-score-text').textContent, '100 / 100');
      assert.equal(mainBadge.textContent, 'Critical Risk');
      assert.equal(mainBadge.classList.contains('risk-badge--critical'), true);
      assert.equal(detailBadge.getAttribute('data-risk'), 'critical');

      const expectedCircumference = (2 * Math.PI * 54).toFixed(2);
      assert.equal(gauge.style.strokeDasharray, expectedCircumference);
      assert.equal(gauge.style.strokeDashoffset, '0.00');
      assert.equal(gauge.getAttribute('data-score'), '100');

      assert.ok(fakeDoc._elements.get('indicators-container').children.length >= 3);
      assert.equal(fakeDoc._elements.get('urls-container').children.length, 1);
      assert.ok(fakeDoc._elements.get('recommendations-list').children.length >= 1);
      assert.ok(fakeDoc._elements.get('score-breakdown').children.length >= 3);
      assert.equal(toasts.children.length >= 1, true);

      // Tombol Reset (#clear-btn) membersihkan hasil, gauge, dan menonaktifkan Simpan Hasil
      fakeDoc._elements.get('clear-btn').dispatchEvent({ type: 'click' });
      assert.equal(msgInput.value, '');
      assert.equal(fakeDoc._elements.get('result-section').classList.contains('is-visible'), false);
      assert.equal(fakeDoc._elements.get('save-result-btn').disabled, true);
      assert.equal(gauge.style.strokeDashoffset, expectedCircumference);
      assert.equal(app.getLastResult(), null);
    });

    it('9. menangani tombol Paste clipboard berhasil, clipboard tidak tersedia, dan izin clipboard ditolak', async () => {
      const fakeDocOk = createFakeScannerDocument();
      const appClipboardOk = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDocOk,
        navigator: {
          clipboard: {
            async readText() {
              return 'Pesan dari clipboard: kirim OTP sekarang.';
            }
          }
        },
        toastDurationMs: 0
      });
      appClipboardOk.initialize();

      const pasteOk = await appClipboardOk.pasteFromClipboard();
      assert.equal(pasteOk.ok, true);
      assert.equal(
        fakeDocOk._elements.get('message-input').value,
        'Pesan dari clipboard: kirim OTP sekarang.'
      );
      assert.match(fakeDocOk._elements.get('char-counter').textContent, /41/);

      // Clipboard tidak tersedia
      const fakeDocNoClip = createFakeScannerDocument();
      const appNoClip = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDocNoClip,
        navigator: null,
        toastDurationMs: 0
      });
      appNoClip.initialize();
      const noClipRes = await appNoClip.pasteFromClipboard();
      assert.equal(noClipRes.ok, false);
      assert.equal(noClipRes.error.code, 'CLIPBOARD_UNAVAILABLE');
      assert.equal(fakeDocNoClip._elements.get('toast-container').children.length, 1);

      // Clipboard melempar error izin
      const appDenied = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDocNoClip,
        navigator: {
          clipboard: {
            async readText() {
              throw new Error('DOMException: Permission denied');
            }
          }
        },
        toastDurationMs: 0
      });
      const deniedRes = await appDenied.pasteFromClipboard();
      assert.equal(deniedRes.ok, false);
      assert.equal(deniedRes.error.code, 'CLIPBOARD_PERMISSION_DENIED');
    });

    it('10. mengisi textarea dan penghitung karakter ketika tombol contoh pesan (.sample-chip) diklik', () => {
      const fakeDoc = createFakeScannerDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      for (const chip of fakeDoc._sampleChips) {
        const key = chip.getAttribute('data-sample');
        chip.dispatchEvent({ type: 'click' });

        const filled = fakeDoc._elements.get('message-input').value;
        assert.ok(filled.length > 10, `Sample "${key}" harus mengisi pesan non-kosong`);
        assert.match(fakeDoc._elements.get('char-counter').textContent, /\/ 5\.000 karakter/);
      }
      assert.equal(app.applySampleMessage('unknown_chip'), false);
    });

    it('11 & 12. memastikan Simpan Hasil hanya menyimpan saat diklik dan mencegah penyimpanan ganda serta menangani gagal simpan', () => {
      let allowWrite = true;
      const baseStorage = createFakeStorage();
      const guardedStorage = {
        getItem: (k) => baseStorage.getItem(k),
        setItem: (k, v) => {
          if (!allowWrite) {
            const err = new Error('QuotaExceededError');
            err.name = 'QuotaExceededError';
            throw err;
          }
          baseStorage.setItem(k, v);
        },
        removeItem: (k) => baseStorage.removeItem(k)
      };

      const fakeDoc = createFakeScannerDocument();
      const history = new HistoryManager({ storage: guardedStorage });
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      // Sebelum ada scan, save tidak menyimpan
      assert.equal(app.saveLastResult().ok, false);
      assert.equal(history.getAll().length, 0);

      // Submit form scan berhasil -> BELUM tersimpan otomatis
      fakeDoc._elements.get('message-input').value =
        'Akun Anda akan diblokir! Segera kirim OTP ke petugas kami.';
      fakeDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });

      assert.equal(history.getAll().length, 0);
      assert.equal(fakeDoc._elements.get('save-result-btn').disabled, false);
      assert.equal(fakeDoc._elements.get('save-btn-text').textContent, 'Simpan Hasil');

      // Simulasi gagal simpan pertama kali -> tombol tetap dapat dicoba lagi dan ada toast error
      allowWrite = false;
      fakeDoc._elements.get('save-result-btn').dispatchEvent({ type: 'click' });
      assert.equal(history.getAll().length, 0);
      assert.equal(app.getState().lastResultSaved, false);
      assert.equal(fakeDoc._elements.get('save-result-btn').disabled, false);
      assert.match(fakeDoc._elements.get('save-btn-text').textContent, /Gagal Simpan/);

      // Percobaan ulang setelah storage normal -> tersimpan tepat 1 entri
      allowWrite = true;
      fakeDoc._elements.get('save-result-btn').dispatchEvent({ type: 'click' });
      assert.equal(history.getAll().length, 1);
      assert.equal(app.getState().lastResultSaved, true);
      assert.equal(fakeDoc._elements.get('save-result-btn').disabled, true);
      assert.equal(fakeDoc._elements.get('save-btn-text').textContent, 'Tersimpan');

      // Klik ulang / panggil saveLastResult() ke-2 pada hasil yang sama -> dicegah
      const dupSave = app.saveLastResult();
      assert.equal(dupSave.ok, false);
      assert.equal(dupSave.alreadySaved, true);
      assert.equal(history.getAll().length, 1);
    });

    it('13 & 14. menampilkan error validasi maupun error engine ke UI dan menonaktifkan simpan hasil gagal', () => {
      const fakeDoc = createFakeScannerDocument();
      const history = new HistoryManager({ storage: createFakeStorage() });
      const throwingEngine = {
        analyzeDetailed() {
          throw new Error('Fatal crash D:\\secret\\path');
        }
      };

      const app = new PhishGuardApp({
        detectionEngine: throwingEngine,
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      // 1. Error validasi input kosong via submit form
      fakeDoc._elements.get('message-input').value = '';
      fakeDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });
      assert.equal(fakeDoc._elements.get('validation-alert').classList.contains('is-visible'), true);
      assert.ok(fakeDoc._elements.get('validation-message').textContent.length > 0);
      assert.equal(fakeDoc._elements.get('save-result-btn').disabled, true);

      // 2. Error exception engine via submit form
      fakeDoc._elements.get('message-input').value = 'Pesan valid yang memicu error engine';
      fakeDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });
      assert.equal(fakeDoc._elements.get('validation-alert').classList.contains('is-visible'), true);
      assert.equal(fakeDoc._elements.get('validation-message').textContent.includes('secret'), false);
      assert.equal(fakeDoc._elements.get('scan-loading').classList.contains('is-visible'), false);
      assert.equal(fakeDoc._elements.get('save-result-btn').disabled, true);
      assert.equal(app.saveLastResult().ok, false);
      assert.equal(history.getAll().length, 0);
    });

    it('15. membatalkan hasil scan lama, menyembunyikan panel hasil, dan menonaktifkan Simpan Hasil saat isi #message-input berubah', async () => {
      const fakeDoc = createFakeScannerDocument();
      const history = new HistoryManager({ storage: createFakeStorage() });
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: history,
        document: fakeDoc,
        navigator: {
          clipboard: {
            async readText() {
              return 'Pesan baru dari clipboard: rapat jam 14.00.';
            }
          }
        },
        toastDurationMs: 0
      });
      app.initialize();

      const msgInput = fakeDoc._elements.get('message-input');
      const resultSection = fakeDoc._elements.get('result-section');
      const saveBtn = fakeDoc._elements.get('save-result-btn');
      const saveBtnText = fakeDoc._elements.get('save-btn-text');
      const gauge = fakeDoc._elements.get('gauge-progress');
      const expectedCircumference = (2 * Math.PI * 54).toFixed(2);

      // 1. Scan pesan pertama berhasil -> panel tampil dan tombol Simpan Hasil aktif
      msgInput.value = 'Akun Anda akan diblokir! Segera kirim kode OTP ke http://bca-verifikasi.xyz/login';
      fakeDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });

      assert.ok(app.getLastResult() !== null);
      assert.equal(resultSection.classList.contains('is-visible'), true);
      assert.equal(saveBtn.disabled, false);
      assert.equal(saveBtnText.textContent, 'Simpan Hasil');

      // 2. Pengguna mengubah isi textarea -> hasil lama dibatalkan, panel disembunyikan, tombol Simpan Hasil nonaktif
      msgInput.value = 'Pesan diubah menjadi percakapan biasa.';
      msgInput.dispatchEvent({ type: 'input' });

      assert.equal(app.getLastResult(), null);
      assert.equal(resultSection.classList.contains('is-visible'), false);
      assert.equal(saveBtn.disabled, true);
      assert.equal(saveBtnText.textContent, 'Simpan Hasil');
      assert.equal(gauge.style.strokeDashoffset, expectedCircumference);
      assert.equal(app.saveLastResult().ok, false);
      assert.equal(history.getAll().length, 0);

      // 3. Scan pesan baru -> hasil baru tampil dan bisa disimpan kembali
      fakeDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });
      assert.ok(app.getLastResult() !== null);
      assert.equal(resultSection.classList.contains('is-visible'), true);
      assert.equal(saveBtn.disabled, false);

      // 4. Mengubah isi textarea via contoh pesan (.sample-chip) juga membatalkan hasil lama
      fakeDoc._sampleChips[4].dispatchEvent({ type: 'click' });
      assert.equal(app.getLastResult(), null);
      assert.equal(resultSection.classList.contains('is-visible'), false);
      assert.equal(saveBtn.disabled, true);
      assert.equal(app.saveLastResult().ok, false);

      // 5. Scan lagi lalu ubah via Tempel clipboard -> hasil lama juga dibatalkan
      fakeDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });
      assert.ok(app.getLastResult() !== null);
      assert.equal(resultSection.classList.contains('is-visible'), true);
      assert.equal(saveBtn.disabled, false);

      const pasteRes = await app.pasteFromClipboard();
      assert.equal(pasteRes.ok, true);
      assert.equal(app.getLastResult(), null);
      assert.equal(resultSection.classList.contains('is-visible'), false);
      assert.equal(saveBtn.disabled, true);
      assert.equal(app.saveLastResult().ok, false);
      assert.equal(history.getAll().length, 0);
    });

    it('16. memindahkan fokus kembali ke #message-input setelah tombol Hapus (#clear-btn) diklik', () => {
      const fakeDoc = createFakeScannerDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const msgInput = fakeDoc._elements.get('message-input');
      msgInput.value = 'Pesan uji yang akan dihapus';
      msgInput.focused = false;

      fakeDoc._elements.get('clear-btn').dispatchEvent({ type: 'click' });

      assert.equal(msgInput.value, '');
      assert.equal(msgInput.focused, true);
    });

    it('17. mengatur atribut aria-invalid pada #message-input menjadi true saat tidak valid dan false saat mulai mengetik', () => {
      const fakeDoc = createFakeScannerDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const msgInput = fakeDoc._elements.get('message-input');
      const alertEl = fakeDoc._elements.get('validation-alert');

      // 1. Submit pesan kosong -> ditolak dan aria-invalid="true"
      msgInput.value = '';
      fakeDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });

      assert.equal(alertEl.classList.contains('is-visible'), true);
      assert.equal(msgInput.getAttribute('aria-invalid'), 'true');

      // 2. Pengguna mulai mengetik -> peringatan dibersihkan dan aria-invalid="false"
      msgInput.value = 'Pesan valid baru';
      msgInput.dispatchEvent({ type: 'input' });

      assert.equal(alertEl.classList.contains('is-visible'), false);
      assert.equal(msgInput.getAttribute('aria-invalid'), 'false');
    });

    it('18. mengarahkan fokus kembali ke #message-input setelah pengguna mengirim pesan kosong', () => {
      const fakeDoc = createFakeScannerDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const msgInput = fakeDoc._elements.get('message-input');
      msgInput.value = '';
      msgInput.focused = false;

      fakeDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });

      assert.equal(msgInput.focused, true);
    });

    it('19. menyinkronkan atribut aria-hidden pada #scan-loading saat analisis berjalan dan selesai', () => {
      const fakeDoc = createFakeScannerDocument();
      const realEngine = new DetectionEngine();
      let ariaHiddenDuringScan = null;
      const spiedEngine = {
        analyzeDetailed(msg) {
          ariaHiddenDuringScan = fakeDoc._elements.get('scan-loading').getAttribute('aria-hidden');
          return realEngine.analyzeDetailed(msg);
        }
      };

      const app = new PhishGuardApp({
        detectionEngine: spiedEngine,
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const loadingEl = fakeDoc._elements.get('scan-loading');
      fakeDoc._elements.get('message-input').value = 'Segera verifikasi akun Anda sekarang!';
      fakeDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });

      assert.equal(ariaHiddenDuringScan, 'false');
      assert.equal(loadingEl.getAttribute('aria-hidden'), 'true');
    });

    it('20. mengatur aria-hidden="true" pada #scan-loading saat inisialisasi pertama sebelum pemindaian', () => {
      const fakeDoc = createFakeScannerDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });

      app.initialize();

      const loadingEl = fakeDoc._elements.get('scan-loading');
      assert.equal(loadingEl.getAttribute('aria-hidden'), 'true');
      assert.equal(loadingEl.classList.contains('is-visible'), false);
    });

    it('21. mengatur aria-busy="true" pada #paste-btn selama pembacaan clipboard dan "false" setelah selesai', async () => {
      const fakeDoc = createFakeScannerDocument();
      let resolveRead;
      let rejectRead;

      const appOk = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        navigator: {
          clipboard: {
            readText() {
              return new Promise((resolve) => {
                resolveRead = resolve;
              });
            }
          }
        },
        toastDurationMs: 0
      });
      appOk.initialize();

      const pasteBtn = fakeDoc._elements.get('paste-btn');
      const pendingPaste = appOk.pasteFromClipboard();
      assert.equal(pasteBtn.getAttribute('aria-busy'), 'true');

      resolveRead('Teks dari clipboard');
      const okRes = await pendingPaste;
      assert.equal(okRes.ok, true);
      assert.equal(pasteBtn.getAttribute('aria-busy'), 'false');

      const appFail = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        navigator: {
          clipboard: {
            readText() {
              return new Promise((_, reject) => {
                rejectRead = reject;
              });
            }
          }
        },
        toastDurationMs: 0
      });

      const pendingFail = appFail.pasteFromClipboard();
      assert.equal(pasteBtn.getAttribute('aria-busy'), 'true');

      rejectRead(new Error('Permission denied'));
      const failRes = await pendingFail;
      assert.equal(failRes.ok, false);
      assert.equal(pasteBtn.getAttribute('aria-busy'), 'false');
    });

    it('22. memicu pengiriman #scanner-form pada Ctrl+Enter atau Cmd+Enter dan mengabaikan Enter biasa', () => {
      const fakeDoc = createFakeScannerDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const msgInput = fakeDoc._elements.get('message-input');
      const scannerForm = fakeDoc._elements.get('scanner-form');
      let requestSubmitCount = 0;
      scannerForm.requestSubmit = () => {
        requestSubmitCount += 1;
        scannerForm.dispatchEvent({ type: 'submit', preventDefault() {} });
      };

      msgInput.value = 'Pesan uji pintasan keyboard.';

      // 1. Enter biasa tidak mencegah default dan tidak mengirim form
      let plainEnterPrevented = false;
      msgInput.dispatchEvent({
        type: 'keydown',
        key: 'Enter',
        ctrlKey: false,
        metaKey: false,
        preventDefault() {
          plainEnterPrevented = true;
        }
      });
      assert.equal(plainEnterPrevented, false);
      assert.equal(requestSubmitCount, 0);
      assert.equal(app.getLastResult(), null);

      // 2. Ctrl+Enter mencegah default dan memicu requestSubmit()
      let ctrlEnterPrevented = false;
      msgInput.dispatchEvent({
        type: 'keydown',
        key: 'Enter',
        ctrlKey: true,
        metaKey: false,
        preventDefault() {
          ctrlEnterPrevented = true;
        }
      });
      assert.equal(ctrlEnterPrevented, true);
      assert.equal(requestSubmitCount, 1);
      assert.ok(app.getLastResult() !== null);
    });

    it('23. memasang atribut aria-keyshortcuts pada #message-input saat aplikasi diinisialisasi', () => {
      const fakeDoc = createFakeScannerDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });

      app.initialize();

      const msgInput = fakeDoc._elements.get('message-input');
      assert.equal(msgInput.getAttribute('aria-keyshortcuts'), 'Control+Enter Meta+Enter');
    });

    it('24. mengarahkan fokus kembali ke #message-input dan menjaga tombol Tempel aktif saat clipboard kosong atau izin ditolak', async () => {
      // 1. Clipboard kosong
      const fakeDocEmpty = createFakeScannerDocument();
      const appEmpty = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDocEmpty,
        navigator: {
          clipboard: {
            async readText() {
              return '   ';
            }
          }
        },
        toastDurationMs: 0
      });
      appEmpty.initialize();

      const msgInputEmpty = fakeDocEmpty._elements.get('message-input');
      const pasteBtnEmpty = fakeDocEmpty._elements.get('paste-btn');
      msgInputEmpty.focused = false;

      const emptyRes = await appEmpty.pasteFromClipboard();
      assert.equal(emptyRes.ok, false);
      assert.equal(emptyRes.error.code, 'CLIPBOARD_EMPTY');
      assert.equal(msgInputEmpty.focused, true);
      assert.equal(pasteBtnEmpty.disabled, false);
      assert.equal(pasteBtnEmpty.getAttribute('aria-busy'), 'false');

      // 2. Izin akses clipboard ditolak
      const fakeDocDenied = createFakeScannerDocument();
      const appDenied = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDocDenied,
        navigator: {
          clipboard: {
            async readText() {
              throw new Error('DOMException: Permission denied');
            }
          }
        },
        toastDurationMs: 0
      });
      appDenied.initialize();

      const msgInputDenied = fakeDocDenied._elements.get('message-input');
      const pasteBtnDenied = fakeDocDenied._elements.get('paste-btn');
      msgInputDenied.focused = false;

      const deniedRes = await appDenied.pasteFromClipboard();
      assert.equal(deniedRes.ok, false);
      assert.equal(deniedRes.error.code, 'CLIPBOARD_PERMISSION_DENIED');
      assert.equal(msgInputDenied.focused, true);
      assert.equal(pasteBtnDenied.disabled, false);
      assert.equal(pasteBtnDenied.getAttribute('aria-busy'), 'false');
    });

    it('25. menandai aria-invalid="true" saat panjang teks melebihi maxLength dan kembali "false" saat sesuai batas', () => {
      const fakeDoc = createFakeScannerDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine({ maxLength: 10 }),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        maxLength: 10,
        toastDurationMs: 0
      });
      app.initialize();

      const msgInput = fakeDoc._elements.get('message-input');

      // 1. Input melebihi batas maxLength (11 > 10) -> aria-invalid="true"
      msgInput.value = '12345678901';
      msgInput.dispatchEvent({ type: 'input' });
      assert.equal(msgInput.getAttribute('aria-invalid'), 'true');

      // 2. Input kembali sesuai batas maxLength (10 <= 10) -> aria-invalid="false"
      msgInput.value = '1234567890';
      msgInput.dispatchEvent({ type: 'input' });
      assert.equal(msgInput.getAttribute('aria-invalid'), 'false');
    });

    it('26. mengabaikan pintasan Ctrl+Enter atau Cmd+Enter saat event.isComposing bernilai true', () => {
      const fakeDoc = createFakeScannerDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const msgInput = fakeDoc._elements.get('message-input');
      const scannerForm = fakeDoc._elements.get('scanner-form');
      let requestSubmitCount = 0;
      scannerForm.requestSubmit = () => {
        requestSubmitCount += 1;
        scannerForm.dispatchEvent({ type: 'submit', preventDefault() {} });
      };

      msgInput.value = 'Sedang menyusun IME';

      let ctrlPrevented = false;
      msgInput.dispatchEvent({
        type: 'keydown',
        key: 'Enter',
        ctrlKey: true,
        metaKey: false,
        isComposing: true,
        preventDefault() {
          ctrlPrevented = true;
        }
      });

      let metaPrevented = false;
      msgInput.dispatchEvent({
        type: 'keydown',
        key: 'Enter',
        ctrlKey: false,
        metaKey: true,
        isComposing: true,
        preventDefault() {
          metaPrevented = true;
        }
      });

      assert.equal(ctrlPrevented, false);
      assert.equal(metaPrevented, false);
      assert.equal(requestSubmitCount, 0);
      assert.equal(app.getLastResult(), null);
    });

    it('27. mengabaikan pintasan Ctrl+Enter atau Cmd+Enter saat event.repeat bernilai true', () => {
      const fakeDoc = createFakeScannerDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const msgInput = fakeDoc._elements.get('message-input');
      const scannerForm = fakeDoc._elements.get('scanner-form');
      let requestSubmitCount = 0;
      scannerForm.requestSubmit = () => {
        requestSubmitCount += 1;
        scannerForm.dispatchEvent({ type: 'submit', preventDefault() {} });
      };

      msgInput.value = 'Pesan uji tombol ditahan';

      let ctrlPrevented = false;
      msgInput.dispatchEvent({
        type: 'keydown',
        key: 'Enter',
        ctrlKey: true,
        metaKey: false,
        repeat: true,
        preventDefault() {
          ctrlPrevented = true;
        }
      });

      let metaPrevented = false;
      msgInput.dispatchEvent({
        type: 'keydown',
        key: 'Enter',
        ctrlKey: false,
        metaKey: true,
        repeat: true,
        preventDefault() {
          metaPrevented = true;
        }
      });

      assert.equal(ctrlPrevented, false);
      assert.equal(metaPrevented, false);
      assert.equal(requestSubmitCount, 0);
      assert.equal(app.getLastResult(), null);
    });

    it('28. tidak melempar error dan tidak memanggil preventDefault saat scannerForm tanpa requestSubmit()', () => {
      const fakeDoc = createFakeScannerDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const msgInput = fakeDoc._elements.get('message-input');
      const scannerForm = fakeDoc._elements.get('scanner-form');
      assert.equal(typeof scannerForm.requestSubmit, 'undefined');

      msgInput.value = 'Pesan uji tanpa requestSubmit';
      let prevented = false;

      assert.doesNotThrow(() => {
        msgInput.dispatchEvent({
          type: 'keydown',
          key: 'Enter',
          ctrlKey: true,
          metaKey: false,
          preventDefault() {
            prevented = true;
          }
        });
      });

      assert.equal(prevented, false);
      assert.equal(app.getLastResult(), null);
    });

    it('29. memperbarui title tombol #scan-btn agar memuat Ctrl+Enter dan Cmd+Enter setelah inisialisasi', () => {
      const fakeDoc = createFakeScannerDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });

      app.initialize();

      const scanBtn = fakeDoc._elements.get('scan-btn');
      assert.equal(scanBtn.title, 'Mulai analisis pesan (Ctrl+Enter / Cmd+Enter)');
      assert.equal(scanBtn.getAttribute('title'), 'Mulai analisis pesan (Ctrl+Enter / Cmd+Enter)');
    });
  });

  describe('Integrasi Halaman History UI (TASK #9D)', () => {
    function createFakeHistoryDocument() {
      const ids = [
        'stat-total',
        'stat-high-risk',
        'stat-avg-score',
        'stat-low-count',
        'stat-medium-count',
        'stat-high-count',
        'stat-critical-count',
        'clear-all-history-btn',
        'reset-history-filters-btn',
        'history-search',
        'history-table-wrap',
        'history-tbody',
        'history-empty',
        'history-empty-title',
        'history-empty-desc',
        'detail-modal',
        'detail-modal-body',
        'detail-delete-btn',
        'confirm-clear-modal',
        'confirm-clear-btn',
        'toast-container'
      ];
      const map = new Map();
      for (const id of ids) {
        map.set(id, createMockElement(id.endsWith('-modal') ? 'dialog' : 'div'));
      }

      const filterButtons = ['all', 'critical', 'high', 'medium', 'low'].map((key) => {
        const btn = createMockElement('button');
        btn.setAttribute('data-filter', key);
        if (key === 'all') btn.classList.add('active');
        return btn;
      });
      const closeButtons = ['detail-modal', 'confirm-clear-modal'].map((target) => {
        const btn = createMockElement('button');
        btn.setAttribute('data-close-modal', target);
        return btn;
      });
      const badge = createMockElement('span');

      return {
        readyState: 'complete',
        getElementById(id) {
          return map.get(id) || null;
        },
        createElement(tag) {
          return createMockElement(tag);
        },
        querySelectorAll(selector) {
          if (selector === '[data-history-count]') return [badge];
          if (selector === '.filter-btn[data-filter]') return filterButtons;
          if (selector === '[data-close-modal]') return closeButtons;
          return [];
        },
        _elements: map,
        _badge: badge,
        _filterButtons: filterButtons,
        _closeButtons: closeButtons
      };
    }

    function clickElement(el) {
      el.dispatchEvent({
        type: 'click',
        preventDefault() {},
        target: el,
        currentTarget: el
      });
    }

    function collectTextRecursive(node) {
      if (!node) return '';
      let out = typeof node.textContent === 'string' ? node.textContent : '';
      if (Array.isArray(node.children)) {
        for (const child of node.children) {
          out += ' ' + collectTextRecursive(child);
        }
      }
      return out.trim();
    }

    it('1 & 2. memuat script pada program/history.html sesuai urutan dan bootstrap tidak berjalan dua kali', () => {
      const historyHtml = fs.readFileSync(
        path.join(__dirname, '..', 'program', 'history.html'),
        'utf8'
      );
      const scriptMatches = Array.from(
        historyHtml.matchAll(/<script\b([^>]*)src=["']([^"']+)["'][^>]*><\/script>/gi)
      );

      assert.deepEqual(
        scriptMatches.map((m) => m[2]),
        [
          'js/risk-calculator.js',
          'js/detector.js',
          'js/detection-engine.js',
          'js/history.js',
          'js/app.js'
        ]
      );
      for (const match of scriptMatches) {
        assert.match(match[1], /\bdefer\b/i, `Script ${match[2]} wajib menggunakan defer`);
      }

      // Simulasi bootstrap browser via vm di halaman history
      const storage = createFakeStorage();
      const fakeDoc = createFakeHistoryDocument();
      const domListeners = [];
      fakeDoc.readyState = 'loading';
      fakeDoc.addEventListener = (type, fn) => {
        if (type === 'DOMContentLoaded') domListeners.push(fn);
      };

      const windowMock = { localStorage: storage, document: fakeDoc };
      const sandbox = {
        window: windowMock,
        globalThis: windowMock,
        document: fakeDoc,
        URL,
        Set,
        Map,
        WeakMap,
        Object,
        Array,
        String,
        Number,
        Boolean,
        Math,
        Date,
        JSON,
        Intl,
        RegExp,
        Error,
        TypeError,
        RangeError,
        console,
        setTimeout
      };
      vm.createContext(sandbox);

      for (const f of ['risk-calculator.js', 'detector.js', 'detection-engine.js', 'history.js', 'app.js']) {
        vm.runInContext(
          fs.readFileSync(path.join(__dirname, '..', 'program', 'js', f), 'utf8'),
          sandbox
        );
      }

      assert.equal(domListeners.length, 1);
      domListeners[0]();
      const firstInstance = windowMock.phishGuardApp;
      const secondInstance = windowMock.PhishGuardApp.bootstrap({ document: fakeDoc });

      assert.equal(secondInstance, firstInstance);
      assert.equal(fakeDoc._elements.get('history-search').getListenerCount('input'), 1);
      assert.equal(fakeDoc._elements.get('history-tbody').getListenerCount('click'), 1);
      assert.equal(fakeDoc._elements.get('clear-all-history-btn').getListenerCount('click'), 1);
    });

    it('3, 4 & 8. menampilkan empty state saat kosong, lalu merender tabel riwayat dan seluruh statistik 4 level risiko', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });
      const fakeDoc = createFakeHistoryDocument();
      const engine = new DetectionEngine();

      const app = new PhishGuardApp({
        detectionEngine: engine,
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      // Kondisi awal kosong
      assert.equal(fakeDoc._elements.get('history-table-wrap').classList.contains('is-hidden'), true);
      assert.equal(fakeDoc._elements.get('history-empty').classList.contains('is-hidden'), false);
      assert.equal(fakeDoc._elements.get('clear-all-history-btn').disabled, true);
      assert.equal(fakeDoc._elements.get('stat-total').textContent, '0');

      // Simpan 4 level risiko berbeda (Low, Medium, High, Critical)
      history.save(engine.analyze('Selamat pagi, silakan rapat pukul 09.00 WIB.')); // Low (0)
      history.save(
        engine.analyze('Paket Anda tertahan di bea cukai, bayar biaya tambahan agar tidak dikembalikan.')
      ); // Medium (26)
      history.save(
        engine.analyze('Akun Anda akan diblokir! Kirim kode OTP 998877 kepada petugas kami.')
      ); // High (77)
      history.save(
        engine.analyze('Akun Anda diblokir! Kirim OTP 849201 dan PIN 123456 ke http://paypa1-login.xyz/verify')
      ); // Critical (100)

      app.resetHistoryFilters();

      assert.equal(fakeDoc._elements.get('history-table-wrap').classList.contains('is-hidden'), false);
      assert.equal(fakeDoc._elements.get('history-empty').classList.contains('is-hidden'), true);
      assert.equal(fakeDoc._elements.get('clear-all-history-btn').disabled, false);

      const rows = fakeDoc._elements.get('history-tbody').children;
      assert.equal(rows.length, 4);

      // Pastikan pesan mentah atau OTP tidak pernah tampil pada tabel HTML
      const renderedText = collectTextRecursive(fakeDoc._elements.get('history-tbody'));
      assert.equal(renderedText.includes('998877'), false);
      assert.equal(renderedText.includes('849201'), false);
      assert.equal(renderedText.includes('123456'), false);

      // Verifikasi statistik aktual (total, High+Critical, rata-rata, dan ke-4 level risiko)
      assert.equal(fakeDoc._elements.get('stat-total').textContent, '4');
      assert.equal(fakeDoc._elements.get('stat-high-risk').textContent, '2');
      assert.equal(fakeDoc._elements.get('stat-low-count').textContent, '1');
      assert.equal(fakeDoc._elements.get('stat-medium-count').textContent, '1');
      assert.equal(fakeDoc._elements.get('stat-high-count').textContent, '1');
      assert.equal(fakeDoc._elements.get('stat-critical-count').textContent, '1');
      assert.equal(fakeDoc._badge.textContent, '4');
    });

    it('5, 6 & 7. menjalankan pencarian dan filter risiko secara bersamaan serta reset filter tanpa mengubah data asli', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });
      const fakeDoc = createFakeHistoryDocument();
      const engine = new DetectionEngine();

      history.save(engine.analyze('Paket Anda tertahan di bea cukai, cek http://jne-kurir.xyz/login sekarang.')); // High (parcel + URL)
      history.save(engine.analyze('Selamat! Anda menang hadiah uang tunai Rp25 juta, bayar admin ke rekening 1234567890.')); // Medium (fake_prize + money_transfer)
      history.save(engine.analyze('Akun Anda diblokir! Kirim OTP dan PIN ke http://paypa1-login.xyz/verify sekarang.')); // Critical (OTP + URL)
      history.save(engine.analyze('Informasi jadwal kuliah hari Senin.')); // Low

      const app = new PhishGuardApp({
        detectionEngine: engine,
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const tbody = fakeDoc._elements.get('history-tbody');
      const searchInput = fakeDoc._elements.get('history-search');
      const resetBtn = fakeDoc._elements.get('reset-history-filters-btn');
      const getFilterBtn = (k) => fakeDoc._filterButtons.find((b) => b.getAttribute('data-filter') === k);

      // Filter risiko Critical saja
      getFilterBtn('critical').dispatchEvent({ type: 'click' });
      assert.equal(tbody.children.length, 1);
      assert.equal(resetBtn.classList.contains('is-hidden'), false);

      // Filter High + pencarian kata kunci 'jne-kurir.xyz' bersamaan
      getFilterBtn('high').dispatchEvent({ type: 'click' });
      searchInput.value = 'jne-kurir.xyz';
      searchInput.dispatchEvent({ type: 'input' });
      assert.equal(tbody.children.length, 1);

      // Pencarian tidak cocok memunculkan empty state khusus hasil filter
      searchInput.value = 'kata_yang_tidak_ada_sama_sekali';
      searchInput.dispatchEvent({ type: 'input' });
      assert.equal(tbody.children.length, 0);
      assert.equal(fakeDoc._elements.get('history-empty').classList.contains('is-hidden'), false);
      assert.equal(fakeDoc._elements.get('history-empty-title').textContent, 'Tidak ada riwayat yang cocok');

      // Reset filter mengembalikan seluruh 4 record tanpa merusak data HistoryManager
      resetBtn.dispatchEvent({ type: 'click' });
      assert.equal(searchInput.value, '');
      assert.equal(tbody.children.length, 4);
      assert.equal(history.getAll().length, 4);
    });

    it('9, 10, 11 & 12. membuka detail modal, menghapus satu record, konfirmasi hapus seluruh riwayat, dan memperbarui statistik', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });
      const fakeDoc = createFakeHistoryDocument();
      const engine = new DetectionEngine();

      const recA = history.save(engine.analyze('Paket tertahan, kirim OTP ke http://jne-kurir.xyz/login'));
      const recB = history.save(engine.analyze('Akun Anda segera diblokir hari ini.'));
      history.save(engine.analyze('Rapat kampus dimulai pukul 08.00 WIB.'));

      const app = new PhishGuardApp({
        detectionEngine: engine,
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const tbody = fakeDoc._elements.get('history-tbody');
      assert.equal(tbody.children.length, 3);

      // 1. Buka detail melalui tombol Detail pada baris pertama
      const firstRowActions = tbody.children[0].children[5];
      const detailBtn = firstRowActions.children[0];
      assert.equal(detailBtn.getAttribute('data-action'), 'detail');
      const openedId = detailBtn.getAttribute('data-history-id');

      tbody.dispatchEvent({ type: 'click', target: detailBtn });

      const detailModal = fakeDoc._elements.get('detail-modal');
      assert.equal(detailModal.open, true);
      const modalText = collectTextRecursive(fakeDoc._elements.get('detail-modal-body'));
      assert.ok(modalText.includes('Skor Risiko:'));
      assert.equal(modalText.includes('Rapat kampus'), false);

      // Tutup modal detail via tombol [data-close-modal="detail-modal"]
      fakeDoc._closeButtons[0].dispatchEvent({ type: 'click' });
      assert.equal(detailModal.open, false);

      // 2. Hapus satu riwayat lewat tombol #detail-delete-btn setelah membuka detail recA
      app.openHistoryDetail(recA.id);
      assert.equal(detailModal.open, true);
      fakeDoc._elements.get('detail-delete-btn').dispatchEvent({ type: 'click' });

      assert.equal(detailModal.open, false);
      assert.equal(history.getAll().length, 2);
      assert.equal(tbody.children.length, 2);
      assert.equal(fakeDoc._elements.get('stat-total').textContent, '2');
      assert.equal(fakeDoc._badge.textContent, '2');

      // 3. Hapus satu riwayat melalui tombol Hapus langsung pada baris tabel (delegasi #history-tbody)
      const rowWithRecB = tbody.children.find(
        (tr) => tr.children[5]?.children[1]?.getAttribute('data-history-id') === recB.id
      );
      assert.ok(rowWithRecB);
      const rowDeleteBtn = rowWithRecB.children[5].children[1];
      assert.equal(rowDeleteBtn.getAttribute('data-action'), 'delete');
      tbody.dispatchEvent({ type: 'click', target: rowDeleteBtn });

      assert.equal(history.getAll().length, 1);
      assert.equal(tbody.children.length, 1);
      assert.equal(fakeDoc._elements.get('stat-total').textContent, '1');
      assert.equal(fakeDoc._badge.textContent, '1');

      // 3. Hapus seluruh riwayat wajib konfirmasi terlebih dahulu
      const confirmModal = fakeDoc._elements.get('confirm-clear-modal');
      fakeDoc._elements.get('clear-all-history-btn').dispatchEvent({ type: 'click' });
      assert.equal(confirmModal.open, true);
      // Belum terhapus sebelum konfirmasi
      assert.equal(history.getAll().length, 1);

      // Batal tidak menghapus
      fakeDoc._closeButtons[1].dispatchEvent({ type: 'click' });
      assert.equal(confirmModal.open, false);
      assert.equal(history.getAll().length, 1);

      // Buka lagi dan konfirmasi hapus semua -> seluruh riwayat & statistik nol
      fakeDoc._elements.get('clear-all-history-btn').dispatchEvent({ type: 'click' });
      fakeDoc._elements.get('confirm-clear-btn').dispatchEvent({ type: 'click' });

      assert.equal(confirmModal.open, false);
      assert.equal(history.getAll().length, 0);
      assert.equal(tbody.children.length, 0);
      assert.equal(fakeDoc._elements.get('stat-total').textContent, '0');
      assert.equal(fakeDoc._elements.get('stat-high-risk').textContent, '0');
      assert.equal(fakeDoc._elements.get('stat-avg-score').textContent, '0');
      assert.equal(fakeDoc._elements.get('clear-all-history-btn').disabled, true);
      assert.equal(fakeDoc._badge.textContent, '');
      assert.notEqual(openedId, '');
    });

    it('13, 14 & 15. menangani storage error, data lama tidak lengkap, dan melindungi konten dinamis dari DOM XSS', () => {
      // 1. Storage JSON rusak tidak crash & tidak membocorkan stack trace
      const corruptStorage = createFakeStorage();
      corruptStorage.setItem(HistoryManager.DEFAULT_STORAGE_KEY, '{json-rusak[[');
      const corruptHistory = new HistoryManager({ storage: corruptStorage });
      const docCorrupt = createFakeHistoryDocument();

      const appCorrupt = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: corruptHistory,
        document: docCorrupt,
        toastDurationMs: 0
      });
      appCorrupt.initialize();
      assert.equal(docCorrupt._elements.get('history-empty').classList.contains('is-hidden'), false);
      assert.equal(docCorrupt._elements.get('history-empty-title').textContent, 'Riwayat tidak dapat dimuat');

      // 2. Data lama tidak lengkap + payload XSS di summary & indikator aman dirender via textContent
      const legacyAndXssStorage = createFakeStorage();
      legacyAndXssStorage.setItem(
        HistoryManager.DEFAULT_STORAGE_KEY,
        JSON.stringify([
          {
            id: 'legacy_incomplete_1',
            score: 65,
            timestamp: '2026-06-01T10:00:00.000Z'
          },
          {
            id: 'xss_probe_1',
            score: 88,
            riskLevel: 'Critical',
            category: 'Critical Risk',
            categoryKey: 'critical',
            summary: '<script>alert(1)</script> Terdeteksi ancaman',
            indicators: [
              {
                id: 'otp_request',
                name: '<img src=x onerror=alert(1)>',
                category: 'Kredensial & Data Sensitif',
                severity: 'Critical',
                reason: 'Pesan berbahaya terdeteksi'
              }
            ],
            timestamp: '2026-12-10T10:00:00.000Z'
          }
        ])
      );

      const docXss = createFakeHistoryDocument();
      const appXss = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: legacyAndXssStorage }),
        document: docXss,
        toastDurationMs: 0
      });
      appXss.initialize();

      const tbody = docXss._elements.get('history-tbody');
      assert.equal(tbody.children.length, 2);

      // Buka detail data lama tidak lengkap & record XSS -> tidak crash dan memakai textContent
      const legacyOpen = appXss.openHistoryDetail('legacy_incomplete_1');
      assert.equal(legacyOpen.ok, true);
      const legacyModalText = collectTextRecursive(docXss._elements.get('detail-modal-body'));
      assert.ok(legacyModalText.includes('Skor Risiko: 65 / 100 (High)'));

      const xssOpen = appXss.openHistoryDetail('xss_probe_1');
      assert.equal(xssOpen.ok, true);
      const xssModalText = collectTextRecursive(docXss._elements.get('detail-modal-body'));
      assert.ok(xssModalText.includes('<img src=x onerror=alert(1)>'));

      // Verifikasi nol penggunaan innerHTML di app.js
      const appSource = fs.readFileSync(
        path.join(__dirname, '..', 'program', 'js', 'app.js'),
        'utf8'
      );
      assert.equal(/\.innerHTML\s*=/.test(appSource), false);
    });

    it('16. mengumumkan jumlah riwayat terbaru pada badge [data-history-count] saat bertambah dan saat nol', () => {
      const fakeDoc = createFakeScannerDocument();
      const history = new HistoryManager({ storage: createFakeStorage() });
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const badge = fakeDoc._badge;
      assert.equal(badge.getAttribute('role'), 'status');
      assert.equal(badge.getAttribute('aria-live'), 'polite');
      assert.equal(badge.getAttribute('aria-label'), 'Jumlah riwayat pemindaian: 0');

      fakeDoc._elements.get('message-input').value =
        'Akun Anda diblokir, segera kirim OTP ke http://verifikasi-akun.xyz';
      fakeDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });
      fakeDoc._elements.get('save-result-btn').dispatchEvent({ type: 'click' });

      assert.equal(badge.getAttribute('role'), 'status');
      assert.equal(badge.getAttribute('aria-live'), 'polite');
      assert.equal(badge.getAttribute('aria-label'), 'Jumlah riwayat pemindaian: 1');

      app.clearHistory();
      assert.equal(badge.getAttribute('aria-label'), 'Jumlah riwayat pemindaian: 0');
    });

    it('17. memasang role="status" dan aria-live="polite" pada #history-empty-desc serta memperbarui pesan saat filter/pencarian kosong', () => {
      const fakeDoc = createFakeHistoryDocument();
      const history = new HistoryManager({ storage: createFakeStorage() });
      history.save({
        id: 'scan_hist_1',
        score: 75,
        riskLevel: 'High',
        category: 'High Risk',
        categoryKey: 'high',
        summary: 'Terdeteksi tautan mencurigakan.',
        indicators: [],
        urls: [],
        recommendations: [],
        timestamp: '2026-12-20T08:00:00.000Z'
      });

      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const emptyDesc = fakeDoc._elements.get('history-empty-desc');
      const searchInput = fakeDoc._elements.get('history-search');
      assert.equal(emptyDesc.getAttribute('role'), 'status');
      assert.equal(emptyDesc.getAttribute('aria-live'), 'polite');

      // Pencarian tidak menemukan hasil -> kondisi kosong tampil dan pesan diperbarui
      searchInput.value = 'kata-kunci-tidak-ada';
      searchInput.dispatchEvent({ type: 'input' });

      assert.equal(fakeDoc._elements.get('history-empty').classList.contains('is-hidden'), false);
      assert.equal(fakeDoc._elements.get('history-empty-title').textContent, 'Tidak ada riwayat yang cocok');
      assert.match(emptyDesc.textContent, /Coba ubah kata kunci pencarian/);
    });

    it('18. memasang aria-controls="history-tbody" pada setiap tombol filter .filter-btn[data-filter] setelah inisialisasi', () => {
      const fakeDoc = createFakeHistoryDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      assert.equal(fakeDoc._filterButtons.length > 0, true);
      for (const btn of fakeDoc._filterButtons) {
        assert.equal(btn.getAttribute('aria-controls'), 'history-tbody');
      }
    });

    it('19. memasang aria-controls="history-tbody" pada #history-search setelah inisialisasi', () => {
      const fakeDoc = createFakeHistoryDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const searchInput = fakeDoc._elements.get('history-search');
      assert.equal(searchInput.getAttribute('aria-controls'), 'history-tbody');
    });

    it('20. memasang aria-controls="history-tbody" pada #reset-history-filters-btn setelah inisialisasi', () => {
      const fakeDoc = createFakeHistoryDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const resetFiltersBtn = fakeDoc._elements.get('reset-history-filters-btn');
      assert.equal(resetFiltersBtn.getAttribute('aria-controls'), 'history-tbody');
    });

    it('21. memasang aria-controls="history-tbody" pada #clear-all-history-btn setelah inisialisasi', () => {
      const fakeDoc = createFakeHistoryDocument();
      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const clearAllBtn = fakeDoc._elements.get('clear-all-history-btn');
      assert.equal(clearAllBtn.getAttribute('aria-controls'), 'history-tbody');
    });

    it('22. mengarahkan fokus ke #history-search setelah konfirmasi hapus semua riwayat berhasil', () => {
      const fakeDoc = createFakeHistoryDocument();
      const history = new HistoryManager({ storage: createFakeStorage() });
      history.save({
        id: 'scan_clear_focus_1',
        score: 70,
        riskLevel: 'High',
        category: 'High Risk',
        categoryKey: 'high',
        summary: 'Pesan uji hapus semua.',
        indicators: [],
        urls: [],
        recommendations: [],
        timestamp: '2026-12-21T08:00:00.000Z'
      });

      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const searchInput = fakeDoc._elements.get('history-search');
      const confirmModal = fakeDoc._elements.get('confirm-clear-modal');
      searchInput.focused = false;

      clickElement(fakeDoc._elements.get('clear-all-history-btn'));
      assert.equal(confirmModal.open, true);

      clickElement(fakeDoc._elements.get('confirm-clear-btn'));
      assert.equal(confirmModal.open, false);
      assert.equal(history.getAll().length, 0);
      assert.equal(searchInput.focused, true);
    });

    it('23. mereset filter, menyembunyikan tombol reset, dan memindahkan fokus ke #history-search saat #reset-history-filters-btn diklik', () => {
      const fakeDoc = createFakeHistoryDocument();
      const history = new HistoryManager({ storage: createFakeStorage() });
      history.save({
        id: 'scan_reset_focus_1',
        score: 80,
        riskLevel: 'Critical',
        category: 'Critical Risk',
        categoryKey: 'critical',
        summary: 'Pesan uji reset filter.',
        indicators: [],
        urls: [],
        recommendations: [],
        timestamp: '2026-12-22T08:00:00.000Z'
      });

      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const searchInput = fakeDoc._elements.get('history-search');
      const resetBtn = fakeDoc._elements.get('reset-history-filters-btn');

      // Aktifkan pencarian dan filter risiko sehingga tombol reset tampil
      searchInput.value = 'tidak-cocok';
      searchInput.dispatchEvent({ type: 'input' });
      clickElement(fakeDoc._filterButtons[2]);
      assert.equal(resetBtn.classList.contains('is-hidden'), false);

      searchInput.focused = false;
      clickElement(resetBtn);

      assert.equal(searchInput.value, '');
      assert.equal(fakeDoc._filterButtons[0].classList.contains('active'), true);
      assert.equal(resetBtn.classList.contains('is-hidden'), true);
      assert.equal(searchInput.focused, true);
    });

    it('24. mengarahkan fokus ke #history-search setelah satu entri riwayat berhasil dihapus dari tabel', () => {
      const fakeDoc = createFakeHistoryDocument();
      const history = new HistoryManager({ storage: createFakeStorage() });
      const saved = history.save({
        id: 'scan_row_delete_focus_1',
        score: 75,
        riskLevel: 'High',
        category: 'High Risk',
        categoryKey: 'high',
        summary: 'Pesan uji hapus satu baris.',
        indicators: [],
        urls: [],
        recommendations: [],
        timestamp: '2026-12-23T08:00:00.000Z'
      });

      const app = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      const tbody = fakeDoc._elements.get('history-tbody');
      const searchInput = fakeDoc._elements.get('history-search');
      const deleteRowBtn = tbody.children[0].children[5].children[1];
      assert.equal(deleteRowBtn.getAttribute('data-action'), 'delete');
      assert.equal(deleteRowBtn.getAttribute('data-history-id'), saved.id);

      searchInput.focused = false;
      tbody.dispatchEvent({ type: 'click', target: deleteRowBtn });

      assert.equal(history.getAll().length, 0);
      assert.equal(searchInput.focused, true);
    });
  });

  describe('Integrasi Halaman Dashboard UI (TASK #9E)', () => {
    function createFakeDashboardDocument({ initialActiveClass = 'is-active' } = {}) {
      const ids = [
        'nav-toggle',
        'nav-links',
        'demo-source',
        'demo-message-text',
        'demo-score-num',
        'demo-score-caption',
        'demo-risk-badge',
        'demo-tags',
        'toast-container'
      ];
      const map = new Map();
      for (const id of ids) {
        const tag = id.includes('toggle') ? 'button' : 'div';
        map.set(id, createMockElement(tag));
      }
      map.get('demo-risk-badge').classList.add('risk-badge');

      const demoTabs = ['otp', 'prize', 'education'].map((preset, index) => {
        const btn = createMockElement('button');
        btn.classList.add('demo-tab');
        if (index === 0 && initialActiveClass) {
          btn.classList.add(initialActiveClass);
        }
        btn.setAttribute('data-demo-preset', preset);
        btn.setAttribute('aria-selected', index === 0 ? 'true' : 'false');
        return btn;
      });
      const badge = createMockElement('span');

      return {
        readyState: 'complete',
        getElementById(id) {
          return map.get(id) || null;
        },
        createElement(tag) {
          return createMockElement(tag);
        },
        querySelectorAll(selector) {
          if (selector === '[data-history-count]') return [badge];
          if (selector === '.demo-tab[data-demo-preset]') return demoTabs;
          return [];
        },
        _elements: map,
        _demoTabs: demoTabs,
        _badge: badge
      };
    }

    function clickElement(el) {
      el.dispatchEvent({
        type: 'click',
        preventDefault() {},
        target: el,
        currentTarget: el
      });
    }

    function collectTextRecursive(node) {
      if (!node) return '';
      let out = typeof node.textContent === 'string' ? node.textContent : '';
      if (Array.isArray(node.children)) {
        for (const child of node.children) {
          out += ' ' + collectTextRecursive(child);
        }
      }
      return out.trim();
    }

    it('1, 2 & 11. memuat script program/index.html sesuai urutan, bootstrap satu kali, dan navigasi halaman valid', () => {
      const indexHtml = fs.readFileSync(
        path.join(__dirname, '..', 'program', 'index.html'),
        'utf8'
      );

      // Verifikasi urutan 5 script dengan defer
      const scriptMatches = Array.from(
        indexHtml.matchAll(/<script\b([^>]*)src=["']([^"']+)["'][^>]*><\/script>/gi)
      );
      assert.deepEqual(
        scriptMatches.map((m) => m[2]),
        [
          'js/risk-calculator.js',
          'js/detector.js',
          'js/detection-engine.js',
          'js/history.js',
          'js/app.js'
        ]
      );
      for (const match of scriptMatches) {
        assert.match(match[1], /\bdefer\b/i, `Script ${match[2]} wajib menggunakan defer`);
      }

      // Verifikasi tautan navigasi halaman & tombol mobile tersedia di index.html
      assert.match(indexHtml, /href=["']index\.html["']/i);
      assert.match(indexHtml, /href=["']scanner\.html["']/i);
      assert.match(indexHtml, /href=["']history\.html["']/i);
      assert.match(indexHtml, /id=["']nav-toggle["']/i);
      assert.match(indexHtml, /id=["']nav-links["']/i);

      // Verifikasi bootstrap browser via vm hanya berjalan satu kali
      const storage = createFakeStorage();
      const fakeDoc = createFakeDashboardDocument();
      const domListeners = [];
      fakeDoc.readyState = 'loading';
      fakeDoc.addEventListener = (type, fn) => {
        if (type === 'DOMContentLoaded') domListeners.push(fn);
      };

      const windowMock = { localStorage: storage, document: fakeDoc };
      const sandbox = {
        window: windowMock,
        globalThis: windowMock,
        document: fakeDoc,
        URL,
        Set,
        Map,
        WeakMap,
        Object,
        Array,
        String,
        Number,
        Boolean,
        Math,
        Date,
        JSON,
        Intl,
        RegExp,
        Error,
        TypeError,
        RangeError,
        console,
        setTimeout
      };
      vm.createContext(sandbox);

      for (const f of ['risk-calculator.js', 'detector.js', 'detection-engine.js', 'history.js', 'app.js']) {
        vm.runInContext(
          fs.readFileSync(path.join(__dirname, '..', 'program', 'js', f), 'utf8'),
          sandbox
        );
      }

      assert.equal(domListeners.length, 1);
      domListeners[0]();
      const firstInstance = windowMock.phishGuardApp;
      const secondInstance = windowMock.PhishGuardApp.bootstrap({ document: fakeDoc });

      assert.equal(secondInstance, firstInstance);
      assert.equal(fakeDoc._elements.get('nav-toggle').getListenerCount('click'), 1);
      for (const tab of fakeDoc._demoTabs) {
        assert.equal(tab.getListenerCount('click'), 1);
      }

      // Verifikasi toggle menu mobile berfungsi normal dan tidak ganda
      clickElement(fakeDoc._elements.get('nav-toggle'));
      assert.equal(fakeDoc._elements.get('nav-links').classList.contains('is-open'), true);
      clickElement(fakeDoc._elements.get('nav-toggle'));
      assert.equal(fakeDoc._elements.get('nav-links').classList.contains('is-open'), false);
    });

    it('3, 4, 5, 6, 7, 8 & 9. menguji seluruh tab & preset demo dengan DetectionEngine nyata tanpa false threat pada pesan aman', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });
      const engine = new DetectionEngine();
      const fakeDoc = createFakeDashboardDocument();

      const app = new PhishGuardApp({
        detectionEngine: engine,
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      // Inisialisasi default memuat preset pertama ('otp') menggunakan engine nyata
      const expectedOtp = engine.analyzeDetailed(PhishGuardApp.DEFAULT_SAMPLE_MESSAGES.otp).result;
      assert.equal(
        fakeDoc._elements.get('demo-message-text').textContent,
        PhishGuardApp.DEFAULT_SAMPLE_MESSAGES.otp
      );
      assert.equal(fakeDoc._elements.get('demo-score-num').textContent, String(expectedOtp.score));
      assert.equal(
        fakeDoc._elements.get('demo-risk-badge').getAttribute('data-risk'),
        expectedOtp.categoryKey
      );
      assert.equal(
        fakeDoc._elements.get('demo-risk-badge').classList.contains(`risk-badge--${expectedOtp.categoryKey}`),
        true
      );
      assert.ok(fakeDoc._elements.get('demo-tags').children.length >= expectedOtp.indicators.length);

      // Pindah ke tab 'prize' lewat event klik DOM
      clickElement(fakeDoc._demoTabs[1]);
      const expectedPrize = engine.analyzeDetailed(PhishGuardApp.DEFAULT_SAMPLE_MESSAGES.prize).result;
      assert.equal(fakeDoc._demoTabs[0].classList.contains('is-active'), false);
      assert.equal(fakeDoc._demoTabs[1].classList.contains('is-active'), true);
      assert.equal(fakeDoc._demoTabs[1].getAttribute('aria-selected'), 'true');
      assert.equal(
        fakeDoc._elements.get('demo-message-text').textContent,
        PhishGuardApp.DEFAULT_SAMPLE_MESSAGES.prize
      );
      assert.equal(fakeDoc._elements.get('demo-score-num').textContent, String(expectedPrize.score));
      assert.equal(fakeDoc._elements.get('demo-risk-badge').textContent, expectedPrize.category);
      assert.ok(
        fakeDoc._elements.get('demo-score-caption').textContent.includes(expectedPrize.summary)
      );
      assert.ok(collectTextRecursive(fakeDoc._elements.get('demo-tags')).length > 0);

      // Uji preset 'threat' melalui API dashboard
      const threatOutcome = app.runDashboardDemo('threat');
      const expectedThreat = engine.analyzeDetailed(PhishGuardApp.DEFAULT_SAMPLE_MESSAGES.threat).result;
      assert.equal(threatOutcome.ok, true);
      assert.equal(threatOutcome.snapshot.score, expectedThreat.score);
      assert.equal(fakeDoc._elements.get('demo-score-num').textContent, String(expectedThreat.score));

      // Pindah ke tab 'education' -> tidak memicu ancaman palsu
      clickElement(fakeDoc._demoTabs[2]);
      const expectedEdu = engine.analyzeDetailed(PhishGuardApp.DEFAULT_SAMPLE_MESSAGES.education).result;
      assert.equal(expectedEdu.categoryKey, 'low');
      assert.equal(fakeDoc._elements.get('demo-score-num').textContent, String(expectedEdu.score));
      assert.equal(fakeDoc._elements.get('demo-risk-badge').getAttribute('data-risk'), 'low');
      const eduTagsText = collectTextRecursive(fakeDoc._elements.get('demo-tags'));
      assert.ok(eduTagsText.includes('Aman'));

      // Uji preset 'normal' -> skor Low & 0 indikator
      const normalOutcome = app.runDashboardDemo('normal');
      const expectedNormal = engine.analyzeDetailed(PhishGuardApp.DEFAULT_SAMPLE_MESSAGES.normal).result;
      assert.equal(normalOutcome.ok, true);
      assert.equal(normalOutcome.snapshot.indicatorCount, 0);
      assert.equal(expectedNormal.categoryKey, 'low');
      assert.equal(fakeDoc._elements.get('demo-risk-badge').getAttribute('data-risk'), 'low');
      assert.ok(collectTextRecursive(fakeDoc._elements.get('demo-tags')).includes('Aman'));
    });

    it('10. menangani error dan ketidaksediaan DetectionEngine pada demo dashboard tanpa crash', () => {
      // 1. Engine null / tidak tersedia
      const docUnavailable = createFakeDashboardDocument({ initialActiveClass: 'active' });
      const appNoEngine = new PhishGuardApp({
        detectionEngine: null,
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: docUnavailable,
        toastDurationMs: 0
      });
      appNoEngine.initialize();

      assert.equal(docUnavailable._elements.get('demo-score-num').textContent, '--');
      assert.equal(docUnavailable._elements.get('demo-risk-badge').getAttribute('data-risk'), 'error');
      assert.equal(
        docUnavailable._elements.get('demo-risk-badge').classList.contains('risk-badge--error'),
        true
      );
      assert.ok(collectTextRecursive(docUnavailable._elements.get('demo-tags')).length > 0);

      // 2. Engine melempar exception internal atau status failed -> stack trace / secret tidak bocor
      const faultyEngine = {
        analyzeDetailed() {
          throw new Error('secret internal token leak details');
        }
      };
      const docError = createFakeDashboardDocument();
      const appError = new PhishGuardApp({
        detectionEngine: faultyEngine,
        historyManager: new HistoryManager({ storage: createFakeStorage() }),
        document: docError,
        toastDurationMs: 0
      });
      appError.initialize();

      const res = appError.runDashboardDemo('prize');
      assert.equal(res.ok, false);
      assert.equal(res.status, 'failed');
      assert.equal(docError._elements.get('demo-score-num').textContent, '--');
      assert.equal(
        docError._elements.get('demo-score-caption').textContent.includes('secret'),
        false
      );

      // Preset invalid mengembalikan invalid_preset dengan aman
      const invalidRes = appError.runDashboardDemo('tidak-ada');
      assert.equal(invalidRes.ok, false);
      assert.equal(invalidRes.status, 'invalid_preset');
    });

    it('12 & 13. membaca statistik aktual HistoryManager, tidak menyimpan demo otomatis, dan menghindari analisis duplikat', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });
      const realEngine = new DetectionEngine();

      // Simpan satu record manual terlebih dahulu (simulasi dari halaman Scanner)
      const preScan = realEngine.analyzeDetailed(PhishGuardApp.DEFAULT_SAMPLE_MESSAGES.otp).result;
      history.save(preScan);

      let engineCalls = 0;
      const spyEngine = {
        analyzeDetailed(msg) {
          engineCalls += 1;
          return realEngine.analyzeDetailed(msg);
        }
      };

      const fakeDoc = createFakeDashboardDocument();
      const app = new PhishGuardApp({
        detectionEngine: spyEngine,
        historyManager: history,
        document: fakeDoc,
        toastDurationMs: 0
      });
      app.initialize();

      // Badge menampilkan statistik riwayat aktual (1, bukan 0 atau dummy)
      assert.equal(fakeDoc._badge.textContent, '1');
      // Initialize menjalankan demo preset aktif ('otp') tepat 1 kali
      assert.equal(engineCalls, 1);

      // Mengklik tab aktif ('otp') lagi tidak memanggil engine berulang
      clickElement(fakeDoc._demoTabs[0]);
      assert.equal(engineCalls, 1);

      // Berpindah ke 'prize' memanggil engine sekali lagi (total 2)
      clickElement(fakeDoc._demoTabs[1]);
      assert.equal(engineCalls, 2);

      // Kembali ke 'otp' memakai cache (engineCalls tetap 2!) dan UI tetap kembali ke OTP
      clickElement(fakeDoc._demoTabs[0]);
      assert.equal(engineCalls, 2);
      assert.equal(
        fakeDoc._elements.get('demo-message-text').textContent,
        PhishGuardApp.DEFAULT_SAMPLE_MESSAGES.otp
      );

      // Demo tidak menambah riwayat dan tidak mengisi lastResult scanner
      assert.equal(history.getAll().length, 1);
      assert.equal(app.getLastResult(), null);

      // Simulasi simpan manual baru melalui scan (autoSave: false) + saveLastResult memperbarui statistik badge
      const scanOutcome = app.scan(PhishGuardApp.DEFAULT_SAMPLE_MESSAGES.prize, { autoSave: false });
      assert.equal(scanOutcome.ok, true);
      assert.equal(history.getAll().length, 1);
      assert.equal(fakeDoc._badge.textContent, '1');

      const saved = app.saveLastResult();
      assert.equal(saved.ok, true);
      assert.equal(history.getAll().length, 2);
      assert.equal(fakeDoc._badge.textContent, '2');
    });

    it('14. melindungi dashboard demo dari DOM XSS dan mencegah kebocoran evidence sensitif', () => {
      const xssEngine = {
        analyzeDetailed() {
          return {
            status: 'success',
            ok: true,
            result: {
              score: 85,
              category: 'Critical',
              categoryKey: 'critical',
              summary: '<img src=x onerror=alert(1)> Bahaya tinggi',
              indicators: [
                {
                  id: 'otp_request',
                  name: '<script>alert("xss")</script>',
                  category: 'Kredensial & Data Sensitif',
                  severity: 'Critical',
                  weight: 30,
                  evidence: 'RAHASIA_KODE_OTP_998877'
                }
              ],
              recommendations: ['Jangan bagikan kode verifikasi']
            }
          };
        }
      };

      const history = new HistoryManager({ storage: createFakeStorage() });
      const fakeDoc = createFakeDashboardDocument();
      const app = new PhishGuardApp({
        detectionEngine: xssEngine,
        historyManager: history,
        document: fakeDoc,
        sampleMessages: {
          otp: '<script>alert("msg")</script> Masukkan OTP 998877'
        },
        toastDurationMs: 0
      });
      app.initialize();

      const tagsText = collectTextRecursive(fakeDoc._elements.get('demo-tags'));
      const captionText = fakeDoc._elements.get('demo-score-caption').textContent;

      // Payload script disimpan sebagai literal textContent dan bukan HTML aktif
      assert.equal(fakeDoc._elements.get('demo-message-text').textContent.includes('<script>'), true);
      assert.ok(tagsText.includes('<script>alert("xss")</script>'));
      // Evidence sensitif tidak ditampilkan di tag maupun caption, dan tidak tersimpan ke history
      assert.equal(tagsText.includes('RAHASIA_KODE_OTP_998877'), false);
      assert.equal(captionText.includes('RAHASIA_KODE_OTP_998877'), false);
      assert.equal(history.getAll().length, 0);

      // Pastikan tidak ada penggunaan innerHTML di app.js
      const appSource = fs.readFileSync(
        path.join(__dirname, '..', 'program', 'js', 'app.js'),
        'utf8'
      );
      assert.equal(/\.innerHTML\s*=/.test(appSource), false);
    });
  });

  describe('Audit Integrasi Lintas Halaman (Phase 1)', () => {
    it('menyelaraskan urutan 5 script defer dan tautan navigasi pada index.html, scanner.html, dan history.html', () => {
      const expectedScripts = [
        'js/risk-calculator.js',
        'js/detector.js',
        'js/detection-engine.js',
        'js/history.js',
        'js/app.js'
      ];

      for (const page of ['index.html', 'scanner.html', 'history.html']) {
        const html = fs.readFileSync(path.join(__dirname, '..', 'program', page), 'utf8');
        const matches = Array.from(
          html.matchAll(/<script\b([^>]*)src=["']([^"']+)["'][^>]*><\/script>/gi)
        );
        assert.deepEqual(
          matches.map((m) => m[2]),
          expectedScripts,
          `Urutan script pada ${page} harus konsisten`
        );
        for (const m of matches) {
          assert.match(m[1], /\bdefer\b/i, `Script ${m[2]} pada ${page} wajib memakai defer`);
        }
        assert.match(html, /href=["']index\.html["']/i, `${page} harus memiliki tautan ke index.html`);
        assert.match(html, /href=["']scanner\.html["']/i, `${page} harus memiliki tautan ke scanner.html`);
        assert.match(html, /href=["']history\.html["']/i, `${page} harus memiliki tautan ke history.html`);
        assert.match(html, /data-history-count/i, `${page} harus memiliki badge data-history-count`);
      }
    });

    it('menyelaraskan ambang skor RiskCalculator pada demo dashboard (80/55/25) tanpa teks "Risk Risk" ganda', () => {
      const thresholdEngine = {
        analyzeDetailed(msg) {
          const score = msg.includes('75') ? 75 : 54;
          return {
            status: 'success',
            ok: true,
            result: {
              score,
              summary: 'Ringkasan ambang skor.',
              indicators: [{ id: 'otp_request', name: 'Permintaan OTP', category: 'Kredensial', severity: 'High' }]
            }
          };
        }
      };

      const badge = createMockElement('span');
      const caption = createMockElement('div');
      const fakeDoc = {
        getElementById(id) {
          if (id === 'demo-risk-badge') return badge;
          if (id === 'demo-score-caption') return caption;
          if (id === 'demo-message-text') return createMockElement('p');
          if (id === 'demo-score-num') return createMockElement('span');
          if (id === 'demo-tags') return createMockElement('div');
          return null;
        },
        createElement: createMockElement,
        querySelectorAll: () => []
      };

      const app = new PhishGuardApp({
        detectionEngine: thresholdEngine,
        historyManager: null,
        document: fakeDoc,
        sampleMessages: {
          otp: 'Uji skor 75 batas High',
          prize: 'Uji skor 54 batas Medium'
        },
        toastDurationMs: 0
      });

      const res75 = app.runDashboardDemo('otp');
      assert.equal(res75.snapshot.riskLevel, 'High');
      assert.equal(res75.snapshot.category, 'High Risk');
      assert.equal(res75.snapshot.categoryKey, 'high');
      assert.equal(badge.textContent, 'High Risk');
      assert.equal(caption.textContent.includes('Risk Risk'), false);

      const res54 = app.runDashboardDemo('prize');
      assert.equal(res54.snapshot.riskLevel, 'Medium');
      assert.equal(res54.snapshot.category, 'Medium Risk');
      assert.equal(res54.snapshot.categoryKey, 'medium');
    });

    it('mengatur ulang state filter saat clearHistory dan menghapus error scanner saat clear-btn diklik', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });
      const engine = new DetectionEngine();
      history.save(engine.analyze('Akun diblokir, kirim OTP 123456 sekarang.'));

      const searchInput = createMockElement('input');
      const resetFiltersBtn = createMockElement('button');
      const clearAllBtn = createMockElement('button');
      const historyTbody = createMockElement('tbody');
      const filterAll = createMockElement('button');
      filterAll.setAttribute('data-filter', 'all');
      const filterHigh = createMockElement('button');
      filterHigh.setAttribute('data-filter', 'high');
      filterHigh.classList.add('active');

      const scannerForm = createMockElement('form');
      const messageInput = createMockElement('textarea');
      const clearBtn = createMockElement('button');
      const validationAlert = createMockElement('div');
      const validationMsg = createMockElement('span');

      const byId = new Map([
        ['history-search', searchInput],
        ['reset-history-filters-btn', resetFiltersBtn],
        ['clear-all-history-btn', clearAllBtn],
        ['history-tbody', historyTbody],
        ['scanner-form', scannerForm],
        ['message-input', messageInput],
        ['clear-btn', clearBtn],
        ['validation-alert', validationAlert],
        ['validation-message', validationMsg]
      ]);

      const fakeDoc = {
        getElementById: (id) => byId.get(id) || null,
        createElement: createMockElement,
        querySelectorAll(sel) {
          if (sel === '.filter-btn[data-filter]') return [filterAll, filterHigh];
          return [];
        }
      };

      const app = new PhishGuardApp({
        detectionEngine: engine,
        historyManager: history,
        document: fakeDoc,
        autoSave: false,
        toastDurationMs: 0
      });
      app.initialize();

      // Aktifkan filter & pencarian lalu clearHistory -> filter & reset button ikut bersih
      filterHigh.dispatchEvent({ type: 'click' });
      searchInput.value = 'OTP';
      searchInput.dispatchEvent({ type: 'input' });
      assert.equal(resetFiltersBtn.classList.contains('is-hidden'), false);

      app.clearHistory();
      assert.equal(searchInput.value, '');
      assert.equal(filterAll.classList.contains('active'), true);
      assert.equal(filterHigh.classList.contains('active'), false);
      assert.equal(resetFiltersBtn.classList.contains('is-hidden'), true);

      // Trigger error validasi di scanner lalu klik clear-btn -> lastError ikut bersih
      app.scan('');
      assert.ok(app.getState().lastError);
      clearBtn.dispatchEvent({ type: 'click' });
      assert.equal(app.getState().lastError, null);
    });
  });

  describe('Integrasi CSS Bersama (Phase 2)', () => {
    it('memastikan program/css/style.css valid, bersih dari skrip PowerShell, dan terhubung dari ketiga halaman HTML', () => {
      const styleCss = fs.readFileSync(
        path.join(__dirname, '..', 'program', 'css', 'style.css'),
        'utf8'
      );

      assert.equal(/\b(Set-Content|Add-Content)\b/i.test(styleCss), false);
      assert.equal(/^'@/m.test(styleCss), false);
      assert.match(styleCss, /--color-bg:\s*#F5F8FC/i);
      assert.match(styleCss, /--color-surface:\s*#FFFFFF/i);
      assert.match(styleCss, /--color-primary:\s*#17365D/i);
      assert.match(styleCss, /--color-blue:\s*#2563EB/i);
      assert.match(styleCss, /--color-teal:\s*#0D9488/i);
      assert.match(styleCss, /\.site-header\b/);
      assert.match(styleCss, /\.nav-badge\[data-count="0"\]/);
      assert.match(styleCss, /\.demo-tab\.active\b/);
      assert.match(styleCss, /\.demo-tab\.is-active\b/);

      // Keseimbangan kurung kurawal CSS
      const opens = (styleCss.match(/\{/g) || []).length;
      const closes = (styleCss.match(/\}/g) || []).length;
      assert.equal(opens, closes);
      assert.ok(opens > 20);

      for (const page of ['index.html', 'scanner.html', 'history.html']) {
        const html = fs.readFileSync(path.join(__dirname, '..', 'program', page), 'utf8');
        assert.match(
          html,
          /<link\s+rel=["']stylesheet["']\s+href=["']css\/style\.css["']/i,
          `${page} wajib memuat css/style.css`
        );
      }
    });

    it('memverifikasi counter warning/over-limit, sample-chip active state, data-severity indikator, Escape search clear, dan backdrop modal close', () => {
      const sharedStorage = createFakeStorage();
      const historyManager = new HistoryManager({ storage: sharedStorage });

      // 1. Scanner UX: counter warn (>=85%), counter over (>5000), sample-chip is-selected, data-risk & data-severity
      const scanDoc = createFakeScannerDocument();
      const otpChip = scanDoc._sampleChips.find((c) => c.getAttribute('data-sample') === 'otp');
      const normalChip = scanDoc._sampleChips.find((c) => c.getAttribute('data-sample') === 'normal');

      const scanApp = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager,
        document: scanDoc,
        autoSave: false,
        toastDurationMs: 0
      });
      scanApp.initialize();

      const msgInput = scanDoc._elements.get('message-input');
      const counter = scanDoc._elements.get('char-counter');

      msgInput.value = 'A'.repeat(4300);
      msgInput.dispatchEvent({ type: 'input' });
      assert.equal(counter.classList.contains('char-counter--warn'), true);
      assert.equal(counter.classList.contains('char-counter--over'), false);

      msgInput.value = 'A'.repeat(5005);
      msgInput.dispatchEvent({ type: 'input' });
      assert.equal(counter.classList.contains('char-counter--warn'), false);
      assert.equal(counter.classList.contains('char-counter--over'), true);

      assert.equal(scanApp.applySampleMessage('otp'), true);
      assert.equal(otpChip.classList.contains('is-selected'), true);
      assert.equal(otpChip.getAttribute('aria-pressed'), 'true');
      assert.equal(normalChip.classList.contains('is-selected'), false);

      const res = scanApp.scan(msgInput.value, { autoSave: false });
      assert.equal(res.ok, true);
      assert.equal(scanDoc._elements.get('result-score-value').getAttribute('data-risk'), res.result.categoryKey);
      const indCards = scanDoc._elements.get('indicators-container').children;
      assert.ok(indCards.length > 0);
      assert.ok(indCards[0].getAttribute('data-severity'));

      scanApp.saveLastResult();

      // 2. History UX: live filtered count, Escape to clear search, backdrop click close modal
      const histElements = new Map();
      for (const id of [
        'stat-total',
        'stat-high-risk',
        'stat-avg-score',
        'stat-low-count',
        'stat-medium-count',
        'stat-high-count',
        'stat-critical-count',
        'clear-all-history-btn',
        'reset-history-filters-btn',
        'history-search',
        'history-result-count',
        'history-table-wrap',
        'history-tbody',
        'history-empty',
        'history-empty-title',
        'history-empty-desc',
        'detail-modal',
        'detail-modal-body',
        'detail-delete-btn',
        'confirm-clear-modal',
        'confirm-clear-btn',
        'toast-container'
      ]) {
        histElements.set(id, createMockElement(id.endsWith('-modal') ? 'dialog' : 'div'));
      }
      histElements.get('history-result-count').classList.add('is-hidden');
      const histDoc = {
        readyState: 'complete',
        getElementById: (id) => histElements.get(id) || null,
        createElement: (tag) => createMockElement(tag),
        querySelectorAll: () => [],
        _elements: histElements
      };

      const histApp = new PhishGuardApp({
        detectionEngine: new DetectionEngine(),
        historyManager,
        document: histDoc,
        toastDurationMs: 0
      });
      histApp.initialize();

      const searchInput = histDoc._elements.get('history-search');
      const resultCountEl = histDoc._elements.get('history-result-count');
      searchInput.value = 'OTP';
      searchInput.dispatchEvent({ type: 'input' });
      assert.equal(resultCountEl.classList.contains('is-hidden'), false);
      assert.match(resultCountEl.textContent, /Menampilkan \d+ dari 1 riwayat/);

      searchInput.dispatchEvent({ type: 'keydown', key: 'Escape' });
      assert.equal(searchInput.value, '');
      assert.equal(resultCountEl.classList.contains('is-hidden'), true);

      const confirmModal = histDoc._elements.get('confirm-clear-modal');
      confirmModal.open = true;
      confirmModal.dispatchEvent({ type: 'click', target: confirmModal });
      assert.equal(confirmModal.open, false);
    });
  });
});
