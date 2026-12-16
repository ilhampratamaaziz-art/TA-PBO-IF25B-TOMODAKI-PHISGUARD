'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const PROGRAM_DIR = path.join(__dirname, '..', 'program');

function createSharedStorage() {
  const store = new Map();
  return {
    getItem(key) {
      return store.has(key) ? store.get(key) : null;
    },
    setItem(key, value) {
      store.set(key, String(value));
    },
    removeItem(key) {
      store.delete(key);
    },
    _dumpRaw(key) {
      return store.get(key);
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
      if (idx >= 0) {
        children.splice(idx, 1);
      }
      return child;
    },
    addEventListener(type, handler) {
      if (!listeners.has(type)) {
        listeners.set(type, []);
      }
      listeners.get(type).push(handler);
    },
    dispatchEvent(event) {
      const evtObj = event && typeof event === 'object' ? event : { type: 'event' };
      if (!evtObj.target) {
        evtObj.target = el;
      }
      let current = el;
      while (current) {
        const currentListeners = current._getListeners ? current._getListeners(evtObj.type) : [];
        evtObj.currentTarget = current;
        for (const handler of currentListeners) {
          handler(evtObj);
        }
        current = evtObj.bubbles ? current.parentNode : null;
      }
    },
    _getListeners(type) {
      return listeners.has(type) ? listeners.get(type) : [];
    },
    setAttribute(key, value) {
      attributes.set(key, String(value));
    },
    getAttribute(key) {
      return attributes.has(key) ? attributes.get(key) : null;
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
        if (force) {
          classes.add(name);
        } else {
          classes.delete(name);
        }
        return Boolean(force);
      },
      contains: (name) => classes.has(name)
    }
  };
  return el;
}

function collectText(node) {
  if (!node) return '';
  let text = typeof node.textContent === 'string' ? node.textContent : '';
  if (Array.isArray(node.children)) {
    for (const child of node.children) {
      text += ' ' + collectText(child);
    }
  }
  return text.trim();
}

function clickEl(target) {
  target.dispatchEvent({
    type: 'click',
    bubbles: true,
    preventDefault() {},
    target,
    currentTarget: target
  });
}

function createPageDom(pageName) {
  const byId = new Map();
  const ensure = (id, tag = 'div') => {
    if (!byId.has(id)) {
      byId.set(id, createMockElement(tag));
    }
    return byId.get(id);
  };

  // Elemen umum navigasi & toast
  ensure('nav-toggle', 'button');
  ensure('nav-links', 'ul');
  ensure('toast-container', 'div');
  const navBadges = [createMockElement('span')];

  let demoTabs = [];
  let sampleChips = [];
  let filterButtons = [];
  let closeButtons = [];

  if (pageName === 'index.html') {
    for (const id of [
      'demo-source',
      'demo-message-text',
      'demo-score-num',
      'demo-score-caption',
      'demo-risk-badge',
      'demo-tags'
    ]) {
      ensure(id);
    }
    byId.get('demo-risk-badge').classList.add('risk-badge');
    demoTabs = ['otp', 'prize', 'education'].map((preset, idx) => {
      const btn = createMockElement('button');
      btn.classList.add('demo-tab');
      if (idx === 0) btn.classList.add('active');
      btn.setAttribute('data-demo-preset', preset);
      btn.setAttribute('aria-selected', idx === 0 ? 'true' : 'false');
      return btn;
    });
  } else if (pageName === 'scanner.html') {
    for (const id of [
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
      'save-btn-text'
    ]) {
      ensure(id);
    }
    byId.get('gauge-progress').setAttribute('r', '54');
    sampleChips = ['otp', 'prize', 'threat', 'education', 'normal'].map((key) => {
      const chip = createMockElement('button');
      chip.setAttribute('data-sample', key);
      return chip;
    });
  } else if (pageName === 'history.html') {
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
      'history-table-wrap',
      'history-tbody',
      'history-empty',
      'history-empty-title',
      'history-empty-desc',
      'detail-modal',
      'detail-modal-body',
      'detail-delete-btn',
      'confirm-clear-modal',
      'confirm-clear-btn'
    ]) {
      ensure(id, id.endsWith('-modal') ? 'dialog' : 'div');
    }
    filterButtons = ['all', 'critical', 'high', 'medium', 'low'].map((key) => {
      const btn = createMockElement('button');
      btn.setAttribute('data-filter', key);
      if (key === 'all') btn.classList.add('active');
      return btn;
    });
    closeButtons = ['detail-modal', 'confirm-clear-modal'].map((modalId) => {
      const btn = createMockElement('button');
      btn.setAttribute('data-close-modal', modalId);
      return btn;
    });
  }

  return {
    readyState: 'complete',
    getElementById(id) {
      return byId.get(id) || null;
    },
    createElement(tag) {
      return createMockElement(tag);
    },
    querySelectorAll(selector) {
      if (selector === '[data-history-count]') return navBadges;
      if (selector === '.demo-tab[data-demo-preset]') return demoTabs;
      if (selector === '.sample-chip[data-sample]') return sampleChips;
      if (selector === '.filter-btn[data-filter]') return filterButtons;
      if (selector === '[data-close-modal]') return closeButtons;
      return [];
    },
    _elements: byId,
    _navBadges: navBadges,
    _demoTabs: demoTabs,
    _sampleChips: sampleChips,
    _filterButtons: filterButtons,
    _closeButtons: closeButtons
  };
}

function loadHtmlPageInVm(pageName, sharedStorage, options = {}) {
  const html = fs.readFileSync(path.join(PROGRAM_DIR, pageName), 'utf8');
  const scriptSrcs = Array.from(
    html.matchAll(/<script\b[^>]*src=["']([^"']+)["'][^>]*><\/script>/gi)
  ).map((m) => m[1]);

  const fakeDoc = createPageDom(pageName);
  const windowMock = {
    document: fakeDoc
  };

  if (options.throwOnStorageAccess) {
    Object.defineProperty(windowMock, 'localStorage', {
      get() {
        throw new Error('SecurityError: storage disabled');
      }
    });
  } else {
    windowMock.localStorage = sharedStorage;
  }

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

  const excludeScripts = new Set(options.excludeScripts || []);
  for (const relSrc of scriptSrcs) {
    if (excludeScripts.has(relSrc)) continue;
    const absPath = path.join(PROGRAM_DIR, relSrc);
    vm.runInContext(fs.readFileSync(absPath, 'utf8'), sandbox);
  }

  return {
    window: windowMock,
    document: fakeDoc,
    app: windowMock.phishGuardApp
  };
}

describe('PHISHGUARD End-to-End Application Workflows (Phase 3)', () => {
  it('menjalankan alur E2E lengkap: Dashboard Demo -> Scanner Multi-Detector -> Manual Save -> History Search/Filter/Detail/Delete -> Confirm Clear', () => {
    const sharedStorage = createSharedStorage();

    // 1-2. Pengguna membuka Dashboard (index.html) & menjalankan demo deteksi
    const dash = loadHtmlPageInVm('index.html', sharedStorage);
    assert.ok(dash.app);
    const otpScore = Number(dash.document._elements.get('demo-score-num').textContent);
    assert.ok(otpScore >= 55);
    assert.match(dash.document._elements.get('demo-risk-badge').textContent, /High Risk|Critical Risk/);

    // Beralih tab demo hadiah palsu lalu pesan edukasi
    clickEl(dash.document._demoTabs[1]);
    assert.ok(Number(dash.document._elements.get('demo-score-num').textContent) >= 25);
    clickEl(dash.document._demoTabs[2]);
    assert.equal(dash.document._elements.get('demo-risk-badge').getAttribute('data-risk'), 'low');
    assert.ok(collectText(dash.document._elements.get('demo-tags')).includes('Aman'));

    // Hasil demo TIDAK boleh masuk ke localStorage / riwayat
    assert.equal(sharedStorage._dumpRaw(dash.window.HistoryManager.DEFAULT_STORAGE_KEY), undefined);
    assert.equal(dash.document._navBadges[0].getAttribute('data-count'), '0');

    // 3-8. Pengguna membuka Scanner (scanner.html) & memindai pesan phishing multi-vektor
    const scanner = loadHtmlPageInVm('scanner.html', sharedStorage);
    assert.ok(scanner.app);
    const scannerDoc = scanner.document;
    const messageInput = scannerDoc._elements.get('message-input');
    const phishingMsg =
      'PERINGATAN: Akun Anda akan segera diblokir! Kirim kode OTP 774411 dan PIN ATM ke http://paypa1-verify.xyz/login sekarang.';
    messageInput.value = phishingMsg;
    messageInput.dispatchEvent({ type: 'input' });

    scannerDoc._elements.get('scanner-form').dispatchEvent({
      type: 'submit',
      preventDefault() {}
    });

    // Verifikasi hasil penggabungan seluruh detector (OTP + URL + Scam) oleh DetectionEngine & RiskCalculator
    assert.equal(scannerDoc._elements.get('result-section').classList.contains('is-visible'), true);
    const criticalScore = Number(scannerDoc._elements.get('result-score-value').textContent);
    assert.ok(criticalScore >= 80, `Harus Critical (>=80), actual: ${criticalScore}`);
    assert.equal(scannerDoc._elements.get('result-category-badge').getAttribute('data-risk'), 'critical');
    assert.ok(Number(scannerDoc._elements.get('indicator-count').textContent) >= 3);
    assert.equal(Number(scannerDoc._elements.get('url-count').textContent), 1);
    assert.ok(collectText(scannerDoc._elements.get('urls-container')).includes('paypa1-verify.xyz'));
    assert.ok(scannerDoc._elements.get('recommendations-list').children.length >= 1);
    assert.ok(scannerDoc._elements.get('score-breakdown').children.length >= 1);
    // Privasi: OTP mentah tidak muncul di ringkasan UI hasil
    assert.equal(collectText(scannerDoc._elements.get('result-section')).includes('774411'), false);

    // Save wajib manual: belum tersimpan sebelum menekan #save-result-btn
    assert.equal(sharedStorage._dumpRaw(scanner.window.HistoryManager.DEFAULT_STORAGE_KEY), undefined);
    assert.equal(scannerDoc._elements.get('save-result-btn').disabled, false);

    // 9-10. Pengguna menyimpan hasil pertama secara manual lalu menambah 2 scan (scam sedang & pesan normal)
    clickEl(scannerDoc._elements.get('save-result-btn'));
    assert.equal(scannerDoc._elements.get('save-result-btn').disabled, true);
    assert.equal(scannerDoc._navBadges[0].textContent, '1');

    // Scan 2: Parcel scam (Medium/High) + Save manual
    messageInput.value = 'Paket Anda tertahan di gudang kurir, bayar biaya administrasi tambahan Rp150rb agar paket tidak dikembalikan.';
    scannerDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });
    clickEl(scannerDoc._elements.get('save-result-btn'));

    // Scan 3: Pesan normal aman (Low) + Save manual
    messageInput.value = 'Selamat pagi, rapat tim dimulai jam 09.00 di ruang kelas B.';
    scannerDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });
    assert.equal(scannerDoc._elements.get('result-category-badge').getAttribute('data-risk'), 'low');
    assert.equal(scannerDoc._elements.get('indicator-count').textContent, '0');
    clickEl(scannerDoc._elements.get('save-result-btn'));
    assert.equal(scannerDoc._navBadges[0].textContent, '3');

    // Pastikan pesan mentah & kode OTP 774411 tidak pernah tersimpan di localStorage
    const rawSaved = sharedStorage._dumpRaw(scanner.window.HistoryManager.DEFAULT_STORAGE_KEY);
    assert.ok(rawSaved);
    assert.equal(rawSaved.includes('774411'), false);
    assert.equal(rawSaved.includes('ruang kelas B'), false);

    // 11-12. Pengguna membuka History (history.html) menggunakan storage yang sama
    const histPage = loadHtmlPageInVm('history.html', sharedStorage);
    const histDoc = histPage.document;
    const tbody = histDoc._elements.get('history-tbody');
    assert.equal(tbody.children.length, 3);
    assert.equal(histDoc._elements.get('stat-total').textContent, '3');
    assert.equal(histDoc._elements.get('stat-critical-count').textContent, '1');
    assert.equal(histDoc._elements.get('stat-low-count').textContent, '1');
    assert.equal(histDoc._elements.get('clear-all-history-btn').disabled, false);

    // 13-14. Pengguna mencari & memfilter berdasarkan tingkat risiko bersamaan
    const critFilterBtn = histDoc._filterButtons.find((b) => b.getAttribute('data-filter') === 'critical');
    clickEl(critFilterBtn);
    assert.equal(tbody.children.length, 1);

    const searchInput = histDoc._elements.get('history-search');
    searchInput.value = 'paypa1-verify.xyz';
    searchInput.dispatchEvent({ type: 'input' });
    assert.equal(tbody.children.length, 1);

    // Reset filter mengembalikan 3 baris
    clickEl(histDoc._elements.get('reset-history-filters-btn'));
    assert.equal(tbody.children.length, 3);

    // 15. Pengguna membuka detail modal
    const detailBtn = tbody.children[0].children[5].children[0];
    clickEl(detailBtn);
    const detailModal = histDoc._elements.get('detail-modal');
    assert.equal(detailModal.open, true);
    assert.ok(collectText(histDoc._elements.get('detail-modal-body')).includes('Skor Risiko:'));
    clickEl(histDoc._closeButtons[0]);
    assert.equal(detailModal.open, false);

    // 16. Pengguna menghapus satu riwayat
    const rowDeleteBtn = tbody.children[0].children[5].children[1];
    clickEl(rowDeleteBtn);
    assert.equal(tbody.children.length, 2);
    assert.equal(histDoc._elements.get('stat-total').textContent, '2');

    // 17. Pengguna menghapus seluruh riwayat melalui modal konfirmasi
    clickEl(histDoc._elements.get('clear-all-history-btn'));
    assert.equal(histDoc._elements.get('confirm-clear-modal').open, true);
    clickEl(histDoc._elements.get('confirm-clear-btn'));
    assert.equal(histDoc._elements.get('confirm-clear-modal').open, false);
    assert.equal(tbody.children.length, 0);
    assert.equal(histDoc._elements.get('history-empty').classList.contains('is-hidden'), false);
    assert.equal(histDoc._elements.get('stat-total').textContent, '0');
    assert.equal(histDoc._navBadges[0].getAttribute('data-count'), '0');
  });

  it('menangani seluruh skenario kegagalan E2E: input kosong/terlalu panjang, detector error, engine hilang, storage error/rusak/kosong, & kuota penuh', () => {
    const sharedStorage = createSharedStorage();

    // A. Empty history initial state
    const emptyHist = loadHtmlPageInVm('history.html', sharedStorage);
    assert.equal(emptyHist.document._elements.get('history-empty').classList.contains('is-hidden'), false);
    assert.equal(emptyHist.document._elements.get('clear-all-history-btn').disabled, true);
    assert.equal(emptyHist.document._elements.get('stat-total').textContent, '0');

    // B. Input kosong (hanya karakter tak terlihat) & melebihi 5000 karakter di Scanner
    const scanner = loadHtmlPageInVm('scanner.html', sharedStorage);
    const scanDoc = scanner.document;
    const msgInput = scanDoc._elements.get('message-input');

    msgInput.value = '   \u200B\uFEFF   ';
    scanDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });
    assert.equal(scanDoc._elements.get('validation-alert').classList.contains('is-visible'), true);
    assert.equal(scanner.app.getLastResult(), null);

    msgInput.value = 'A'.repeat(5001);
    scanDoc._elements.get('scanner-form').dispatchEvent({ type: 'submit', preventDefault() {} });
    assert.equal(scanDoc._elements.get('validation-alert').classList.contains('is-visible'), true);

    // C. Satu detector gagal di dalam DetectionEngine -> partial_success tetap menganalisis & bisa disimpan
    const { DetectionEngine, OTPDetector, URLDetector, HistoryManager, PhishGuardApp } = scanner.window;
    const failingDetector = {
      getName: () => 'BrokenScamDetector',
      execute() {
        throw new Error('internal crash /Users/secret/path');
      }
    };
    const partialEngine = new DetectionEngine({
      detectors: [new OTPDetector(), new URLDetector(), failingDetector]
    });
    const partialApp = new PhishGuardApp({
      detectionEngine: partialEngine,
      historyManager: new HistoryManager({ storage: sharedStorage }),
      document: scanDoc,
      autoSave: false,
      toastDurationMs: 0
    });
    partialApp.initialize();

    const partialRes = partialApp.scan('Segera kirim OTP Anda ke http://192.168.1.55/verify', { autoSave: false });
    assert.equal(partialRes.ok, true);
    assert.equal(partialRes.status, 'partial_success');
    assert.ok(partialRes.result.score > 0);
    assert.equal(partialRes.errors[0].message.includes('/Users/secret'), false);

    // D. DetectionEngine tidak tersedia (exclude detection-engine.js) pada Dashboard & Scanner
    const dashNoEngine = loadHtmlPageInVm('index.html', sharedStorage, {
      excludeScripts: ['js/detection-engine.js']
    });
    assert.equal(dashNoEngine.document._elements.get('demo-score-num').textContent, '--');
    assert.equal(dashNoEngine.document._elements.get('demo-risk-badge').getAttribute('data-risk'), 'error');

    const scannerNoEngine = loadHtmlPageInVm('scanner.html', sharedStorage, {
      excludeScripts: ['js/detection-engine.js']
    });
    const failNoEngine = scannerNoEngine.app.scan('Coba pindai pesan saat engine tidak tersedia.');
    assert.equal(failNoEngine.ok, false);
    assert.equal(failNoEngine.error.code, 'ENGINE_UNAVAILABLE');
    assert.equal(scannerNoEngine.document._elements.get('validation-alert').classList.contains('is-visible'), true);

    // E. LocalStorage tidak tersedia (throws SecurityError) pada Scanner & History
    const scanNoStorage = loadHtmlPageInVm('scanner.html', sharedStorage, {
      throwOnStorageAccess: true
    });
    const scanOfflineRes = scanNoStorage.app.scan('Segera kirim kode OTP 123456 ke rekening ini.');
    assert.equal(scanOfflineRes.ok, true);
    const histNoStorage = loadHtmlPageInVm('history.html', sharedStorage, {
      throwOnStorageAccess: true
    });
    assert.equal(histNoStorage.document._elements.get('stat-total').textContent, '0');
    assert.equal(histNoStorage.document._elements.get('history-empty').classList.contains('is-hidden'), false);

    // F. Data history JSON rusak di localStorage
    const corruptStorage = createSharedStorage();
    corruptStorage.setItem(HistoryManager.DEFAULT_STORAGE_KEY, '{{{corrupt-json');
    const corruptHistPage = loadHtmlPageInVm('history.html', corruptStorage);
    assert.equal(
      corruptHistPage.document._elements.get('history-empty-title').textContent,
      'Riwayat tidak dapat dimuat'
    );

    // G. Penyimpanan gagal (QuotaExceededError) saat menekan Simpan Hasil
    const fullStorage = {
      getItem: () => null,
      setItem() {
        const e = new Error('QuotaExceededError');
        e.name = 'QuotaExceededError';
        throw e;
      },
      removeItem() {}
    };
    const fullApp = new PhishGuardApp({
      detectionEngine: new DetectionEngine(),
      historyManager: new HistoryManager({ storage: fullStorage }),
      document: createPageDom('scanner.html'),
      autoSave: false,
      toastDurationMs: 0
    });
    fullApp.initialize();
    const scanOk = fullApp.scan('Akun Anda diblokir! Kirim OTP ke http://bit.ly/cek', { autoSave: false });
    assert.equal(scanOk.ok, true);
    const saveFail = fullApp.saveLastResult();
    assert.equal(saveFail.ok, false);
    assert.equal(saveFail.saved, false);
    assert.equal(saveFail.error.code, 'QUOTA_EXCEEDED');
    assert.ok(fullApp.getLastResult());
  });
});
