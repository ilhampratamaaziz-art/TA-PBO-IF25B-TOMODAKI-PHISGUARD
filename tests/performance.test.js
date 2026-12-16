'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const { DetectionEngine } = require('../program/js/detection-engine.js');
const { RiskCalculator } = require('../program/js/risk-calculator.js');
const { HistoryManager } = require('../program/js/history.js');
const { PhishGuardApp } = require('../program/js/app.js');

function createTrackedStorage() {
  const map = new Map();
  let getCalls = 0;
  return {
    getItem(k) {
      getCalls += 1;
      return map.has(k) ? map.get(k) : null;
    },
    setItem(k, v) {
      map.set(k, String(v));
    },
    removeItem(k) {
      map.delete(k);
    },
    getCallCount() {
      return getCalls;
    }
  };
}

describe('PHISHGUARD Performance Optimization Verification (Phase 6)', () => {
  it('1. HistoryManager cache snapshot menghindari JSON.parse berulang dan otomatis invalidasi saat storage berubah eksternal', () => {
    const storage = createTrackedStorage();
    const originalParse = JSON.parse;
    let parseCalls = 0;

    JSON.parse = function countedParse(...args) {
      parseCalls += 1;
      return originalParse.apply(this, args);
    };

    try {
      const manager = new HistoryManager({ storage });
      const engine = new DetectionEngine();
      const rec1 = manager.save(engine.analyze('Kirim kode OTP 112233 ke http://paypa1-login.xyz/login'));
      manager.save(engine.analyze('Pesan rapat pukul 10 pagi ini.'));

      // Reset counter setelah penulisan awal (cache sudah hangat dari save)
      parseCalls = 0;

      const stats = manager.getStatistics();
      const found = manager.getById(rec1.id);
      const searchHits = manager.search('otp');
      const all = manager.getAll();

      assert.equal(stats.totalScans, 2);
      assert.equal(found.id, rec1.id);
      assert.equal(searchHits.length, 1);
      assert.equal(all.length, 2);
      // Seluruh pembacaan berulang menggunakan cache terverifikasi (0 JSON.parse berulang)
      assert.equal(parseCalls, 0);

      // Mutasi langsung pada storage backend harus otomatis memicu re-parse aman
      storage.setItem(
        HistoryManager.DEFAULT_STORAGE_KEY,
        JSON.stringify([{ id: 'ext_1', score: 90, riskLevel: 'Critical', summary: 'Eksternal baru' }])
      );
      const afterExternal = manager.getAll();
      assert.equal(afterExternal.length, 1);
      assert.equal(afterExternal[0].id, 'ext_1');
      assert.equal(parseCalls, 1);
    } finally {
      JSON.parse = originalParse;
    }
  });

  it('2. PhishGuardApp memakai DocumentFragment batching untuk DOM rendering dan melewatkan re-render pencarian duplikat', () => {
    const storage = createTrackedStorage();
    const history = new HistoryManager({ storage });
    const engine = new DetectionEngine();
    for (let i = 0; i < 15; i += 1) {
      history.save(engine.analyze(`Akun diblokir #${i}, kirim OTP segera ke http://192.168.1.${i + 1}/login`));
    }

    let tbodyDirectAppends = 0;
    let fragmentsCreated = 0;
    const makeEl = () => {
      const listeners = new Map();
      const children = [];
      const classes = new Set();
      return {
        value: '',
        textContent: '',
        children,
        get firstChild() {
          return children[0] || null;
        },
        appendChild(node) {
          tbodyDirectAppends += node && node._isFragment ? 0 : 1;
          if (node && node._isFragment) {
            children.push(...node.children);
          } else {
            children.push(node);
          }
          return node;
        },
        removeChild(c) {
          const i = children.indexOf(c);
          if (i >= 0) children.splice(i, 1);
        },
        setAttribute() {},
        getAttribute: () => null,
        addEventListener(t, fn) {
          if (!listeners.has(t)) listeners.set(t, []);
          listeners.get(t).push(fn);
        },
        dispatchEvent(evt) {
          for (const fn of listeners.get(evt.type) || []) fn(evt);
        },
        classList: {
          add: (...n) => n.forEach((x) => classes.add(x)),
          remove: (...n) => n.forEach((x) => classes.delete(x)),
          toggle: (n, f) => (f ? classes.add(n) : classes.delete(n))
        }
      };
    };

    const tbody = makeEl();
    let batchFlushes = 0;
    const origTbodyAppend = tbody.appendChild.bind(tbody);
    tbody.appendChild = (node) => {
      if (node && node._isFragment) batchFlushes += 1;
      return origTbodyAppend(node);
    };
    const searchInput = makeEl();
    const elements = new Map([
      ['history-tbody', tbody],
      ['history-search', searchInput]
    ]);

    const fakeDoc = {
      getElementById: (id) => elements.get(id) || null,
      createElement: () => makeEl(),
      createDocumentFragment() {
        fragmentsCreated += 1;
        const fragChildren = [];
        return {
          _isFragment: true,
          children: fragChildren,
          appendChild(child) {
            fragChildren.push(child);
            return child;
          }
        };
      },
      querySelectorAll: () => []
    };

    const app = new PhishGuardApp({
      detectionEngine: engine,
      historyManager: history,
      document: fakeDoc,
      toastDurationMs: 0
    });
    app.initialize();

    assert.equal(tbody.children.length, 15);
    assert.equal(batchFlushes, 1);
    assert.ok(fragmentsCreated >= 1);

    const callsBeforeDupInput = storage.getCallCount();
    // Nilai query sama ('') tidak memicu render ulang atau baca storage ulang
    searchInput.value = '';
    searchInput.dispatchEvent({ type: 'input' });
    assert.equal(storage.getCallCount(), callsBeforeDupInput);
    assert.equal(batchFlushes, 1);

    // Nilai baru memicu filter & render batch baru
    searchInput.value = 'kredensial';
    searchInput.dispatchEvent({ type: 'input' });
    assert.equal(batchFlushes, 2);
  });

  it('3. RiskCalculator (Set lookup) tetap deterministik dan seluruh 50 pemindaian multi-vektor selesai dalam batas waktu cepat', () => {
    const calc = new RiskCalculator();
    const indicatorsA = [
      { id: 'otp_request', name: 'OTP' },
      { id: 'url_ip_address', name: 'IP URL' },
      { id: 'account_threat', name: 'Ancaman' },
      { id: 'parcel_scam', name: 'Paket' },
      { id: 'money_transfer', name: 'Transfer' }
    ];
    const indicatorsB = [...indicatorsA].reverse();

    const r1 = calc.calculate(indicatorsA);
    const r2 = calc.calculate(indicatorsB);
    assert.equal(r1.score, r2.score);
    assert.deepEqual(r1.breakdown, r2.breakdown);

    const engine = new DetectionEngine();
    const start = Date.now();
    for (let i = 0; i < 50; i += 1) {
      engine.analyze(
        `Peringatan ke-${i}: akun diblokir! Kirim OTP ke http://paypa1-verify.xyz/login atau transfer admin.`
      );
    }
    const elapsedMs = Date.now() - start;
    assert.ok(elapsedMs < 2000, `50 pemindaian penuh harus cepat, actual: ${elapsedMs}ms`);
  });
});
