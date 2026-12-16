'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const { HistoryManager } = require('../program/js/history.js');
const { DetectionEngine } = require('../program/js/detection-engine.js');
const { ScanResult } = require('../program/js/risk-calculator.js');

/**
 * Helper membuat fake localStorage in-memory untuk pengujian terisolasi.
 */
function createFakeStorage(initialData = {}, hooks = {}) {
  const store = new Map(Object.entries(initialData));

  return {
    getItem(key) {
      if (typeof hooks.onGetItem === 'function') {
        hooks.onGetItem(key, store);
      }
      return store.has(key) ? store.get(key) : null;
    },
    setItem(key, value) {
      if (typeof hooks.onSetItem === 'function') {
        hooks.onSetItem(key, value, store);
      }
      store.set(key, String(value));
    },
    removeItem(key) {
      if (typeof hooks.onRemoveItem === 'function') {
        hooks.onRemoveItem(key, store);
      }
      store.delete(key);
    },
    _dump() {
      return Object.fromEntries(store.entries());
    }
  };
}

describe('HistoryManager', () => {
  describe('Konstruktor, Konfigurasi, dan Ekspor Browser', () => {
    it('menginisialisasi key default konsisten dan memvalidasi parameter konstruktor', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });

      assert.equal(history.getStorageKey(), HistoryManager.DEFAULT_STORAGE_KEY);
      assert.equal(history.getMaxItems(), HistoryManager.DEFAULT_MAX_ITEMS);
      assert.equal(history.isStorageAvailable(), true);
      assert.equal(history.getLastError(), null);

      assert.throws(() => new HistoryManager('invalid'), TypeError);
      assert.throws(() => new HistoryManager([]), TypeError);
      assert.throws(() => new HistoryManager({ storageKey: '' }), TypeError);
      assert.throws(() => new HistoryManager({ storageKey: '   ' }), TypeError);
      assert.throws(() => new HistoryManager({ storageKey: 123 }), TypeError);
      assert.throws(() => new HistoryManager({ maxItems: 0 }), RangeError);
      assert.throws(() => new HistoryManager({ maxItems: -5 }), RangeError);
      assert.throws(() => new HistoryManager({ maxItems: 2.5 }), RangeError);
    });

    it('mengekspor HistoryManager ke window browser melalui sandbox vm dan berintegrasi dengan ScanResult', () => {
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

      const historyCode = fs.readFileSync(
        path.join(__dirname, '..', 'program', 'js', 'history.js'),
        'utf8'
      );
      vm.runInContext(historyCode, sandbox);

      assert.equal(typeof windowMock.HistoryManager, 'function');
      const browserHistory = new windowMock.HistoryManager();
      const saved = browserHistory.save({
        score: 72,
        category: 'High Risk',
        categoryKey: 'high',
        summary: 'Risiko tinggi terdeteksi',
        indicators: [
          {
            id: 'otp_request',
            name: 'Permintaan OTP',
            category: 'Kredensial & Data Sensitif',
            severity: 'Critical',
            weight: 45,
            reason: 'Meminta OTP',
            recommendation: 'Jangan bagikan OTP'
          }
        ]
      });

      assert.equal(saved.score, 72);
      assert.equal(browserHistory.getAll().length, 1);
    });
  });

  describe('Operasi CRUD (Save, GetAll, GetById, Delete, Clear) & Pengurutan Waktu', () => {
    it('menyimpan riwayat dari ScanResult dan output analyzeDetailed serta menghasilkan ID unik', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });
      const engine = new DetectionEngine();

      const scanResult = engine.analyze(
        'Akun Anda akan diblokir! Segera verifikasi di http://192.168.1.50/login.'
      );
      const detailed = engine.analyzeDetailed(
        'Paket Anda tertahan di bea cukai, bayar biaya tambahan agar tidak dikembalikan.'
      );

      const savedA = history.save(scanResult);
      const savedB = history.save(scanResult); // Simpan ScanResult yang sama lagi harus menghasilkan ID unik berbeda
      const savedC = history.save(detailed);

      assert.ok(savedA.id && savedB.id && savedC.id);
      assert.notEqual(savedA.id, savedB.id);
      assert.notEqual(savedA.id, savedC.id);
      assert.equal(savedA.score, scanResult.score);
      assert.equal(savedA.category, scanResult.category);
      assert.equal(
        savedA.riskLevel,
        scanResult.score >= 80 ? 'Critical' : scanResult.score >= 55 ? 'High' : 'Medium'
      );
      assert.equal(savedA.categoryKey, scanResult.categoryKey);
      assert.ok(!Number.isNaN(Date.parse(savedA.timestamp)));
      assert.equal(savedA.indicators.length, scanResult.indicators.length);
      assert.equal(history.getAll().length, 3);
    });

    it('mengambil seluruh riwayat terurut dari terbaru ke terlama dan menghormati batas maxItems', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage, maxItems: 3 });

      history.save({
        score: 20,
        category: 'Low Risk',
        categoryKey: 'low',
        timestamp: '2026-12-01T08:00:00.000Z'
      });
      history.save({
        score: 85,
        category: 'Critical Risk',
        categoryKey: 'critical',
        timestamp: '2026-12-03T10:30:00.000Z'
      });
      history.save({
        score: 50,
        category: 'Medium Risk',
        categoryKey: 'medium',
        timestamp: '2026-12-02T09:15:00.000Z'
      });
      // Item ke-4 paling baru harus menggantikan yang paling lama (Dec 01)
      history.save({
        score: 65,
        category: 'High Risk',
        categoryKey: 'high',
        timestamp: '2026-12-04T12:00:00.000Z'
      });

      const all = history.getAll();
      assert.equal(all.length, 3);
      assert.deepEqual(
        all.map((item) => item.score),
        [65, 85, 50]
      );
    });

    it('mengambil riwayat berdasarkan ID dan menangani ID tidak ditemukan atau tidak valid', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });

      const first = history.save({ score: 42, category: 'Medium Risk', categoryKey: 'medium' });
      const second = history.save({ score: 88, category: 'Critical Risk', categoryKey: 'critical' });

      const found = history.getById(first.id);
      assert.ok(found);
      assert.equal(found.id, first.id);
      assert.equal(found.score, 42);

      const foundSecond = history.getById(`  ${second.id}  `);
      assert.ok(foundSecond);
      assert.equal(foundSecond.score, 88);

      assert.equal(history.getById('tidak_ada'), null);
      assert.equal(history.getById(''), null);
      assert.equal(history.getById(null), null);
      assert.equal(history.getById(12345), null);
    });

    it('menghapus satu riwayat berdasarkan ID dan menghapus seluruh riwayat tanpa mengganggu key lain', () => {
      const storage = createFakeStorage({
        other_app_setting: '{"theme":"dark"}'
      });
      const history = new HistoryManager({ storage });

      const itemA = history.save({ score: 30, category: 'Medium Risk', categoryKey: 'medium' });
      const itemB = history.save({ score: 90, category: 'Critical Risk', categoryKey: 'critical' });

      assert.equal(history.delete('id_tidak_ditemukan'), false);
      assert.equal(history.delete(''), false);
      assert.equal(history.delete(null), false);

      assert.equal(history.delete(itemA.id), true);
      assert.equal(history.getById(itemA.id), null);
      assert.equal(history.getAll().length, 1);
      assert.equal(history.getAll()[0].id, itemB.id);

      assert.equal(history.clear(), true);
      assert.deepEqual(history.getAll(), []);
      // Kunci penyimpanan milik fitur/aplikasi lain tetap utuh
      assert.equal(storage.getItem('other_app_setting'), '{"theme":"dark"}');
    });
  });

  describe('Pencarian (Search) & Statistik', () => {
    it('mencari riwayat berdasarkan level risiko, kategori, indikator, atau filter objek terstruktur', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });
      const engine = new DetectionEngine();

      history.save(
        engine.analyze(
          'Selamat! Anda memenangkan hadiah uang tunai Rp50 juta, bayar biaya administrasi ke rekening 1234567890 sekarang.'
        )
      );
      history.save(
        engine.analyze(
          'Paket Anda tertahan di bea cukai, cek melalui http://jne-kurir.xyz/login sekarang.'
        )
      );
      history.save(engine.analyze('Selamat pagi, silakan rapat jam 10 pagi ini.'));

      assert.equal(history.search('').length, 3);
      assert.equal(history.search(null).length, 3);

      const prizeMatches = history.search('Hadiah Palsu');
      assert.equal(prizeMatches.length, 1);
      assert.equal(prizeMatches[0].indicators.some((i) => i.id === 'fake_prize'), true);

      const hostMatches = history.search('jne-kurir.xyz');
      assert.equal(hostMatches.length, 1);
      assert.equal(hostMatches[0].indicators.some((i) => i.id === 'parcel_scam'), true);

      const lowMatches = history.search('Low');
      assert.equal(lowMatches.length, 1);
      assert.equal(lowMatches[0].riskLevel, 'Low');

      const structuredFilter = history.search({
        riskLevel: 'High',
        query: 'jne-kurir.xyz'
      });
      assert.equal(structuredFilter.length, 1);
      assert.deepEqual(history.search(12345), []);
    });

    it('menghitung statistik total pemindaian, distribusi level risiko, rata-rata skor, dan kategori deteksi', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });

      // Saat kosong semua angka aman (0, bebas NaN)
      const emptyStats = history.getStatistics();
      assert.deepEqual(emptyStats, {
        totalScans: 0,
        averageScore: 0,
        highAndCriticalCount: 0,
        riskLevelCounts: { Low: 0, Medium: 0, High: 0, Critical: 0 },
        categoryCounts: {}
      });

      history.save({
        score: 12,
        category: 'Low Risk',
        categoryKey: 'low',
        indicators: [{ id: 'url_http_only', category: 'Tautan & Domain' }]
      });
      history.save({
        score: 42,
        category: 'Medium Risk',
        categoryKey: 'medium',
        indicators: [
          { id: 'money_transfer', category: 'Permintaan Transfer Uang' },
          { id: 'fake_prize', category: 'Hadiah Palsu' }
        ]
      });
      history.save({
        score: 77,
        category: 'High Risk',
        categoryKey: 'high',
        indicators: [
          { id: 'otp_request', category: 'Kredensial & Data Sensitif' },
          { id: 'account_threat', category: 'Tekanan & Ancaman' }
        ]
      });
      history.save({
        score: 95,
        category: 'Critical Risk',
        categoryKey: 'critical',
        indicators: [{ id: 'otp_request', category: 'Kredensial & Data Sensitif' }]
      });

      const stats = history.getStatistics();
      assert.equal(stats.totalScans, 4);
      // (12 + 42 + 77 + 95) / 4 = 226 / 4 = 56.5
      assert.equal(stats.averageScore, 56.5);
      assert.equal(stats.highAndCriticalCount, 2);
      assert.deepEqual(stats.riskLevelCounts, {
        Low: 1,
        Medium: 1,
        High: 1,
        Critical: 1
      });
      assert.deepEqual(stats.categoryCounts, {
        'Tautan & Domain': 1,
        'Permintaan Transfer Uang': 1,
        'Hadiah Palsu': 1,
        'Kredensial & Data Sensitif': 2,
        'Tekanan & Ancaman': 1
      });
    });
  });

  describe('Privasi, Validasi Data, Ketahanan Storage Error, dan Defensive Copy', () => {
    it('memastikan pesan asli dan data rahasia (OTP, PIN, password, kredensial URL) tidak pernah disimpan', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });
      const engine = new DetectionEngine();

      const sensitiveMessage =
        'DARURAT! Kirimkan kode OTP 849201 dan PIN 123456 password RahasiaSuper99! melalui https://nasabah:PassRahasia@bca-verifikasi.xyz/verify?otp=849201';
      const scanResult = engine.analyze(sensitiveMessage);
      const saved = history.save(scanResult);

      // Pastikan field message maupun evidence tidak disimpan pada objek riwayat
      assert.equal(Object.prototype.hasOwnProperty.call(saved, 'message'), false);
      for (const ind of saved.indicators) {
        assert.equal(Object.prototype.hasOwnProperty.call(ind, 'evidence'), false);
      }
      for (const u of saved.urls) {
        assert.equal(Object.prototype.hasOwnProperty.call(u, 'raw'), false);
      }

      // Pastikan seluruh string JSON mentah di localStorage bersih dari isi pesan/rahasia
      const rawPersisted = storage.getItem(history.getStorageKey());
      assert.ok(rawPersisted);
      assert.equal(rawPersisted.includes(sensitiveMessage), false);
      assert.equal(rawPersisted.includes('849201'), false);
      assert.equal(rawPersisted.includes('123456'), false);
      assert.equal(rawPersisted.includes('RahasiaSuper99!'), false);
      assert.equal(rawPersisted.includes('PassRahasia'), false);

      // Uji redaksi tambahan bila objek manual membawa rahasia di summary atau raw URL
      const manualSaved = history.save({
        score: 80,
        message: 'Isi pesan rahasia pengguna ABCDEF',
        summary:
          'Isi pesan rahasia pengguna ABCDEF terdeteksi OTP: 998877, PIN 4455, password=KunciPribadi, https://user:rahasia123@contoh.xyz/a?token=secret',
        urls: [{ raw: 'https://user:rahasia123@contoh.xyz/a?token=secret' }]
      });
      const serialized = storage.getItem(history.getStorageKey());
      assert.equal(serialized.includes('Isi pesan rahasia pengguna ABCDEF'), false);
      assert.equal(serialized.includes('998877'), false);
      assert.equal(serialized.includes('4455'), false);
      assert.equal(serialized.includes('KunciPribadi'), false);
      assert.equal(serialized.includes('rahasia123'), false);
      assert.equal(manualSaved.urls[0].hostname, 'contoh.xyz');

      // Pencarian tidak boleh menemukan entri berdasarkan isi pesan/OTP yang tidak disimpan
      assert.deepEqual(history.search('849201'), []);
      assert.deepEqual(history.search('RahasiaSuper99!'), []);
    });

    it('menolak hasil tidak valid sebelum disimpan ke storage', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });

      for (const badType of [null, undefined, 'string', 42, []]) {
        assert.throws(() => history.save(badType), TypeError);
      }

      for (const badScore of [{}, { score: NaN }, { score: Infinity }, { score: -1 }, { score: 101 }, { score: '80' }]) {
        assert.throws(() => history.save(badScore), RangeError);
      }

      assert.throws(() => history.save({ ok: false, result: null }), /gagal atau kosong/);
      assert.equal(history.getAll().length, 0);
    });

    it('menangani JSON yang rusak atau skema korup di localStorage tanpa crash', () => {
      const brokenJsonStorage = createFakeStorage({
        [HistoryManager.DEFAULT_STORAGE_KEY]: '{ini bukan json yang valid [[['
      });
      const history1 = new HistoryManager({ storage: brokenJsonStorage });
      assert.deepEqual(history1.getAll(), []);
      assert.equal(history1.getLastError().code, 'CORRUPT_JSON');
      assert.equal(history1.getStatistics().totalScans, 0);

      const wrongTypeStorage = createFakeStorage({
        [HistoryManager.DEFAULT_STORAGE_KEY]: '{"bukan":"array"}'
      });
      const history2 = new HistoryManager({ storage: wrongTypeStorage });
      assert.deepEqual(history2.getAll(), []);
      assert.equal(history2.getLastError().code, 'INVALID_STORAGE_SCHEMA');

      // Campuran item rusak dan valid dalam array tetap memuat item yang valid
      const mixedStorage = createFakeStorage({
        [HistoryManager.DEFAULT_STORAGE_KEY]: JSON.stringify([
          null,
          'rusak',
          { score: 'NaN' },
          { id: 'valid_1', score: 62, category: 'High Risk', timestamp: '2026-12-10T00:00:00.000Z' }
        ])
      });
      const history3 = new HistoryManager({ storage: mixedStorage });
      const loaded = history3.getAll();
      assert.equal(loaded.length, 1);
      assert.equal(loaded[0].id, 'valid_1');
      assert.equal(loaded[0].riskLevel, 'High');
    });

    it('menangani localStorage yang tidak tersedia secara aman saat baca dan menolak secara jelas saat tulis', () => {
      const historyUnavailable = new HistoryManager({ storage: null });

      assert.equal(historyUnavailable.isStorageAvailable(), false);
      assert.deepEqual(historyUnavailable.getAll(), []);
      assert.equal(historyUnavailable.getLastError().code, 'STORAGE_UNAVAILABLE');
      assert.equal(historyUnavailable.getById('x'), null);
      assert.deepEqual(historyUnavailable.search('High'), []);
      assert.equal(historyUnavailable.getStatistics().totalScans, 0);

      assert.throws(
        () => historyUnavailable.save({ score: 50, category: 'Medium Risk' }),
        (err) => err.code === 'STORAGE_UNAVAILABLE'
      );
      assert.throws(
        () => historyUnavailable.delete('x'),
        (err) => err.code === 'STORAGE_UNAVAILABLE'
      );
      assert.throws(
        () => historyUnavailable.clear(),
        (err) => err.code === 'STORAGE_UNAVAILABLE'
      );

      // Simulasi window.localStorage melempar SecurityError saat diakses
      const restrictedWindow = {};
      Object.defineProperty(restrictedWindow, 'localStorage', {
        get() {
          throw new Error('SecurityError: Access is denied');
        }
      });
      const sandbox = { window: restrictedWindow, globalThis: restrictedWindow, Error, TypeError, RangeError, Set, RegExp, Object, Array, String, Number, Boolean, Math, Date, JSON };
      vm.createContext(sandbox);
      vm.runInContext(
        fs.readFileSync(path.join(__dirname, '..', 'program', 'js', 'history.js'), 'utf8'),
        sandbox
      );
      const restrictedHistory = new restrictedWindow.HistoryManager();
      assert.equal(restrictedHistory.isStorageAvailable(), false);
      assert.equal(Array.from(restrictedHistory.getAll()).length, 0);
    });

    it('menangani QuotaExceededError saat penyimpanan penuh tanpa mengklaim data tersimpan atau merusak data lama', () => {
      let allowWrite = true;
      const quotaStorage = createFakeStorage(
        {},
        {
          onSetItem() {
            if (!allowWrite) {
              const quotaErr = new Error('The quota has been exceeded.');
              quotaErr.name = 'QuotaExceededError';
              quotaErr.code = 22;
              throw quotaErr;
            }
          }
        }
      );

      const history = new HistoryManager({ storage: quotaStorage });
      const first = history.save({
        score: 30,
        category: 'Medium Risk',
        categoryKey: 'medium'
      });

      allowWrite = false;
      assert.throws(
        () =>
          history.save({
            score: 85,
            category: 'Critical Risk',
            categoryKey: 'critical'
          }),
        (err) => err.code === 'QUOTA_EXCEEDED' && /QuotaExceededError/i.test(err.message)
      );

      assert.equal(history.getLastError().code, 'QUOTA_EXCEEDED');
      // Data awal tetap utuh dan data baru yang gagal tidak muncul sebagai tersimpan
      const afterFail = history.getAll();
      assert.equal(afterFail.length, 1);
      assert.equal(afterFail[0].id, first.id);
    });

    it('menjaga enkapsulasi lewat defensive copying pada semua data kembalian', () => {
      const storage = createFakeStorage();
      const history = new HistoryManager({ storage });

      const returnedOnSave = history.save({
        score: 60,
        category: 'High Risk',
        categoryKey: 'high',
        indicators: [
          {
            id: 'account_threat',
            name: 'Ancaman Blokir',
            category: 'Tekanan & Ancaman',
            severity: 'High',
            weight: 26,
            reason: 'Ancaman pemblokiran akun',
            recommendation: 'Cek aplikasi resmi'
          }
        ],
        urls: [{ hostname: 'contoh.xyz', protocol: 'http', flags: [{ id: 'url_http_only', label: 'HTTP', severity: 'Low' }] }],
        recommendations: ['Cek aplikasi resmi'],
        scoreBreakdown: [{ id: 'account_threat', label: 'Ancaman Blokir', baseWeight: 26, appliedWeight: 26 }]
      });

      // Mutasi nilai kembalian save()
      returnedOnSave.score = 0;
      returnedOnSave.indicators[0].name = 'Dibajak';
      returnedOnSave.recommendations.push('Palsu');

      // Mutasi nilai kembalian getAll() & getById() & search() & getStatistics()
      const all = history.getAll();
      all[0].score = 1;
      all[0].urls[0].hostname = 'jahat.invalid';
      all.push({ id: 'suntikan' });

      const byId = history.getById(returnedOnSave.id);
      byId.scoreBreakdown[0].appliedWeight = 999;

      const stats = history.getStatistics();
      stats.riskLevelCounts.High = 999;
      stats.categoryCounts['Palsu'] = 10;

      // State sebenarnya tetap bersih dan tidak berubah
      const freshAll = history.getAll();
      assert.equal(freshAll.length, 1);
      assert.equal(freshAll[0].score, 60);
      assert.equal(freshAll[0].indicators[0].name, 'Ancaman Blokir');
      assert.equal(freshAll[0].urls[0].hostname, 'contoh.xyz');
      assert.deepEqual(freshAll[0].recommendations, ['Cek aplikasi resmi']);
      assert.equal(freshAll[0].scoreBreakdown[0].appliedWeight, 26);

      const freshStats = history.getStatistics();
      assert.equal(freshStats.riskLevelCounts.High, 1);
      assert.equal(freshStats.categoryCounts['Palsu'], undefined);
    });

    it('tetap kompatibel membaca format data riwayat versi lama sambil membersihkan field sensitif', () => {
      const legacyTimestampMs = Date.UTC(2026, 5, 15, 8, 30, 0);
      const legacyPayload = {
        items: [
          {
            id: 'legacy_scan_001',
            message: 'Pesan lama rahasia dengan PIN 112233',
            score: 78.6,
            category: 'High Risk',
            summary: 'Terdeteksi ancaman akun dengan Pesan lama rahasia dengan PIN 112233',
            indicators: [
              {
                id: 'account_threat',
                name: 'Ancaman Akun',
                category: 'Tekanan & Ancaman',
                evidence: 'Akun Anda akan diblokir PIN 112233'
              }
            ],
            timestamp: legacyTimestampMs
          },
          {
            score: 15,
            timestamp: '2026-06-16T09:00:00.000Z'
          }
        ]
      };

      const storage = createFakeStorage({
        [HistoryManager.DEFAULT_STORAGE_KEY]: JSON.stringify(legacyPayload)
      });
      const history = new HistoryManager({ storage });

      const records = history.getAll();
      assert.equal(records.length, 2);

      // Terurut terbaru ke terlama (16 Jun lebih dulu daripada 15 Jun)
      assert.equal(records[0].score, 15);
      assert.equal(records[0].riskLevel, 'Low');
      assert.equal(records[0].category, 'Low Risk');
      assert.equal(records[0].categoryKey, 'low');
      assert.ok(records[0].id.startsWith('hist_'));

      const legacyRecord = records[1];
      assert.equal(legacyRecord.id, 'legacy_scan_001');
      assert.equal(legacyRecord.score, 79);
      assert.equal(legacyRecord.riskLevel, 'High');
      assert.equal(legacyRecord.timestamp, new Date(legacyTimestampMs).toISOString());
      // Field sensitif legacy tidak diekspos kembali
      assert.equal(Object.prototype.hasOwnProperty.call(legacyRecord, 'message'), false);
      assert.equal(
        Object.prototype.hasOwnProperty.call(legacyRecord.indicators[0], 'evidence'),
        false
      );
      assert.equal(legacyRecord.summary.includes('112233'), false);
    });
  });
});
