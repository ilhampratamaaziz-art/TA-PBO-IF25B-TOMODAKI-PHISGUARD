'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const { DetectionEngine } = require('../program/js/detection-engine.js');
const {
  DetectionStrategy,
  BaseDetector,
  OTPDetector,
  URLDetector,
  ScamDetector
} = require('../program/js/detector.js');
const { RiskCalculator, ScanResult } = require('../program/js/risk-calculator.js');

function buildIndicator(overrides = {}) {
  return {
    id: 'custom_signal',
    name: 'Indikator Kustom',
    category: 'Kategori Uji',
    detector: 'CustomDetector',
    severity: 'Medium',
    weight: 20,
    description: 'Deskripsi indikator kustom untuk pengujian.',
    reason: 'Alasan deteksi kustom untuk pengujian.',
    evidence: 'Bukti pesan uji',
    recommendation: 'Periksa keaslian pesan sebelum bertindak.',
    ...overrides
  };
}

describe('DetectionEngine', () => {
  describe('Konfigurasi, Dependency Injection, dan Ekspor Browser', () => {
    it('1. menginisialisasi constructor dengan konfigurasi default secara benar', () => {
      const engine = new DetectionEngine();

      assert.deepEqual(engine.getDetectorNames(), [
        'OTPDetector',
        'URLDetector',
        'ScamDetector'
      ]);
      assert.equal(engine.getMaxLength(), BaseDetector.DEFAULT_MAX_LENGTH);
      assert.deepEqual(engine.getLastErrors(), []);

      assert.throws(() => new DetectionEngine('bukan-objek'), TypeError);
      assert.throws(() => new DetectionEngine([]), TypeError);
      assert.throws(() => new DetectionEngine({ maxLength: 0 }), RangeError);
      assert.throws(() => new DetectionEngine({ maxLength: 10.5 }), RangeError);
      assert.throws(() => new DetectionEngine({ throwOnDetectorError: 'ya' }), TypeError);
      assert.throws(() => new DetectionEngine({ onError: 'bukan-fungsi' }), TypeError);
      assert.throws(() => new DetectionEngine({ detectors: 'invalid' }), TypeError);
      assert.throws(() => new DetectionEngine({ detectors: [] }), RangeError);
      assert.throws(() => new DetectionEngine({ detectors: [{}] }), TypeError);
      assert.throws(() => new DetectionEngine({ riskCalculator: {} }), TypeError);
    });

    it('2. mendukung dependency injection serta mencegah eksekusi ganda pada instance detector yang sama', () => {
      let executeCount = 0;

      class SpyDetector extends BaseDetector {
        constructor() {
          super('SpyDetector', 'Audit');
        }
        detect(message) {
          executeCount += 1;
          return [
            this.createIndicator({
              id: 'spy_hit',
              name: 'Sinyal Spy',
              severity: 'Medium',
              weight: 30,
              description: 'Sinyal deteksi pengujian DI.',
              reason: 'Terpicu pada detector injeksi.',
              evidence: message,
              recommendation: 'Verifikasi sumber pesan.'
            })
          ];
        }
      }

      const spy = new SpyDetector();
      const customCalc = new RiskCalculator({ spy_hit: 55 });
      const engine = new DetectionEngine({
        detectors: [spy, spy],
        riskCalculator: customCalc,
        maxLength: 200
      });

      assert.equal(engine.getMaxLength(), 200);
      assert.deepEqual(engine.getDetectorNames(), ['SpyDetector']);

      const result = engine.analyze('Pesan uji dependency injection');
      assert.equal(executeCount, 1);
      assert.equal(result instanceof ScanResult, true);
      assert.equal(result.score, 55);
      assert.equal(result.category, 'High Risk');
    });

    it('mengekspor DetectionEngine ke global window browser dan bekerja bersama file modul lain', () => {
      const windowMock = {};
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
        RegExp,
        Error,
        TypeError,
        RangeError,
        console
      };
      vm.createContext(sandbox);

      const calcCode = fs.readFileSync(
        path.join(__dirname, '..', 'program', 'js', 'risk-calculator.js'),
        'utf8'
      );
      const detectorCode = fs.readFileSync(
        path.join(__dirname, '..', 'program', 'js', 'detector.js'),
        'utf8'
      );
      const engineCode = fs.readFileSync(
        path.join(__dirname, '..', 'program', 'js', 'detection-engine.js'),
        'utf8'
      );

      vm.runInContext(calcCode, sandbox);
      vm.runInContext(detectorCode, sandbox);
      vm.runInContext(engineCode, sandbox);

      assert.equal(typeof windowMock.DetectionEngine, 'function');

      const browserEngine = new windowMock.DetectionEngine();
      const result = browserEngine.analyze(
        'Akun Anda akan diblokir! Kirim kode OTP ke http://192.168.1.50/verify'
      );
      assert.equal(result.score >= 80, true);
      assert.equal(result.categoryKey, 'critical');
      assert.equal(result.urls.length, 1);
    });
  });

  describe('Deteksi Pesan Normal dan Setiap Kategori Ancaman', () => {
    it('3. menangani pesan normal dan pesan edukasi tanpa memicu indikator', () => {
      const engine = new DetectionEngine();
      const normalMessages = [
        'Selamat pagi, rapat kelompok kita mulai pukul 09.00 WIB di ruang lab.',
        'Jangan pernah memberikan kode OTP, PIN, atau password kepada siapa pun.',
        'Paket Anda sedang dalam proses pengiriman menuju alamat tujuan.'
      ];

      for (const msg of normalMessages) {
        const res = engine.analyze(msg);
        assert.equal(res instanceof ScanResult, true);
        assert.equal(res.score, 0);
        assert.equal(res.category, 'Low Risk');
        assert.equal(res.categoryKey, 'low');
        assert.deepEqual(res.indicators, []);
        assert.deepEqual(res.urls, []);
        assert.deepEqual(res.recommendations, []);
      }
    });

    it('4. mendeteksi permintaan kode OTP dan menjaga konteks kalimat asli', () => {
      const engine = new DetectionEngine();
      const msg =
        'Halo nasabah.\nSegera\u200B kirimkan kode OTP 6 digit dari SMS Anda sekarang agar transaksi dibatalkan.';
      const res = engine.analyze(msg);

      assert.equal(res.indicators.some((i) => i.id === 'otp_request'), true);
      assert.equal(res.score >= 45, true);
      assert.equal(res.message.includes('\u200B'), false);
      assert.equal(res.message.includes('\n'), true);
    });

    it('5. mendeteksi URL mencurigakan', () => {
      const engine = new DetectionEngine();
      const res = engine.analyze('Buka http://paypa1-security.xyz/login untuk memulihkan akun.');

      const ids = res.indicators.map((i) => i.id);
      assert.equal(ids.includes('url_brand_lookalike'), true);
      assert.equal(ids.includes('url_suspicious_pattern'), true);
      assert.equal(ids.includes('url_http_only'), true);
      assert.equal(res.urls.length, 1);
    });

    it('6. mendeteksi ancaman pemblokiran akun (account_threat)', () => {
      const engine = new DetectionEngine();
      const res = engine.analyze('Akun Anda akan segera diblokir secara permanen hari ini.');

      assert.equal(res.indicators.some((i) => i.id === 'account_threat'), true);
    });

    it('7. mendeteksi penipuan hadiah palsu (fake_prize)', () => {
      const engine = new DetectionEngine();
      const res = engine.analyze(
        'Selamat! Nomor HP Anda terpilih sebagai pemenang undian berhadiah uang tunai Rp50 juta.'
      );

      assert.equal(res.indicators.some((i) => i.id === 'fake_prize'), true);
    });

    it('8. mendeteksi penipuan permintaan transfer uang (money_transfer)', () => {
      const engine = new DetectionEngine();
      const res = engine.analyze(
        'Segera transfer biaya administrasi Rp150.000 ke rekening 1234567890 untuk pencairan dana.'
      );

      assert.equal(res.indicators.some((i) => i.id === 'money_transfer'), true);
    });

    it('9. mendeteksi taktik rekayasa sosial (social_engineering)', () => {
      const engine = new DetectionEngine();
      const res = engine.analyze(
        'Jangan menghubungi pihak bank dan rahasiakan urusan ini dari siapa pun, surat penangkapan akan terbit bila tidak patuh.'
      );

      assert.equal(res.indicators.some((i) => i.id === 'social_engineering'), true);
    });

    it('10. mendeteksi penipuan lowongan kerja palsu (job_offer_scam)', () => {
      const engine = new DetectionEngine();
      const res = engine.analyze(
        'Lowongan kerja langsung diterima tanpa wawancara, wajib bayar biaya seragam sebelum mulai bekerja.'
      );

      assert.equal(res.indicators.some((i) => i.id === 'job_offer_scam'), true);
    });

    it('11. mendeteksi penipuan investasi (investment_scam)', () => {
      const engine = new DetectionEngine();
      const res = engine.analyze(
        'Ikuti investasi tanpa risiko dengan keuntungan pasti 35% setiap minggu, modal kembali 100%.'
      );

      assert.equal(res.indicators.some((i) => i.id === 'investment_scam'), true);
    });

    it('12. mendeteksi penipuan pengiriman paket (parcel_scam)', () => {
      const engine = new DetectionEngine();
      const res = engine.analyze(
        'Paket Anda tertahan di bea cukai, segera membayar biaya tambahan agar tidak dikembalikan ke pengirim.'
      );

      assert.equal(res.indicators.some((i) => i.id === 'parcel_scam'), true);
    });

    it('13. mengombinasikan hasil dari seluruh detector (OTP + URL + Scam) menjadi skor terintegrasi', () => {
      const engine = new DetectionEngine();
      const message =
        'Akun m-Banking Anda akan segera diblokir! Kirimkan kode OTP dan PIN Anda melalui http://185.220.101.10/verify sebelum jam 5.';
      const detailed = engine.analyzeDetailed(message);

      assert.equal(detailed.ok, true);
      assert.equal(detailed.status, 'success');

      const ids = detailed.result.indicators.map((i) => i.id);
      assert.equal(ids.includes('otp_request'), true);
      assert.equal(ids.includes('credential_request'), true);
      assert.equal(ids.includes('account_threat'), true);
      assert.equal(ids.includes('url_ip_address'), true);

      assert.equal(detailed.result.score >= 80, true);
      assert.equal(detailed.result.categoryKey, 'critical');
      assert.equal(detailed.calculation.synergyBonus > 0, true);
    });

    it('14. mengekstrak data URLs lengkap dari URLDetector tanpa memanggil detector dua kali', () => {
      const urlDetector = new URLDetector();
      let analyzeCalls = 0;
      const originalAnalyzeMessage = urlDetector.analyzeMessage.bind(urlDetector);
      urlDetector.analyzeMessage = (msg) => {
        analyzeCalls += 1;
        return originalAnalyzeMessage(msg);
      };

      const engine = new DetectionEngine({
        detectors: [new OTPDetector(), urlDetector, new ScamDetector()]
      });

      const res = engine.analyze(
        'Cek status melalui https://bit.ly/cek-paket-123 atau http://192.168.0.10/login sekarang.'
      );

      assert.equal(analyzeCalls, 1);
      assert.equal(res.urls.length, 2);
      assert.equal(res.urls[0].hostname, 'bit.ly');
      assert.equal(res.urls[1].hostname, '192.168.0.10');
      assert.ok(Array.isArray(res.urls[1].flags));
      assert.equal(res.urls[1].flags.some((f) => f.id === 'url_ip_address'), true);
    });
  });

  describe('Deduplikasi, Urutan Deterministik, dan Rekomendasi', () => {
    it('15. mendeduplikasi indikator ber-ID sama (weight tertinggi, lalu severity tertinggi, dan batas evidence <= 140)', () => {
      class DetectorA extends BaseDetector {
        constructor() {
          super('DetectorA', 'Uji');
        }
        detect() {
          return [
            this.createIndicator(
              buildIndicator({
                id: 'dup_weight_case',
                name: 'Versi Berat Rendah',
                severity: 'Critical',
                weight: 18,
                evidence: 'Bukti tambahan A',
                recommendation: 'Saran tetap sama.'
              })
            ),
            this.createIndicator(
              buildIndicator({
                id: 'dup_severity_case',
                name: 'Versi Severity Rendah',
                severity: 'Low',
                weight: 25,
                evidence: 'E'.repeat(130),
                recommendation: 'Periksa tautan secara manual.'
              })
            )
          ];
        }
      }

      class DetectorB extends BaseDetector {
        constructor() {
          super('DetectorB', 'Uji');
        }
        detect() {
          return [
            this.createIndicator(
              buildIndicator({
                id: 'dup_weight_case',
                name: 'Versi Berat Tinggi',
                severity: 'Medium',
                weight: 35,
                evidence: 'Bukti utama B',
                recommendation: 'Saran tetap sama.'
              })
            ),
            this.createIndicator(
              buildIndicator({
                id: 'dup_severity_case',
                name: 'Versi Severity Tinggi',
                severity: 'High',
                weight: 25,
                evidence: 'F'.repeat(130),
                recommendation: 'Periksa tautan secara manual.'
              })
            )
          ];
        }
      }

      const engine = new DetectionEngine({
        detectors: [new DetectorA(), new DetectorB()]
      });

      const res = engine.analyze('Pesan uji deduplikasi');
      assert.equal(res.indicators.length, 2);

      const weightWinner = res.indicators.find((i) => i.id === 'dup_weight_case');
      assert.equal(weightWinner.weight, 35);
      assert.equal(weightWinner.name, 'Versi Berat Tinggi');
      assert.equal(weightWinner.evidence.includes('Bukti utama B'), true);
      assert.equal(weightWinner.evidence.includes('Bukti tambahan A'), true);
      assert.equal(weightWinner.evidence.length <= 140, true);

      const sevWinner = res.indicators.find((i) => i.id === 'dup_severity_case');
      assert.equal(sevWinner.severity, 'High');
      assert.equal(sevWinner.name, 'Versi Severity Tinggi');
      assert.equal(sevWinner.evidence.length <= 140, true);
    });

    it('16. menghasilkan urutan indikator dan skor yang deterministik terlepas dari urutan detector', () => {
      const otp = new OTPDetector();
      const url = new URLDetector();
      const scam = new ScamDetector();

      const engineForward = new DetectionEngine({ detectors: [otp, url, scam] });
      const engineReversed = new DetectionEngine({ detectors: [scam, url, otp] });

      const message =
        'Akun Anda akan diblokir! Kirim kode OTP sekarang lewat http://bit.ly/verif-akun atau http://192.168.1.9/otp';

      const resForward = engineForward.analyze(message);
      const resReversed = engineReversed.analyze(message);

      assert.equal(resForward.score, resReversed.score);
      assert.equal(resForward.categoryKey, resReversed.categoryKey);
      assert.deepEqual(
        resForward.indicators.map((i) => i.id),
        resReversed.indicators.map((i) => i.id)
      );
      assert.deepEqual(resForward.scoreBreakdown, resReversed.scoreBreakdown);
    });

    it('17. menyusun daftar recommendations unik sesuai urutan prioritas indikator', () => {
      const sharedRec = 'Jangan pernah membagikan OTP kepada siapa pun.';

      class HighPriDetector extends BaseDetector {
        constructor() {
          super('HighPriDetector', 'Uji');
        }
        detect() {
          return [
            this.createIndicator(
              buildIndicator({
                id: 'alpha_low',
                name: 'Rendah',
                severity: 'Low',
                weight: 10,
                recommendation: 'Rekomendasi prioritas rendah.'
              })
            ),
            this.createIndicator(
              buildIndicator({
                id: 'beta_high',
                name: 'Tinggi 1',
                severity: 'High',
                weight: 40,
                recommendation: sharedRec
              })
            )
          ];
        }
      }

      class DuplicateRecDetector extends BaseDetector {
        constructor() {
          super('DuplicateRecDetector', 'Uji');
        }
        detect() {
          return [
            this.createIndicator(
              buildIndicator({
                id: 'gamma_medium',
                name: 'Sedang',
                severity: 'Medium',
                weight: 25,
                recommendation: sharedRec.toLowerCase()
              })
            )
          ];
        }
      }

      const engine = new DetectionEngine({
        detectors: [new HighPriDetector(), new DuplicateRecDetector()]
      });

      const res = engine.analyze('Pesan uji rekomendasi');
      assert.deepEqual(res.recommendations, [sharedRec, 'Rekomendasi prioritas rendah.']);
    });
  });

  describe('Validasi Input (Empty, Non-String, MaxLength)', () => {
    it('18. menolak input kosong dan karakter tak terlihat secara konsisten', () => {
      const engine = new DetectionEngine();

      for (const emptyInput of ['', '   ', '\n\t  \r', '\u200B\u200C\uFEFF\u00AD']) {
        assert.throws(() => engine.analyze(emptyInput), RangeError);

        const detailed = engine.analyzeDetailed(emptyInput);
        assert.equal(detailed.ok, false);
        assert.equal(detailed.status, 'validation_error');
        assert.equal(detailed.result, null);
        assert.equal(detailed.validationError.errorType, 'empty');
      }
    });

    it('19. menolak input non-string dengan TypeError dan status validation_error', () => {
      const engine = new DetectionEngine();

      for (const badInput of [null, undefined, 12345, NaN, true, {}, ['teks']]) {
        assert.throws(() => engine.analyze(badInput), TypeError);

        const detailed = engine.analyzeDetailed(badInput);
        assert.equal(detailed.ok, false);
        assert.equal(detailed.status, 'validation_error');
        assert.equal(detailed.result, null);
        assert.equal(detailed.validationError.errorType, 'type');
      }
    });

    it('20. menolak input yang melebihi maxLength dengan RangeError dan status length', () => {
      const engine = new DetectionEngine({ maxLength: 30 });
      const longMsg = 'A'.repeat(31);

      assert.throws(() => engine.analyze(longMsg), RangeError);

      const detailed = engine.analyzeDetailed(longMsg);
      assert.equal(detailed.ok, false);
      assert.equal(detailed.status, 'validation_error');
      assert.equal(detailed.validationError.errorType, 'length');
    });
  });

  describe('Error Handling, Fault Isolation, dan Defensive Copy', () => {
    it('21. mengisolasi error pada satu detector sehingga detector lain tetap berjalan', () => {
      const failingDetector = {
        getName: () => 'BrokenDetector',
        execute() {
          throw new Error('RegExp engine timeout simulasi');
        }
      };

      const engine = new DetectionEngine({
        detectors: [failingDetector, new OTPDetector(), new URLDetector()]
      });

      const detailed = engine.analyzeDetailed(
        'Kirim kode OTP Anda ke http://192.168.10.20/login sekarang!'
      );
      assert.equal(detailed.ok, true);
      assert.equal(detailed.status, 'partial_success');
      assert.equal(detailed.errors.length, 1);
      assert.equal(detailed.errors[0].detector, 'BrokenDetector');
      assert.equal(detailed.errors[0].errorType, 'Error');
      assert.match(detailed.errors[0].message, /timeout simulasi/);
      assert.equal(detailed.result instanceof ScanResult, true);
      assert.equal(detailed.result.indicators.some((i) => i.id === 'otp_request'), true);
      assert.equal(detailed.result.urls.length, 1);

      const direct = engine.analyze('Segera kirim kode OTP Anda sekarang.');
      assert.equal(direct.indicators.some((i) => i.id === 'otp_request'), true);
      assert.equal(engine.getLastErrors().length, 1);
    });

    it('22. mencegah hasil scan palsu ketika seluruh detector gagal', () => {
      const brokenA = {
        getName: () => 'BrokenA',
        execute() {
          throw new TypeError('Kegagalan A');
        }
      };
      const brokenB = {
        getName: () => 'BrokenB',
        detect() {
          return 'bukan-array-valid';
        }
      };

      const engine = new DetectionEngine({ detectors: [brokenA, brokenB] });

      assert.throws(() => engine.analyze('Pesan uji seluruh detector gagal'), /Seluruh detector gagal/);
      assert.equal(engine.getLastErrors().length, 2);

      const detailed = engine.analyzeDetailed('Pesan uji seluruh detector gagal');
      assert.equal(detailed.ok, false);
      assert.equal(detailed.status, 'failed');
      assert.equal(detailed.result, null);
      assert.equal(detailed.calculation, null);
      assert.equal(detailed.errors.length, 2);
    });

    it('23. memanggil callback onError saat detector gagal dan aman meski callback melempar error', () => {
      const received = [];
      const broken = {
        getName: () => 'CrashStub',
        execute() {
          throw new RangeError('Error uji callback');
        }
      };

      const engine = new DetectionEngine({
        detectors: [broken, new OTPDetector()],
        onError(errorInfo) {
          received.push(errorInfo);
          throw new Error('Error internal di handler onError');
        }
      });

      const res = engine.analyze('Kirim kode OTP sekarang.');
      assert.equal(received.length, 1);
      assert.deepEqual(received[0], {
        detector: 'CrashStub',
        errorType: 'RangeError',
        message: 'Error uji callback'
      });
      assert.equal(res.indicators.some((i) => i.id === 'otp_request'), true);
    });

    it('24. menerapkan mode fail-fast pada analyze() saat throwOnDetectorError diaktifkan', () => {
      const receivedErrors = [];
      let secondDetectorCalled = false;

      const broken = {
        getName: () => 'FirstFailingDetector',
        execute() {
          throw new Error('Gagal di detector pertama');
        }
      };
      const second = {
        getName: () => 'SecondDetector',
        execute() {
          secondDetectorCalled = true;
          return [];
        }
      };

      const strictEngine = new DetectionEngine({
        detectors: [broken, second],
        throwOnDetectorError: true,
        onError: (info) => receivedErrors.push(info)
      });

      assert.throws(() => strictEngine.analyze('Pesan uji strict mode'), /FirstFailingDetector/);
      assert.equal(secondDetectorCalled, false);
      assert.equal(receivedErrors.length, 1);
      assert.equal(strictEngine.getLastErrors().length, 1);

      // analyzeDetailed tetap memberi status terstruktur tanpa menjatuhkan UI
      const detailed = strictEngine.analyzeDetailed('Pesan uji strict mode');
      assert.equal(detailed.ok, true);
      assert.equal(detailed.status, 'partial_success');
      assert.equal(secondDetectorCalled, true);
      assert.equal(detailed.errors.length, 1);
    });

    it('28. getLastErrors() dan getDetectorNames() selalu mengembalikan defensive copy serta reset saat input invalid', () => {
      const broken = {
        getName: () => 'FaultyOne',
        execute() {
          throw new Error('Error sementara');
        }
      };
      const engine = new DetectionEngine({ detectors: [broken, new OTPDetector()] });

      const names = engine.getDetectorNames();
      names.push('Mutasi');
      assert.deepEqual(engine.getDetectorNames(), ['FaultyOne', 'OTPDetector']);

      engine.analyze('Kirim kode OTP Anda.');
      const errorsCopy = engine.getLastErrors();
      assert.equal(errorsCopy.length, 1);
      errorsCopy[0].detector = 'Dibajak';
      errorsCopy.push({ detector: 'Palsu', errorType: 'Error', message: 'Palsu' });

      const freshCopy = engine.getLastErrors();
      assert.equal(freshCopy.length, 1);
      assert.equal(freshCopy[0].detector, 'FaultyOne');

      assert.throws(() => engine.analyze(''), RangeError);
      assert.deepEqual(engine.getLastErrors(), []);
    });
  });

  describe('Integrasi RiskCalculator & ScanResult', () => {
    it('25. menyinkronkan RiskCalculator (skor 0-100, bebas NaN/Infinity, dan scoreBreakdown konsisten)', () => {
      const engine = new DetectionEngine();
      const detailed = engine.analyzeDetailed(
        'Paket Anda tertahan di bea cukai. Segera kirimkan kode OTP Anda melalui http://jne-paket.xyz/login sebelum diblokir.'
      );

      assert.equal(detailed.ok, true);
      assert.equal(Number.isFinite(detailed.result.score), true);
      assert.equal(detailed.result.score >= 0 && detailed.result.score <= 100, true);
      assert.equal(detailed.result.score, detailed.calculation.score);
      assert.deepEqual(detailed.result.scoreBreakdown, detailed.calculation.breakdown);
      assert.ok(detailed.calculation.explanation.length > 0);

      const calcIndicatorIds = detailed.result.scoreBreakdown
        .filter((item) => item.id !== 'multi_indicator_synergy')
        .map((item) => item.id)
        .sort();
      const resultIndicatorIds = detailed.result.indicators.map((item) => item.id).sort();
      assert.deepEqual(calcIndicatorIds, resultIndicatorIds);
    });

    it('26. membentuk instance ScanResult lengkap beserta defensive cloning', () => {
      const engine = new DetectionEngine();
      const result = engine.analyze(
        'Akun Anda terancam diblokir, segera verifikasi di http://192.168.1.5/auth'
      );

      assert.equal(result instanceof ScanResult, true);
      assert.match(result.id, /^scan_\d+_/);
      assert.ok(!Number.isNaN(Date.parse(result.timestamp)));
      assert.equal(typeof result.summary, 'string');
      assert.ok(result.summary.length > 0);
      assert.ok(['Low Risk', 'Medium Risk', 'High Risk', 'Critical Risk'].includes(result.category));
      assert.ok(['low', 'medium', 'high', 'critical'].includes(result.categoryKey));
      assert.ok(result.indicators.length >= 2);
      assert.equal(result.urls.length, 1);
      assert.ok(result.recommendations.length >= 1);

      const inds = result.indicators;
      inds.push({ id: 'mutated' });
      assert.equal(result.indicators.some((i) => i.id === 'mutated'), false);
    });

    it('27. mendukung serialisasi round-trip toJSON() dan ScanResult.fromJSON()', () => {
      const engine = new DetectionEngine();
      const original = engine.analyze(
        'Selamat! Anda menang hadiah uang tunai Rp25 juta, klik http://klaim-hadiah.xyz/ambil untuk verifikasi OTP.'
      );

      const serialized = JSON.stringify(original.toJSON());
      const parsed = JSON.parse(serialized);
      const restored = ScanResult.fromJSON(parsed);

      assert.equal(restored instanceof ScanResult, true);
      assert.equal(restored.id, original.id);
      assert.equal(restored.message, original.message);
      assert.equal(restored.score, original.score);
      assert.equal(restored.category, original.category);
      assert.equal(restored.categoryKey, original.categoryKey);
      assert.deepEqual(restored.indicators, original.indicators);
      assert.deepEqual(restored.urls, original.urls);
      assert.deepEqual(restored.recommendations, original.recommendations);
      assert.deepEqual(restored.scoreBreakdown, original.scoreBreakdown);
      assert.equal(restored.timestamp, original.timestamp);
    });

    it('29. menjaga kompatibilitas penuh seluruh instance detector tanpa merusak kontrak DetectionStrategy', () => {
      const otp = new OTPDetector();
      const url = new URLDetector();
      const scam = new ScamDetector();

      assert.equal(otp instanceof DetectionStrategy, true);
      assert.equal(url instanceof DetectionStrategy, true);
      assert.equal(scam instanceof DetectionStrategy, true);

      const engine = new DetectionEngine({ detectors: [otp, url, scam] });
      const result = engine.analyze('Segera kirim OTP Anda sekarang juga!');
      assert.equal(result.indicators.some((i) => i.id === 'otp_request'), true);
    });
  });
});
