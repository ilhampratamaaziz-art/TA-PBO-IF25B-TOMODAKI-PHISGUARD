'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { DetectionStrategy, BaseDetector } = require('../program/js/detector.js');
const { ScanResult, RiskCalculator } = require('../program/js/risk-calculator.js');

describe('DetectionStrategy & BaseDetector (OOP Architecture)', () => {
  describe('Kontrak DetectionStrategy', () => {
    it('melarang instansiasi langsung DetectionStrategy (abstract class)', () => {
      assert.throws(() => new DetectionStrategy(), TypeError);
    });

    it('mewajibkan subclass mengimplementasikan detect(), getName(), dan getCategory()', () => {
      class IncompleteStrategy extends DetectionStrategy {}
      const strategy = new IncompleteStrategy();

      assert.throws(() => strategy.detect('pesan uji'), /detect\(message\)/);
      assert.throws(() => strategy.getName(), /getName\(\)/);
      assert.throws(() => strategy.getCategory(), /getCategory\(\)/);
    });
  });

  describe('Instansiasi BaseDetector & Enkapsulasi', () => {
    it('melarang instansiasi langsung BaseDetector', () => {
      assert.throws(
        () => new BaseDetector('Dummy', 'Kategori', 'Deskripsi'),
        TypeError
      );
    });

    it('memvalidasi parameter konstruktor pada subclass BaseDetector', () => {
      class SampleDetector extends BaseDetector {
        detect() {
          return [];
        }
      }

      assert.throws(() => new SampleDetector('', 'Kategori'), TypeError);
      assert.throws(() => new SampleDetector('   ', 'Kategori'), TypeError);
      assert.throws(() => new SampleDetector(123, 'Kategori'), TypeError);
      assert.throws(() => new SampleDetector('Valid', ''), TypeError);
      assert.throws(() => new SampleDetector('Valid', null), TypeError);
      assert.throws(() => new SampleDetector('Valid', 'Kategori', 999), TypeError);
      assert.throws(() => new SampleDetector('Valid', 'Kategori', 'Desc', []), TypeError);
      assert.throws(
        () => new SampleDetector('Valid', 'Kategori', 'Desc', { maxLength: 0 }),
        RangeError
      );
      assert.throws(
        () => new SampleDetector('Valid', 'Kategori', 'Desc', { maxLength: -5 }),
        RangeError
      );
      assert.throws(
        () => new SampleDetector('Valid', 'Kategori', 'Desc', { maxLength: 12.5 }),
        RangeError
      );
    });

    it('melempar error jika subclass BaseDetector tidak mengimplementasikan detect()', () => {
      class UnimplementedDetector extends BaseDetector {}
      const detector = new UnimplementedDetector('BrokenDetector', 'Test');

      assert.throws(() => detector.detect('Halo'), /detect\(message\)/);
      assert.throws(() => detector.execute('Halo'), /detect\(message\)/);
    });
  });

  describe('Inheritance & Shared Helpers', () => {
    class HelperTesterDetector extends BaseDetector {
      constructor(options = {}) {
        super('HelperTester', 'Pengujian', 'Menguji helper turunan BaseDetector.', options);
      }

      detect(message) {
        if (/kode\s+rahasia/i.test(message)) {
          return [
            this.createIndicator({
              id: 'secret_code_probe',
              name: 'Permintaan Kode Rahasia',
              severity: 'High',
              weight: 35,
              description: 'Pesan menyebut permintaan kode rahasia.',
              reason: 'Terdeteksi frasa permintaan kode rahasia dalam kalimat aktif.',
              evidence: message,
              recommendation: 'Jangan bagikan kode rahasia kepada siapa pun.'
            })
          ];
        }
        return [];
      }
    }

    it('mewarisi kontrak DetectionStrategy dan metadata BaseDetector dengan benar', () => {
      const detector = new HelperTesterDetector();

      assert.equal(detector instanceof BaseDetector, true);
      assert.equal(detector instanceof DetectionStrategy, true);
      assert.equal(detector.getName(), 'HelperTester');
      assert.equal(detector.getCategory(), 'Pengujian');
      assert.equal(detector.getDescription(), 'Menguji helper turunan BaseDetector.');
      assert.equal(detector.getMaxLength(), BaseDetector.DEFAULT_MAX_LENGTH);
    });

    it('menyediakan normalisasi teks, pemecahan kalimat, dan deteksi hint URL', () => {
      const detector = new HelperTesterDetector();

      assert.equal(detector.normalizeText('  Halo\u200B   dunia\uFEFF   baru  '), 'Halo dunia baru');
      assert.deepEqual(
        detector.splitSentences('Kalimat pertama!\nKalimat\u200D kedua? Kalimat ketiga.'),
        ['Kalimat pertama!', 'Kalimat kedua?', 'Kalimat ketiga.']
      );

      assert.equal(detector.containsUrlHint('Buka https://contoh.id/verifikasi'), true);
      assert.equal(detector.containsUrlHint('Kunjungi www.contoh.com'), true);
      assert.equal(detector.containsUrlHint('Halo selamat pagi'), false);
    });

    it('membedakan konteks edukasi murni dengan ajakan langsung pada kalimat yang sama', () => {
      const detector = new HelperTesterDetector();

      assert.equal(
        detector.hasEducationalOrWarningContext(
          'Jangan pernah memberikan kode OTP kepada siapa pun termasuk pihak bank.'
        ),
        true
      );
      assert.equal(
        detector.hasEducationalOrWarningContext(
          'Never share your verification code with anyone.'
        ),
        true
      );
      assert.equal(
        detector.hasEducationalOrWarningContext(
          'Jangan bagikan ke orang lain, cukup kirimkan ke nomor WA admin kami sekarang.'
        ),
        false
      );
      assert.equal(
        detector.hasEducationalOrWarningContext('Kirim kode OTP sekarang juga.'),
        false
      );
    });
  });

  describe('Polymorphism & Ekstensibilitas', () => {
    class KeywordStubDetector extends BaseDetector {
      constructor() {
        super('KeywordStubDetector', 'Kredensial & Data Sensitif', 'Stub deteksi OTP.');
      }

      detect(message) {
        if (!/\botp\b/i.test(message)) return [];
        return [
          this.createIndicator({
            id: 'otp_request',
            name: 'Permintaan Kode OTP',
            severity: 'Critical',
            weight: 45,
            description: 'Mendeteksi permintaan OTP.',
            reason: 'Ditemukan kata kunci OTP pada pesan.',
            evidence: message,
            recommendation: 'Jangan pernah membagikan OTP.'
          })
        ];
      }
    }

    class UrlStubDetector extends BaseDetector {
      constructor() {
        super('UrlStubDetector', 'Tautan & Domain', 'Stub deteksi tautan HTTP.');
      }

      detect(message) {
        if (!/http:\/\//i.test(message)) return [];
        return [
          this.createIndicator({
            id: 'url_http_only',
            name: 'Tautan HTTP Tanpa HTTPS',
            severity: 'Low',
            weight: 12,
            description: 'Tautan tidak terenkripsi HTTPS.',
            reason: 'URL menggunakan protokol http://.',
            evidence: message,
            recommendation: 'Jangan masukkan data sensitif pada halaman tanpa HTTPS.'
          })
        ];
      }
    }

    class ExtensiblePluginDetector extends BaseDetector {
      constructor() {
        super('ExtensiblePluginDetector', 'Tekanan & Ancaman', 'Detector tambahan tanpa ubah inti.');
      }

      detect(message) {
        if (!/\bsegera\b/i.test(message)) return [];
        return [
          this.createIndicator({
            id: 'urgency_pressure',
            name: 'Tekanan Urgensi',
            severity: 'Medium',
            weight: 18,
            description: 'Mendesak pengguna bertindak cepat.',
            reason: 'Terdapat kata desakan "segera".',
            evidence: message,
            recommendation: 'Jangan terburu-buru mengambil keputusan.'
          })
        ];
      }
    }

    it('menjalankan berbagai subclass secara seragam lewat kontrak DetectionStrategy', () => {
      const detectors = [
        new KeywordStubDetector(),
        new UrlStubDetector(),
        new ExtensiblePluginDetector()
      ];

      const sampleMessage = 'Segera verifikasi kode OTP di http://contoh.xyz';
      const collected = [];

      for (const detector of detectors) {
        assert.equal(detector instanceof DetectionStrategy, true);
        const found = detector.execute(sampleMessage);
        collected.push(...found);
      }

      assert.equal(collected.length, 3);
      assert.deepEqual(
        collected.map((item) => item.detector),
        ['KeywordStubDetector', 'UrlStubDetector', 'ExtensiblePluginDetector']
      );
      assert.deepEqual(
        collected.map((item) => item.id),
        ['otp_request', 'url_http_only', 'urgency_pressure']
      );
    });
  });

  describe('Validasi Input & Error Handling', () => {
    class MinimalDetector extends BaseDetector {
      constructor(options = {}) {
        super('MinimalDetector', 'Validasi', 'Detector uji validasi.', options);
      }

      detect(message) {
        return [
          this.createIndicator({
            id: 'test_signal',
            name: 'Sinyal Uji',
            severity: 'Medium',
            weight: 25,
            description: 'Deskripsi uji.',
            reason: 'Alasan uji.',
            evidence: message,
            recommendation: 'Saran uji.'
          })
        ];
      }
    }

    it('memvalidasi tipe data, panjang teks, dan karakter tak terlihat melalui validateInput()', () => {
      const detector = new MinimalDetector({ maxLength: 50 });

      const nonStr = detector.validateInput(null);
      assert.equal(nonStr.valid, false);
      assert.equal(nonStr.errorType, 'type');

      const empty = detector.validateInput('   \n\t  ');
      assert.equal(empty.valid, false);
      assert.equal(empty.errorType, 'empty');

      const invisibleOnly = detector.validateInput('\u200B\u200C\uFEFF');
      assert.equal(invisibleOnly.valid, false);
      assert.equal(invisibleOnly.errorType, 'empty');

      const tooLong = detector.validateInput('a'.repeat(51));
      assert.equal(tooLong.valid, false);
      assert.equal(tooLong.errorType, 'length');

      const valid = detector.validateInput('  Kirim\u200B O\u200CTP  ');
      assert.equal(valid.valid, true);
      assert.equal(valid.normalized, 'Kirim OTP');
    });

    it('melempar TypeError atau RangeError yang tepat pada assertValidInput() dan helper string', () => {
      const detector = new MinimalDetector({ maxLength: 20 });

      assert.throws(() => detector.assertValidInput(12345), TypeError);
      assert.throws(() => detector.assertValidInput({}), TypeError);
      assert.throws(() => detector.assertValidInput(''), RangeError);
      assert.throws(() => detector.assertValidInput('x'.repeat(21)), RangeError);
      assert.throws(() => detector.normalizeText(null), TypeError);
      assert.throws(() => detector.splitSentences(undefined), TypeError);
    });

    it('menolak hasil detect() yang tidak mematuhi kontrak indikator standar saat execute()', () => {
      class NonArrayDetector extends BaseDetector {
        constructor() {
          super('NonArray', 'ErrorTest');
        }
        detect() {
          return 'bukan-array';
        }
      }

      class MalformedIndicatorDetector extends BaseDetector {
        constructor() {
          super('Malformed', 'ErrorTest');
        }
        detect() {
          return [{ id: 'x', name: 'Tanpa Reason' }];
        }
      }

      assert.throws(() => new NonArrayDetector().execute('Pesan uji'), TypeError);
      assert.throws(() => new MalformedIndicatorDetector().execute('Pesan uji'), TypeError);
    });

    it('memvalidasi createIndicator() termasuk sanitasi evidence, severity, dan batas weight', () => {
      const detector = new MinimalDetector();

      const valid = detector.createIndicator({
        id: 'ok_id',
        name: 'Indikator Valid',
        severity: 'Very High',
        weight: 34.4,
        description: 'Deskripsi',
        reason: 'Alasan terdeteksi',
        evidence: `Baris1\n\x00\x07${'A'.repeat(200)}`,
        recommendation: 'Langkah aman'
      });

      assert.equal(valid.severity, 'Critical');
      assert.equal(valid.weight, 34);
      assert.equal(valid.category, 'Validasi');
      assert.equal(valid.detector, 'MinimalDetector');
      assert.equal(valid.evidence.length, 140);
      assert.equal(/[\x00-\x1F]/.test(valid.evidence), false);

      assert.throws(() => detector.createIndicator(null), TypeError);
      assert.throws(
        () =>
          detector.createIndicator({
            id: '__proto__',
            name: 'Evil',
            severity: 'Low',
            weight: 10,
            description: 'D',
            reason: 'R',
            recommendation: 'Rec'
          }),
        /tidak diizinkan/
      );
      assert.throws(
        () =>
          detector.createIndicator({
            id: 'bad_sev',
            name: 'Bad Severity',
            severity: 'Extreme',
            weight: 10,
            description: 'D',
            reason: 'R',
            recommendation: 'Rec'
          }),
        RangeError
      );
      assert.throws(
        () =>
          detector.createIndicator({
            id: 'bad_weight',
            name: 'Bad Weight',
            severity: 'Low',
            weight: NaN,
            description: 'D',
            reason: 'R',
            recommendation: 'Rec'
          }),
        RangeError
      );
    });
  });

  describe('Kompatibilitas dengan RiskCalculator & ScanResult', () => {
    it('menghasilkan indikator yang dapat langsung dihitung RiskCalculator dan dibungkus ScanResult', () => {
      class MockOTP extends BaseDetector {
        constructor() {
          super('MockOTP', 'Kredensial & Data Sensitif');
        }
        detect(msg) {
          return /\botp\b/i.test(msg)
            ? [
                this.createIndicator({
                  id: 'otp_request',
                  name: 'Permintaan Kode OTP',
                  severity: 'Critical',
                  weight: 45,
                  description: 'Meminta kode OTP.',
                  reason: 'Kata OTP ditemukan dengan konteks permintaan.',
                  evidence: msg,
                  recommendation: 'Jangan bagikan OTP.'
                })
              ]
            : [];
        }
      }

      class MockThreat extends BaseDetector {
        constructor() {
          super('MockThreat', 'Tekanan & Ancaman');
        }
        detect(msg) {
          return /\bdiblokir\b/i.test(msg)
            ? [
                this.createIndicator({
                  id: 'account_threat',
                  name: 'Ancaman Pemblokiran',
                  severity: 'High',
                  weight: 26,
                  description: 'Mengancam pemblokiran akun.',
                  reason: 'Kata ancaman pemblokiran terdeteksi.',
                  evidence: msg,
                  recommendation: 'Verifikasi lewat aplikasi resmi.'
                })
              ]
            : [];
        }
      }

      const message = 'Akun akan diblokir, segera kirim OTP Anda.';
      const detectors = [new MockOTP(), new MockThreat()];
      const indicators = detectors.flatMap((d) => d.execute(message));

      const calculator = new RiskCalculator();
      const calculation = calculator.calculate(indicators);
      const scanResult = new ScanResult({
        message,
        score: calculation.score,
        category: calculation.category,
        categoryKey: calculation.categoryKey,
        summary: calculation.summary,
        indicators,
        recommendations: indicators.map((i) => i.recommendation),
        scoreBreakdown: calculation.breakdown
      });

      // 45 + 26 + 6 (synergy 2 kategori + otp_request) = 77 => High Risk
      assert.equal(calculation.score, 77);
      assert.equal(calculation.riskLevel, 'High');
      assert.equal(scanResult.score, 77);
      assert.equal(scanResult.category, 'High Risk');
      assert.equal(scanResult.categoryKey, 'high');
      assert.equal(scanResult.indicators.length, 2);
      assert.equal(ScanResult.fromJSON(scanResult.toJSON()).score, 77);
    });
  });
});
