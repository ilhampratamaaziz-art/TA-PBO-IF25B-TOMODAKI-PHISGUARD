'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const {
  DetectionStrategy,
  BaseDetector,
  ScamDetector
} = require('../program/js/detector.js');
const { ScanResult, RiskCalculator } = require('../program/js/risk-calculator.js');

describe('ScamDetector (Foundation — TASK #7A)', () => {
  describe('Pewarisan BaseDetector & Metadata', () => {
    it('mewarisi BaseDetector dan DetectionStrategy serta memiliki metadata konsisten', () => {
      const detector = new ScamDetector();

      assert.equal(detector instanceof ScamDetector, true);
      assert.equal(detector instanceof BaseDetector, true);
      assert.equal(detector instanceof DetectionStrategy, true);
      assert.equal(detector.getName(), 'ScamDetector');
      assert.equal(detector.getCategory(), 'Pola Rekayasa Sosial');
      assert.ok(detector.getDescription().length > 0);
      assert.equal(detector.getMaxLength(), BaseDetector.DEFAULT_MAX_LENGTH);
      assert.deepEqual(detector.getRegisteredRuleIds(), ['account_threat']);
      assert.deepEqual(new ScamDetector({ rules: [] }).getRegisteredRuleIds(), []);
    });

    it('menjaga enkapsulasi daftar rule dan memvalidasi opsi konstruktor', () => {
      const detector = new ScamDetector();
      const ids = detector.getRegisteredRuleIds();
      ids.push('injected_rule');

      assert.deepEqual(detector.getRegisteredRuleIds(), ['account_threat']);
      assert.throws(() => new ScamDetector({ rules: 'bukan-array' }), TypeError);
      assert.throws(() => new ScamDetector({ rules: [null] }), TypeError);
      assert.throws(() => new ScamDetector({ rules: [{ id: '' }] }), TypeError);
      assert.throws(
        () => new ScamDetector({ rules: [{ id: 'no_match_fn', match: 'invalid' }] }),
        TypeError
      );
      assert.throws(() => new ScamDetector({ maxLength: 0 }), RangeError);
    });
  });

  describe('Validasi Input & Error Handling', () => {
    it('menggunakan validasi input warisan BaseDetector untuk input valid, kosong, dan tidak valid', () => {
      const detector = new ScamDetector({ maxLength: 100 });

      const validCheck = detector.validateInput('  Pesan\u200B uji normal  ');
      assert.equal(validCheck.valid, true);
      assert.equal(validCheck.normalized, 'Pesan uji normal');

      for (const bad of ['', '   \n\t ', '\u200B\uFEFF', null, undefined, 123, {}, []]) {
        assert.deepEqual(detector.detect(bad), []);
      }

      assert.throws(() => detector.execute(null), TypeError);
      assert.throws(() => detector.execute(123), TypeError);
      assert.throws(() => detector.execute(''), RangeError);
      assert.throws(() => detector.execute('   '), RangeError);
      assert.throws(() => detector.execute('x'.repeat(101)), RangeError);
    });
  });

  describe('Hasil Deteksi Kosong pada Tahap Fondasi', () => {
    it('mengembalikan array indikator kosong sebelum pola scam spesifik ditambahkan', () => {
      const detector = new ScamDetector();

      const sampleMessages = [
        'Halo Rina, besok jadi diskusi tugas PBO jam 10 pagi di perpustakaan?',
        'Selamat Anda terpilih menjadi pemenang undian hadiah tunai.',
        'Segera transfer biaya admin ke rekening kami dalam 24 jam.'
      ];

      for (const msg of sampleMessages) {
        const result = detector.execute(msg);
        assert.equal(Array.isArray(result), true);
        assert.deepEqual(result, []);
      }
    });
  });

  describe('Integrasi createIndicator() & Kontrak Struktur Indikator', () => {
    it('menghasilkan struktur indikator standar yang kompatibel dengan RiskCalculator dan ScanResult', () => {
      const syntheticRule = {
        id: 'synthetic_test_rule',
        name: 'Aturan Uji Fondasi',
        category: 'Pola Rekayasa Sosial',
        severity: 'Medium',
        weight: 22,
        description: 'Aturan sintetis untuk memverifikasi kontrak createIndicator pada ScamDetector.',
        reason: 'Kalimat uji memicu aturan sintetis non-edukasi.',
        recommendation: 'Verifikasi informasi melalui kanal resmi.',
        match(sentences) {
          return sentences.find((s) => /\bsintetis_uji\b/i.test(s)) || null;
        }
      };

      const detector = new ScamDetector({ rules: [syntheticRule] });
      assert.deepEqual(detector.getRegisteredRuleIds(), ['synthetic_test_rule']);

      // Kalimat edukasi harus dilewati oleh pipeline kontekstual ScamDetector
      assert.deepEqual(
        detector.execute('Tips keamanan: jangan percaya pemicu sintetis_uji ini.'),
        []
      );

      // Kalimat aktif memicu indikator standar
      const message = 'Segera lakukan tindakan sintetis_uji sekarang\x00!';
      const indicators = detector.execute(message);

      assert.equal(indicators.length, 1);
      const indicator = indicators[0];

      const requiredKeys = [
        'id',
        'name',
        'category',
        'detector',
        'severity',
        'weight',
        'description',
        'reason',
        'evidence',
        'recommendation'
      ];
      for (const key of requiredKeys) {
        assert.ok(Object.prototype.hasOwnProperty.call(indicator, key), `Field "${key}" wajib ada`);
      }

      assert.equal(indicator.id, 'synthetic_test_rule');
      assert.equal(indicator.detector, 'ScamDetector');
      assert.equal(indicator.severity, 'Medium');
      assert.equal(indicator.weight, 22);
      assert.equal(/\x00/.test(indicator.evidence), false);

      // Kompatibel langsung dengan RiskCalculator dan ScanResult
      const calc = new RiskCalculator().calculate(indicators);
      assert.equal(calc.score, 22);
      assert.equal(calc.riskLevel, 'Low');

      const scanResult = new ScanResult({
        message,
        score: calc.score,
        category: calc.category,
        categoryKey: calc.categoryKey,
        summary: calc.summary,
        indicators,
        recommendations: indicators.map((i) => i.recommendation),
        scoreBreakdown: calc.breakdown
      });
      assert.equal(ScanResult.fromJSON(scanResult.toJSON()).score, 22);
    });
  });

  describe('Kompatibilitas Browser (window) & Node.js', () => {
    it('mengekspor ScamDetector ke window dan module.exports tanpa merusak modul lain', () => {
      const detectorExports = require('../program/js/detector.js');
      assert.equal(typeof detectorExports.ScamDetector, 'function');
      assert.equal(typeof detectorExports.OTPDetector, 'function');
      assert.equal(typeof detectorExports.URLDetector, 'function');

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

      vm.runInContext(calcCode, sandbox);
      vm.runInContext(detectorCode, sandbox);

      assert.equal(typeof windowMock.ScamDetector, 'function');
      const browserScam = new windowMock.ScamDetector();
      assert.equal(browserScam.getName(), 'ScamDetector');
      const browserResult = browserScam.execute('Pesan uji browser');
      assert.equal(browserResult.length, 0);
      assert.deepEqual([...browserResult], []);

      const browserThreat = browserScam.execute('Akun Anda akan segera diblokir.');
      assert.equal(browserThreat.length, 1);
      assert.equal(browserThreat[0].id, 'account_threat');
    });
  });
});

describe('ScamDetector — Account Threat Detection (TASK #7B)', () => {
  it('1. mendeteksi ancaman pemblokiran akun dan rekening', () => {
    const detector = new ScamDetector();
    const cases = [
      'Akun Anda akan segera diblokir.',
      'Rekening m-banking Anda terancam diblokir sementara hari ini.',
      'Sistem akan blokir akun Anda dalam 24 jam ke depan.'
    ];

    for (const msg of cases) {
      const indicators = detector.execute(msg);
      assert.equal(
        indicators.some((ind) => ind.id === 'account_threat'),
        true,
        `Seharusnya mendeteksi account_threat pada: "${msg}"`
      );
    }
  });

  it('2. mendeteksi ancaman penonaktifan akun (termasuk istilah campuran EN/ID)', () => {
    const detector = new ScamDetector();
    const cases = [
      'Account Anda akan dinonaktifkan.',
      'Layanan mobile banking Anda akan segera dinonaktifkan.'
    ];

    for (const msg of cases) {
      const indicators = detector.execute(msg);
      assert.equal(indicators.some((ind) => ind.id === 'account_threat'), true);
    }
  });

  it('3. mendeteksi ancaman penutupan akun termasuk klausa kondisional', () => {
    const detector = new ScamDetector();
    const cases = [
      'Segera lakukan verifikasi agar akun tidak ditutup.',
      'Rekening bank Anda akan ditutup secara permanen.'
    ];

    for (const msg of cases) {
      const indicators = detector.execute(msg);
      assert.equal(indicators.some((ind) => ind.id === 'account_threat'), true);
    }
  });

  it('4. mendeteksi ancaman pembekuan akun', () => {
    const detector = new ScamDetector();
    const cases = [
      'Akun Anda terancam dibekukan.',
      'Pembekuan akun Anda akan diproses otomatis jika tidak konfirmasi.'
    ];

    for (const msg of cases) {
      const indicators = detector.execute(msg);
      assert.equal(indicators.some((ind) => ind.id === 'account_threat'), true);
    }
  });

  it('5. mendeteksi ancaman penghentian dan pembatasan akses akun', () => {
    const detector = new ScamDetector();
    const cases = [
      'Akses akun Anda akan dihentikan jika tidak melakukan verifikasi.',
      'Pembatasan terhadap akses akun akan segera diberlakukan.'
    ];

    for (const msg of cases) {
      const indicators = detector.execute(msg);
      assert.equal(indicators.some((ind) => ind.id === 'account_threat'), true);
    }
  });

  it('6. mendeteksi variasi susunan kalimat dan pesan multi-kalimat dengan edukasi palsu', () => {
    const detector = new ScamDetector();

    const invertedConditional =
      'Jika tidak segera melakukan verifikasi ulang hari ini, akses akun Anda terancam dibatasi.';
    assert.equal(
      detector.execute(invertedConditional).some((ind) => ind.id === 'account_threat'),
      true
    );

    const mixedMultiSentence =
      'Waspadai pesan palsu yang mengancam pemblokiran akun.\nAkun Anda akan segera diblokir jika tidak konfirmasi sekarang.';
    const mixedResult = detector.execute(mixedMultiSentence);
    assert.equal(mixedResult.length, 1);
    assert.equal(mixedResult[0].id, 'account_threat');
    assert.match(mixedResult[0].evidence, /Akun Anda akan segera diblokir/);
  });

  it('7. mendeteksi pesan ancaman akun berbahasa Inggris sederhana', () => {
    const detector = new ScamDetector();
    const englishCases = [
      'Your account will be suspended if you do not verify immediately.',
      'Access to your account has been restricted due to unusual login.',
      'Verify your account now to prevent closure and deactivation.'
    ];

    for (const msg of englishCases) {
      const indicators = detector.execute(msg);
      assert.equal(
        indicators.some((ind) => ind.id === 'account_threat'),
        true,
        `Seharusnya mendeteksi ancaman berbahasa Inggris pada: "${msg}"`
      );
    }
  });

  it('8. mencegah false positive pada pesan edukasi dan peringatan keamanan', () => {
    const detector = new ScamDetector();
    const educationalCases = [
      'Waspadai pesan palsu yang mengancam pemblokiran akun.',
      'Penipuan sering menggunakan ancaman akun diblokir.',
      'Pelajari cara mengamankan akun Anda.',
      'Fraudsters often threaten account suspension to create panic.'
    ];

    for (const msg of educationalCases) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Pesan edukasi seharusnya tidak memicu indikator: "${msg}"`
      );
    }
  });

  it('9. mencegah false positive pada pesan informatif atau pernyataan aman yang sah', () => {
    const detector = new ScamDetector();
    const legitimateCases = [
      'Akun saya tidak akan diblokir karena sudah terverifikasi.',
      'Akun Anda telah berhasil diverifikasi dan siap digunakan kembali.',
      'Jangan lupa menutup aplikasi kasir sebelum mengakhiri shift.',
      'Your account will not be suspended because verification is complete.'
    ];

    for (const msg of legitimateCases) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Pesan informatif sah seharusnya tidak memicu indikator: "${msg}"`
      );
    }
  });

  it('10. menangani input kosong dan tidak valid secara aman', () => {
    const detector = new ScamDetector();

    for (const bad of ['', '   \n\t ', '\u200B\uFEFF', null, undefined, NaN, 123, {}, []]) {
      assert.deepEqual(detector.detect(bad), []);
    }

    assert.throws(() => detector.execute(null), TypeError);
    assert.throws(() => detector.execute(NaN), TypeError);
    assert.throws(() => detector.execute(''), RangeError);
    assert.throws(() => detector.execute('   '), RangeError);
  });

  it('11. menghasilkan struktur indikator account_threat terstandar dan terintegrasi RiskCalculator & ScanResult', () => {
    const detector = new ScamDetector();
    const message = 'Akses akun Anda akan dihentikan jika tidak melakukan verifikasi.';
    const indicators = detector.execute(message);

    assert.equal(indicators.length, 1);
    const ind = indicators[0];

    const requiredKeys = [
      'id',
      'name',
      'category',
      'detector',
      'severity',
      'weight',
      'description',
      'reason',
      'evidence',
      'recommendation'
    ];
    for (const key of requiredKeys) {
      assert.ok(Object.prototype.hasOwnProperty.call(ind, key), `Field "${key}" wajib ada`);
    }

    assert.equal(ind.id, 'account_threat');
    assert.equal(ind.category, 'Tekanan & Ancaman');
    assert.equal(ind.detector, 'ScamDetector');
    assert.equal(ind.severity, 'High');
    assert.equal(ind.weight, 26);

    const calc = new RiskCalculator().calculate(indicators);
    assert.equal(calc.score, 26);
    assert.equal(calc.riskLevel, 'Medium');

    const scanResult = new ScanResult({
      message,
      score: calc.score,
      category: calc.category,
      categoryKey: calc.categoryKey,
      summary: calc.summary,
      indicators,
      recommendations: indicators.map((i) => i.recommendation),
      scoreBreakdown: calc.breakdown
    });
    assert.equal(ScanResult.fromJSON(scanResult.toJSON()).score, 26);
  });
});
