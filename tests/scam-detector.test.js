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
      assert.deepEqual(detector.getRegisteredRuleIds(), [
        'account_threat',
        'fake_prize',
        'money_transfer',
        'social_engineering',
        'job_offer_scam',
        'investment_scam',
        'parcel_scam'
      ]);
      assert.deepEqual(new ScamDetector({ rules: [] }).getRegisteredRuleIds(), []);
    });

    it('menjaga enkapsulasi daftar rule dan memvalidasi opsi konstruktor', () => {
      const detector = new ScamDetector();
      const ids = detector.getRegisteredRuleIds();
      ids.push('injected_rule');

      assert.deepEqual(detector.getRegisteredRuleIds(), [
        'account_threat',
        'fake_prize',
        'money_transfer',
        'social_engineering',
        'job_offer_scam',
        'investment_scam',
        'parcel_scam'
      ]);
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
      const emptyRuleDetector = new ScamDetector({ rules: [] });
      const defaultDetector = new ScamDetector();

      const sampleMessages = [
        'Halo Rina, besok jadi diskusi tugas PBO jam 10 pagi di perpustakaan?',
        'Selamat Anda terpilih menjadi pemenang undian hadiah tunai.',
        'Segera transfer biaya admin ke rekening kami dalam 24 jam.'
      ];

      for (const msg of sampleMessages) {
        const result = emptyRuleDetector.execute(msg);
        assert.equal(Array.isArray(result), true);
        assert.deepEqual(result, []);
      }

      // Pesan percakapan normal tetap kosong di defaultDetector
      assert.deepEqual(defaultDetector.execute(sampleMessages[0]), []);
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

describe('ScamDetector — Fake Prize & Lottery Detection (TASK #7C)', () => {
  it('1. mendeteksi klaim hadiah uang tunai palsu tanpa dasar jelas', () => {
    const detector = new ScamDetector();
    const cases = [
      'Selamat! Anda memenangkan hadiah uang tunai Rp50.000.000 dari program tahunan.',
      'Selamat Anda berhak mendapatkan cek tunai dan saldo gratis hari ini.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'fake_prize'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('2. mendeteksi nomor telepon atau akun yang disebut terpilih sebagai pemenang undian', () => {
    const detector = new ScamDetector();
    const cases = [
      'Nomor HP Anda telah terpilih sebagai pemenang utama undian gebyar berhadiah!',
      'Selamat, akun Anda resmi ditetapkan menjadi pemenang undian berhadiah Rp25 juta.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'fake_prize'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('3. mendeteksi undian atau giveaway fiktif yang mengarah ke klaim palsu', () => {
    const detector = new ScamDetector();
    const cases = [
      'Selamat Anda menjadi pemenang giveaway DANA Kaget! Segera klaim hadiah sekarang.',
      'Kupon undian berhadiah uang Rp100 juta memilih nomor WhatsApp Anda sebagai pemenang.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'fake_prize'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('4. mendeteksi desakan untuk segera mengklaim hadiah sebelum hangus', () => {
    const detector = new ScamDetector();
    const cases = [
      'Segera klaim hadiah Anda hari ini sebelum hangus dan dibatalkan.',
      'Harap buruan ambil voucher hadiah Anda, batas waktu klaim hanya sampai hari ini!'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'fake_prize'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('5. mendeteksi permintaan biaya administrasi atau pajak untuk mencairkan hadiah', () => {
    const detector = new ScamDetector();
    const cases = [
      'Untuk pencairan hadiah undian, silakan transfer biaya administrasi Rp250.000 ke rekening panitia.',
      'Pemenang giveaway wajib bayar pajak hadiah terlebih dahulu agar hadiah segera dikirim.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'fake_prize'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('6. mendeteksi permintaan data pribadi untuk proses klaim hadiah', () => {
    const detector = new ScamDetector();
    const cases = [
      'Kirimkan foto KTP, NIK, dan nomor rekening Anda untuk proses klaim hadiah undian.',
      'Silakan lengkapi data pribadi dan nama ibu kandung Anda untuk pencairan hadiah.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'fake_prize'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('7. mendeteksi variasi penipuan hadiah dan lotre berbahasa Inggris sederhana', () => {
    const detector = new ScamDetector();
    const englishCases = [
      'Congratulations! Your phone number has been selected as the lucky winner of a $10,000 cash prize.',
      'You have won our exclusive giveaway! Immediately claim your reward before it expires.',
      'Please pay a small processing fee to release your lottery winnings today.'
    ];

    for (const msg of englishCases) {
      const res = detector.execute(msg);
      assert.equal(
        res.some((i) => i.id === 'fake_prize'),
        true,
        `Gagal deteksi bahasa Inggris: "${msg}"`
      );
    }
  });

  it('8. mendeteksi penipuan hadiah multi-kalimat dan mengombinasikan dengan account_threat', () => {
    const detector = new ScamDetector();

    const multiSentencePrize =
      'Program apresiasi pelanggan kami mengadakan pembagian hadiah akhir tahun.\nHarap kirim foto KTP dan biaya administrasi untuk pencairan klaim sekarang.';
    const res1 = detector.execute(multiSentencePrize);
    assert.equal(res1.some((i) => i.id === 'fake_prize'), true);

    const combinedScam =
      'Selamat! Nomor HP Anda terpilih sebagai pemenang undian hadiah uang tunai.\nSegera klaim hari ini atau akun Anda akan diblokir permanen.';
    const res2 = detector.execute(combinedScam);
    const ids = res2.map((i) => i.id).sort();
    assert.deepEqual(ids, ['account_threat', 'fake_prize']);
  });

  it('9. mencegah false positive pada pesan edukasi mengenai penipuan hadiah', () => {
    const detector = new ScamDetector();
    const eduCases = [
      'Waspadai penipuan yang mengatasnamakan undian berhadiah.',
      'Cara mengenali giveaway palsu di media sosial.',
      'Tips keamanan: jangan mudah percaya klaim pemenang hadiah dadakan.'
    ];

    for (const msg of eduCases) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Pesan edukasi seharusnya tidak memicu fake_prize: "${msg}"`
      );
    }
  });

  it('10. mencegah false positive pada pengumuman resmi dan percakapan normal tentang hadiah', () => {
    const detector = new ScamDetector();
    const officialAndNormal = [
      'Pemenang lomba akan diumumkan melalui website resmi.',
      'Program giveaway telah selesai dan pemenang sudah diumumkan.',
      'Saya baru membeli hadiah ulang tahun untuk adik di toko buku.',
      'Selamat kepada tim kampus yang berhasil menang lomba debat nasional.'
    ];

    for (const msg of officialAndNormal) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Pengumuman resmi / percakapan normal tidak boleh memicu indikator: "${msg}"`
      );
    }
  });

  it('11. mencegah false positive pada pernyataan penyangkalan (negatif)', () => {
    const detector = new ScamDetector();
    const negativeCases = [
      'Saya tidak memenangkan undian tersebut.',
      'Kami belum mendapatkan hadiah apa pun dari lomba kemarin.',
      'I did not win the lottery giveaway last week.'
    ];

    for (const msg of negativeCases) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Pernyataan negatif seharusnya tidak memicu indikator: "${msg}"`
      );
    }
  });

  it('12. memastikan rule account_threat tetap bekerja bersama fake_prize tanpa regresi', () => {
    const detector = new ScamDetector();
    const threatOnly = 'Akses akun Anda akan dihentikan jika tidak melakukan verifikasi.';
    const res = detector.execute(threatOnly);

    assert.equal(res.length, 1);
    assert.equal(res[0].id, 'account_threat');
  });

  it('13. memvalidasi struktur lengkap indikator fake_prize dan integrasi RiskCalculator & ScanResult', () => {
    const detector = new ScamDetector();
    const message =
      'Selamat! Nomor HP Anda terpilih sebagai pemenang undian berhadiah Rp25.000.000. Segera klaim hadiah hari ini.';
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

    assert.equal(ind.id, 'fake_prize');
    assert.equal(ind.name, 'Penipuan Hadiah dan Undian Palsu');
    assert.equal(ind.category, 'Hadiah Palsu');
    assert.equal(ind.detector, 'ScamDetector');
    assert.equal(ind.severity, 'High');
    assert.equal(ind.weight, 24);

    const calc = new RiskCalculator().calculate(indicators);
    assert.equal(calc.score, 24);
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
    assert.equal(ScanResult.fromJSON(scanResult.toJSON()).score, 24);
  });
});

describe('ScamDetector — Money Transfer Scam Detection (TASK #7D)', () => {
  it('1. mendeteksi permintaan transfer uang ke rekening tertentu', () => {
    const detector = new ScamDetector();
    const cases = [
      'Segera transfer uang ke rekening 1234567890 a/n Admin sekarang.',
      'Harap kirimkan dana Rp500.000 ke no. rek BCA berikut ini.',
      'Tolong transfer dulu Rp300.000, nanti sore saya ganti.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'money_transfer'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('2. mendeteksi permintaan pembayaran biaya administrasi mencurigakan', () => {
    const detector = new ScamDetector();
    const cases = [
      'Segera transfer biaya admin ke rekening kami dalam 24 jam.',
      'Wajib membayar biaya administrasi Rp150.000 agar proses selesai.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'money_transfer'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('3. mendeteksi permintaan biaya aktivasi atau verifikasi akun', () => {
    const detector = new ScamDetector();
    const cases = [
      'Silakan transfer biaya aktivasi akun sebesar Rp100.000 agar layanan kembali aktif.',
      'Harap lunasi biaya verifikasi akun untuk pembukaan blokir rekening Anda.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'money_transfer'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('4. mendeteksi permintaan biaya pencairan dana', () => {
    const detector = new ScamDetector();
    const cases = [
      'Untuk pencairan dana bantuan, silakan kirim biaya pencairan Rp200.000 terlebih dahulu.',
      'Transfer biaya materai dan pencairan ke rekening petugas sekarang.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'money_transfer'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('5. mendeteksi permintaan pembayaran pajak palsu', () => {
    const detector = new ScamDetector();
    const cases = [
      'Wajib bayar pajak pencairan dana sebesar Rp350.000 ke rekening kami hari ini.',
      'Harap segera lunasi pajak hadiah agar dana dapat dicairkan.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'money_transfer'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('6. mendeteksi permintaan transfer melalui dompet digital (e-wallet)', () => {
    const detector = new ScamDetector();
    const cases = [
      'Segera kirim saldo Rp250.000 ke nomor DANA 081234567890 sekarang.',
      'Mohon transfer pembayaran via GoPay atau OVO ke akun admin berikut.',
      'Silakan top up dana melalui e-wallet dompet digital kami hari ini.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'money_transfer'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('7. mendeteksi desakan pembayaran dengan batas waktu tertentu', () => {
    const detector = new ScamDetector();
    const cases = [
      'Harap segera bayar tagihan denda Rp400.000 dalam 1x24 jam agar tidak diproses hukum.',
      'Wajib transfer dana maksimal hari ini sebelum pukul 17.00.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'money_transfer'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('8. mendeteksi variasi penipuan transfer berbahasa Inggris sederhana (termasuk menghindar ancaman / imbalan)', () => {
    const detector = new ScamDetector();
    const englishCases = [
      'Please transfer $500 to this bank account immediately within 24 hours.',
      'You must pay an account activation fee to unlock your frozen balance.',
      'Send $200 via e-wallet now to avoid suspension and release your funds.'
    ];

    for (const msg of englishCases) {
      const res = detector.execute(msg);
      assert.equal(
        res.some((i) => i.id === 'money_transfer'),
        true,
        `Gagal deteksi bahasa Inggris: "${msg}"`
      );
    }
  });

  it('9. mendeteksi pesan multi-kalimat serta kombinasi dengan account_threat dan fake_prize', () => {
    const detector = new ScamDetector();

    const multiSentenceTransfer =
      'Terdapat tagihan biaya aktivasi akun sebesar Rp150.000 pada nomor DANA 081299998888.\nHarap segera bayar maksimal hari ini.';
    assert.equal(
      detector.execute(multiSentenceTransfer).some((i) => i.id === 'money_transfer'),
      true
    );

    const tripleScam =
      'Selamat! Anda terpilih sebagai pemenang undian hadiah tunai Rp25 juta.\nSegera transfer biaya administrasi Rp200.000 ke rekening panitia atau akun Anda akan diblokir.';
    const ids = detector.execute(tripleScam).map((i) => i.id).sort();
    assert.deepEqual(ids, ['account_threat', 'fake_prize', 'money_transfer']);
  });

  it('10. mencegah false positive pada pesan transaksi normal yang sah', () => {
    const detector = new ScamDetector();
    const normalTransactions = [
      'Saya baru saja transfer uang kepada teman.',
      'Pembayaran tagihan listrik berhasil dilakukan.',
      'Biaya administrasi tercantum dalam dokumen resmi.',
      'The bank has successfully processed your payment.',
      'Jadwal pembayaran semester sesuai kalender akademik terlampir di portal kampus.'
    ];

    for (const msg of normalTransactions) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Transaksi normal seharusnya tidak memicu indikator: "${msg}"`
      );
    }
  });

  it('11. mencegah false positive pada pesan edukasi keamanan finansial', () => {
    const detector = new ScamDetector();
    const educationalMessages = [
      'Pastikan nomor rekening benar sebelum melakukan transfer.',
      'Jangan pernah mentransfer uang kepada penipu.',
      'Waspadai modus pembayaran biaya administrasi palsu oleh oknum tidak bertanggung jawab.',
      'Never send money or wire funds to unverified strangers.'
    ];

    for (const msg of educationalMessages) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Pesan edukasi seharusnya tidak memicu indikator: "${msg}"`
      );
    }
  });

  it('12. memastikan rule account_threat dan fake_prize tetap bekerja tanpa regresi', () => {
    const detector = new ScamDetector();

    const threatOnly = detector.execute('Akun Anda akan segera diblokir.');
    assert.deepEqual(threatOnly.map((i) => i.id), ['account_threat']);

    const prizeOnly = detector.execute(
      'Selamat! Nomor HP Anda terpilih sebagai pemenang undian berhadiah uang tunai.'
    );
    assert.deepEqual(prizeOnly.map((i) => i.id), ['fake_prize']);
  });

  it('13. memvalidasi struktur lengkap indikator money_transfer serta integrasi RiskCalculator (lure_group) & ScanResult', () => {
    const detector = new ScamDetector();
    const message =
      'Segera transfer biaya administrasi Rp150.000 ke rekening 1234567890 agar pencairan dana diproses.';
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

    assert.equal(ind.id, 'money_transfer');
    assert.equal(ind.name, 'Penipuan Transfer dan Pembayaran');
    assert.equal(ind.category, 'Permintaan Transfer Uang');
    assert.equal(ind.detector, 'ScamDetector');
    assert.equal(ind.severity, 'High');
    assert.equal(ind.weight, 28);

    const calculator = new RiskCalculator();
    const singleCalc = calculator.calculate(indicators);
    assert.equal(singleCalc.score, 28);
    assert.equal(singleCalc.riskLevel, 'Medium');

    // Verifikasi overlap dampening lure_group bersama fake_prize
    const lureCombo = detector.execute(
      'Selamat Anda menang undian hadiah uang tunai! Transfer biaya administrasi ke rekening kami hari ini.'
    );
    const comboCalc = calculator.calculate(lureCombo);
    assert.equal(comboCalc.score, 42); // 28 + round(24 * 0.6) = 42
    assert.equal(comboCalc.overlapReduction, 10);

    const scanResult = new ScanResult({
      message,
      score: singleCalc.score,
      category: singleCalc.category,
      categoryKey: singleCalc.categoryKey,
      summary: singleCalc.summary,
      indicators,
      recommendations: indicators.map((i) => i.recommendation),
      scoreBreakdown: singleCalc.breakdown
    });
    assert.equal(ScanResult.fromJSON(scanResult.toJSON()).score, 28);
  });
});

describe('ScamDetector — Social Engineering Detection (TASK #7E)', () => {
  it('1. mendeteksi ancaman hukum atau surat penangkapan palsu', () => {
    const detector = new ScamDetector();
    const cases = [
      'Identitas Anda diduga terlibat kasus pencucian uang dan surat penangkapan akan diterbitkan.',
      'Anda terancam hukuman pidana dan masuk daftar hitam jika mengabaikan panggilan pengadilan ini.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(
        res.some((i) => i.id === 'social_engineering'),
        true,
        `Gagal deteksi ancaman hukum: "${msg}"`
      );
    }
  });

  it('2. mendeteksi desakan tindakan dengan tekanan waktu yang disertai manipulasi sosial', () => {
    const detector = new ScamDetector();
    const msg =
      'Jangan tunda sedetik pun! Segera ikuti instruksi petugas kami dalam waktu 15 menit sekarang juga atau konsekuensi hukum berat akan diproses.';

    const res = detector.execute(msg);
    assert.equal(res.some((i) => i.id === 'social_engineering'), true);
  });

  it('3. mendeteksi instruksi merahasiakan komunikasi atau transaksi', () => {
    const detector = new ScamDetector();
    const cases = [
      'Harap rahasiakan transaksi ini dan jangan beri tahu siapa pun termasuk keluarga Anda.',
      'Jaga kerahasiaan komunikasi ini, dilarang ceritakan masalah ini kepada orang lain.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(
        res.some((i) => i.id === 'social_engineering'),
        true,
        `Gagal deteksi instruksi kerahasiaan: "${msg}"`
      );
    }
  });

  it('4. mendeteksi larangan menghubungi bank atau pihak resmi', () => {
    const detector = new ScamDetector();
    const cases = [
      'Jangan menghubungi pihak bank atau call center resmi selama pemeriksaan berlangsung.',
      'Anda tidak perlu konfirmasi ke kantor cabang atau polisi karena masalah ini ditangani langsung.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(
        res.some((i) => i.id === 'social_engineering'),
        true,
        `Gagal deteksi larangan kontak resmi: "${msg}"`
      );
    }
  });

  it('5. mendeteksi penyamaran sebagai petugas bank, polisi, pemerintah, atau administrator', () => {
    const detector = new ScamDetector();
    const cases = [
      'Saya petugas resmi dari Kepolisian yang sedang menangani kasus rekening Anda, wajib segera verifikasi.',
      'Kami dari pihak bank dan administrator keamanan sistem, ikuti arahan saya sekarang untuk pemeriksaan.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(
        res.some((i) => i.id === 'social_engineering'),
        true,
        `Gagal deteksi penyamaran petugas: "${msg}"`
      );
    }
  });

  it('6. mendeteksi manipulasi rasa takut dan instruksi patuh tanpa verifikasi', () => {
    const detector = new ScamDetector();
    const cases = [
      'Ikuti saja semua arahan saya tanpa perlu verifikasi lagi agar terhindar dari akibat fatal.',
      'Aset dan harta Anda dalam bahaya dan akan disita, lakukan persis seperti yang saya perintahkan.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(
        res.some((i) => i.id === 'social_engineering'),
        true,
        `Gagal deteksi manipulasi rasa takut: "${msg}"`
      );
    }
  });

  it('7. mendeteksi variasi taktik rekayasa sosial dalam bahasa Inggris sederhana', () => {
    const detector = new ScamDetector();
    const englishCases = [
      'This is an official police officer. Do not contact your bank and keep this call strictly confidential or a warrant for your arrest will be issued.',
      'Follow all my instructions without verifying within 15 minutes to avoid legal consequences.'
    ];

    for (const msg of englishCases) {
      const res = detector.execute(msg);
      assert.equal(
        res.some((i) => i.id === 'social_engineering'),
        true,
        `Gagal deteksi bahasa Inggris: "${msg}"`
      );
    }
  });

  it('8. mendeteksi pesan rekayasa sosial multi-kalimat dan mengombinasikan dengan rule scam lain', () => {
    const detector = new ScamDetector();

    const multiSentence =
      'Saya administrator keamanan resmi dari pemerintah.\nJangan laporkan hal ini kepada keluarga dan ikuti arahan kami dalam 30 menit sekarang juga.';
    assert.equal(
      detector.execute(multiSentence).some((i) => i.id === 'social_engineering'),
      true
    );

    const combined =
      'Saya petugas resmi kepolisian. Identitas Anda terlibat pencucian uang sehingga akun Anda akan diblokir.\nJangan hubungi pihak bank dan segera transfer dana jaminan Rp500.000 ke rekening kami.';
    const ids = detector.execute(combined).map((i) => i.id).sort();
    assert.deepEqual(ids, ['account_threat', 'money_transfer', 'social_engineering']);
  });

  it('9. mencegah false positive pada pesan edukasi keamanan dan arahan kontak resmi', () => {
    const detector = new ScamDetector();
    const eduCases = [
      'Jangan membagikan PIN kepada siapa pun.',
      'Hubungi bank melalui nomor resmi jika menemukan transaksi mencurigakan.',
      'Rahasiakan kata sandi akun Anda.',
      'Please contact your bank using its official phone number.',
      'Cara mengenali taktik rekayasa sosial dan ancaman hukum palsu di media sosial.'
    ];

    for (const msg of eduCases) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Pesan edukasi seharusnya tidak memicu social_engineering: "${msg}"`
      );
    }
  });

  it('10. mencegah false positive pada pengumuman keselamatan dan kalimat mendesak biasa', () => {
    const detector = new ScamDetector();
    const safetyAndNormalCases = [
      'Segera evakuasi jika terjadi kebakaran.',
      'Polisi mengimbau masyarakat tetap tenang.',
      'Tolong segera kirimkan draf laporan praktikum sebelum sore nanti.',
      'Tim administrator IT akan melakukan pemeliharaan server kampus malam ini.'
    ];

    for (const msg of safetyAndNormalCases) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Pengumuman keselamatan / pesan normal seharusnya tidak memicu indikator: "${msg}"`
      );
    }
  });

  it('11. memastikan rule account_threat, fake_prize, dan money_transfer tetap bekerja tanpa regresi', () => {
    const detector = new ScamDetector();

    assert.deepEqual(
      detector.execute('Akun Anda akan segera diblokir.').map((i) => i.id),
      ['account_threat']
    );
    assert.deepEqual(
      detector
        .execute('Selamat! Nomor HP Anda terpilih sebagai pemenang undian berhadiah uang tunai.')
        .map((i) => i.id),
      ['fake_prize']
    );
    assert.deepEqual(
      detector
        .execute('Segera transfer biaya administrasi Rp150.000 ke rekening 1234567890 agar pencairan dana diproses.')
        .map((i) => i.id),
      ['money_transfer']
    );
  });

  it('12. memvalidasi struktur lengkap indikator social_engineering serta integrasi RiskCalculator & ScanResult', () => {
    const detector = new ScamDetector();
    const message =
      'Jangan menghubungi pihak bank dan rahasiakan transaksi ini dari siapa pun, surat penangkapan akan diterbitkan jika tidak patuh.';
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

    assert.equal(ind.id, 'social_engineering');
    assert.equal(ind.name, 'Manipulasi Psikologis dan Rekayasa Sosial');
    assert.equal(ind.category, 'Rekayasa Sosial');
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

describe('ScamDetector — Job Offer Scam Detection (TASK #7F)', () => {
  it('1. mendeteksi lowongan kerja dengan permintaan biaya administrasi, pelatihan, atau seragam', () => {
    const detector = new ScamDetector();
    const cases = [
      'Lowongan kerja staf admin menerima pelamar dengan syarat membayar biaya administrasi Rp200.000.',
      'Pelamar kerja diwajibkan melunasi biaya pelatihan dan seragam sebelum penempatan.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'job_offer_scam'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('2. mendeteksi permintaan transfer sebelum mulai bekerja dan janji diterima tanpa seleksi wajar', () => {
    const detector = new ScamDetector();
    const cases = [
      'Anda wajib transfer deposit Rp350.000 sebelum mulai bekerja di perusahaan kami.',
      'Lowongan kerja langsung diterima tanpa wawancara atau tes seleksi apa pun.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'job_offer_scam'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('3. mendeteksi tawaran gaji tidak realistis disertai biaya pendaftaran', () => {
    const detector = new ScamDetector();
    const msg =
      'Lowongan kerja dari rumah dengan gaji Rp5 juta per hari! Cukup bayar biaya pendaftaran awal.';

    const res = detector.execute(msg);
    assert.equal(res.some((i) => i.id === 'job_offer_scam'), true);
  });

  it('4. mendeteksi permintaan data pribadi sensitif dalam konteks rekrutmen mencurigakan', () => {
    const detector = new ScamDetector();
    const msg =
      'Harap kirimkan foto KTP, nomor kartu ATM, dan PIN Anda untuk proses penerimaan kerja ini.';

    const res = detector.execute(msg);
    assert.equal(res.some((i) => i.id === 'job_offer_scam'), true);
  });

  it('5. mendeteksi tekanan waktu membayar agar tidak kehilangan kesempatan kerja', () => {
    const detector = new ScamDetector();
    const msg =
      'Tersedia lowongan kerja remote hari ini.\nSegera bayar biaya administrasi sekarang agar tidak kehilangan kesempatan kerja.';

    const res = detector.execute(msg);
    assert.equal(res.some((i) => i.id === 'job_offer_scam'), true);
  });

  it('6. mendeteksi variasi penipuan lowongan kerja dalam bahasa Inggris sederhana', () => {
    const detector = new ScamDetector();
    const englishCases = [
      'Part-time job offer earn $500 daily from home! Pay a small registration fee to apply.',
      'Guaranteed job offer without interview, just transfer a training deposit before starting work.'
    ];

    for (const msg of englishCases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'job_offer_scam'), true, `Gagal EN: "${msg}"`);
    }
  });

  it('7. mencegah false positive pada informasi rekrutmen resmi dan edukasi kerja aman', () => {
    const detector = new ScamDetector();
    const safeJobMessages = [
      'Lowongan kerja resmi tersedia melalui situs karier perusahaan.',
      'Pelamar tidak dipungut biaya selama proses rekrutmen.',
      'Silakan mengikuti wawancara sesuai jadwal.',
      'Please apply through our official career website.',
      'Waspadai penipuan lowongan kerja palsu yang meminta biaya pendaftaran.'
    ];

    for (const msg of safeJobMessages) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Informasi rekrutmen sah seharusnya tidak memicu indikator: "${msg}"`
      );
    }
  });

  it('8. memvalidasi struktur lengkap indikator job_offer_scam serta integrasi RiskCalculator & ScanResult', () => {
    const detector = new ScamDetector();
    const message =
      'Lowongan kerja langsung diterima tanpa wawancara dengan gaji Rp6 juta per hari!';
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

    assert.equal(ind.id, 'job_offer_scam');
    assert.equal(ind.name, 'Penipuan Lowongan Kerja');
    assert.equal(ind.category, 'Lowongan Kerja Palsu');
    assert.equal(ind.detector, 'ScamDetector');
    assert.equal(ind.severity, 'High');

    const calc = new RiskCalculator().calculate(indicators);
    assert.equal(calc.score, ind.weight);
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
    assert.equal(ScanResult.fromJSON(scanResult.toJSON()).score, ind.weight);
  });
});

describe('ScamDetector — Investment Scam Detection (TASK #7F)', () => {
  it('1. mendeteksi janji keuntungan pasti atau dijamin dan pengembalian modal 100%', () => {
    const detector = new ScamDetector();
    const cases = [
      'Gabung program investasi kami dengan keuntungan pasti 20% setiap minggu.',
      'Modal investasi Anda mendapatkan jaminan pengembalian modal 100% dijamin untung.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'investment_scam'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('2. mendeteksi iming-iming keuntungan sangat tinggi dalam waktu singkat', () => {
    const detector = new ScamDetector();
    const cases = [
      'Titip dana trading hari ini, profit 80% dalam 3 hari langsung cair.',
      'Investasi modal kecil untung berlipat ganda dalam waktu singkat.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'investment_scam'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('3. mendeteksi klaim investasi tanpa risiko', () => {
    const detector = new ScamDetector();
    const msg = 'Ikuti investasi tanpa risiko dan anti rugi mulai dari Rp500.000 saja.';

    const res = detector.execute(msg);
    assert.equal(res.some((i) => i.id === 'investment_scam'), true);
  });

  it('4. mendeteksi permintaan transfer ke rekening pribadi dan desakan setor dana investasi', () => {
    const detector = new ScamDetector();
    const cases = [
      'Segera transfer modal investasi ke rekening pribadi admin sekarang juga.',
      'Wajib setor dana investasi hari ini sebelum slot terbatas ditutup.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'investment_scam'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('5. mendeteksi skema bonus referral atau perekrutan anggota dengan imbalan tidak wajar', () => {
    const detector = new ScamDetector();
    const msg =
      'Dapatkan bonus referral hingga 50% dan passive income jutaan tanpa kerja dengan rekrut anggota baru.';

    const res = detector.execute(msg);
    assert.equal(res.some((i) => i.id === 'investment_scam'), true);
  });

  it('6. mendeteksi variasi penipuan investasi dalam bahasa Inggris sederhana', () => {
    const detector = new ScamDetector();
    const englishCases = [
      'Join our risk-free investment with guaranteed returns and 100% profit in 48 hours!',
      'Send investment funds to this personal bank account immediately before it closes.'
    ];

    for (const msg of englishCases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'investment_scam'), true, `Gagal EN: "${msg}"`);
    }
  });

  it('7. mencegah false positive pada edukasi investasi, disclaimer risiko, dan diskusi normal', () => {
    const detector = new ScamDetector();
    const safeInvestmentMessages = [
      'Investasi memiliki risiko dan keuntungan tidak dijamin.',
      'Pelajari prospektus sebelum mengambil keputusan investasi.',
      'Waspadai investasi yang menjanjikan keuntungan pasti.',
      'All investments carry risks and returns are not guaranteed.',
      'Saya berinvestasi di reksa dana pasar uang untuk dana darurat.'
    ];

    for (const msg of safeInvestmentMessages) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Edukasi/disclaimer investasi seharusnya tidak memicu indikator: "${msg}"`
      );
    }
  });

  it('8. memastikan seluruh rule TASK #7A–#7E tetap berfungsi tanpa regresi dan memvalidasi metadata investment_scam', () => {
    const detector = new ScamDetector();

    assert.deepEqual(
      detector.execute('Akun Anda akan segera diblokir.').map((i) => i.id),
      ['account_threat']
    );
    assert.deepEqual(
      detector
        .execute('Selamat! Nomor HP Anda terpilih sebagai pemenang undian berhadiah uang tunai.')
        .map((i) => i.id),
      ['fake_prize']
    );
    assert.deepEqual(
      detector
        .execute('Segera transfer biaya administrasi Rp150.000 ke rekening 1234567890 agar pencairan dana diproses.')
        .map((i) => i.id),
      ['money_transfer']
    );
    assert.deepEqual(
      detector
        .execute('Jangan menghubungi pihak bank dan rahasiakan transaksi ini dari siapa pun, surat penangkapan akan diterbitkan jika tidak patuh.')
        .map((i) => i.id),
      ['social_engineering']
    );

    const invMessage = 'Ikuti investasi tanpa risiko dengan keuntungan pasti 30% per minggu.';
    const indicators = detector.execute(invMessage);
    assert.equal(indicators.length, 1);

    const ind = indicators[0];
    assert.equal(ind.id, 'investment_scam');
    assert.equal(ind.name, 'Penipuan Investasi');
    assert.equal(ind.category, 'Investasi Mencurigakan');
    assert.equal(ind.detector, 'ScamDetector');
    assert.equal(ind.severity, 'High');

    const calc = new RiskCalculator().calculate(indicators);
    assert.equal(calc.score, ind.weight);
    const scanResult = new ScanResult({
      message: invMessage,
      score: calc.score,
      category: calc.category,
      categoryKey: calc.categoryKey,
      summary: calc.summary,
      indicators,
      recommendations: indicators.map((i) => i.recommendation),
      scoreBreakdown: calc.breakdown
    });
    assert.equal(ScanResult.fromJSON(scanResult.toJSON()).score, ind.weight);
  });
});

describe('ScamDetector — Parcel & Delivery Scam Detection (TASK #7G)', () => {
  it('1. mendeteksi paket tertahan disertai permintaan biaya tambahan atau bea cukai', () => {
    const detector = new ScamDetector();
    const cases = [
      'Paket Anda tertahan di bea cukai karena kendala pengiriman, harap segera membayar biaya tambahan Rp150.000.',
      'Pengiriman paket gagal dikirim dan tertahan di gudang, konfirmasi biaya pengiriman ulang sekarang.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'parcel_scam'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('2. mendeteksi permintaan pembayaran biaya administrasi palsu terkait paket', () => {
    const detector = new ScamDetector();
    const msg = 'Harap melunasi biaya administrasi pelepasan paket Anda agar pengiriman dilanjutkan.';

    const res = detector.execute(msg);
    assert.equal(res.some((i) => i.id === 'parcel_scam'), true);
  });

  it('3. mendeteksi tautan pelacakan mencurigakan disertai permintaan tindakan', () => {
    const detector = new ScamDetector();
    const cases = [
      'Klik tautan pelacakan berikut untuk konfirmasi alamat pengiriman paket Anda.',
      'Buka resi paket dan lacak pengiriman Anda melalui http://cek-resi-paket.xyz/resi.apk'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'parcel_scam'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('4. mendeteksi permintaan OTP, PIN, kata sandi, atau informasi kartu berkedok pengiriman', () => {
    const detector = new ScamDetector();
    const cases = [
      'Harap kirimkan kode OTP dan PIN Anda kepada kurir untuk konfirmasi penerima paket.',
      'Masukkan nomor kartu dan kata sandi akun pada formulir resi pengiriman paket berikut.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'parcel_scam'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('5. mendeteksi penyamaran sebagai kurir atau perusahaan ekspedisi dengan ajakan berisiko', () => {
    const detector = new ScamDetector();
    const cases = [
      'Saya kurir resmi JNE, paket Anda tertahan di gudang sehingga wajib bayar biaya tambahan hari ini.',
      'Kami dari pihak ekspedisi resmi menginformasikan paket ditahan dan harus klik link konfirmasi.'
    ];

    for (const msg of cases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'parcel_scam'), true, `Gagal deteksi: "${msg}"`);
    }
  });

  it('6. mendeteksi ancaman paket dikembalikan jika pengguna tidak segera membayar', () => {
    const detector = new ScamDetector();
    const msg =
      'Paket Anda akan dikembalikan ke pengirim dalam 24 jam jika tidak segera membayar biaya pengiriman ulang.';

    const res = detector.execute(msg);
    assert.equal(res.some((i) => i.id === 'parcel_scam'), true);
  });

  it('7. mendeteksi permintaan transfer ke rekening pribadi untuk melepaskan paket', () => {
    const detector = new ScamDetector();
    const msg =
      'Segera transfer Rp200.000 ke rekening pribadi kurir untuk melepaskan paket tertahan Anda.';

    const res = detector.execute(msg);
    assert.equal(res.some((i) => i.id === 'parcel_scam'), true);
  });

  it('8. mendeteksi penipuan pengiriman paket dalam bahasa Inggris sederhana', () => {
    const detector = new ScamDetector();
    const englishCases = [
      'Your parcel is held at customs. Pay the customs fee now or your package will be returned to sender unless you pay.',
      'Delivery failed: click the tracking link below to confirm your card details and OTP.'
    ];

    for (const msg of englishCases) {
      const res = detector.execute(msg);
      assert.equal(res.some((i) => i.id === 'parcel_scam'), true, `Gagal EN: "${msg}"`);
    }
  });

  it('9. mendeteksi pesan penipuan paket multi-kalimat secara kontekstual', () => {
    const detector = new ScamDetector();
    const multiSentence =
      'Informasi pengiriman dari kurir ekspedisi terkait nomor resi Anda.\nPaket saat ini tertahan di gudang dan akan dikembalikan ke pengirim hari ini jika tidak konfirmasi rekening pribadi.';

    const res = detector.execute(multiSentence);
    assert.equal(res.some((i) => i.id === 'parcel_scam'), true);
  });

  it('10. mencegah false positive pada informasi pengiriman normal yang sah', () => {
    const detector = new ScamDetector();
    const normalDeliveryMessages = [
      'Paket Anda sedang dalam proses pengiriman.',
      'Silakan periksa status paket melalui situs resmi ekspedisi.',
      'Kurir akan menghubungi Anda sebelum paket diantar.',
      'Nomor resi dapat digunakan untuk melacak pengiriman.',
      'Pembayaran ongkir telah berhasil.',
      'Your package is scheduled for delivery tomorrow.'
    ];

    for (const msg of normalDeliveryMessages) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Informasi pengiriman sah seharusnya tidak memicu indikator: "${msg}"`
      );
    }
  });

  it('11. mencegah false positive pada pesan peringatan edukasi keamanan', () => {
    const detector = new ScamDetector();
    const educationalMessages = [
      'Waspadai pesan palsu yang mengatasnamakan kurir.',
      'Do not share your OTP with anyone claiming to be a courier.',
      'Tips keamanan: jangan klik link mencurigakan berkedok resi paket.'
    ];

    for (const msg of educationalMessages) {
      assert.deepEqual(
        detector.execute(msg),
        [],
        `Peringatan edukasi seharusnya tidak memicu indikator: "${msg}"`
      );
    }
  });

  it('12. memastikan seluruh rule TASK #7A–#7F tetap berfungsi tanpa regresi', () => {
    const detector = new ScamDetector();

    assert.deepEqual(
      detector.execute('Akun Anda akan segera diblokir.').map((i) => i.id),
      ['account_threat']
    );
    assert.deepEqual(
      detector
        .execute('Selamat! Nomor HP Anda terpilih sebagai pemenang undian berhadiah uang tunai.')
        .map((i) => i.id),
      ['fake_prize']
    );
    assert.deepEqual(
      detector
        .execute('Segera transfer biaya administrasi Rp150.000 ke rekening 1234567890 agar pencairan dana diproses.')
        .map((i) => i.id),
      ['money_transfer']
    );
    assert.deepEqual(
      detector
        .execute('Jangan menghubungi pihak bank dan rahasiakan transaksi ini dari siapa pun, surat penangkapan akan diterbitkan jika tidak patuh.')
        .map((i) => i.id),
      ['social_engineering']
    );
    assert.deepEqual(
      detector
        .execute('Lowongan kerja langsung diterima tanpa wawancara dengan gaji Rp6 juta per hari!')
        .map((i) => i.id),
      ['job_offer_scam']
    );
    assert.deepEqual(
      detector
        .execute('Ikuti investasi tanpa risiko dengan keuntungan pasti 30% per minggu.')
        .map((i) => i.id),
      ['investment_scam']
    );
  });

  it('13. memvalidasi struktur lengkap indikator parcel_scam serta integrasi RiskCalculator & ScanResult', () => {
    const detector = new ScamDetector();
    const message =
      'Paket Anda tertahan di gudang dan akan dikembalikan ke pengirim jika tidak membayar biaya tambahan sekarang.';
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

    assert.equal(ind.id, 'parcel_scam');
    assert.equal(ind.name, 'Penipuan Pengiriman Paket');
    assert.equal(ind.category, 'Penipuan Ekspedisi');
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
