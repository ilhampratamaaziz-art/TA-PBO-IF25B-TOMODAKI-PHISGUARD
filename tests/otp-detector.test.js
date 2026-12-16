'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetectionStrategy,
  BaseDetector,
  OTPDetector
} = require('../program/js/detector.js');
const { ScanResult, RiskCalculator } = require('../program/js/risk-calculator.js');

describe('OTPDetector', () => {
  describe('OOP Inheritance & Contract', () => {
    it('mewarisi BaseDetector dan DetectionStrategy serta memiliki metadata valid', () => {
      const detector = new OTPDetector();

      assert.equal(detector instanceof OTPDetector, true);
      assert.equal(detector instanceof BaseDetector, true);
      assert.equal(detector instanceof DetectionStrategy, true);
      assert.equal(detector.getName(), 'OTPDetector');
      assert.equal(detector.getCategory(), 'Kredensial & Data Sensitif');
      assert.ok(detector.getDescription().length > 0);
    });
  });

  describe('OTP & Authentication Code Request Detection', () => {
    it('mendeteksi permintaan kode OTP, kode verifikasi, dan kode autentikasi', () => {
      const detector = new OTPDetector();

      const cases = [
        'Tolong kirimkan kode OTP 6 digit yang masuk ke SMS Anda sekarang.',
        'Segera masukkan kode verifikasi akun Anda di http://verifikasi-bank.xyz/login',
        'Mohon sebutkan kode autentikasi 2FA Anda agar transaksi dapat dibatalkan.',
        'Please send your one-time password or verification code right now.'
      ];

      for (const msg of cases) {
        const indicators = detector.execute(msg);
        assert.equal(
          indicators.some((ind) => ind.id === 'otp_request'),
          true,
          `Seharusnya mendeteksi otp_request pada: "${msg}"`
        );
        const otpInd = indicators.find((ind) => ind.id === 'otp_request');
        assert.equal(otpInd.detector, 'OTPDetector');
        assert.equal(otpInd.severity, 'Critical');
        assert.equal(otpInd.weight, 45);
        assert.ok(otpInd.reason.length > 0);
      }
    });

    it('mendeteksi modus salah kirim kode dan teks dengan karakter tak terlihat (zero-width)', () => {
      const detector = new OTPDetector();

      const wrongSend =
        'Halo kak, maaf tadi saya salah kirim kode ke nomor kakak. Boleh minta tolong teruskan kodenya?';
      const wrongRes = detector.execute(wrongSend);
      assert.equal(wrongRes.some((i) => i.id === 'otp_request'), true);
      assert.match(wrongRes[0].reason, /salah kirim/i);

      const obfuscated = 'Segera kirim kode O\u200BT\uFEFFP Anda ke admin kami!';
      const obfRes = detector.execute(obfuscated);
      assert.equal(obfRes.some((i) => i.id === 'otp_request'), true);
    });
  });

  describe('Credential, PIN, Password, & Account Takeover Detection', () => {
    it('mendeteksi permintaan PIN, password, CVV, dan kombinasi username + kredensial', () => {
      const detector = new OTPDetector();

      const pinMsg = 'Harap kirim PIN ATM dan m-PIN Anda untuk pembukaan blokir.';
      const pwdMsg = 'Balas pesan ini dengan password dan kata sandi email Anda segera.';
      const takeoverMsg =
        'Terdeteksi aktivitas mencurigakan! Segera login ulang dengan memasukkan username dan password akun di http://aman-login.xyz untuk mencegah pengambilalihan akun.';
      const cvvMsg = 'Masukkan nomor CVV kartu Anda pada tautan https://cek-kartu.xyz/verify';

      for (const msg of [pinMsg, pwdMsg, takeoverMsg, cvvMsg]) {
        const res = detector.execute(msg);
        const cred = res.find((i) => i.id === 'credential_request');
        assert.ok(cred, `Seharusnya mendeteksi credential_request pada: "${msg}"`);
        assert.equal(cred.severity, 'Critical');
        assert.equal(cred.weight, 42);
      }
    });

    it('tidak salah mendeteksi "pin lokasi" atau percakapan normal non-kredensial', () => {
      const detector = new OTPDetector();

      const benignPin = 'Tolong kirim pin lokasi kafe tempat kita rapat sore ini ya.';
      const benignChat = 'Besok jangan lupa bawa laptop untuk presentasi proyek PBO.';

      assert.deepEqual(detector.detect(benignPin), []);
      assert.deepEqual(detector.detect(benignChat), []);
    });
  });

  describe('Personal Information Request Detection', () => {
    it('mendeteksi permintaan foto KTP, NIK, nama ibu kandung, dan nomor kartu', () => {
      const detector = new OTPDetector();

      const cases = [
        'Silakan unggah foto KTP dan selfie KTP Anda untuk pencairan saldo.',
        'Tolong kirimkan nama ibu kandung dan NIK Anda ke admin sekarang.',
        'Lengkapi nomor kartu kredit dan masa berlaku kartu di http://klaim-bank.xyz'
      ];

      for (const msg of cases) {
        const res = detector.execute(msg);
        const pii = res.find((i) => i.id === 'personal_info_request');
        assert.ok(pii, `Seharusnya mendeteksi personal_info_request pada: "${msg}"`);
        assert.equal(pii.severity, 'High');
        assert.equal(pii.weight, 26);
      }
    });
  });

  describe('Context-Aware Detection & Educational False Positive Reduction', () => {
    it('mengabaikan pesan edukasi atau peringatan keamanan resmi (Indonesia & Inggris)', () => {
      const detector = new OTPDetector();

      const educationalMessages = [
        'Tips keamanan digital: Jangan pernah memberikan kode OTP, PIN ATM, atau password kepada siapa pun.',
        'Pihak bank tidak pernah meminta kode OTP, kata sandi, maupun foto KTP melalui WhatsApp atau telepon.',
        'Waspada terhadap modus penipuan salah kirim OTP! Hindari membagikan kode verifikasi Anda.',
        'Security reminder: Never share your verification code, PIN, or password. Your bank will never ask you for OTP.'
      ];

      for (const msg of educationalMessages) {
        assert.deepEqual(
          detector.execute(msg),
          [],
          `Pesan edukasi seharusnya tidak memicu indikator: "${msg}"`
        );
      }
    });

    it('tidak memicu false positive pada notifikasi pasif atau kalimat non-permintaan', () => {
      const detector = new OTPDetector();

      const benignMentions = [
        'Kode verifikasi login Anda adalah 849201 dan berlaku selama 5 menit.',
        'Apa arti kode OTP dan mengapa harus dijaga kerahasiaannya?',
        'Kemarin saya habis mengurus perpanjangan e-KTP di kantor kelurahan.',
        'Saya baru saja mengganti password akun kampus supaya lebih aman.'
      ];

      for (const msg of benignMentions) {
        assert.deepEqual(
          detector.execute(msg),
          [],
          `Kalimat normal seharusnya tidak memicu indikator: "${msg}"`
        );
      }
    });

    it('tetap mendeteksi penipuan multi-kalimat yang diawali kalimat edukasi palsu serta mencatat konteks urgensi', () => {
      const detector = new OTPDetector();

      const mixedScam =
        'Peringatan: Jangan bagikan OTP sembarangan.\nAkun Anda akan diblokir dalam 24 jam! Segera kirimkan kode OTP Anda ke petugas kami sekarang.';
      const res = detector.execute(mixedScam);

      assert.equal(res.length, 1);
      assert.equal(res[0].id, 'otp_request');
      assert.match(res[0].reason, /urgensi|manipulasi sosial/i);
    });
  });

  describe('Multiple Indicators, Empty & Malformed Input', () => {
    it('mendeteksi kombinasi multiple indicators (OTP + Kredensial + Data Pribadi) sekaligus', () => {
      const detector = new OTPDetector();
      const combinedMsg =
        'DARURAT: Akun Anda terancam diambil alih! Segera kirim kode OTP 6 digit, PIN m-banking dan password Anda, serta unggah foto KTP di http://amankan-akun.xyz';

      const indicators = detector.execute(combinedMsg);
      const ids = indicators.map((i) => i.id).sort();

      assert.deepEqual(ids, ['credential_request', 'otp_request', 'personal_info_request']);
    });

    it('menangani input kosong dan malformed secara aman pada detect() maupun execute()', () => {
      const detector = new OTPDetector();

      for (const badInput of ['', '   \n\t ', '\u200B\uFEFF', null, undefined, 123, {}, []]) {
        assert.deepEqual(detector.detect(badInput), []);
      }

      assert.throws(() => detector.execute(null), TypeError);
      assert.throws(() => detector.execute(123), TypeError);
      assert.throws(() => detector.execute(''), RangeError);
      assert.throws(() => detector.execute('   '), RangeError);
      assert.throws(() => detector.execute('a'.repeat(5001)), RangeError);
      assert.deepEqual(detector.detect('a'.repeat(5001)), []);
    });
  });

  describe('Integrasi dengan RiskCalculator & ScanResult', () => {
    it('menghasilkan indikator yang kompatibel dengan overlap dampening RiskCalculator dan ScanResult', () => {
      const detector = new OTPDetector();
      const calculator = new RiskCalculator();

      const msg =
        'Akun Anda segera diblokir! Kirim kode OTP 6 digit, PIN ATM, dan foto KTP Anda sekarang.';
      const indicators = detector.execute(msg);
      const calc = calculator.calculate(indicators);

      // credential_group dibatasi maksimal 60 poin oleh overlap dampening
      assert.equal(indicators.length, 3);
      assert.equal(calc.score, 60);
      assert.equal(calc.riskLevel, 'High');
      assert.equal(calc.overlapReduction, 53);

      const scanResult = new ScanResult({
        message: msg,
        score: calc.score,
        category: calc.category,
        categoryKey: calc.categoryKey,
        summary: calc.summary,
        indicators,
        recommendations: indicators.map((i) => i.recommendation),
        scoreBreakdown: calc.breakdown
      });

      const restored = ScanResult.fromJSON(scanResult.toJSON());
      assert.equal(restored.score, 60);
      assert.equal(restored.indicators.length, 3);
      assert.equal(restored.categoryKey, 'high');
    });
  });
});
