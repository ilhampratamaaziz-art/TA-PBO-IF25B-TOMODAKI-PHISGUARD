'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {
  DetectionStrategy,
  BaseDetector,
  OTPDetector,
  URLDetector
} = require('../program/js/detector.js');
const { ScanResult, RiskCalculator } = require('../program/js/risk-calculator.js');

describe('URLDetector', () => {
  describe('1. OOP Inheritance, Encapsulation & Metadata', () => {
    it('mewarisi BaseDetector & DetectionStrategy dengan metadata valid dan getter terenkapsulasi', () => {
      const detector = new URLDetector();

      assert.equal(detector instanceof URLDetector, true);
      assert.equal(detector instanceof BaseDetector, true);
      assert.equal(detector instanceof DetectionStrategy, true);
      assert.equal(detector.getName(), 'URLDetector');
      assert.equal(detector.getCategory(), 'Tautan & Domain');
      assert.ok(detector.getDescription().length > 0);
      assert.equal(detector.getMaxSubdomains(), 3);

      // Mutasi salinan getter tidak boleh mengubah konfigurasi internal
      const shorteners = detector.getShortenerDomains();
      shorteners.push('mutated-domain.test');
      assert.equal(detector.getShortenerDomains().includes('mutated-domain.test'), false);

      const brands = detector.getBrandRules();
      brands[0].official.push('evil.example');
      assert.equal(detector.getBrandRules()[0].official.includes('evil.example'), false);

      assert.throws(() => new URLDetector({ maxSubdomains: 0 }), RangeError);
      assert.throws(() => new URLDetector({ brandRules: 'invalid' }), TypeError);
    });
  });

  describe('2. IP Address Detection', () => {
    it('mendeteksi URL yang menggunakan alamat IPv4 sebagai hostname', () => {
      const detector = new URLDetector();

      for (const url of [
        'Segera login di http://192.168.1.100/login sekarang.',
        'Verifikasi akun Anda pada http://185.220.101.10/verify',
        'Akses portal 192.168.1.100:8080/login untuk aktivasi.'
      ]) {
        const indicators = detector.execute(url);
        const ipInd = indicators.find((ind) => ind.id === 'url_ip_address');
        assert.ok(ipInd, `Seharusnya mendeteksi url_ip_address pada: "${url}"`);
        assert.equal(ipInd.severity, 'High');
        assert.equal(ipInd.weight, 28);
        assert.equal(ipInd.detector, 'URLDetector');
      }
    });
  });

  describe('3. Brand Lookalike Detection', () => {
    it('mendeteksi domain tiruan brand populer dengan leetspeak atau kombinasi mencurigakan', () => {
      const detector = new URLDetector();

      const lookalikeUrls = [
        'https://g00gle-login.example/auth',
        'https://paypa1-security.example/confirm',
        'https://faceb00k-verify.example/check',
        'https://microsoft-security-check.example/login',
        'http://bca-verifikasi.xyz/login'
      ];

      for (const msg of lookalikeUrls) {
        const indicators = detector.execute(msg);
        const brandInd = indicators.find((ind) => ind.id === 'url_brand_lookalike');
        assert.ok(brandInd, `Seharusnya mendeteksi url_brand_lookalike pada: "${msg}"`);
        assert.equal(brandInd.severity, 'Critical');
        assert.equal(brandInd.weight, 34);
        assert.match(brandInd.reason, /menyerupai/i);
      }
    });

    it('tidak memicu brand lookalike pada domain resmi atau penyebutan brand di path saja', () => {
      const detector = new URLDetector();

      const safeUrls = [
        'Silakan masuk melalui https://accounts.google.com/signin',
        'Informasi resmi tersedia di https://www.paypal.com/id/home',
        'Portal berita https://news.example.com/artikel/google-rilis-fitur-baru'
      ];

      for (const msg of safeUrls) {
        const indicators = detector.execute(msg);
        assert.equal(
          indicators.some((ind) => ind.id === 'url_brand_lookalike'),
          false,
          `Seharusnya tidak memicu url_brand_lookalike pada: "${msg}"`
        );
      }
    });

    it('mendukung daftar brand kustom melalui opsi konstruktor', () => {
      const detector = new URLDetector({
        brandRules: [{ brand: 'KampusKita', tokens: ['kampuskita'], official: ['kampuskita.ac.id'] }]
      });

      const fakeRes = detector.execute('Login di https://kampusk1ta-portal.xyz/login');
      assert.equal(fakeRes.some((i) => i.id === 'url_brand_lookalike'), true);

      const officialRes = detector.execute('Login di https://sso.kampuskita.ac.id/login');
      assert.equal(officialRes.some((i) => i.id === 'url_brand_lookalike'), false);
    });
  });

  describe('4. Unicode, Homograph & Punycode Detection', () => {
    it('mendeteksi karakter Cyrillic dan Unicode campuran pada hostname', () => {
      const detector = new URLDetector();

      // Huruf 'р' (\u0440) dan 'а' (\u0430) Cyrillic yang menyerupai Latin
      const cyrillicMix = 'Silakan buka https://\u0440aypal.com/login untuk verifikasi.';
      const indicators = detector.execute(cyrillicMix);
      const homoInd = indicators.find((ind) => ind.id === 'url_homograph');

      assert.ok(homoInd, 'Seharusnya mendeteksi url_homograph pada hostname Cyrillic');
      assert.equal(homoInd.severity, 'High');
      assert.equal(homoInd.weight, 28);
      assert.match(homoInd.reason, /Cyrillic|punycode/i);
    });

    it('membedakan Unicode pada path dengan Unicode pada hostname', () => {
      const detector = new URLDetector();

      const unicodePathOnly = 'Baca artikel kami di https://portal-berita.example/artikel/kafe-m\u00fcnchen-caf\u00e9';
      const indicators = detector.execute(unicodePathOnly);

      assert.equal(
        indicators.some((ind) => ind.id === 'url_homograph'),
        false,
        'Unicode pada path saja tidak boleh memicu url_homograph'
      );
    });

    it('mendeteksi domain punycode dengan prefix xn--', () => {
      const detector = new URLDetector();

      const punycodeUrl = 'Cek akun Anda di https://xn--pple-43d.com/verify';
      const indicators = detector.execute(punycodeUrl);
      const homoInd = indicators.find((ind) => ind.id === 'url_homograph');

      assert.ok(homoInd);
      assert.match(homoInd.reason, /xn--/i);
    });
  });

  describe('5. Suspicious URL Patterns', () => {
    it('mendeteksi simbol "@", parameter redirect eksternal, encoding berlebih, TLD berisiko + path sensitif, dan .apk', () => {
      const detector = new URLDetector();

      const cases = [
        'Masuk lewat https://bca.co.id@evil-site.example/login',
        'Lanjutkan di https://portal.example.com/auth?redirect=https://penipu.xyz/login',
        'Buka https://example.com/go?target=%252f%252f%20%20%20%20%20%20',
        'Verifikasi di https://promo-resmi-hadiah.xyz/verifikasi',
        'Unduh file resi di https://kurir-paket.xyz/resi-paket.apk'
      ];

      for (const msg of cases) {
        const indicators = detector.execute(msg);
        const susInd = indicators.find((ind) => ind.id === 'url_suspicious_pattern');
        assert.ok(susInd, `Seharusnya mendeteksi url_suspicious_pattern pada: "${msg}"`);
        assert.equal(susInd.weight, 20);
      }
    });

    it('tidak menganggap parameter query normal atau "@" pada email query string sebagai pola mencurigakan', () => {
      const detector = new URLDetector();

      const safeSearch = 'Cari produk di https://toko.example.com/search?q=laptop%20baru&page=2';
      const safeContact = 'Konfirmasi kontak di https://example.com/contact?email=support@example.com';

      assert.deepEqual(detector.execute(safeSearch), []);
      assert.deepEqual(detector.execute(safeContact), []);
    });
  });

  describe('6. Excessive Subdomains Detection', () => {
    it('mendeteksi jumlah subdomain berlebihan pada hostname', () => {
      const detector = new URLDetector();

      const excessive1 = 'Klik https://secure.login.account.verify.example.com/auth';
      const excessive2 = 'Cek https://microsoft.account.security.verify.example.net';

      const res1 = detector.execute(excessive1);
      const res2 = detector.execute(excessive2);

      assert.equal(res1.some((i) => i.id === 'url_excessive_subdomains'), true);
      assert.equal(res2.some((i) => i.id === 'url_excessive_subdomains'), true);
    });

    it('tidak menghitung public suffix (ccTLD) atau TLD sebagai subdomain', () => {
      const detector = new URLDetector();

      const normalCcTld = 'Akses https://portal.akademik.kampus.ac.id/jadwal';
      const normalCoId = 'Buka https://akun.layanan.example.co.id/profil';

      assert.equal(
        detector.execute(normalCcTld).some((i) => i.id === 'url_excessive_subdomains'),
        false
      );
      assert.equal(
        detector.execute(normalCoId).some((i) => i.id === 'url_excessive_subdomains'),
        false
      );
    });
  });

  describe('7. URL Shortener Detection', () => {
    it('mendeteksi domain shortener populer dengan penjelasan netral (tidak otomatis memvonis phishing)', () => {
      const detector = new URLDetector();

      for (const shortUrl of [
        'Buka https://bit.ly/info-kampus',
        'Lihat di https://tinyurl.com/promo-hari-ini',
        'Tautan https://t.co/xyz123',
        'Cek cutt.ly/daftar-acara',
        'Kunjungi https://shorturl.at/abcde'
      ]) {
        const indicators = detector.execute(shortUrl);
        const shortInd = indicators.find((ind) => ind.id === 'url_shortener');
        assert.ok(shortInd, `Seharusnya mendeteksi url_shortener pada: "${shortUrl}"`);
        assert.equal(shortInd.severity, 'Low');
        assert.equal(shortInd.weight, 15);
        assert.match(shortInd.reason, /belum terlihat|tidak otomatis berbahaya/i);
      }
    });
  });

  describe('8. HTTP Without HTTPS & Localhost/Loopback Exclusions', () => {
    it('mendeteksi HTTP tanpa HTTPS pada domain umum', () => {
      const detector = new URLDetector();

      for (const msg of ['Buka http://example.com/login', 'Cek http://example.com/verify']) {
        const indicators = detector.execute(msg);
        const httpInd = indicators.find((ind) => ind.id === 'url_http_only');
        assert.ok(httpInd, `Seharusnya mendeteksi url_http_only pada: "${msg}"`);
        assert.equal(httpInd.severity, 'Low');
        assert.equal(httpInd.weight, 12);
      }
    });

    it('mengecualikan localhost, alamat loopback, HTTPS, dan protokol non-HTTP', () => {
      const detector = new URLDetector();

      const excludedCases = [
        'Server pengembangan berjalan di http://localhost:3000/login',
        'Layanan lokal tersedia pada http://127.0.0.1:8080/dashboard',
        'Endpoint IPv6 lokal http://[::1]:8080/api/status',
        'Situs terenkripsi https://example.com/login',
        'Unduh berkas melalui ftp://files.example.com/dokumen.pdf'
      ];

      for (const msg of excludedCases) {
        const indicators = detector.execute(msg);
        assert.equal(
          indicators.some((ind) => ind.id === 'url_http_only'),
          false,
          `Seharusnya tidak memicu url_http_only pada: "${msg}"`
        );
      }
    });
  });

  describe('9. Multiple URLs & Duplicate URL Handling', () => {
    it('mengekstrak dan menganalisis beberapa URL berbeda dalam satu pesan', () => {
      const detector = new URLDetector();
      const message =
        'Cek http://192.168.1.100/login lalu buka https://bit.ly/cadangan segera.';

      const analysis = detector.analyzeMessage(message);

      assert.equal(analysis.urls.length, 2);
      assert.deepEqual(
        analysis.urls.map((u) => u.raw),
        ['http://192.168.1.100/login', 'https://bit.ly/cadangan']
      );

      const ids = analysis.indicators.map((i) => i.id).sort();
      assert.deepEqual(ids, [
        'url_http_only',
        'url_ip_address',
        'url_shortener',
        'url_suspicious_pattern'
      ]);
    });

    it('mendeduplikasi URL identik yang muncul berulang kali dalam pesan', () => {
      const detector = new URLDetector();
      const message =
        'Buka https://bit.ly/info-satu atau kunjungi HTTPS://BIT.LY/info-satu sekarang.';

      const analysis = detector.analyzeMessage(message);

      assert.equal(analysis.urls.length, 1);
      assert.equal(analysis.indicators.length, 1);
      assert.equal(analysis.indicators[0].id, 'url_shortener');
    });
  });

  describe('10. Context-Aware Detection & False Positive Reduction', () => {
    it('tidak memicu false positive pada kalimat edukasi maupun URL ilustratif di konteks pembelajaran', () => {
      const detector = new URLDetector();

      const educationalMessages = [
        'Contoh URL HTTP digunakan dalam pembelajaran.',
        'Jangan klik tautan mencurigakan.',
        'Pelajari cara kerja URL shortener.',
        'Perhatikan perbedaan domain resmi dan domain palsu.',
        'Contoh URL HTTP seperti http://example.com/login digunakan dalam pembelajaran keamanan siber.',
        'Jangan klik tautan mencurigakan seperti https://bit.ly/contoh-saja saat menerima SMS tidak dikenal.'
      ];

      for (const msg of educationalMessages) {
        assert.deepEqual(
          detector.execute(msg),
          [],
          `Pesan edukasi seharusnya tidak memicu indikator: "${msg}"`
        );
      }
    });

    it('tetap menganalisis pesan yang memiliki kalimat edukasi tetapi disertai kalimat ajakan berbahaya', () => {
      const detector = new URLDetector();
      const mixed =
        'Pelajari cara kerja URL shortener agar lebih waspada. Segera verifikasi akun Anda di http://g00gle-login.example/verify sekarang!';

      const indicators = detector.execute(mixed);
      assert.equal(indicators.some((i) => i.id === 'url_brand_lookalike'), true);
      assert.equal(indicators.some((i) => i.id === 'url_http_only'), true);
    });

    it('tidak salah mengekstrak alamat email atau format angka/versi biasa sebagai URL', () => {
      const detector = new URLDetector();
      const normalText =
        'Hubungi admin@gmail.com jika tagihan Rp50.000 pada aplikasi v2.1.0 belum berubah.';

      assert.deepEqual(detector.extractRawUrls(normalText), []);
      assert.deepEqual(detector.execute(normalText), []);
    });
  });

  describe('11. Malformed URLs, Empty, Non-String, Normalization & Sanitization', () => {
    it('menangani URL malformed dengan aman tanpa crash', () => {
      const detector = new URLDetector();

      for (const malformed of [
        'Cek tautan http://999.999.999.999/login sekarang',
        'Akses http://:8080/login',
        'Buka https://[invalid-ipv6/verify'
      ]) {
        const indicators = detector.execute(malformed);
        assert.equal(
          indicators.some((i) => i.id === 'url_suspicious_pattern'),
          true,
          `URL malformed harus terdeteksi aman: "${malformed}"`
        );
      }

      assert.equal(detector.inspectSingleUrl('').raw, '');
      assert.equal(detector.inspectSingleUrl(null).raw, '');
    });

    it('menangani input kosong, non-string, dan NaN/null/undefined secara aman', () => {
      const detector = new URLDetector();

      for (const bad of ['', '   \n\t  ', '\u200B\uFEFF', null, undefined, NaN, 123, {}, []]) {
        assert.deepEqual(detector.detect(bad), []);
        assert.deepEqual(detector.extractRawUrls(bad), []);
      }

      assert.throws(() => detector.execute(null), TypeError);
      assert.throws(() => detector.execute(NaN), TypeError);
      assert.throws(() => detector.execute(''), RangeError);
      assert.throws(() => detector.execute('   '), RangeError);
    });

    it('menormalkan karakter Unicode tak terlihat pada URL dan men-sanitasi evidence', () => {
      const detector = new URLDetector();

      const invisibleUrl = `Buka https://bit\u200B.ly/\x00klaim-${'x'.repeat(180)}`;
      const indicators = detector.execute(invisibleUrl);
      const shortInd = indicators.find((i) => i.id === 'url_shortener');

      assert.ok(shortInd);
      assert.equal(shortInd.evidence.length <= 140, true);
      assert.equal(/[\u200B\x00]/.test(shortInd.evidence), false);
    });

    it('aman terhadap input panjang tanpa ReDoS', () => {
      const detector = new URLDetector();
      const longMessage = `${'aman '.repeat(900)}https://bit.ly/cek`;

      const start = performance.now();
      const res = detector.execute(longMessage);
      const elapsedMs = performance.now() - start;

      assert.equal(res.some((i) => i.id === 'url_shortener'), true);
      assert.equal(elapsedMs < 200, true, `Waktu proses terlalu lama: ${elapsedMs}ms`);
    });
  });

  describe('12. Integrasi RiskCalculator, ScanResult, Determinisme & Regresi', () => {
    it('mematuhi kontrak 10 field indikator dan terintegrasi dengan url_group RiskCalculator & ScanResult', () => {
      const detector = new URLDetector();
      const calculator = new RiskCalculator();
      const message =
        'Segera login di http://paypa1-security.example/verify atau cadangan http://185.220.101.10/login';

      const analysis = detector.analyzeMessage(message);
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

      for (const ind of analysis.indicators) {
        for (const key of requiredKeys) {
          assert.ok(Object.prototype.hasOwnProperty.call(ind, key), `Field "${key}" wajib ada`);
        }
      }

      const calc = calculator.calculate(analysis.indicators);
      assert.equal(calc.score <= 52, true, 'url_group dibatasi overlap dampening maks 52');
      assert.equal(calc.overlapReduction > 0, true);

      const scanResult = new ScanResult({
        message,
        score: calc.score,
        category: calc.category,
        categoryKey: calc.categoryKey,
        summary: calc.summary,
        indicators: analysis.indicators,
        urls: analysis.urls,
        recommendations: analysis.indicators.map((i) => i.recommendation),
        scoreBreakdown: calc.breakdown
      });

      const restored = ScanResult.fromJSON(scanResult.toJSON());
      assert.equal(restored.urls.length, 2);
      assert.equal(restored.score, calc.score);
    });

    it('menghasilkan kalkulasi deterministik lintas urutan URL dan tetap kompatibel dengan OTPDetector', () => {
      const urlDetector = new URLDetector();
      const otpDetector = new OTPDetector();
      const calculator = new RiskCalculator();

      const msgA = 'Kirim kode OTP Anda sekarang ke http://192.168.1.100/login atau https://bit.ly/a';
      const msgB = 'Kirim kode OTP Anda sekarang ke https://bit.ly/a atau http://192.168.1.100/login';

      const resA = calculator.calculate([
        ...otpDetector.execute(msgA),
        ...urlDetector.execute(msgA)
      ]);
      const resB = calculator.calculate([
        ...urlDetector.execute(msgB),
        ...otpDetector.execute(msgB)
      ]);

      assert.equal(resA.score, resB.score);
      assert.equal(resA.riskLevel, resB.riskLevel);
      assert.deepEqual(resA.breakdown, resB.breakdown);
      assert.equal(resA.score >= 80, true);
      assert.equal(resA.riskLevel, 'Critical');
    });

    it('mengekspor URLDetector dan seluruh dependensi secara benar ke global browser (window)', () => {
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

      assert.equal(typeof windowMock.ScanResult, 'function');
      assert.equal(typeof windowMock.RiskCalculator, 'function');
      assert.equal(typeof windowMock.DetectionStrategy, 'function');
      assert.equal(typeof windowMock.BaseDetector, 'function');
      assert.equal(typeof windowMock.OTPDetector, 'function');
      assert.equal(typeof windowMock.URLDetector, 'function');

      const browserDetector = new windowMock.URLDetector();
      const indicators = browserDetector.execute('Login di http://192.168.1.100/login');
      assert.equal(indicators.some((i) => i.id === 'url_ip_address'), true);
    });
  });
});
