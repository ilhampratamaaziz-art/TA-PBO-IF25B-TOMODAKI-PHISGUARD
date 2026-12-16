'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { ScanResult, RiskCalculator } = require('../program/js/risk-calculator.js');
const { OTPDetector, URLDetector, ScamDetector } = require('../program/js/detector.js');
const { DetectionEngine } = require('../program/js/detection-engine.js');

describe('ScanResult (Regression)', () => {
  it('membangun instance valid dengan sanitasi nilai dan nilai default aman', () => {
    const res = new ScanResult({
      message: 'Kirim kode OTP sekarang',
      score: 85.4,
      category: 'Critical Risk',
      categoryKey: 'CRITICAL',
      summary: 'Ringkasan uji',
      indicators: [{ id: 'otp_request', weight: 45 }],
      urls: [{ raw: 'http://contoh.xyz', flags: [{ id: 'url_http_only' }] }],
      recommendations: ['Jangan bagikan OTP', '  ', null],
      scoreBreakdown: [{ id: 'otp_request', appliedWeight: 45 }],
      timestamp: '2026-12-16T05:00:00.000Z'
    });

    assert.match(res.id, /^scan_\d+_/);
    assert.equal(res.score, 85);
    assert.equal(res.category, 'Critical Risk');
    assert.equal(res.categoryKey, 'critical');
    assert.deepEqual(res.recommendations, ['Jangan bagikan OTP']);
    assert.equal(res.timestamp, '2026-12-16T05:00:00.000Z');
  });

  it('menangani NaN, Infinity, -Infinity, nilai negatif, dan >100 pada score', () => {
    assert.equal(new ScanResult({ score: NaN }).score, 0);
    assert.equal(new ScanResult({ score: Infinity }).score, 0);
    assert.equal(new ScanResult({ score: -Infinity }).score, 0);
    assert.equal(new ScanResult({ score: 'invalid' }).score, 0);
    assert.equal(new ScanResult({ score: true }).score, 0);
    assert.equal(new ScanResult({ score: -25 }).score, 0);
    assert.equal(new ScanResult({ score: 175 }).score, 100);
  });

  it('membersihkan categoryKey dan timestamp tidak valid', () => {
    assert.equal(new ScanResult({ categoryKey: 'high" onclick="alert(1)' }).categoryKey, 'low');
    assert.equal(new ScanResult({ categoryKey: 'very-high' }).categoryKey, 'very-high');

    const res = new ScanResult({ timestamp: 'bukan-tanggal' });
    assert.ok(!Number.isNaN(Date.parse(res.timestamp)));
  });

  it('menjaga enkapsulasi melalui defensive cloning pada semua getter', () => {
    const res = new ScanResult({
      message: 'Test',
      score: 40,
      indicators: [{ id: 'a', weight: 20 }],
      urls: [{ raw: 'https://example.com', flags: [{ id: 'f1' }] }],
      recommendations: ['Rec 1'],
      scoreBreakdown: [{ id: 'a', appliedWeight: 20 }]
    });

    const indicators = res.indicators;
    indicators[0].weight = 999;
    indicators.push({ id: 'hack' });

    const urls = res.urls;
    urls[0].flags.push({ id: 'hack_flag' });

    const recs = res.recommendations;
    recs.push('Fake');

    const breakdown = res.scoreBreakdown;
    breakdown[0].appliedWeight = 999;

    assert.equal(res.indicators.length, 1);
    assert.equal(res.indicators[0].weight, 20);
    assert.equal(res.urls[0].flags.length, 1);
    assert.deepEqual(res.recommendations, ['Rec 1']);
    assert.equal(res.scoreBreakdown[0].appliedWeight, 20);
  });

  it('melakukan round-trip toJSON/fromJSON dan menolak data korup', () => {
    const original = new ScanResult({
      id: 'scan_custom_1',
      message: 'Halo',
      score: 65,
      category: 'High Risk',
      categoryKey: 'high'
    });
    const restored = ScanResult.fromJSON(original.toJSON());

    assert.equal(restored.id, 'scan_custom_1');
    assert.equal(restored.score, 65);
    assert.equal(restored.categoryKey, 'high');

    assert.throws(() => new ScanResult(null), TypeError);
    assert.throws(() => new ScanResult([]), TypeError);
    assert.throws(() => ScanResult.fromJSON(null), Error);
    assert.throws(() => ScanResult.fromJSON([]), Error);
    assert.throws(() => ScanResult.fromJSON({ foo: 'bar' }), Error);
    assert.throws(() => ScanResult.fromJSON({ message: 123, score: 10 }), Error);
    assert.throws(() => ScanResult.fromJSON({ message: 'ok', score: NaN }), Error);
    assert.throws(() => ScanResult.fromJSON({ message: 'ok', score: Infinity }), Error);
    assert.throws(() => ScanResult.fromJSON({ message: 'ok', score: '' }), Error);
    assert.throws(() => ScanResult.fromJSON({ message: 'ok', score: true }), Error);
  });
});

describe('RiskCalculator', () => {
  describe('Klasifikasi Risiko (Low, Medium, High, Critical)', () => {
    it('mengklasifikasikan batas skor Low (0–24), Medium (25–54), High (55–79), dan Critical (80–100)', () => {
      const calc = new RiskCalculator();

      assert.deepEqual(calc.classifyScore(0), { level: 'Low', label: 'Low Risk', key: 'low' });
      assert.deepEqual(calc.classifyScore(12), { level: 'Low', label: 'Low Risk', key: 'low' });
      assert.deepEqual(calc.classifyScore(24), { level: 'Low', label: 'Low Risk', key: 'low' });

      assert.deepEqual(calc.classifyScore(25), { level: 'Medium', label: 'Medium Risk', key: 'medium' });
      assert.deepEqual(calc.classifyScore(40), { level: 'Medium', label: 'Medium Risk', key: 'medium' });
      assert.deepEqual(calc.classifyScore(54), { level: 'Medium', label: 'Medium Risk', key: 'medium' });

      assert.deepEqual(calc.classifyScore(55), { level: 'High', label: 'High Risk', key: 'high' });
      assert.deepEqual(calc.classifyScore(67), { level: 'High', label: 'High Risk', key: 'high' });
      assert.deepEqual(calc.classifyScore(79), { level: 'High', label: 'High Risk', key: 'high' });

      assert.deepEqual(calc.classifyScore(80), {
        level: 'Critical',
        label: 'Critical Risk',
        key: 'critical'
      });
      assert.deepEqual(calc.classifyScore(95), {
        level: 'Critical',
        label: 'Critical Risk',
        key: 'critical'
      });
      assert.deepEqual(calc.classifyScore(100), {
        level: 'Critical',
        label: 'Critical Risk',
        key: 'critical'
      });
    });

    it('menghasilkan tingkat risiko Low, Medium, High, dan Critical melalui calculate()', () => {
      const calc = new RiskCalculator();

      const lowRes = calc.calculate([
        { id: 'url_http_only', name: 'HTTP Only', category: 'URL' }
      ]);
      assert.equal(lowRes.score, 12);
      assert.equal(lowRes.riskLevel, 'Low');
      assert.equal(lowRes.category, 'Low Risk');
      assert.equal(lowRes.categoryKey, 'low');

      const mediumRes = calc.calculate([
        { id: 'account_threat', name: 'Ancaman Blokir', category: 'Tekanan' }
      ]);
      assert.equal(mediumRes.score, 26);
      assert.equal(mediumRes.riskLevel, 'Medium');
      assert.equal(mediumRes.category, 'Medium Risk');
      assert.equal(mediumRes.categoryKey, 'medium');

      const highRes = calc.calculate([
        { id: 'otp_request', name: 'Permintaan OTP', category: 'Kredensial' },
        { id: 'urgency_pressure', name: 'Urgensi', category: 'Tekanan' }
      ]);
      // 45 + 18 + 6 (synergy 2 kategori + otp) = 69
      assert.equal(highRes.score, 69);
      assert.equal(highRes.riskLevel, 'High');
      assert.equal(highRes.category, 'High Risk');
      assert.equal(highRes.categoryKey, 'high');

      const criticalRes = calc.calculate([
        { id: 'otp_request', name: 'Permintaan OTP', category: 'Kredensial' },
        { id: 'account_threat', name: 'Ancaman Blokir', category: 'Tekanan' },
        { id: 'url_brand_lookalike', name: 'Domain Tiruan', category: 'URL' },
        { id: 'impersonation', name: 'Impersonasi', category: 'Identitas' }
      ]);
      assert.equal(criticalRes.score, 100);
      assert.equal(criticalRes.riskLevel, 'Critical');
      assert.equal(criticalRes.category, 'Critical Risk');
      assert.equal(criticalRes.categoryKey, 'critical');
      assert.match(criticalRes.explanation, /dibatasi maksimum 100 poin/);
    });

    it('menjaga enkapsulasi getWeights() dan getCategories()', () => {
      const calc = new RiskCalculator();
      const weights = calc.getWeights();
      weights.otp_request = 1;

      const categories = calc.getCategories();
      categories[0].label = 'Diubah';
      categories.push({ min: 0, max: 0, level: 'Fake', label: 'Fake', key: 'fake' });

      assert.equal(calc.getWeights().otp_request, 45);
      assert.equal(calc.getCategories().length, 4);
      assert.equal(calc.getCategories()[0].label, 'Low Risk');
    });
  });

  describe('Custom Weights & Validasi Input', () => {
    it('mendukung customWeights pada konstruktor dan pembaruan via setWeight()', () => {
      const calc = new RiskCalculator({ url_http_only: 10, custom_signal: 24.6 });
      assert.equal(calc.getWeights().url_http_only, 10);
      assert.equal(calc.getWeights().custom_signal, 25);

      calc.setWeight('  new_rule  ', 0);
      assert.equal(calc.getWeights().new_rule, 0);

      calc.setWeight('max_rule', 100);
      assert.equal(calc.getWeights().max_rule, 100);

      const res = calc.calculate([
        { id: 'url_http_only', name: 'HTTP', category: 'URL' },
        { id: 'custom_signal', name: 'Custom', category: 'Custom' }
      ]);
      assert.equal(res.score, 35);
    });

    it('menolak customWeights dan parameter setWeight yang tidak valid atau berisiko prototype pollution', () => {
      assert.throws(() => new RiskCalculator('invalid'), TypeError);
      assert.throws(() => new RiskCalculator(123), TypeError);
      assert.throws(() => new RiskCalculator([10, 20]), TypeError);
      assert.throws(() => new RiskCalculator({ otp_request: 150 }), RangeError);
      assert.throws(() => new RiskCalculator(JSON.parse('{"__proto__":50}')), /tidak diizinkan/);
      assert.throws(() => new RiskCalculator({ constructor: 50 }), /tidak diizinkan/);

      const calc = new RiskCalculator();
      assert.throws(() => calc.setWeight('', 20), TypeError);
      assert.throws(() => calc.setWeight('   ', 20), TypeError);
      assert.throws(() => calc.setWeight(null, 20), TypeError);
      assert.throws(() => calc.setWeight('__proto__', 50), Error);
      assert.throws(() => calc.setWeight('constructor', 50), Error);
      assert.throws(() => calc.setWeight('prototype', 50), Error);

      for (const badWeight of [NaN, Infinity, -Infinity, -1, 101, true, false, null, '', {}, []]) {
        assert.throws(() => calc.setWeight('otp_request', badWeight), RangeError);
      }
    });
  });

  describe('Overlap Dampening & Bonus Sinergi', () => {
    it('meredam bobot dan membatasi plafon pada credential_group (maks 60)', () => {
      const calc = new RiskCalculator();
      const res = calc.calculate([
        { id: 'otp_request', name: 'Permintaan OTP', category: 'Kredensial' },
        { id: 'credential_request', name: 'Permintaan PIN', category: 'Kredensial' },
        { id: 'personal_info_request', name: 'Data KTP', category: 'Kredensial' }
      ]);

      // 45 (100%) + round(42*0.55)=23 -> sisa cap 15 + 0 = 60
      assert.equal(res.score, 60);
      assert.equal(res.riskLevel, 'High');
      assert.equal(res.totalBaseWeight, 113);
      assert.equal(res.overlapReduction, 53);
      assert.equal(res.synergyBonus, 0);
      assert.equal(res.breakdown[0].appliedWeight, 45);
      assert.equal(res.breakdown[1].appliedWeight, 15);
      assert.equal(res.breakdown[2].appliedWeight, 0);
      assert.match(res.breakdown[1].note, /plafon grup/);
      assert.match(res.explanation, /penyesuaian overlap/);
    });

    it('meredam bobot berganda pada url_group dan lure_group', () => {
      const calc = new RiskCalculator();

      const urlRes = calc.calculate([
        { id: 'url_brand_lookalike', name: 'Lookalike', category: 'URL' },
        { id: 'url_ip_address', name: 'IP Address', category: 'URL' },
        { id: 'url_suspicious_pattern', name: 'Suspicious', category: 'URL' },
        { id: 'url_http_only', name: 'HTTP', category: 'URL' }
      ]);
      // 34 (100%) + 14 (50%) + 5 (25%) + 2 (round(12*0.15)=2) = 55 (<= cap 52? wait: 34+14+5+2=55 -> cap 52!)
      assert.equal(urlRes.score, 52);
      assert.equal(urlRes.overlapReduction, 42);

      const lureRes = calc.calculate([
        { id: 'money_transfer', name: 'Transfer', category: 'Finansial' },
        { id: 'fake_prize', name: 'Hadiah', category: 'Finansial' },
        { id: 'scam_investment', name: 'Investasi', category: 'Finansial' }
      ]);
      // 28 (100%) + round(26*0.6)=16 + round(24*0.5)=12 -> cap 48 => 28 + 16 + 4 = 48
      assert.equal(lureRes.score, 48);
      assert.equal(lureRes.overlapReduction, 30);
    });

    it('memberikan bonus sinergi lintas kategori sesuai kombinasi kategori berbeda', () => {
      const calc = new RiskCalculator();

      // 2 kategori tanpa otp/credential => synergyBonus = 0
      const twoPlain = calc.calculate([
        { id: 'urgency_pressure', name: 'Urgensi', category: 'Tekanan' },
        { id: 'impersonation', name: 'Impersonasi', category: 'Identitas' }
      ]);
      assert.equal(twoPlain.synergyBonus, 0);
      assert.equal(twoPlain.score, 38);

      // 3 kategori => synergyBonus = 8
      const threeCats = calc.calculate([
        { id: 'urgency_pressure', name: 'Urgensi', category: 'Tekanan' },
        { id: 'impersonation', name: 'Impersonasi', category: 'Identitas' },
        { id: 'url_shortener', name: 'Shortener', category: 'URL' }
      ]);
      assert.equal(threeCats.synergyBonus, 8);
      assert.equal(threeCats.score, 18 + 20 + 15 + 8);
    });
  });

  describe('Duplicate Indicators', () => {
    it('menduplikasi indikator dengan ID sama hanya dihitung satu kali', () => {
      const calc = new RiskCalculator();
      const res = calc.calculate([
        { id: 'account_threat', name: 'Ancaman 1', category: 'Tekanan' },
        { id: 'account_threat', name: 'Ancaman 2', category: 'Tekanan' },
        { id: 'account_threat', name: 'Ancaman 3', category: 'Tekanan' }
      ]);

      assert.equal(res.score, 26);
      assert.equal(res.breakdown.length, 1);
      assert.equal(res.totalBaseWeight, 26);
    });

    it('mempertahankan bobot tertinggi ketika indikator kustom terduplikasi', () => {
      const calc = new RiskCalculator();
      const resA = calc.calculate([
        { id: 'custom_dup', name: 'Versi Rendah', weight: 12, category: 'Lain' },
        { id: 'custom_dup', name: 'Versi Tinggi', weight: 30, category: 'Lain' }
      ]);
      const resB = calc.calculate([
        { id: 'custom_dup', name: 'Versi Tinggi', weight: 30, category: 'Lain' },
        { id: 'custom_dup', name: 'Versi Rendah', weight: 12, category: 'Lain' }
      ]);

      assert.equal(resA.score, 30);
      assert.equal(resB.score, 30);
      assert.equal(resA.breakdown.length, 1);
      assert.equal(resA.breakdown[0].label, 'Versi Tinggi');
    });
  });

  describe('NaN, Infinity, Null, dan Malformed Data', () => {
    it('mengembalikan skor aman 0 untuk masukan null, undefined, array kosong, atau bukan array', () => {
      const calc = new RiskCalculator();

      for (const badInput of [undefined, null, '', 'otp_request', 0, 123, true, {}, []]) {
        const res = calc.calculate(badInput);
        assert.equal(res.score, 0);
        assert.equal(res.riskLevel, 'Low');
        assert.equal(res.categoryKey, 'low');
        assert.equal(Number.isFinite(res.score), true);
        assert.deepEqual(res.breakdown, []);
        assert.ok(res.explanation.length > 0);
      }
    });

    it('mengabaikan elemen array yang rusak dan menjaga hasil bebas NaN/Infinity', () => {
      const calc = new RiskCalculator();
      const res = calc.calculate([
        null,
        undefined,
        'string-liar',
        42,
        ['nested-array'],
        {},
        { id: '' },
        { id: '   ' },
        { id: '__proto__', name: 'Evil', weight: 99 },
        { id: 'constructor', name: 'Evil2', weight: 99 },
        { id: 'custom_nan', name: 'Bobot NaN', weight: NaN, category: 'Uji' },
        { id: 'custom_inf', name: 'Bobot Inf', weight: Infinity, category: 'Uji' },
        { id: 'custom_ninf', name: 'Bobot -Inf', weight: -Infinity, category: 'Uji' },
        { id: 'custom_str', name: 'Bobot String', weight: 'abc', category: 'Uji' },
        { id: 'custom_neg', weight: -50, category: 'Uji' },
        { id: 'custom_over', weight: 999, category: 'Uji' }
      ]);

      // 4 indikator invalid weight fallback ke 10 (10*4=40) + custom_neg clamp 0 + custom_over clamp 100 = 140 -> clamp 100
      assert.equal(Number.isFinite(res.score), true);
      assert.equal(res.score, 100);
      assert.equal(res.riskLevel, 'Critical');
      assert.equal(res.breakdown.length, 6);
      assert.equal(
        res.breakdown.every((entry) => Number.isFinite(entry.baseWeight) && Number.isFinite(entry.appliedWeight)),
        true
      );
    });

    it('classifyScore selalu aman terhadap NaN, Infinity, -Infinity, null, dan out-of-range', () => {
      const calc = new RiskCalculator();

      for (const badScore of [NaN, Infinity, -Infinity, null, undefined, '99', true, -50]) {
        assert.deepEqual(calc.classifyScore(badScore), {
          level: 'Low',
          label: 'Low Risk',
          key: 'low'
        });
      }
      assert.deepEqual(calc.classifyScore(500), {
        level: 'Critical',
        label: 'Critical Risk',
        key: 'critical'
      });
    });
  });

  describe('Deterministic Calculation', () => {
    it('menghasilkan keluaran identik tanpa memedulikan urutan indikator masukan', () => {
      const calc = new RiskCalculator();
      const inputOrder1 = [
        { id: 'url_shortener', name: 'Shortener', category: 'URL' },
        { id: 'urgency_pressure', name: 'Urgensi', category: 'Tekanan' },
        { id: 'otp_request', name: 'OTP', category: 'Kredensial' },
        { id: 'url_brand_lookalike', name: 'Lookalike', category: 'URL' },
        { id: 'impersonation', name: 'Impersonasi', category: 'Identitas' }
      ];
      const inputOrder2 = [
        inputOrder1[4],
        inputOrder1[2],
        inputOrder1[0],
        inputOrder1[3],
        inputOrder1[1]
      ];

      const snapshotBefore = JSON.stringify(inputOrder1);
      const res1 = calc.calculate(inputOrder1);
      const res2 = calc.calculate(inputOrder2);
      const res3 = calc.calculate(inputOrder1);

      assert.deepEqual(res1, res2);
      assert.deepEqual(res1, res3);
      assert.equal(JSON.stringify(inputOrder1), snapshotBefore);
    });

    it('mengurutkan indikator dengan bobot sama secara deterministik berdasarkan id', () => {
      const calc = new RiskCalculator();
      const resA = calc.calculate([
        { id: 'zeta_rule', name: 'Zeta', weight: 20, category: 'A' },
        { id: 'alpha_rule', name: 'Alpha', weight: 20, category: 'B' }
      ]);
      const resB = calc.calculate([
        { id: 'alpha_rule', name: 'Alpha', weight: 20, category: 'B' },
        { id: 'zeta_rule', name: 'Zeta', weight: 20, category: 'A' }
      ]);

      assert.deepEqual(resA, resB);
      assert.equal(resA.breakdown[0].id, 'alpha_rule');
      assert.equal(resA.breakdown[1].id, 'zeta_rule');
    });
  });

  describe('Penyelarasan Indikator & Kalibrasi Skor Lintas Detector (TASK #8C)', () => {
    it('mengenali seluruh ID ScamDetector, OTPDetector, dan URLDetector dengan bobot eksplisit tanpa fallback', () => {
      const calc = new RiskCalculator();
      const weights = calc.getWeights();
      const scamDetector = new ScamDetector();

      const expectedScamWeights = {
        account_threat: 26,
        fake_prize: 24,
        money_transfer: 28,
        social_engineering: 26,
        job_offer_scam: 24,
        investment_scam: 26,
        parcel_scam: 26
      };

      for (const ruleId of scamDetector.getRegisteredRuleIds()) {
        assert.equal(
          Object.prototype.hasOwnProperty.call(weights, ruleId),
          true,
          `ID ScamDetector "${ruleId}" wajib terdaftar eksplisit di RiskCalculator`
        );
        assert.equal(weights[ruleId], expectedScamWeights[ruleId]);

        // Tanpa properti weight pada objek indikator, RiskCalculator harus tetap mengembalikan bobot konfigurasi (bukan fallback 10)
        const singleCalc = calc.calculate([{ id: ruleId, name: ruleId, category: 'Uji' }]);
        assert.equal(singleCalc.score, expectedScamWeights[ruleId]);
      }

      // Verifikasi nilai bobot aktual yang dikeluarkan masing-masing detector selaras 1:1 dengan RiskCalculator
      const probeMessages = [
        'Kirim kode OTP 6 digit dan PIN ATM Anda serta foto KTP sekarang.',
        'Buka https://bit.ly/cek atau http://paypa1-login.xyz/verify sekarang.',
        'Akun Anda akan diblokir. Selamat Anda menang undian! Segera transfer biaya administrasi ke rekening 12345.',
        'Jangan menghubungi pihak bank, surat penangkapan akan terbit bila tidak patuh.',
        'Lowongan kerja langsung diterima tanpa wawancara, bayar biaya seragam sebelum mulai bekerja.',
        'Ikuti investasi tanpa risiko untung pasti 35% per minggu.',
        'Paket Anda tertahan di bea cukai, segera membayar biaya tambahan agar tidak dikembalikan.'
      ];
      const engine = new DetectionEngine();
      for (const msg of probeMessages) {
        const res = engine.analyze(msg);
        for (const ind of res.indicators) {
          assert.equal(
            Object.prototype.hasOwnProperty.call(weights, ind.id),
            true,
            `Indikator "${ind.id}" harus terdaftar di RiskCalculator`
          );
          assert.equal(
            weights[ind.id],
            ind.weight,
            `Bobot RiskCalculator untuk "${ind.id}" harus selaras dengan bobot detector (${ind.weight})`
          );
        }
      }
    });

    it('memberikan bobot eksplisit yang tepat serta mendukung customWeights pada ID ScamDetector baru', () => {
      const calc = new RiskCalculator();

      assert.equal(calc.getWeightFor({ id: 'social_engineering' }), 26);
      assert.equal(calc.getWeightFor({ id: 'job_offer_scam' }), 24);
      assert.equal(calc.getWeightFor({ id: 'investment_scam' }), 26);
      assert.equal(calc.getWeightFor({ id: 'parcel_scam' }), 26);

      const customCalc = new RiskCalculator({
        social_engineering: 30,
        job_offer_scam: 20,
        investment_scam: 32
      });
      customCalc.setWeight('parcel_scam', 29);

      assert.equal(customCalc.calculate([{ id: 'social_engineering', name: 'SE', category: 'S' }]).score, 30);
      assert.equal(customCalc.calculate([{ id: 'job_offer_scam', name: 'Job', category: 'J' }]).score, 20);
      assert.equal(customCalc.calculate([{ id: 'investment_scam', name: 'Inv', category: 'I' }]).score, 32);
      assert.equal(customCalc.calculate([{ id: 'parcel_scam', name: 'Parcel', category: 'P' }]).score, 29);
    });

    it('menerapkan overlap dampening lure_group secara seragam pada kombinasi money_transfer + umpan penipuan', () => {
      const calc = new RiskCalculator();

      const fakePrizeCombo = calc.calculate([
        { id: 'money_transfer', name: 'Transfer', category: 'Permintaan Transfer Uang' },
        { id: 'fake_prize', name: 'Hadiah', category: 'Hadiah Palsu' }
      ]);
      assert.equal(fakePrizeCombo.score, 42); // 28 + round(24 * 0.6) = 42
      assert.equal(fakePrizeCombo.overlapReduction, 10);
      assert.equal(fakePrizeCombo.synergyBonus, 0);

      const jobCombo = calc.calculate([
        { id: 'money_transfer', name: 'Transfer', category: 'Permintaan Transfer Uang' },
        { id: 'job_offer_scam', name: 'Loker', category: 'Lowongan Kerja Palsu' }
      ]);
      assert.equal(jobCombo.score, 42); // 28 + round(24 * 0.6) = 42
      assert.equal(jobCombo.overlapReduction, 10);
      assert.equal(jobCombo.synergyBonus, 0);

      const investmentCombo = calc.calculate([
        { id: 'money_transfer', name: 'Transfer', category: 'Permintaan Transfer Uang' },
        { id: 'investment_scam', name: 'Investasi', category: 'Investasi Mencurigakan' }
      ]);
      assert.equal(investmentCombo.score, 44); // 28 + round(26 * 0.6) = 44
      assert.equal(investmentCombo.overlapReduction, 10);
      assert.equal(investmentCombo.synergyBonus, 0);

      const parcelCombo = calc.calculate([
        { id: 'money_transfer', name: 'Transfer', category: 'Permintaan Transfer Uang' },
        { id: 'parcel_scam', name: 'Paket', category: 'Penipuan Ekspedisi' }
      ]);
      assert.equal(parcelCombo.score, 44); // 28 + round(26 * 0.6) = 44
      assert.equal(parcelCombo.overlapReduction, 10);
      assert.equal(parcelCombo.synergyBonus, 0);

      // Plafon lure_group tetap membatasi jika seluruh umpan muncul sekaligus dan synergyBonus = 0
      const allLures = calc.calculate([
        { id: 'money_transfer', name: 'Transfer', category: 'Permintaan Transfer Uang' },
        { id: 'fake_prize', name: 'Hadiah', category: 'Hadiah Palsu' },
        { id: 'job_offer_scam', name: 'Loker', category: 'Lowongan Kerja Palsu' },
        { id: 'investment_scam', name: 'Investasi', category: 'Investasi Mencurigakan' },
        { id: 'parcel_scam', name: 'Paket', category: 'Penipuan Ekspedisi' }
      ]);
      assert.equal(allLures.score, 48);
      assert.equal(allLures.riskLevel, 'Medium');
      assert.equal(allLures.synergyBonus, 0);
    });

    it('meredam tumpang tindih social_engineering dengan account_threat serta mencegah inflasi synergyBonus antar-rule ScamDetector', () => {
      const calc = new RiskCalculator();

      const pressurePair = calc.calculate([
        { id: 'social_engineering', name: 'Rekayasa Sosial', category: 'Rekayasa Sosial' },
        { id: 'account_threat', name: 'Ancaman Akun', category: 'Tekanan & Ancaman' }
      ]);
      assert.equal(pressurePair.score, 42); // 26 + round(26 * 0.6) = 42
      assert.equal(pressurePair.overlapReduction, 10);
      assert.equal(pressurePair.synergyBonus, 0);

      // Tiga rule ScamDetector saja (tanpa OTP / URL) tidak mendapat synergyBonus lintas dimensi
      const pureScamMultiRule = calc.calculate([
        { id: 'money_transfer', name: 'Transfer', category: 'Permintaan Transfer Uang' },
        { id: 'social_engineering', name: 'Rekayasa Sosial', category: 'Rekayasa Sosial' },
        { id: 'account_threat', name: 'Ancaman Akun', category: 'Tekanan & Ancaman' }
      ]);
      assert.equal(pureScamMultiRule.synergyBonus, 0);
      assert.equal(pureScamMultiRule.overlapReduction, 10);
      assert.equal(pureScamMultiRule.score, 70); // 28 + 42 = 70 (High), bukan 88 (Critical)
      assert.equal(pureScamMultiRule.riskLevel, 'High');
    });

    it('menguji integrasi empiris lintas detector (OTP + parcel_scam, URL + parcel_scam, multi-detector, order-independent, dan batas 0-100)', () => {
      const engine = new DetectionEngine();
      const otpDetector = new OTPDetector();
      const urlDetector = new URLDetector();
      const scamDetector = new ScamDetector();
      const calc = new RiskCalculator();

      // 1. OTPDetector + parcel_scam (dua dimensi berbeda: credential + social_scam, dengan otp_request -> +6)
      const otpParcelMsg =
        'Paket Anda tertahan di bea cukai, kirimkan kode OTP Anda kepada kurir sekarang.';
      const otpParcelRes = engine.analyzeDetailed(otpParcelMsg);
      assert.equal(otpParcelRes.calculation.synergyBonus, 6);
      assert.equal(otpParcelRes.result.score, 45 + 26 + 6); // 77 (High)
      assert.equal(otpParcelRes.result.categoryKey, 'high');

      // 2. URLDetector + parcel_scam (dua dimensi tanpa OTP/credential -> synergyBonus = 0)
      const urlParcelMsg =
        'Paket Anda tertahan di bea cukai, buka resi paket dan lacak pengiriman Anda melalui http://cek-resi-paket.xyz/resi.apk';
      const urlParcelRes = engine.analyzeDetailed(urlParcelMsg);
      assert.equal(urlParcelRes.calculation.synergyBonus, 0);
      assert.equal(urlParcelRes.result.score, 52);
      assert.equal(urlParcelRes.result.categoryKey, 'medium');

      // 3. Kombinasi penuh OTP + URL + Scam (tiga dimensi ancaman berbeda -> synergyBonus = 8, clamp <= 100)
      const fullComboMsg =
        'Paket Anda tertahan di bea cukai, segera kirimkan kode OTP kepada kurir di http://jne-kurir.xyz/login';
      const fullComboRes = engine.analyzeDetailed(fullComboMsg);
      assert.equal(fullComboRes.calculation.synergyBonus, 8);
      assert.equal(fullComboRes.result.score, 100);
      assert.equal(fullComboRes.result.categoryKey, 'critical');
      assert.equal(Number.isFinite(fullComboRes.result.score), true);

      // 4. Urutan indikator tidak memengaruhi skor
      const indicators = [
        ...otpDetector.execute(fullComboMsg),
        ...urlDetector.execute(fullComboMsg),
        ...scamDetector.execute(fullComboMsg)
      ];
      const forward = calc.calculate(indicators);
      const reversed = calc.calculate([...indicators].reverse());
      assert.deepEqual(forward, reversed);
      assert.equal(forward.score >= 0 && forward.score <= 100, true);
    });

    it('memverifikasi seluruh ID pada setiap overlap group memiliki multiplier valid, unik, dan terenkapsulasi', () => {
      const calc = new RiskCalculator();
      const groups = calc.getOverlapGroups();
      const weights = calc.getWeights();
      const seenAcrossGroups = new Set();

      assert.equal(groups.lure_group.ids.length, 8);
      assert.equal(groups.lure_group.multipliers.length, 8);

      for (const [groupName, group] of Object.entries(groups)) {
        assert.ok(Array.isArray(group.ids) && group.ids.length > 0, `Grup "${groupName}" harus punya ids`);
        assert.equal(
          group.multipliers.length,
          group.ids.length,
          `Jumlah multiplier grup "${groupName}" harus sama dengan jumlah ID (${group.ids.length})`
        );
        assert.equal(typeof group.maxContribution, 'number');
        assert.ok(Number.isFinite(group.maxContribution) && group.maxContribution > 0);

        const localSeen = new Set();
        for (const id of group.ids) {
          assert.equal(
            Object.prototype.hasOwnProperty.call(weights, id),
            true,
            `ID "${id}" pada grup "${groupName}" wajib terdaftar di getWeights()`
          );
          assert.equal(localSeen.has(id), false, `Duplikat ID "${id}" dalam grup "${groupName}"`);
          assert.equal(
            seenAcrossGroups.has(id),
            false,
            `ID "${id}" tidak boleh terdaftar di lebih dari satu overlap group`
          );
          localSeen.add(id);
          seenAcrossGroups.add(id);
        }

        assert.equal(group.multipliers[0], 1, `Multiplier pertama grup "${groupName}" harus 1.0`);
        for (let i = 0; i < group.multipliers.length; i++) {
          const m = group.multipliers[i];
          assert.equal(
            typeof m === 'number' && Number.isFinite(m) && m > 0 && m <= 1,
            true,
            `Multiplier indeks ${i} pada grup "${groupName}" tidak valid: ${m}`
          );
          if (i > 0) {
            assert.equal(
              m <= group.multipliers[i - 1],
              true,
              `Multiplier grup "${groupName}" harus monoton turun/sama pada indeks ${i}`
            );
          }
        }
      }

      // Enkapsulasi: mutasi hasil getOverlapGroups() tidak mengubah state internal
      groups.lure_group.ids.push('injected_id');
      groups.lure_group.multipliers.push(0.99);
      const freshGroups = calc.getOverlapGroups();
      assert.equal(freshGroups.lure_group.ids.length, 8);
      assert.equal(freshGroups.lure_group.multipliers.length, 8);
    });

    it('membuktikan algoritma overlap memakai peringkat bobot (bukan indeks array ids) serta menguji kombinasi ID aktual dan alias historis', () => {
      const calc = new RiskCalculator();

      // 1. Bukti non-indeks: ID di posisi akhir lure_group.ids (indeks 4..7) tetap mendapat 100% (1.0) saat berdiri sendiri
      const singleChecks = [
        ['parcel_scam', 26],
        ['scam_investment', 26],
        ['scam_job_offer', 24],
        ['scam_parcel', 24]
      ];
      for (const [id, expectedWeight] of singleChecks) {
        const res = calc.calculate([{ id, name: id, category: 'Umpan' }]);
        assert.equal(res.score, expectedWeight, `Indikator tunggal "${id}" wajib mendapat 100% (${expectedWeight})`);
        assert.equal(res.breakdown[0].appliedWeight, expectedWeight);
        assert.equal(res.breakdown[0].note, 'Bobot penuh');
      }

      // 2. Bukti pembalikan peringkat via customWeights: scam_parcel (ids[7]) dinaikkan > fake_prize (ids[1])
      //    Hasil membuktikan factor 1.0 ikut pada bobot tertinggi (scam_parcel), bukan indeks posisi array ids.
      const flippedCalc = new RiskCalculator({ scam_parcel: 30, fake_prize: 20 });
      const flippedRes = flippedCalc.calculate([
        { id: 'fake_prize', name: 'Hadiah', category: 'Umpan' },
        { id: 'scam_parcel', name: 'Paket Lama', category: 'Umpan' }
      ]);
      assert.equal(flippedRes.score, 30 + Math.round(20 * 0.6)); // 30 + 12 = 42
      assert.equal(flippedRes.breakdown[0].id, 'scam_parcel');
      assert.equal(flippedRes.breakdown[0].appliedWeight, 30);
      assert.equal(flippedRes.breakdown[0].note, 'Bobot penuh');
      assert.equal(flippedRes.breakdown[1].id, 'fake_prize');
      assert.equal(flippedRes.breakdown[1].appliedWeight, 12);

      // 3. Uji seluruh kombinasi pasangan money_transfer dengan ID aktual & alias historis
      const lurePairs = [
        ['fake_prize', 42],
        ['job_offer_scam', 42],
        ['investment_scam', 44],
        ['parcel_scam', 44],
        ['scam_job_offer', 42],
        ['scam_investment', 44],
        ['scam_parcel', 42]
      ];
      for (const [partnerId, expectedScore] of lurePairs) {
        const res = calc.calculate([
          { id: 'money_transfer', name: 'Transfer', category: 'Permintaan Transfer Uang' },
          { id: partnerId, name: partnerId, category: 'Hadiah Palsu' }
        ]);
        assert.equal(res.score, expectedScore, `Kombinasi money_transfer + ${partnerId} salah`);
        assert.equal(res.overlapReduction, 28 + calc.getWeights()[partnerId] - expectedScore);
        assert.equal(res.synergyBonus, 0);
      }

      // 4. Kombinasi antar alias historis maupun campuran aktual + alias tanpa money_transfer
      assert.equal(
        calc.calculate([
          { id: 'scam_investment', name: 'Inv Lama', category: 'Investasi' },
          { id: 'scam_job_offer', name: 'Job Lama', category: 'Loker' }
        ]).score,
        40 // 26 + round(24 * 0.6) = 40
      );
      assert.equal(
        calc.calculate([
          { id: 'parcel_scam', name: 'Paket Baru', category: 'Ekspedisi' },
          { id: 'scam_parcel', name: 'Paket Lama', category: 'Ekspedisi' }
        ]).score,
        40 // 26 + round(24 * 0.6) = 40
      );

      // 5. Seluruh 8 ID lure_group aktif bersamaan: seluruh peringkat ke-1..ke-8 masuk breakdown & dibatasi plafon 48
      const allEightLures = calc.getOverlapGroups().lure_group.ids.map((id) => ({
        id,
        name: id,
        category: id
      }));
      const eightRes = calc.calculate(allEightLures);
      assert.equal(eightRes.breakdown.length, 8);
      assert.equal(eightRes.score, 48);
      assert.equal(eightRes.synergyBonus, 0);
    });
  });
});
