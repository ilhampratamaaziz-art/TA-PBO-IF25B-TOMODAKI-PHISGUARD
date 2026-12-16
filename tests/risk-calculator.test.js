'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { ScanResult, RiskCalculator } = require('../program/js/risk-calculator.js');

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
});
