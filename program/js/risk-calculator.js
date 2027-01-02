/**
 * PhishGuard — RiskCalculator & ScanResult
 *
 * Berisi:
 * 1. ScanResult     : Model data hasil analisis yang terenkapsulasi penuh (#private fields).
 * 2. RiskCalculator : Mesin penilaian risiko 0–100 dengan bobot terkonfigurasi,
 *                     overlap dampening, klasifikasi Low/Medium/High/Critical,
 *                     penjelasan skor risiko, dan proteksi penuh terhadap NaN/Infinity.
 */

'use strict';

/**
 * Class ScanResult
 * Merepresentasikan satu hasil pemeriksaan pesan secara terstruktur dan terenkapsulasi.
 * State internal dilindungi menggunakan private fields (#) dan defensive cloning.
 */
class ScanResult {
  static #VALID_CATEGORY_KEY_PATTERN = /^[a-z0-9-]+$/;
  static #FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
  static #INVISIBLE_CHARS_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u00AD]/g;
  static #CONTROL_CHARS_REGEX = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/g;

  #id;
  #message;
  #score;
  #category;
  #categoryKey;
  #summary;
  #indicators;
  #urls;
  #recommendations;
  #scoreBreakdown;
  #timestamp;

  /**
   * @param {Object} params
   * @param {string} [params.id]
   * @param {string} [params.message='']
   * @param {number} [params.score=0]
   * @param {string} [params.category='Low Risk']
   * @param {string} [params.categoryKey='low']
   * @param {string} [params.summary='']
   * @param {Array<Object>} [params.indicators=[]]
   * @param {Array<Object>} [params.urls=[]]
   * @param {Array<string>} [params.recommendations=[]]
   * @param {Array<Object>} [params.scoreBreakdown=[]]
   * @param {string} [params.timestamp]
   */
  constructor(params = {}) {
    if (!params || typeof params !== 'object' || Array.isArray(params)) {
      throw new TypeError('Parameter konstruktor ScanResult harus berupa objek.');
    }

    const {
      id,
      message = '',
      score = 0,
      category = 'Low Risk',
      categoryKey = 'low',
      summary = '',
      indicators = [],
      urls = [],
      recommendations = [],
      scoreBreakdown = [],
      timestamp
    } = params;

    const cleanId =
      typeof id === 'string' ? ScanResult.#stripUnsafeChars(id).trim() : '';
    this.#id =
      cleanId && !ScanResult.#FORBIDDEN_KEYS.has(cleanId)
        ? cleanId
        : ScanResult.#generateId();
    this.#message =
      typeof message === 'string'
        ? message
        : typeof message === 'symbol'
          ? ''
          : String(message ?? '');
    this.#score = ScanResult.#sanitizeScore(score);
    const cleanCategory =
      typeof category === 'string' ? ScanResult.#stripUnsafeChars(category).trim() : '';
    this.#category = cleanCategory.length > 0 ? cleanCategory : 'Low Risk';
    this.#categoryKey = ScanResult.#sanitizeCategoryKey(categoryKey);
    const rawSummary =
      typeof summary === 'string'
        ? summary
        : typeof summary === 'symbol'
          ? ''
          : String(summary ?? '');
    this.#summary = ScanResult.#stripUnsafeChars(rawSummary);
    this.#indicators = ScanResult.#cloneObjectArray(indicators);
    this.#urls = ScanResult.#cloneUrlArray(urls);
    this.#recommendations = ScanResult.#sanitizeRecommendations(recommendations);
    this.#scoreBreakdown = ScanResult.#cloneObjectArray(scoreBreakdown);
    this.#timestamp = ScanResult.#sanitizeTimestamp(timestamp);
  }

  /**
   * Menghasilkan ID unik untuk setiap hasil pemindaian.
   * @returns {string}
   */
  static #generateId() {
    if (
      typeof globalThis !== 'undefined' &&
      globalThis.crypto &&
      typeof globalThis.crypto.randomUUID === 'function'
    ) {
      return `scan_${Date.now()}_${globalThis.crypto.randomUUID().slice(0, 8)}`;
    }
    const rand = Math.random().toString(36).slice(2, 8);
    return `scan_${Date.now()}_${rand}`;
  }

  /**
   * Memastikan skor selalu bilangan bulat finite dalam rentang 0–100.
   * Mencegah nilai NaN, Infinity, atau -Infinity.
   * @param {unknown} value
   * @returns {number}
   */
  static #sanitizeScore(value) {
    if (typeof value !== 'number' && typeof value !== 'string') {
      return 0;
    }
    if (typeof value === 'string' && !value.trim()) {
      return 0;
    }
    const numeric = Number(value);
    if (!Number.isFinite(numeric)) {
      return 0;
    }
    const clamped = Math.min(100, Math.max(0, Math.round(numeric)));
    return clamped === 0 ? 0 : clamped;
  }

  /**
   * Memastikan categoryKey hanya mengandung karakter aman untuk class CSS.
   * @param {unknown} key
   * @returns {string}
   */
  static #sanitizeCategoryKey(key) {
    if (typeof key !== 'string') return 'low';
    const normalized = key.trim().toLowerCase();
    return ScanResult.#VALID_CATEGORY_KEY_PATTERN.test(normalized) ? normalized : 'low';
  }

  /**
   * Memvalidasi dan menormalkan timestamp agar selalu ISO date string yang valid.
   * @param {unknown} value
   * @returns {string}
   */
  static #sanitizeTimestamp(value) {
    if (typeof value === 'number' && Number.isFinite(value)) {
      const fromEpoch = new Date(value);
      if (!Number.isNaN(fromEpoch.getTime())) {
        return fromEpoch.toISOString();
      }
    }
    if (typeof value === 'string' && value.trim().length > 0) {
      const trimmed = value.trim();
      const parsed = Date.parse(trimmed);
      if (!Number.isNaN(parsed)) {
        return new Date(parsed).toISOString();
      }
    }
    return new Date().toISOString();
  }

  static #cloneSafeValue(value) {
    if (value === null || value === undefined || typeof value !== 'object') {
      return typeof value === 'function' || typeof value === 'symbol' ? undefined : value;
    }
    if (Array.isArray(value)) {
      return value
        .map((item) => ScanResult.#cloneSafeValue(item))
        .filter((item) => item !== undefined);
    }
    return ScanResult.#cloneSafeObject(value);
  }

  /**
   * Menyalin objek polos secara aman tanpa membawa properti berbahaya (__proto__, constructor).
   * @param {Object} source
   * @returns {Object}
   */
  static #cloneSafeObject(source) {
    const clean = {};
    for (const key of Object.keys(source)) {
      if (ScanResult.#FORBIDDEN_KEYS.has(key)) {
        continue;
      }
      const clonedVal = ScanResult.#cloneSafeValue(source[key]);
      if (clonedVal !== undefined) {
        clean[key] = clonedVal;
      }
    }
    return clean;
  }

  static #stripUnsafeChars(text) {
    if (typeof text !== 'string') return '';
    return text
      .replace(ScanResult.#INVISIBLE_CHARS_REGEX, '')
      .replace(ScanResult.#CONTROL_CHARS_REGEX, '');
  }

  static #sanitizeRecommendations(list) {
    if (!Array.isArray(list)) return [];
    const seen = new Set();
    const out = [];
    for (const item of list) {
      if (item === null || item === undefined || typeof item === 'symbol') continue;
      const clean = ScanResult.#stripUnsafeChars(String(item)).trim();
      if (!clean) continue;
      const key = clean.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        out.push(clean);
      }
    }
    return out;
  }

  /**
   * Menyalin array berisi objek secara defensif.
   * @param {unknown} list
   * @returns {Array<Object>}
   */
  static #cloneObjectArray(list) {
    if (!Array.isArray(list)) return [];
    return list
      .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
      .map((item) => ScanResult.#cloneSafeObject(item));
  }

  /**
   * Menyalin array inspeksi URL beserta array flags internalnya.
   * @param {unknown} list
   * @returns {Array<Object>}
   */
  static #cloneUrlArray(list) {
    if (!Array.isArray(list)) return [];
    return list
      .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
      .map((item) => {
        const cloned = ScanResult.#cloneSafeObject(item);
        cloned.flags = ScanResult.#cloneObjectArray(item.flags);
        return cloned;
      });
  }

  get id() {
    return this.#id;
  }

  get message() {
    return this.#message;
  }

  get score() {
    return this.#score;
  }

  get category() {
    return this.#category;
  }

  get categoryKey() {
    return this.#categoryKey;
  }

  get summary() {
    return this.#summary;
  }

  get indicators() {
    return ScanResult.#cloneObjectArray(this.#indicators);
  }

  get urls() {
    return ScanResult.#cloneUrlArray(this.#urls);
  }

  get recommendations() {
    return [...this.#recommendations];
  }

  get scoreBreakdown() {
    return ScanResult.#cloneObjectArray(this.#scoreBreakdown);
  }

  get timestamp() {
    return this.#timestamp;
  }

  /**
   * Mengonversi instance ScanResult menjadi objek JSON standar untuk penyimpanan.
   * @returns {Object}
   */
  toJSON() {
    return {
      id: this.#id,
      message: this.#message,
      score: this.#score,
      category: this.#category,
      categoryKey: this.#categoryKey,
      summary: this.#summary,
      indicators: this.indicators,
      urls: this.urls,
      recommendations: this.recommendations,
      scoreBreakdown: this.scoreBreakdown,
      timestamp: this.#timestamp
    };
  }

  /**
   * Merekonstruksi instance ScanResult dari objek data tersimpan dengan validasi skema.
   * @param {Object} data
   * @returns {ScanResult}
   */
  static fromJSON(data) {
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      throw new Error('Data ScanResult tidak valid: harus berupa objek.');
    }
    if (typeof data.message !== 'string') {
      throw new Error('Data ScanResult tidak valid: properti message harus berupa string.');
    }
    if (typeof data.score !== 'number' || !Number.isFinite(data.score)) {
      throw new Error('Data ScanResult tidak valid: properti score harus berupa angka finite.');
    }
    return new ScanResult(data);
  }
}

/**
 * Class RiskCalculator
 * Menghitung skor risiko (0–100) dari daftar indikator deteksi secara deterministik.
 *
 * Rasional Bobot:
 * - Pencurian kredensial langsung & spoofing domain (34–45) berdampak langsung
 *   pada pengambilalihan akun sehingga berbobot tinggi.
 * - Manipulasi rekayasa sosial (24–28) berbobot menengah-tinggi.
 * - Sinyal pendukung seperti HTTP-only atau shortener (12–20) berbobot rendah-menengah
 *   agar tidak memicu alarm berlebihan saat berdiri sendiri.
 */
class RiskCalculator {
  static #FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
  static #CONTROL_OR_INVISIBLE_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u00AD\x00-\x1F\x7F]+/g;
  static #THREAT_DIMENSIONS = new Map([
    // Dimensi 1: Pencurian kredensial & data sensitif (OTPDetector)
    ['otp_request', 'dimension:credential'],
    ['credential_request', 'dimension:credential'],
    ['personal_info_request', 'dimension:credential'],

    // Dimensi 2: Indikasi tautan & domain mencurigakan (URLDetector)
    ['url_brand_lookalike', 'dimension:url'],
    ['url_ip_address', 'dimension:url'],
    ['url_homograph', 'dimension:url'],
    ['url_suspicious_pattern', 'dimension:url'],
    ['url_excessive_subdomains', 'dimension:url'],
    ['url_shortener', 'dimension:url'],
    ['url_http_only', 'dimension:url'],

    // Dimensi 3: Rekayasa sosial, ancaman, & umpan penipuan (ScamDetector + alias lama)
    ['account_threat', 'dimension:social_scam'],
    ['fake_prize', 'dimension:social_scam'],
    ['money_transfer', 'dimension:social_scam'],
    ['social_engineering', 'dimension:social_scam'],
    ['job_offer_scam', 'dimension:social_scam'],
    ['investment_scam', 'dimension:social_scam'],
    ['parcel_scam', 'dimension:social_scam'],
    ['scam_job_offer', 'dimension:social_scam'],
    ['scam_investment', 'dimension:social_scam'],
    ['scam_parcel', 'dimension:social_scam'],

    // Dimensi 4: Berkas / lampiran berbahaya
    ['malicious_attachment', 'dimension:attachment']
  ]);

  #weights;
  #overlapGroups;
  #overlapGroupIdSets;
  #categories;

  /**
   * @param {Object<string, number>} [customWeights={}] - Override bobot indikator opsional
   */
  constructor(customWeights = {}) {
    this.#weights = {
      // Kredensial & data sensitif (OTPDetector)
      otp_request: 45,
      credential_request: 42,
      personal_info_request: 26,

      // Pola penipuan sosial (ScamDetector + alias kompatibilitas mundur)
      malicious_attachment: 34,
      money_transfer: 28,
      account_threat: 26,
      social_engineering: 26,
      investment_scam: 26,
      parcel_scam: 26,
      fake_prize: 24,
      job_offer_scam: 24,
      // Alias historis untuk kompatibilitas mundur
      scam_investment: 26,
      scam_job_offer: 24,
      scam_parcel: 24,
      impersonation: 20,
      urgency_pressure: 18,

      // Karakteristik URL (URLDetector — indikasi lokal tanpa klaim berbahaya mutlak)
      url_brand_lookalike: 34,
      url_ip_address: 28,
      url_homograph: 28,
      url_suspicious_pattern: 20,
      url_excessive_subdomains: 16,
      url_shortener: 15,
      url_http_only: 12
    };

    if (customWeights !== undefined && customWeights !== null) {
      if (typeof customWeights !== 'object' || Array.isArray(customWeights)) {
        throw new TypeError('customWeights harus berupa objek key-value bobot indikator.');
      }
      for (const [key, val] of Object.entries(customWeights)) {
        this.setWeight(key, val);
      }
    }

    // Grup overlap mencegah penghitungan ganda berlebihan saat indikator semakna muncul bersamaan
    this.#overlapGroups = {
      credential_group: {
        ids: ['otp_request', 'credential_request', 'personal_info_request'],
        multipliers: [1.0, 0.55, 0.3],
        maxContribution: 60
      },
      url_group: {
        ids: [
          'url_brand_lookalike',
          'url_ip_address',
          'url_homograph',
          'url_suspicious_pattern',
          'url_excessive_subdomains',
          'url_shortener',
          'url_http_only'
        ],
        multipliers: [1.0, 0.5, 0.4, 0.25, 0.15, 0.1, 0.1],
        maxContribution: 52
      },
      lure_group: {
        ids: [
          'money_transfer',
          'fake_prize',
          'investment_scam',
          'job_offer_scam',
          'parcel_scam',
          'scam_investment',
          'scam_job_offer',
          'scam_parcel'
        ],
        // Peringkat ke-1..ke-8 saat anggota grup aktif bersamaan (diurutkan bobot tertinggi dulu)
        multipliers: [1.0, 0.6, 0.5, 0.4, 0.4, 0.1, 0.1, 0.1],
        maxContribution: 48
      },
      social_pressure_group: {
        ids: ['social_engineering', 'account_threat'],
        multipliers: [1.0, 0.6],
        maxContribution: 44
      }
    };

    this.#overlapGroupIdSets = new Map(
      Object.entries(this.#overlapGroups).map(([name, group]) => [name, new Set(group.ids)])
    );

    // Klasifikasi 4 tingkat risiko standar: Low, Medium, High, Critical
    this.#categories = [
      { min: 0, max: 24, level: 'Low', label: 'Low Risk', key: 'low' },
      { min: 25, max: 54, level: 'Medium', label: 'Medium Risk', key: 'medium' },
      { min: 55, max: 79, level: 'High', label: 'High Risk', key: 'high' },
      { min: 80, max: 100, level: 'Critical', label: 'Critical Risk', key: 'critical' }
    ];
  }

  /**
   * Mengembalikan salinan bobot indikator saat ini (Encapsulation).
   * @returns {Object<string, number>}
   */
  getWeights() {
    return { ...this.#weights };
  }

  /**
   * Mengembalikan salinan definisi klasifikasi Low, Medium, High, Critical.
   * @returns {Array<{ min: number, max: number, level: string, label: string, key: string }>}
   */
  getCategories() {
    return this.#categories.map((category) => ({ ...category }));
  }

  /**
   * Mengembalikan salinan konfigurasi grup overlap beserta daftar ID dan multiplier (Encapsulation).
   * @returns {Object<string, { ids: Array<string>, multipliers: Array<number>, maxContribution: number }>}
   */
  getOverlapGroups() {
    const copy = {};
    for (const [groupName, group] of Object.entries(this.#overlapGroups)) {
      copy[groupName] = {
        ids: [...group.ids],
        multipliers: [...group.multipliers],
        maxContribution: group.maxContribution
      };
    }
    return copy;
  }

  /**
   * Mengatur bobot indikator dengan validasi ketat (0–100, finite, anti-prototype pollution).
   * @param {string} indicatorId
   * @param {number} weight
   */
  setWeight(indicatorId, weight) {
    if (typeof indicatorId !== 'string' || !indicatorId.trim()) {
      throw new TypeError('ID indikator harus berupa string non-kosong.');
    }
    const cleanId = indicatorId.trim();
    if (/[\x00-\x1F\x7F]/.test(cleanId)) {
      throw new TypeError('ID indikator tidak boleh mengandung karakter kontrol.');
    }
    if (RiskCalculator.#FORBIDDEN_KEYS.has(cleanId)) {
      throw new Error(`ID indikator "${cleanId}" tidak diizinkan.`);
    }
    if (
      (typeof weight !== 'number' && typeof weight !== 'string') ||
      (typeof weight === 'string' && !weight.trim())
    ) {
      throw new RangeError('Bobot indikator harus berupa angka valid antara 0 dan 100.');
    }
    const numeric = Number(weight);
    if (!Number.isFinite(numeric) || numeric < 0 || numeric > 100) {
      throw new RangeError('Bobot indikator harus berada di antara 0 dan 100.');
    }
    const rounded = Math.round(numeric);
    this.#weights[cleanId] = rounded === 0 ? 0 : rounded;
  }

  /**
   * Mendapatkan bobot efektif yang aman (tidak pernah NaN atau Infinity).
   * @param {Object} indicator
   * @returns {number}
   */
  getWeightFor(indicator) {
    if (indicator && typeof indicator === 'object' && !Array.isArray(indicator)) {
      const cleanId = typeof indicator.id === 'string' ? indicator.id.trim() : '';
      if (
        cleanId &&
        !RiskCalculator.#FORBIDDEN_KEYS.has(cleanId) &&
        Object.prototype.hasOwnProperty.call(this.#weights, cleanId)
      ) {
        return this.#weights[cleanId];
      }
      const rawWeight = indicator.weight;
      if (typeof rawWeight === 'number' && Number.isFinite(rawWeight)) {
        const clamped = Math.min(100, Math.max(0, Math.round(rawWeight)));
        return clamped === 0 ? 0 : clamped;
      }
    }
    return 10;
  }

  /**
   * Mengklasifikasikan skor 0–100 ke tingkat Low, Medium, High, atau Critical.
   * @param {number} score
   * @returns {{ level: string, label: string, key: string }}
   */
  classifyScore(score) {
    const rawSafe =
      typeof score === 'number' && Number.isFinite(score)
        ? Math.min(100, Math.max(0, Math.round(score)))
        : 0;
    const safeScore = rawSafe === 0 ? 0 : rawSafe;
    const found = this.#categories.find((c) => safeScore >= c.min && safeScore <= c.max);
    return found
      ? { level: found.level, label: found.label, key: found.key }
      : { level: 'Low', label: 'Low Risk', key: 'low' };
  }

  /**
   * Menghitung skor risiko akhir dan penjelasan terstruktur dari daftar indikator.
   * Menjamin hasil konsisten (order-independent) serta bebas NaN / Infinity.
   * @param {Array<Object>} [indicators=[]]
   * @returns {Object}
   */
  calculate(indicators = []) {
    const emptyClassification = this.classifyScore(0);
    if (!Array.isArray(indicators) || indicators.length === 0) {
      return {
        score: 0,
        riskLevel: emptyClassification.level,
        category: emptyClassification.label,
        categoryKey: emptyClassification.key,
        summary:
          'Tidak ditemukan pola penipuan yang mencolok berdasarkan aturan deteksi lokal saat ini. Tetap pastikan keaslian pengirim sebelum bertindak.',
        explanation:
          'Skor 0/100 (Low): tidak ada indikator risiko yang terpicu oleh aturan deteksi lokal.',
        breakdown: [],
        synergyBonus: 0,
        totalBaseWeight: 0,
        overlapReduction: 0
      };
    }

    // Deduplikasi deterministik berdasarkan id dan simpan bobot tertinggi
    const uniqueMap = new Map();
    for (const item of indicators) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      if (typeof item.id !== 'string' || !item.id.trim()) continue;

      const cleanId = item.id.replace(RiskCalculator.#CONTROL_OR_INVISIBLE_REGEX, '').trim();
      if (!cleanId || RiskCalculator.#FORBIDDEN_KEYS.has(cleanId)) continue;

      const rawName =
        typeof item.name === 'string'
          ? item.name.replace(RiskCalculator.#CONTROL_OR_INVISIBLE_REGEX, '').trim()
          : '';
      const cleanName = rawName || cleanId;
      const baseWeight = this.getWeightFor({ ...item, id: cleanId });
      const existing = uniqueMap.get(cleanId);
      if (
        !existing ||
        baseWeight > existing.baseWeight ||
        (baseWeight === existing.baseWeight && cleanName.localeCompare(existing.name) < 0)
      ) {
        uniqueMap.set(cleanId, {
          ...item,
          id: cleanId,
          name: cleanName,
          baseWeight
        });
      }
    }

    // Urutkan agar hasil identik tidak bergantung pada urutan masukan detector
    const uniqueIndicators = Array.from(uniqueMap.values()).sort(
      (a, b) => b.baseWeight - a.baseWeight || a.id.localeCompare(b.id)
    );

    if (uniqueIndicators.length === 0) {
      return {
        score: 0,
        riskLevel: emptyClassification.level,
        category: emptyClassification.label,
        categoryKey: emptyClassification.key,
        summary:
          'Tidak ditemukan indikator valid pada masukan yang diberikan. Tetap verifikasi keaslian pengirim secara manual.',
        explanation:
          'Skor 0/100 (Low): tidak ada indikator valid yang dapat dihitung.',
        breakdown: [],
        synergyBonus: 0,
        totalBaseWeight: 0,
        overlapReduction: 0
      };
    }

    const assignedIds = new Set();
    const breakdown = [];
    let totalScore = 0;
    let totalBaseWeight = 0;

    // 1. Evaluasi grup indikator tumpang tindih dengan overlap dampening
    for (const [groupName, group] of Object.entries(this.#overlapGroups)) {
      const groupIdSet = this.#overlapGroupIdSets.get(groupName);
      // uniqueIndicators sudah terurut berdasarkan baseWeight menurun & id naik
      const members = uniqueIndicators.filter((ind) => groupIdSet.has(ind.id));

      if (members.length === 0) continue;

      let groupRunningTotal = 0;
      members.forEach((ind, index) => {
        assignedIds.add(ind.id);
        totalBaseWeight += ind.baseWeight;

        const factor = group.multipliers[index] ?? 0.1;
        const rawContribution = Math.round(ind.baseWeight * factor);
        const remainingCap = Math.max(0, group.maxContribution - groupRunningTotal);
        const applied = Math.min(rawContribution, remainingCap);
        groupRunningTotal += applied;

        let note = 'Bobot penuh';
        if (applied < rawContribution) {
          note = `Dibatasi plafon grup (maks ${group.maxContribution} poin)`;
        } else if (factor < 1) {
          note = `Disesuaikan (${Math.round(factor * 100)}%) untuk mencegah penghitungan ganda`;
        }

        breakdown.push({
          id: ind.id,
          label: ind.name,
          baseWeight: ind.baseWeight,
          appliedWeight: applied,
          note
        });
      });

      totalScore += groupRunningTotal;
    }

    // 2. Indikator di luar grup overlap mendapat bobot penuh
    for (const ind of uniqueIndicators) {
      if (assignedIds.has(ind.id)) continue;
      totalBaseWeight += ind.baseWeight;
      totalScore += ind.baseWeight;

      breakdown.push({
        id: ind.id,
        label: ind.name,
        baseWeight: ind.baseWeight,
        appliedWeight: ind.baseWeight,
        note: 'Bobot penuh'
      });
    }

    const scoreBeforeSynergy = totalScore;
    const overlapReduction = Math.max(0, totalBaseWeight - scoreBeforeSynergy);

    // 3. Bonus sinergi lintas dimensi ancaman berbeda (bukan sekadar variasi sub-kategori scam yang sama)
    const distinctThreatDimensions = new Set(
      uniqueIndicators
        .map((ind) => RiskCalculator.#resolveThreatDimension(ind))
        .filter(Boolean)
    );

    let synergyBonus = 0;
    if (distinctThreatDimensions.size >= 4) {
      synergyBonus = 12;
    } else if (distinctThreatDimensions.size === 3) {
      synergyBonus = 8;
    } else if (
      distinctThreatDimensions.size === 2 &&
      uniqueIndicators.some((i) => i.id === 'otp_request' || i.id === 'credential_request')
    ) {
      synergyBonus = 6;
    }

    if (synergyBonus > 0) {
      totalScore += synergyBonus;
      breakdown.push({
        id: 'multi_indicator_synergy',
        label: `Kombinasi ${distinctThreatDimensions.size} dimensi ancaman berbeda`,
        baseWeight: synergyBonus,
        appliedWeight: synergyBonus,
        note: 'Penguat risiko lintas dimensi ancaman'
      });
    }

    const safeTotal = Number.isFinite(totalScore) ? totalScore : 0;
    const clampedScore = Math.min(100, Math.max(0, Math.round(safeTotal)));
    const finalScore = clampedScore === 0 ? 0 : clampedScore;
    const { level, label, key } = this.classifyScore(finalScore);
    const summary = this.#buildSummary(finalScore, key, uniqueIndicators.length);
    const explanation = this.#buildExplanation({
      finalScore,
      level,
      indicatorCount: uniqueIndicators.length,
      totalBaseWeight,
      overlapReduction,
      synergyBonus,
      rawTotal: Math.round(safeTotal)
    });

    return {
      score: finalScore,
      riskLevel: level,
      category: label,
      categoryKey: key,
      summary,
      explanation,
      breakdown,
      synergyBonus,
      totalBaseWeight,
      overlapReduction
    };
  }

  /**
   * Memetakan indikator ke dimensi ancaman yang sebenarnya (credential, url, social_scam, attachment)
   * agar variasi sub-kategori dalam satu jenis ancaman tidak menggandakan bonus sinergi.
   * Indikator kustom/historis tetap memakai kategori ter-normalisasi sebagai dimensi fallback.
   * @param {Object} indicator
   * @returns {string}
   */
  static #resolveThreatDimension(indicator) {
    if (indicator && typeof indicator.id === 'string') {
      const mapped = RiskCalculator.#THREAT_DIMENSIONS.get(indicator.id);
      if (mapped) {
        return mapped;
      }
    }
    const rawCategory =
      indicator && typeof indicator.category === 'string'
        ? indicator.category.trim().toLowerCase()
        : '';
    return rawCategory ? `custom:${rawCategory}` : '';
  }

  /**
   * Menyusun ringkasan hasil risiko dalam bahasa yang jujur dan mudah dipahami.
   * @param {number} score
   * @param {string} categoryKey
   * @param {number} indicatorCount
   * @returns {string}
   */
  #buildSummary(score, categoryKey, indicatorCount) {
    switch (categoryKey) {
      case 'critical':
        return `Terdeteksi ${indicatorCount} indikator risiko kritis (skor ${score}/100) yang sangat identik dengan pola penipuan atau phishing. Jangan mengklik tautan atau membagikan data apa pun sebelum memverifikasi melalui kanal resmi.`;
      case 'high':
        return `Terdeteksi ${indicatorCount} indikator risiko tinggi (skor ${score}/100). Pesan memuat sinyal penipuan yang kuat—verifikasi informasi langsung lewat aplikasi atau situs resmi sebelum bertindak.`;
      case 'medium':
        return `Terdeteksi ${indicatorCount} indikator risiko sedang (skor ${score}/100). Terdapat beberapa elemen yang patut dicurigai dan perlu diperiksa ulang secara cermat sebelum merespons.`;
      default:
        return `Terdeteksi ${indicatorCount} indikator berisiko rendah (skor ${score}/100). Meski tergolong rendah menurut aturan lokal saat ini, tetap waspada terhadap pengirim yang tidak dikenal.`;
    }
  }

  /**
   * Menyusun penjelasan transparan mengenai bagaimana skor akhir dihitung.
   * @param {Object} stats
   * @returns {string}
   */
  #buildExplanation({
    finalScore,
    level,
    indicatorCount,
    totalBaseWeight,
    overlapReduction,
    synergyBonus,
    rawTotal
  }) {
    const parts = [
      `Skor ${finalScore}/100 (${level}) dihitung dari ${indicatorCount} indikator unik dengan total bobot dasar ${totalBaseWeight} poin`
    ];
    if (overlapReduction > 0) {
      parts.push(`dikurangi ${overlapReduction} poin penyesuaian overlap`);
    }
    if (synergyBonus > 0) {
      parts.push(`ditambah ${synergyBonus} poin bonus sinergi lintas kategori`);
    }
    if (rawTotal > 100) {
      parts.push(`lalu dibatasi maksimum 100 poin (total mentah ${rawTotal})`);
    }
    return `${parts.join(', ')}.`;
  }
}

// Kompatibilitas browser (global) dan Node.js (untuk automated unit testing)
if (typeof window !== 'undefined') {
  window.ScanResult = ScanResult;
  window.RiskCalculator = RiskCalculator;
}
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { ScanResult, RiskCalculator };
}
