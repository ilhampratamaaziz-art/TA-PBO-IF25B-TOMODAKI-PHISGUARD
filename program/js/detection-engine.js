/**
 * PhishGuard — DetectionEngine Orchestrator
 *
 * Pusat orkestrasi analisis lokal PhishGuard yang menggabungkan:
 * - Validasi input teks konsisten dengan BaseDetector
 * - Eksekusi terisolasi dan polimorfik seluruh detector (OTPDetector, URLDetector, ScamDetector)
 * - Pengambilan data URL terstruktur dari URLDetector tanpa request jaringan
 * - Deduplikasi dan pengurutan indikator secara deterministik
 * - Penilaian risiko lewat RiskCalculator dan pembungkusan hasil dalam ScanResult
 */

'use strict';

/**
 * Mengatasi dependensi kelas secara aman baik di lingkungan Node.js maupun browser (global/window).
 * Tidak menimpa dependensi yang sudah disuntikkan melalui opsi konstruktor.
 * @returns {Object}
 */
function resolveDetectionDependencies() {
  const globalScope =
    typeof globalThis !== 'undefined'
      ? globalThis
      : typeof window !== 'undefined'
        ? window
        : {};
  const windowScope = typeof window !== 'undefined' ? window : globalScope;

  let detectorModule = null;
  let riskModule = null;

  if (typeof module !== 'undefined' && module.exports && typeof require === 'function') {
    try {
      detectorModule = require('./detector.js');
    } catch {
      detectorModule = null;
    }
    try {
      riskModule = require('./risk-calculator.js');
    } catch {
      riskModule = null;
    }
  }

  return {
    BaseDetector:
      windowScope.BaseDetector ||
      globalScope.BaseDetector ||
      (detectorModule && detectorModule.BaseDetector) ||
      null,
    OTPDetector:
      windowScope.OTPDetector ||
      globalScope.OTPDetector ||
      (detectorModule && detectorModule.OTPDetector) ||
      null,
    URLDetector:
      windowScope.URLDetector ||
      globalScope.URLDetector ||
      (detectorModule && detectorModule.URLDetector) ||
      null,
    ScamDetector:
      windowScope.ScamDetector ||
      globalScope.ScamDetector ||
      (detectorModule && detectorModule.ScamDetector) ||
      null,
    RiskCalculator:
      windowScope.RiskCalculator ||
      globalScope.RiskCalculator ||
      (riskModule && riskModule.RiskCalculator) ||
      null,
    ScanResult:
      windowScope.ScanResult ||
      globalScope.ScanResult ||
      (riskModule && riskModule.ScanResult) ||
      null
  };
}

/**
 * Class DetectionEngine
 * Orkestrator deteksi phishing lokal yang mendukung Dependency Injection,
 * isolasi error per detector, deduplikasi indikator, dan keluaran ScanResult terstandar.
 */
class DetectionEngine {
  static DEFAULT_MAX_LENGTH = 5000;
  static VALID_SEVERITIES = Object.freeze(['Low', 'Medium', 'High', 'Critical']);
  static #SEVERITY_RANK = Object.freeze({
    Low: 1,
    Medium: 2,
    High: 3,
    Critical: 4
  });
  static #FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
  static #INVISIBLE_CHARS_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u00AD]/g;
  static #CONTROL_CHARS_REGEX = /[\x00-\x1F\x7F]+/g;
  static #NON_WHITESPACE_CONTROL_CHARS_REGEX = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/g;

  #detectors;
  #riskCalculator;
  #ScanResultClass;
  #maxLength;
  #throwOnDetectorError;
  #onError;
  #lastErrors;

  /**
   * @param {Object} [options={}]
   * @param {Array<Object>} [options.detectors] - Daftar detector (default: OTPDetector, URLDetector, ScamDetector)
   * @param {Object} [options.riskCalculator] - Instance RiskCalculator (opsional, untuk DI)
   * @param {Function} [options.ScanResultClass] - Konstruktor ScanResult opsional (untuk DI)
   * @param {number} [options.maxLength=5000] - Batas maksimum panjang pesan (>= 1)
   * @param {boolean} [options.throwOnDetectorError=false] - Jika true, analyze() melempar error segera saat salah satu detector gagal
   * @param {Function|null} [options.onError=null] - Callback opsional (errorInfo) ketika suatu detector mengalami kegagalan
   */
  constructor(options = {}) {
    if (options !== undefined && options !== null && (typeof options !== 'object' || Array.isArray(options))) {
      throw new TypeError('Opsi konfigurasi DetectionEngine harus berupa objek.');
    }

    const opts = options || {};
    const deps = resolveDetectionDependencies();
    const defaultMaxLength =
      deps.BaseDetector && Number.isInteger(deps.BaseDetector.DEFAULT_MAX_LENGTH)
        ? deps.BaseDetector.DEFAULT_MAX_LENGTH
        : DetectionEngine.DEFAULT_MAX_LENGTH;

    const resolvedMaxLength = opts.maxLength !== undefined ? opts.maxLength : defaultMaxLength;
    if (!Number.isInteger(resolvedMaxLength) || resolvedMaxLength < 1) {
      throw new RangeError('maxLength DetectionEngine harus berupa bilangan bulat positif (>= 1).');
    }

    if (opts.throwOnDetectorError !== undefined && typeof opts.throwOnDetectorError !== 'boolean') {
      throw new TypeError('Opsi throwOnDetectorError harus berupa boolean.');
    }

    if (opts.onError !== undefined && opts.onError !== null && typeof opts.onError !== 'function') {
      throw new TypeError('Opsi onError harus berupa fungsi callback atau null.');
    }

    const resolvedScanResultClass = opts.ScanResultClass || deps.ScanResult;
    if (typeof resolvedScanResultClass !== 'function') {
      throw new Error('ScanResult tidak ditemukan. Pastikan risk-calculator.js dimuat sebelum DetectionEngine.');
    }

    let resolvedCalculator = opts.riskCalculator;
    if (resolvedCalculator !== undefined && resolvedCalculator !== null) {
      if (typeof resolvedCalculator !== 'object' || typeof resolvedCalculator.calculate !== 'function') {
        throw new TypeError('riskCalculator harus berupa objek yang menyediakan metode calculate(indicators).');
      }
    } else {
      if (typeof deps.RiskCalculator !== 'function') {
        throw new Error('RiskCalculator tidak ditemukan. Pastikan risk-calculator.js dimuat sebelum DetectionEngine.');
      }
      resolvedCalculator = new deps.RiskCalculator();
    }

    let resolvedDetectors;
    if (opts.detectors !== undefined) {
      if (!Array.isArray(opts.detectors)) {
        throw new TypeError('Opsi detectors pada DetectionEngine harus berupa array.');
      }
      if (opts.detectors.length === 0) {
        throw new RangeError('DetectionEngine membutuhkan minimal satu detector.');
      }
      resolvedDetectors = DetectionEngine.#validateAndDeduplicateDetectors(opts.detectors);
    } else {
      if (
        typeof deps.OTPDetector !== 'function' ||
        typeof deps.URLDetector !== 'function' ||
        typeof deps.ScamDetector !== 'function'
      ) {
        throw new Error(
          'Detector bawaan (OTPDetector, URLDetector, ScamDetector) tidak ditemukan. Pastikan detector.js dimuat terlebih dahulu.'
        );
      }
      resolvedDetectors = [
        new deps.OTPDetector({ maxLength: resolvedMaxLength }),
        new deps.URLDetector({ maxLength: resolvedMaxLength }),
        new deps.ScamDetector({ maxLength: resolvedMaxLength })
      ];
    }

    this.#detectors = resolvedDetectors;
    this.#riskCalculator = resolvedCalculator;
    this.#ScanResultClass = resolvedScanResultClass;
    this.#maxLength = resolvedMaxLength;
    this.#throwOnDetectorError = Boolean(opts.throwOnDetectorError);
    this.#onError = opts.onError || null;
    this.#lastErrors = [];
  }

  /**
   * Memvalidasi kontrak minimal setiap detector dan memastikan instance yang sama tidak didaftarkan dua kali.
   * @param {Array<Object>} detectors
   * @returns {Array<Object>}
   */
  static #validateAndDeduplicateDetectors(detectors) {
    const seenInstances = new Set();
    const uniqueDetectors = [];

    for (const detector of detectors) {
      if (
        !detector ||
        typeof detector !== 'object' ||
        (typeof detector.execute !== 'function' &&
          typeof detector.detect !== 'function' &&
          typeof detector.analyzeMessage !== 'function')
      ) {
        throw new TypeError(
          'Setiap detector harus berupa objek valid dengan metode execute(), detect(), atau analyzeMessage().'
        );
      }
      if (!seenInstances.has(detector)) {
        seenInstances.add(detector);
        uniqueDetectors.push(detector);
      }
    }

    return uniqueDetectors;
  }

  static #sanitizeLabel(value) {
    if (typeof value !== 'string') return '';
    return value
      .replace(DetectionEngine.#INVISIBLE_CHARS_REGEX, '')
      .replace(DetectionEngine.#CONTROL_CHARS_REGEX, ' ')
      .trim()
      .slice(0, 80);
  }

  /**
   * Mengambil nama detector yang dapat dibaca untuk pelaporan dan diagnostik.
   * @param {Object} detector
   * @param {number} index
   * @returns {string}
   */
  static #resolveDetectorName(detector, index) {
    if (detector && typeof detector.getName === 'function') {
      try {
        const clean = DetectionEngine.#sanitizeLabel(detector.getName());
        if (clean) {
          return clean;
        }
      } catch {
        // Fallback ke nama konstruktor jika getter gagal
      }
    }
    if (detector && detector.constructor && detector.constructor.name && detector.constructor.name !== 'Object') {
      const ctorClean = DetectionEngine.#sanitizeLabel(detector.constructor.name);
      if (ctorClean) {
        return ctorClean;
      }
    }
    return `Detector#${index + 1}`;
  }

  /**
   * Mengambil kategori default detector secara aman.
   * @param {Object} detector
   * @returns {string}
   */
  static #resolveDetectorCategory(detector) {
    if (detector && typeof detector.getCategory === 'function') {
      try {
        const clean = DetectionEngine.#sanitizeLabel(detector.getCategory());
        if (clean) {
          return clean;
        }
      } catch {
        // Fallback ke kategori umum
      }
    }
    return 'Umum';
  }

  /**
   * Mengembalikan salinan defensif daftar nama detector yang terdaftar.
   * @returns {Array<string>}
   */
  getDetectorNames() {
    return this.#detectors.map((detector, idx) =>
      DetectionEngine.#resolveDetectorName(detector, idx)
    );
  }

  /**
   * Mengembalikan batas maksimum panjang input pesan.
   * @returns {number}
   */
  getMaxLength() {
    return this.#maxLength;
  }

  /**
   * Mengembalikan salinan defensif daftar error detector dari eksekusi pemindaian terakhir.
   * Mutasi array atau objek hasil tidak memengaruhi state internal engine.
   * @returns {Array<{ detector: string, errorType: string, message: string }>}
   */
  getLastErrors() {
    return this.#lastErrors.map((entry) => ({
      detector: entry.detector,
      errorType: entry.errorType,
      message: entry.message
    }));
  }

  /**
   * Memvalidasi input teks secara konsisten dengan BaseDetector tanpa mengubah konteks kalimat/baris baru.
   * @param {unknown} message
   * @returns {{ valid: boolean, normalized: string, error?: string, errorType?: 'type'|'empty'|'length' }}
   */
  validateInput(message) {
    if (typeof message !== 'string') {
      return {
        valid: false,
        normalized: '',
        errorType: 'type',
        error: 'Input pesan harus berupa string yang valid.'
      };
    }

    if (message.length > this.#maxLength) {
      return {
        valid: false,
        normalized: '',
        errorType: 'length',
        error: `Pesan melebihi batas maksimum (${this.#maxLength} karakter).`
      };
    }

    const cleaned = message
      .replace(DetectionEngine.#INVISIBLE_CHARS_REGEX, '')
      .replace(DetectionEngine.#NON_WHITESPACE_CONTROL_CHARS_REGEX, '')
      .trim();
    if (!cleaned) {
      return {
        valid: false,
        normalized: '',
        errorType: 'empty',
        error: 'Input pesan tidak boleh kosong.'
      };
    }

    return {
      valid: true,
      normalized: cleaned
    };
  }

  /**
   * Menjalankan analisis lengkap dan mengembalikan instance ScanResult.
   * Melempar TypeError / RangeError bila input pesan tidak valid.
   * Bila throwOnDetectorError=true, langsung melempar error ketika salah satu detector gagal.
   * Bila semua detector gagal, melempar Error agar kegagalan sistem tidak dianggap hasil aman.
   * @param {string} message
   * @returns {ScanResult}
   */
  analyze(message) {
    const check = this.validateInput(message);
    if (!check.valid) {
      this.#lastErrors = [];
      if (check.errorType === 'type') {
        throw new TypeError(check.error);
      }
      throw new RangeError(check.error);
    }

    const pipeline = this.#runPipeline(check.normalized, {
      failFastOnDetectorError: this.#throwOnDetectorError
    });

    if (pipeline.status === 'failed') {
      throw new Error(
        `Seluruh detector gagal memproses pesan (${pipeline.errors
          .map((e) => `${e.detector}: ${e.message}`)
          .join('; ')}).`
      );
    }

    return pipeline.result;
  }

  /**
   * Varian terstruktur yang mengembalikan status validasi, hasil ScanResult, rincian RiskCalculator
   * (termasuk explanation & synergyBonus), URL terdeteksi, serta error detector parsial/total
   * tanpa melempar exception agar UI tetap responsif.
   * @param {string} message
   * @returns {{
   *   ok: boolean,
   *   status: 'success'|'partial_success'|'failed'|'validation_error',
   *   result: ScanResult|null,
   *   calculation: Object|null,
   *   urls: Array<Object>,
   *   errors: Array<{ detector: string, errorType: string, message: string }>,
   *   validationError?: { errorType: string, message: string }
   * }}
   */
  analyzeDetailed(message) {
    const check = this.validateInput(message);
    if (!check.valid) {
      this.#lastErrors = [];
      return {
        ok: false,
        status: 'validation_error',
        result: null,
        calculation: null,
        urls: [],
        errors: [],
        validationError: {
          errorType: check.errorType,
          message: check.error
        }
      };
    }

    const pipeline = this.#runPipeline(check.normalized, {
      failFastOnDetectorError: false
    });

    return {
      ok: pipeline.status !== 'failed',
      status: pipeline.status,
      result: pipeline.result,
      calculation: pipeline.calculation,
      urls: pipeline.urls.map((u) => ({
        ...u,
        flags: Array.isArray(u.flags) ? u.flags.map((f) => ({ ...f })) : []
      })),
      errors: pipeline.errors.map((e) => ({ ...e }))
    };
  }

  /**
   * Menjalankan seluruh detector satu kali secara terisolasi, mendeduplikasi indikator dan URL,
   * menghitung skor lewat RiskCalculator, dan menyusun ScanResult.
   * @param {string} normalizedMessage
   * @param {{ failFastOnDetectorError: boolean }} options
   * @returns {Object}
   */
  #runPipeline(normalizedMessage, { failFastOnDetectorError }) {
    this.#lastErrors = [];
    const rawIndicators = [];
    const collectedUrls = [];
    const errors = [];
    const executedInstances = new Set();
    let successCount = 0;

    for (let i = 0; i < this.#detectors.length; i++) {
      const detector = this.#detectors[i];
      if (executedInstances.has(detector)) {
        continue;
      }
      executedInstances.add(detector);

      const detectorName = DetectionEngine.#resolveDetectorName(detector, i);
      const detectorCategory = DetectionEngine.#resolveDetectorCategory(detector);

      try {
        const outcome = this.#executeSingleDetector(
          detector,
          normalizedMessage,
          detectorName,
          detectorCategory
        );
        rawIndicators.push(...outcome.indicators);
        if (outcome.urls.length > 0) {
          collectedUrls.push(...outcome.urls);
        }
        successCount += 1;
      } catch (err) {
        const errorEntry = {
          detector: detectorName,
          errorType: err instanceof Error && err.name ? err.name : 'Error',
          message:
            err instanceof Error && err.message
              ? err.message
              : String(err || 'Terjadi kesalahan pada detector.')
        };
        errors.push(errorEntry);
        this.#lastErrors = errors.map((entry) => ({ ...entry }));
        this.#notifyError(errorEntry, err);

        if (failFastOnDetectorError) {
          const wrapped = new Error(`Detector "${detectorName}" gagal: ${errorEntry.message}`);
          wrapped.detector = detectorName;
          wrapped.errorType = errorEntry.errorType;
          wrapped.cause = err;
          throw wrapped;
        }
      }
    }

    this.#lastErrors = errors.map((entry) => ({ ...entry }));

    if (successCount === 0) {
      return {
        status: 'failed',
        result: null,
        calculation: null,
        urls: [],
        errors
      };
    }

    const dedupedIndicators = DetectionEngine.#deduplicateAndSortIndicators(rawIndicators);
    const dedupedUrls = DetectionEngine.#deduplicateUrls(collectedUrls);
    const recommendations = DetectionEngine.#extractUniqueRecommendations(dedupedIndicators);

    const calculation = this.#riskCalculator.calculate(dedupedIndicators);
    if (!calculation || typeof calculation !== 'object' || Array.isArray(calculation)) {
      throw new TypeError('RiskCalculator.calculate() harus mengembalikan objek hasil skor.');
    }
    const clampedScore =
      typeof calculation.score === 'number' && Number.isFinite(calculation.score)
        ? Math.min(100, Math.max(0, Math.round(calculation.score)))
        : 0;
    const safeScore = clampedScore === 0 ? 0 : clampedScore;

    const scanResult = new this.#ScanResultClass({
      message: normalizedMessage,
      score: safeScore,
      category:
        calculation && typeof calculation.category === 'string' && calculation.category.trim()
          ? calculation.category
          : 'Low Risk',
      categoryKey:
        calculation && typeof calculation.categoryKey === 'string' && calculation.categoryKey.trim()
          ? calculation.categoryKey
          : 'low',
      summary: calculation && typeof calculation.summary === 'string' ? calculation.summary : '',
      indicators: dedupedIndicators,
      urls: dedupedUrls,
      recommendations,
      scoreBreakdown: calculation && Array.isArray(calculation.breakdown) ? calculation.breakdown : []
    });

    return {
      status: errors.length > 0 ? 'partial_success' : 'success',
      result: scanResult,
      calculation,
      urls: dedupedUrls,
      errors
    };
  }

  /**
   * Mengeksekusi satu detector tanpa memanggil detector yang sama dua kali.
   * Memanfaatkan analyzeMessage() pada URLDetector agar metadata URL ikut terambil,
   * sambil tetap memvalidasi seluruh indikator sesuai kontrak BaseDetector.
   * @param {Object} detector
   * @param {string} message
   * @param {string} detectorName
   * @param {string} detectorCategory
   * @returns {{ indicators: Array<Object>, urls: Array<Object> }}
   */
  #executeSingleDetector(detector, message, detectorName, detectorCategory) {
    if (typeof detector.analyzeMessage === 'function') {
      if (typeof detector.assertValidInput === 'function') {
        detector.assertValidInput(message);
      }

      const analysis = detector.analyzeMessage(message);
      if (!analysis || typeof analysis !== 'object' || Array.isArray(analysis)) {
        throw new TypeError(
          `Detector "${detectorName}" harus mengembalikan objek { indicators, urls } dari analyzeMessage().`
        );
      }
      if (!Array.isArray(analysis.indicators)) {
        throw new TypeError(
          `Detector "${detectorName}" harus menyertakan array indicators pada analyzeMessage().`
        );
      }

      const validatedIndicators = analysis.indicators.map((ind) =>
        DetectionEngine.#validateAndNormalizeIndicator(ind, detectorName, detectorCategory)
      );
      const safeUrls = DetectionEngine.#sanitizeUrlObjects(analysis.urls);
      return { indicators: validatedIndicators, urls: safeUrls };
    }

    const rawIndicators =
      typeof detector.execute === 'function'
        ? detector.execute(message)
        : detector.detect(message);

    if (!Array.isArray(rawIndicators)) {
      throw new TypeError(
        `Detector "${detectorName}" harus mengembalikan array indikator.`
      );
    }

    const validatedIndicators = rawIndicators.map((ind) =>
      DetectionEngine.#validateAndNormalizeIndicator(ind, detectorName, detectorCategory)
    );
    return { indicators: validatedIndicators, urls: [] };
  }

  /**
   * Memanggil callback onError secara aman agar tidak mengganggu alur error handling utama.
   * @param {{ detector: string, errorType: string, message: string }} errorEntry
   * @param {unknown} rawError
   */
  #notifyError(errorEntry, rawError) {
    if (!this.#onError) return;
    try {
      this.#onError({ ...errorEntry }, rawError);
    } catch {
      // Abaikan error dari handler eksternal agar isolasi error tetap berjalan
    }
  }

  /**
   * Memvalidasi dan menormalkan objek indikator agar mematuhi kontrak 10 field BaseDetector.
   * @param {Object} raw
   * @param {string} fallbackDetector
   * @param {string} fallbackCategory
   * @returns {Object}
   */
  static #validateAndNormalizeIndicator(raw, fallbackDetector, fallbackCategory) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new TypeError(`Indikator dari "${fallbackDetector}" harus berupa objek.`);
    }

    if (typeof raw.id !== 'string' || !raw.id.trim()) {
      throw new TypeError(`Indikator dari "${fallbackDetector}" wajib memiliki id string non-kosong.`);
    }
    const cleanId = raw.id.trim();
    if (DetectionEngine.#FORBIDDEN_KEYS.has(cleanId)) {
      throw new Error(`ID indikator "${cleanId}" tidak diizinkan.`);
    }

    if (typeof raw.name !== 'string' || !raw.name.trim()) {
      throw new TypeError(`Indikator "${cleanId}" wajib memiliki name string non-kosong.`);
    }
    if (typeof raw.description !== 'string' || !raw.description.trim()) {
      throw new TypeError(`Indikator "${cleanId}" wajib memiliki description string non-kosong.`);
    }
    if (typeof raw.reason !== 'string' || !raw.reason.trim()) {
      throw new TypeError(`Indikator "${cleanId}" wajib memiliki reason string non-kosong.`);
    }
    if (typeof raw.recommendation !== 'string' || !raw.recommendation.trim()) {
      throw new TypeError(`Indikator "${cleanId}" wajib memiliki recommendation string non-kosong.`);
    }

    const normalizedSeverity = DetectionEngine.#normalizeSeverity(raw.severity);
    if (typeof raw.weight !== 'number' || !Number.isFinite(raw.weight) || raw.weight < 0 || raw.weight > 100) {
      throw new RangeError(`Bobot indikator "${cleanId}" harus angka finite antara 0 dan 100.`);
    }

    const cleanEvidence = DetectionEngine.#sanitizeEvidence(raw.evidence);

    return {
      id: cleanId,
      name: raw.name.trim(),
      category:
        typeof raw.category === 'string' && raw.category.trim()
          ? raw.category.trim()
          : fallbackCategory,
      detector:
        typeof raw.detector === 'string' && raw.detector.trim()
          ? raw.detector.trim()
          : fallbackDetector,
      severity: normalizedSeverity,
      weight: Math.round(raw.weight),
      description: raw.description.trim(),
      reason: raw.reason.trim(),
      evidence: cleanEvidence,
      recommendation: raw.recommendation.trim()
    };
  }

  /**
   * Menormalisasi severity indikator ke nilai standar Low/Medium/High/Critical.
   * @param {unknown} severity
   * @returns {'Low'|'Medium'|'High'|'Critical'}
   */
  static #normalizeSeverity(severity) {
    if (typeof severity !== 'string' || !severity.trim()) {
      throw new RangeError('Severity indikator harus berupa string yang valid.');
    }
    const clean = severity.trim();
    if (clean === 'Very High') {
      return 'Critical';
    }
    if (!DetectionEngine.VALID_SEVERITIES.includes(clean)) {
      throw new RangeError(
        `Severity "${clean}" tidak valid. Gunakan salah satu dari: ${DetectionEngine.VALID_SEVERITIES.join(', ')}.`
      );
    }
    return clean;
  }

  /**
   * Membersihkan teks evidence dari karakter tak terlihat/kontrol dan membatasi maks 140 karakter.
   * @param {unknown} value
   * @returns {string}
   */
  static #sanitizeEvidence(value) {
    if (typeof value !== 'string') return '';
    return value
      .replace(DetectionEngine.#INVISIBLE_CHARS_REGEX, '')
      .replace(DetectionEngine.#CONTROL_CHARS_REGEX, ' ')
      .replace(/(https?:\/\/)([^/\s:@]+):([^/\s@]+)@/gi, '$1[TERSEMBUNYI]@')
      .trim()
      .slice(0, 140);
  }

  /**
   * Men-sanitasi array objek inspeksi URL agar siap dimasukkan ke ScanResult.
   * @param {unknown} urlList
   * @returns {Array<Object>}
   */
  static #sanitizeUrlObjects(urlList) {
    if (!Array.isArray(urlList)) return [];
    const cleaned = [];

    for (const entry of urlList) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const rawUrl =
        typeof entry.raw === 'string'
          ? entry.raw
              .replace(DetectionEngine.#INVISIBLE_CHARS_REGEX, '')
              .replace(DetectionEngine.#CONTROL_CHARS_REGEX, '')
              .trim()
          : '';
      if (!rawUrl) continue;

      let cleanHostname =
        typeof entry.hostname === 'string'
          ? entry.hostname
              .replace(DetectionEngine.#INVISIBLE_CHARS_REGEX, '')
              .replace(DetectionEngine.#CONTROL_CHARS_REGEX, '')
              .trim()
              .toLowerCase()
          : '';
      if (cleanHostname.includes('@')) {
        cleanHostname = cleanHostname.slice(cleanHostname.lastIndexOf('@') + 1);
      }

      const cleanProtocol =
        typeof entry.protocol === 'string'
          ? entry.protocol
              .replace(DetectionEngine.#INVISIBLE_CHARS_REGEX, '')
              .replace(DetectionEngine.#CONTROL_CHARS_REGEX, '')
              .trim()
              .toLowerCase() || 'unknown'
          : 'unknown';

      const cleanNote =
        typeof entry.note === 'string'
          ? entry.note
              .replace(DetectionEngine.#INVISIBLE_CHARS_REGEX, '')
              .replace(DetectionEngine.#CONTROL_CHARS_REGEX, ' ')
              .trim()
          : '';

      cleaned.push({
        raw: rawUrl,
        hostname: cleanHostname,
        protocol: cleanProtocol,
        flags: Array.isArray(entry.flags)
          ? entry.flags
              .filter((flag) => flag && typeof flag === 'object' && !Array.isArray(flag))
              .map((flag) => {
                const rawFlagId =
                  typeof flag.id === 'string' ? DetectionEngine.#sanitizeLabel(flag.id) : '';
                const cleanFlagId = DetectionEngine.#FORBIDDEN_KEYS.has(rawFlagId) ? '' : rawFlagId;
                const rawSev = typeof flag.severity === 'string' ? flag.severity.trim() : '';
                const normalizedFlagSev =
                  rawSev === 'Very High'
                    ? 'Critical'
                    : DetectionEngine.VALID_SEVERITIES.includes(rawSev)
                      ? rawSev
                      : 'Low';
                const cleanDetail =
                  typeof flag.detail === 'string'
                    ? flag.detail
                        .replace(DetectionEngine.#INVISIBLE_CHARS_REGEX, '')
                        .replace(DetectionEngine.#CONTROL_CHARS_REGEX, ' ')
                        .trim()
                    : '';
                return {
                  id: cleanFlagId,
                  label:
                    typeof flag.label === 'string'
                      ? DetectionEngine.#sanitizeLabel(flag.label)
                      : '',
                  severity: normalizedFlagSev,
                  detail: cleanDetail
                };
              })
          : [],
        note: cleanNote
      });
    }

    return cleaned;
  }

  /**
   * Mendeduplikasi hasil inspeksi URL berdasarkan bentuk huruf kecil dari raw URL.
   * @param {Array<Object>} urls
   * @returns {Array<Object>}
   */
  static #deduplicateUrls(urls) {
    const seen = new Map();
    for (const item of urls) {
      const key = item.raw.toLowerCase();
      if (!seen.has(key)) {
        seen.set(key, {
          ...item,
          flags: Array.isArray(item.flags) ? item.flags.map((f) => ({ ...f })) : []
        });
      } else {
        const existing = seen.get(key);
        const flagMap = new Map();
        for (const f of existing.flags || []) {
          const fKey = f.id || f.label || JSON.stringify(f);
          if (!flagMap.has(fKey)) flagMap.set(fKey, { ...f });
        }
        for (const f of item.flags || []) {
          const fKey = f.id || f.label || JSON.stringify(f);
          if (!flagMap.has(fKey)) flagMap.set(fKey, { ...f });
        }
        existing.flags = Array.from(flagMap.values());
        if (!existing.note && item.note) {
          existing.note = item.note;
        }
      }
    }
    return Array.from(seen.values());
  }

  /**
   * Menggabungkan indikator duplikat berdasarkan ID dengan aturan:
   * 1. Pertahankan indikator dengan weight tertinggi.
   * 2. Jika weight sama, pertahankan severity tertinggi.
   * 3. Gabungkan evidence unik secara aman dalam batas 140 karakter.
   * 4. Urutkan hasil secara deterministik (weight desc, severity desc, id asc).
   * @param {Array<Object>} indicators
   * @returns {Array<Object>}
   */
  static #deduplicateAndSortIndicators(indicators) {
    const dedupedMap = new Map();

    for (const candidate of indicators) {
      const existing = dedupedMap.get(candidate.id);
      if (!existing) {
        dedupedMap.set(candidate.id, { ...candidate });
        continue;
      }

      const candidateRank = DetectionEngine.#SEVERITY_RANK[candidate.severity] || 0;
      const existingRank = DetectionEngine.#SEVERITY_RANK[existing.severity] || 0;

      const candidateWins =
        candidate.weight > existing.weight ||
        (candidate.weight === existing.weight &&
          (candidateRank > existingRank ||
            (candidateRank === existingRank &&
              (candidate.name.localeCompare(existing.name) < 0 ||
                (candidate.name === existing.name &&
                  candidate.reason.localeCompare(existing.reason) < 0)))));

      const winner = candidateWins ? { ...candidate } : { ...existing };
      const other = candidateWins ? existing : candidate;

      winner.evidence = DetectionEngine.#mergeEvidence(winner.evidence, other.evidence);
      dedupedMap.set(candidate.id, winner);
    }

    return Array.from(dedupedMap.values()).sort((a, b) => {
      if (b.weight !== a.weight) {
        return b.weight - a.weight;
      }
      const rankDiff =
        (DetectionEngine.#SEVERITY_RANK[b.severity] || 0) -
        (DetectionEngine.#SEVERITY_RANK[a.severity] || 0);
      if (rankDiff !== 0) {
        return rankDiff;
      }
      return a.id.localeCompare(b.id);
    });
  }

  /**
   * Mempertahankan evidence terbaik dan menggabungkan evidence pelengkap jika muat di <= 140 karakter.
   * @param {string} primaryEvidence
   * @param {string} secondaryEvidence
   * @returns {string}
   */
  static #mergeEvidence(primaryEvidence, secondaryEvidence) {
    const first = DetectionEngine.#sanitizeEvidence(primaryEvidence);
    const second = DetectionEngine.#sanitizeEvidence(secondaryEvidence);

    if (!first) return second;
    if (!second || first === second || first.includes(second)) return first;
    if (second.includes(first)) return second;

    const combined = `${first} | ${second}`;
    return combined.length <= 140 ? combined : first;
  }

  /**
   * Mengumpulkan rekomendasi unik sesuai urutan prioritas indikator.
   * @param {Array<Object>} sortedIndicators
   * @returns {Array<string>}
   */
  static #extractUniqueRecommendations(sortedIndicators) {
    const seen = new Set();
    const recommendations = [];

    for (const indicator of sortedIndicators) {
      const rec =
        typeof indicator.recommendation === 'string'
          ? indicator.recommendation.replace(/\s+/g, ' ').trim()
          : '';
      if (!rec) continue;
      const key = rec.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        recommendations.push(rec);
      }
    }

    return recommendations;
  }
}

// Kompatibilitas browser (global) dan Node.js (untuk automated unit testing)
if (typeof window !== 'undefined') {
  window.DetectionEngine = DetectionEngine;
}
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { DetectionEngine };
}
