/**
 * PhishGuard — Application Layer (PhishGuardApp)
 *
 * Lapisan orkestrasi aplikasi yang menghubungkan DetectionEngine, HistoryManager,
 * manajemen state internal, penanganan error terstruktur, notifikasi toast, serta
 * integrasi UI halaman Scanner yang aman dari DOM XSS (tanpa innerHTML).
 */

'use strict';

/**
 * Mengatasi kelas dependensi secara aman baik di lingkungan browser maupun Node.js.
 * @returns {Object}
 */
function resolveAppDependencies() {
  const globalScope =
    typeof globalThis !== 'undefined'
      ? globalThis
      : typeof window !== 'undefined'
        ? window
        : {};
  const windowScope = typeof window !== 'undefined' ? window : globalScope;

  let engineModule = null;
  let historyModule = null;

  if (typeof module !== 'undefined' && module.exports && typeof require === 'function') {
    try {
      engineModule = require('./detection-engine.js');
    } catch {
      engineModule = null;
    }
    try {
      historyModule = require('./history.js');
    } catch {
      historyModule = null;
    }
  }

  return {
    DetectionEngine:
      windowScope.DetectionEngine ||
      globalScope.DetectionEngine ||
      (engineModule && engineModule.DetectionEngine) ||
      null,
    HistoryManager:
      windowScope.HistoryManager ||
      globalScope.HistoryManager ||
      (historyModule && historyModule.HistoryManager) ||
      null
  };
}

/**
 * Class PhishGuardApp
 * Pengelola utama alur kerja pemindaian, penyimpanan riwayat eksplisit berbasis privasi,
 * manajemen state terenkapsulasi, dan sinkronisasi UI yang aman dari DOM XSS.
 */
class PhishGuardApp {
  static DEFAULT_MAX_LENGTH = 5000;
  static DEFAULT_TOAST_DURATION_MS = 3500;
  static DEFAULT_SAMPLE_MESSAGES = Object.freeze({
    otp:
      'PERINGATAN: Akun Anda akan segera diblokir sementara. Segera kirimkan kode OTP 6 digit ke http://verifikasi-akun.xyz/login untuk pemulihan akses.',
    prize:
      'Selamat! Nomor Anda terpilih sebagai pemenang undian berhadiah uang tunai Rp25 juta. Segera transfer biaya administrasi ke rekening 1234567890 untuk pencairan.',
    threat:
      'Akun m-Banking Anda terancam dinonaktifkan dalam 24 jam apabila tidak segera melakukan verifikasi data akun sekarang.',
    education:
      'Edukasi Keamanan: Jangan pernah membagikan kode OTP, PIN, atau kata sandi kepada siapa pun termasuk pihak yang mengaku petugas resmi bank.',
    normal:
      'Selamat pagi, rapat koordinasi kelompok kita hari ini dimulai pukul 10.00 WIB di ruang lab komputer.'
  });

  static #INVISIBLE_CHARS_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u00AD]/g;
  static #CONTROL_CHARS_REGEX = /[\x00-\x1F\x7F]+/g;
  static #FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
  static #USERINFO_URL_REGEX = /(https?:\/\/)([^/\s:@]+):([^/\s@]+)@/gi;
  static #SECRET_LEAK_REGEX =
    /\b(otp|kode\s+otp|kode\s+verifikasi|kode\s+autentikasi|kode\s+otentikasi|kode\s+akses|m-?pin|pin|password|kata\s+sandi|passcode|passphrase|cvv|cvc|nik|token|secret|api[_-]?key)\b(\s*(?::|=|\badalah\b|\byaitu\b)\s*)([^\s,;]+)/gi;
  static #BEARER_TOKEN_REGEX = /\b(bearer)(\s+)([a-z0-9._~+/-]{8,}=*)/gi;
  static #bootstrappedDocs = new WeakMap();

  #detectionEngine;
  #historyManager;
  #document;
  #navigator;
  #maxLength;
  #autoSave;
  #toastDurationMs;
  #sampleMessages;
  #initialized;
  #scanning;
  #pasting;
  #isComposing;
  #domBound;
  #lastResult;
  #lastResultSaved;
  #lastError;
  #activeDetailId;
  #lastModalTrigger;
  #historyFilter;
  #historyQuery;
  #activeDemoPreset;
  #demoCache;

  /**
   * @param {Object} [options={}]
   * @param {Object|null} [options.detectionEngine] - Instance DetectionEngine (mendukung DI)
   * @param {Object|null} [options.historyManager] - Instance HistoryManager (mendukung DI)
   * @param {Object|null} [options.document] - Referensi document DOM (opsional, aman tanpa DOM di Node.js)
   * @param {Object|null} [options.navigator] - Referensi navigator untuk Clipboard API (mendukung DI)
   * @param {number} [options.maxLength=5000] - Batas panjang input teks pemindaian
   * @param {boolean} [options.autoSave=true] - Perilaku simpan otomatis untuk pemanggilan programatik scan()
   * @param {number} [options.toastDurationMs=3500] - Durasi tampil toast notifikasi (0 menonaktifkan timer auto-hide)
   * @param {Object<string, string>} [options.sampleMessages] - Override peta contoh pesan scanner
   */
  constructor(options = {}) {
    if (options !== undefined && options !== null && (typeof options !== 'object' || Array.isArray(options))) {
      throw new TypeError('Opsi konfigurasi PhishGuardApp harus berupa objek.');
    }

    const opts = options || {};
    const deps = resolveAppDependencies();

    const resolvedMaxLength =
      opts.maxLength !== undefined ? opts.maxLength : PhishGuardApp.DEFAULT_MAX_LENGTH;
    if (!Number.isInteger(resolvedMaxLength) || resolvedMaxLength < 1) {
      throw new RangeError('maxLength PhishGuardApp harus berupa bilangan bulat positif (>= 1).');
    }

    if (opts.autoSave !== undefined && typeof opts.autoSave !== 'boolean') {
      throw new TypeError('Opsi autoSave pada PhishGuardApp harus berupa boolean.');
    }

    const resolvedToastDuration =
      opts.toastDurationMs !== undefined
        ? opts.toastDurationMs
        : PhishGuardApp.DEFAULT_TOAST_DURATION_MS;
    if (!Number.isInteger(resolvedToastDuration) || resolvedToastDuration < 0) {
      throw new RangeError('toastDurationMs harus berupa bilangan bulat non-negatif (>= 0).');
    }

    this.#maxLength = resolvedMaxLength;
    this.#autoSave = opts.autoSave !== undefined ? opts.autoSave : true;
    this.#toastDurationMs = resolvedToastDuration;
    this.#sampleMessages = {
      ...PhishGuardApp.DEFAULT_SAMPLE_MESSAGES
    };
    if (opts.sampleMessages && typeof opts.sampleMessages === 'object' && !Array.isArray(opts.sampleMessages)) {
      for (const key of Object.keys(opts.sampleMessages)) {
        const cleanKey = key.trim().toLowerCase();
        if (!cleanKey || PhishGuardApp.#FORBIDDEN_KEYS.has(cleanKey)) continue;
        if (typeof opts.sampleMessages[key] === 'string') {
          this.#sampleMessages[cleanKey] = opts.sampleMessages[key];
        }
      }
    }
    this.#initialized = false;
    this.#scanning = false;
    this.#pasting = false;
    this.#isComposing = false;
    this.#domBound = false;
    this.#lastResult = null;
    this.#lastResultSaved = false;
    this.#lastError = null;
    this.#activeDetailId = null;
    this.#lastModalTrigger = null;
    this.#historyFilter = 'all';
    this.#historyQuery = '';
    this.#activeDemoPreset = null;
    this.#demoCache = new Map();

    // Resolusi document opsional tanpa crash di Node.js
    if (Object.prototype.hasOwnProperty.call(opts, 'document')) {
      this.#document = opts.document && typeof opts.document === 'object' ? opts.document : null;
    } else {
      this.#document = typeof document !== 'undefined' ? document : null;
    }

    // Resolusi navigator opsional untuk Clipboard API
    if (Object.prototype.hasOwnProperty.call(opts, 'navigator')) {
      this.#navigator = opts.navigator && typeof opts.navigator === 'object' ? opts.navigator : null;
    } else {
      this.#navigator = typeof navigator !== 'undefined' ? navigator : null;
    }

    // Resolusi DetectionEngine dengan mendukung explicit null saat pengujian ketiadaan dependency
    if (Object.prototype.hasOwnProperty.call(opts, 'detectionEngine')) {
      this.#detectionEngine = PhishGuardApp.#validateEngineCandidate(opts.detectionEngine);
    } else if (typeof deps.DetectionEngine === 'function') {
      try {
        this.#detectionEngine = new deps.DetectionEngine({ maxLength: resolvedMaxLength });
      } catch {
        this.#detectionEngine = null;
      }
    } else {
      this.#detectionEngine = null;
    }

    // Resolusi HistoryManager dengan mendukung explicit null saat pengujian ketiadaan storage/history
    if (Object.prototype.hasOwnProperty.call(opts, 'historyManager')) {
      this.#historyManager = PhishGuardApp.#validateHistoryCandidate(opts.historyManager);
    } else if (typeof deps.HistoryManager === 'function') {
      try {
        this.#historyManager = new deps.HistoryManager();
      } catch {
        this.#historyManager = null;
      }
    } else {
      this.#historyManager = null;
    }
  }

  /**
   * Bootstrap singleton yang aman di browser: menjamin satu instance terinisialisasi
   * per document (dengan autoSave: false agar tombol "Simpan Hasil" UI bersifat eksplisit).
   * @param {Object} [options={}]
   * @returns {PhishGuardApp}
   */
  static bootstrap(options = {}) {
    const opts =
      options && typeof options === 'object' && !Array.isArray(options) ? options : {};
    const rawDoc = Object.prototype.hasOwnProperty.call(opts, 'document')
      ? opts.document
      : typeof document !== 'undefined'
        ? document
        : null;
    const targetDoc =
      rawDoc && typeof rawDoc === 'object' && !Array.isArray(rawDoc) ? rawDoc : null;

    if (targetDoc && PhishGuardApp.#bootstrappedDocs.has(targetDoc)) {
      const existing = PhishGuardApp.#bootstrappedDocs.get(targetDoc);
      existing.initialize();
      return existing;
    }

    const app = new PhishGuardApp({
      autoSave: false,
      ...opts,
      document: targetDoc
    });

    if (targetDoc) {
      PhishGuardApp.#bootstrappedDocs.set(targetDoc, app);
    }

    app.initialize();
    return app;
  }

  /**
   * Memvalidasi dependency DetectionEngine minimal menyediakan analyzeDetailed() atau analyze().
   * @param {unknown} candidate
   * @returns {Object|null}
   */
  static #validateEngineCandidate(candidate) {
    if (candidate === null || candidate === undefined) {
      return null;
    }
    if (
      typeof candidate !== 'object' ||
      (typeof candidate.analyzeDetailed !== 'function' && typeof candidate.analyze !== 'function')
    ) {
      throw new TypeError(
        'detectionEngine harus berupa objek valid dengan metode analyzeDetailed() atau analyze().'
      );
    }
    return candidate;
  }

  /**
   * Memvalidasi dependency HistoryManager minimal menyediakan save(), getAll(), dan getStatistics().
   * @param {unknown} candidate
   * @returns {Object|null}
   */
  static #validateHistoryCandidate(candidate) {
    if (candidate === null || candidate === undefined) {
      return null;
    }
    if (
      typeof candidate !== 'object' ||
      typeof candidate.save !== 'function' ||
      typeof candidate.getAll !== 'function' ||
      typeof candidate.getStatistics !== 'function'
    ) {
      throw new TypeError(
        'historyManager harus berupa objek valid dengan metode save(), getAll(), dan getStatistics().'
      );
    }
    return candidate;
  }

  /**
   * Menginisialisasi komponen aplikasi, memeriksa ketersediaan dependency,
   * mengikat event listener ke elemen HTML yang benar-benar tersedia,
   * serta mencegah inisialisasi ganda dan pendaftaran listener berulang.
   * @returns {{
   *   ok: boolean,
   *   initialized: boolean,
   *   alreadyInitialized: boolean,
   *   domBound: boolean,
   *   dependencies: { detectionEngine: boolean, historyManager: boolean },
   *   error: Object|null
   * }}
   */
  initialize() {
    if (this.#initialized) {
      return {
        ok: Boolean(this.#detectionEngine),
        initialized: true,
        alreadyInitialized: true,
        domBound: this.#domBound,
        dependencies: {
          detectionEngine: Boolean(this.#detectionEngine),
          historyManager: Boolean(this.#historyManager)
        },
        error: this.#lastError ? { ...this.#lastError } : null
      };
    }

    const hasEngine = Boolean(this.#detectionEngine);
    const hasHistory = Boolean(this.#historyManager);

    if (!hasEngine) {
      this.#lastError = {
        code: 'ENGINE_UNAVAILABLE',
        message: 'Mesin analisis pesan (DetectionEngine) tidak tersedia.'
      };
    } else if (!hasHistory) {
      this.#lastError = {
        code: 'HISTORY_UNAVAILABLE',
        message: 'Pengelola riwayat lokal (HistoryManager) tidak tersedia.'
      };
    } else {
      this.#lastError = null;
    }

    if (this.#document) {
      this.#bindDomEventsOnce();
      this.#initDashboardDemo();
      this.#syncHistoryViews();
      this.#updateSaveButtonUi();
      this.#renderLoadingState(false);
      const resultSection = this.#getElement('result-section');
      if (resultSection && typeof resultSection.setAttribute === 'function') {
        const isResultVisible = Boolean(
          resultSection.classList &&
            typeof resultSection.classList.contains === 'function' &&
            resultSection.classList.contains('is-visible')
        );
        resultSection.setAttribute('aria-hidden', isResultVisible ? 'false' : 'true');
      }
      const validationAlert = this.#getElement('validation-alert');
      if (validationAlert && typeof validationAlert.setAttribute === 'function') {
        const isAlertVisible = Boolean(
          validationAlert.classList &&
            typeof validationAlert.classList.contains === 'function' &&
            validationAlert.classList.contains('is-visible')
        );
        validationAlert.setAttribute('aria-hidden', isAlertVisible ? 'false' : 'true');
      }
    }

    this.#initialized = true;

    return {
      ok: hasEngine,
      initialized: true,
      alreadyInitialized: false,
      domBound: this.#domBound,
      dependencies: {
        detectionEngine: hasEngine,
        historyManager: hasHistory
      },
      error: this.#lastError ? { ...this.#lastError } : null
    };
  }

  /**
   * Memvalidasi input pengguna sebelum diproses oleh DetectionEngine.
   * @param {unknown} message
   * @returns {{ valid: boolean, normalized: string, errorType?: string, error?: string }}
   */
  validateInput(message) {
    if (typeof message !== 'string') {
      return {
        valid: false,
        normalized: '',
        errorType: 'type',
        error: 'Masukan harus berupa teks string yang valid.'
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
      .replace(PhishGuardApp.#INVISIBLE_CHARS_REGEX, '')
      .replace(PhishGuardApp.#CONTROL_CHARS_REGEX, '')
      .trim();
    if (!cleaned) {
      return {
        valid: false,
        normalized: '',
        errorType: 'empty',
        error: 'Pesan tidak boleh kosong sebelum dianalisis.'
      };
    }

    return {
      valid: true,
      normalized: cleaned
    };
  }

  /**
   * Menjalankan alur pemindaian lengkap secara aman:
   * cegah pemindaian bersamaan -> validasi input -> panggil DetectionEngine.analyzeDetailed()
   * -> tangani status (success, partial_success, failed, validation_error)
   * -> simpan opsional via HistoryManager -> perbarui UI dan toast notifikasi.
   * @param {unknown} message
   * @param {Object} [scanOptions={}]
   * @param {boolean} [scanOptions.autoSave]
   * @returns {{
   *   ok: boolean,
   *   status: string,
   *   result: Object|null,
   *   calculation: Object|null,
   *   urls: Array<Object>,
   *   errors: Array<Object>,
   *   historySaved: boolean,
   *   savedRecord: Object|null,
   *   historyError: Object|null,
   *   error: Object|null,
   *   busy?: boolean
   * }}
   */
  scan(message, scanOptions = {}) {
    if (this.#scanning) {
      return {
        ok: false,
        status: 'scan_in_progress',
        busy: true,
        result: null,
        calculation: null,
        urls: [],
        errors: [],
        historySaved: false,
        savedRecord: null,
        historyError: null,
        error: {
          code: 'SCAN_IN_PROGRESS',
          errorType: 'ConcurrencyError',
          message: 'Pemindaian lain sedang berlangsung. Tunggu hingga selesai.'
        }
      };
    }

    const shouldSave =
      scanOptions && typeof scanOptions === 'object' && typeof scanOptions.autoSave === 'boolean'
        ? scanOptions.autoSave
        : this.#autoSave;

    this.#scanning = true;
    this.#renderLoadingState(true);

    try {
      if (!this.#detectionEngine) {
        const missingErr = {
          code: 'ENGINE_UNAVAILABLE',
          errorType: 'DependencyError',
          message: 'Mesin deteksi (DetectionEngine) tidak tersedia.'
        };
        this.#clearActiveResultForFailure();
        this.#lastError = { code: missingErr.code, message: missingErr.message };
        this.#renderValidationOrError(missingErr.message);
        this.#showToast(missingErr.message, 'error');
        return {
          ok: false,
          status: 'engine_unavailable',
          result: null,
          calculation: null,
          urls: [],
          errors: [],
          historySaved: false,
          savedRecord: null,
          historyError: null,
          error: missingErr
        };
      }

      const validation = this.validateInput(message);
      if (!validation.valid) {
        const valErr = {
          code: 'VALIDATION_ERROR',
          errorType: validation.errorType || 'validation',
          message: validation.error || 'Masukan tidak valid.'
        };
        this.#clearActiveResultForFailure();
        this.#lastError = { code: valErr.code, message: valErr.message };
        this.#renderValidationOrError(valErr.message, { invalidInput: true });
        this.#showToast(valErr.message, 'warning');
        return {
          ok: false,
          status: 'validation_error',
          result: null,
          calculation: null,
          urls: [],
          errors: [],
          historySaved: false,
          savedRecord: null,
          historyError: null,
          error: valErr
        };
      }

      let engineOutput;
      try {
        engineOutput =
          typeof this.#detectionEngine.analyzeDetailed === 'function'
            ? this.#detectionEngine.analyzeDetailed(message)
            : this.#adaptPlainAnalyze(this.#detectionEngine.analyze(message));
      } catch (err) {
        const safeErr = PhishGuardApp.#buildSafeUserError(
          err,
          'ENGINE_EXCEPTION',
          'Terjadi gangguan saat menjalankan analisis pesan.'
        );
        this.#clearActiveResultForFailure();
        this.#lastError = { code: safeErr.code, message: safeErr.message };
        this.#renderValidationOrError(safeErr.message);
        this.#showToast(safeErr.message, 'error');
        return {
          ok: false,
          status: 'failed',
          result: null,
          calculation: null,
          urls: [],
          errors: [],
          historySaved: false,
          savedRecord: null,
          historyError: null,
          error: safeErr
        };
      }

      if (!engineOutput || typeof engineOutput !== 'object') {
        const invalidOutErr = {
          code: 'ENGINE_INVALID_OUTPUT',
          errorType: 'TypeError',
          message: 'Keluaran mesin deteksi tidak valid.'
        };
        this.#clearActiveResultForFailure();
        this.#lastError = { code: invalidOutErr.code, message: invalidOutErr.message };
        this.#renderValidationOrError(invalidOutErr.message);
        this.#showToast(invalidOutErr.message, 'error');
        return {
          ok: false,
          status: 'failed',
          result: null,
          calculation: null,
          urls: [],
          errors: [],
          historySaved: false,
          savedRecord: null,
          historyError: null,
          error: invalidOutErr
        };
      }

      const engineStatus = engineOutput.status || (engineOutput.ok ? 'success' : 'failed');

      if (engineStatus === 'validation_error') {
        const engineValErr = {
          code: 'VALIDATION_ERROR',
          errorType: engineOutput.validationError?.errorType || 'validation',
          message:
            (engineOutput.validationError && engineOutput.validationError.message) ||
            'Pesan gagal melewati validasi mesin deteksi.'
        };
        this.#clearActiveResultForFailure();
        this.#lastError = { code: engineValErr.code, message: engineValErr.message };
        this.#renderValidationOrError(engineValErr.message, { invalidInput: true });
        this.#showToast(engineValErr.message, 'warning');
        return {
          ok: false,
          status: 'validation_error',
          result: null,
          calculation: null,
          urls: [],
          errors: [],
          historySaved: false,
          savedRecord: null,
          historyError: null,
          error: engineValErr
        };
      }

      if (!engineOutput.ok || engineStatus === 'failed' || !engineOutput.result) {
        const failedErr = {
          code: 'DETECTION_FAILED',
          errorType: 'DetectionError',
          message: 'Seluruh modul deteksi gagal menganalisis pesan. Silakan coba lagi.'
        };
        const safeEngineErrors = PhishGuardApp.#sanitizeDetectorErrors(engineOutput.errors);
        this.#clearActiveResultForFailure();
        this.#lastError = { code: failedErr.code, message: failedErr.message };
        this.#renderValidationOrError(failedErr.message);
        this.#showToast(failedErr.message, 'error');
        return {
          ok: false,
          status: 'failed',
          result: null,
          calculation: null,
          urls: [],
          errors: safeEngineErrors,
          historySaved: false,
          savedRecord: null,
          historyError: null,
          error: failedErr
        };
      }

      // Analisis berhasil (status 'success' atau 'partial_success')
      const safeResultSnapshot = PhishGuardApp.#buildPrivacySafeAppResult(engineOutput.result, engineStatus);
      const safeCalculation = PhishGuardApp.#cloneCalculation(engineOutput.calculation);
      const safeUrls = safeResultSnapshot.urls.map((u) => ({
        ...u,
        flags: Array.isArray(u.flags) ? u.flags.map((f) => ({ ...f })) : []
      }));
      const safeDetectorErrors = PhishGuardApp.#sanitizeDetectorErrors(engineOutput.errors);

      this.#lastResult = PhishGuardApp.#cloneResultSnapshot(safeResultSnapshot);
      this.#lastResultSaved = false;

      let historySaved = false;
      let savedRecord = null;
      let historyError = null;

      if (shouldSave) {
        if (!this.#historyManager) {
          historyError = {
            code: 'HISTORY_UNAVAILABLE',
            message: 'Riwayat tidak tersimpan karena HistoryManager tidak tersedia.'
          };
        } else {
          try {
            savedRecord = this.#historyManager.save(engineOutput.result);
            historySaved = true;
            this.#lastResultSaved = true;
          } catch (saveErr) {
            historyError = PhishGuardApp.#buildSafeUserError(
              saveErr,
              'HISTORY_SAVE_FAILED',
              'Hasil analisis berhasil, tetapi gagal disimpan ke penyimpanan lokal.'
            );
          }
        }
      }

      if (historyError) {
        this.#lastError = { code: historyError.code, message: historyError.message };
      } else if (safeDetectorErrors.length > 0) {
        this.#lastError = {
          code: 'PARTIAL_DETECTOR_ERROR',
          message: 'Sebagian modul deteksi mengalami gangguan, namun hasil tetap dihitung dari modul lain.'
        };
      } else {
        this.#lastError = null;
      }

      this.#clearValidationAlert();
      this.#renderScanResult(safeResultSnapshot, { historySaved, historyError });
      this.#syncHistoryViews();

      if (historyError) {
        this.#showToast(historyError.message, 'error');
      } else if (safeDetectorErrors.length > 0) {
        this.#showToast(
          'Analisis selesai sebagian; salah satu modul mengalami gangguan.',
          'warning'
        );
      } else {
        this.#showToast('Analisis pesan selesai.', 'success');
      }

      return {
        ok: true,
        status: engineStatus,
        result: PhishGuardApp.#cloneResultSnapshot(safeResultSnapshot),
        calculation: safeCalculation,
        urls: safeUrls,
        errors: safeDetectorErrors,
        historySaved,
        savedRecord: savedRecord ? PhishGuardApp.#deepClonePlain(savedRecord) : null,
        historyError,
        error: null
      };
    } finally {
      this.#scanning = false;
      this.#renderLoadingState(false);
    }
  }

  /**
   * Menyimpan hasil scanning terakhir yang valid secara eksplisit ke HistoryManager.
   * Mencegah penyimpanan hasil gagal dan mencegah penyimpanan ganda untuk hasil yang sama.
   * @returns {{
   *   ok: boolean,
   *   saved: boolean,
   *   alreadySaved: boolean,
   *   record: Object|null,
   *   error: Object|null
   * }}
   */
  saveLastResult() {
    if (this.#scanning) {
      const busyErr = {
        code: 'SCAN_IN_PROGRESS',
        message: 'Analisis pesan sedang berjalan. Tunggu hingga selesai sebelum menyimpan.'
      };
      this.#showToast(busyErr.message, 'info');
      return {
        ok: false,
        saved: false,
        alreadySaved: false,
        record: null,
        error: busyErr
      };
    }

    if (!this.#lastResult) {
      const noResultErr = {
        code: 'NO_SCAN_RESULT',
        message: 'Belum ada hasil analisis valid yang dapat disimpan.'
      };
      this.#lastError = { ...noResultErr };
      this.#showToast(noResultErr.message, 'warning');
      return {
        ok: false,
        saved: false,
        alreadySaved: false,
        record: null,
        error: noResultErr
      };
    }

    if (this.#lastResultSaved) {
      const dupErr = {
        code: 'ALREADY_SAVED',
        message: 'Hasil analisis ini sudah tersimpan di riwayat lokal.'
      };
      this.#showToast(dupErr.message, 'info');
      return {
        ok: false,
        saved: false,
        alreadySaved: true,
        record: null,
        error: dupErr
      };
    }

    if (!this.#historyManager || typeof this.#historyManager.save !== 'function') {
      const unavailableErr = {
        code: 'HISTORY_UNAVAILABLE',
        message: 'HistoryManager tidak tersedia untuk menyimpan riwayat.'
      };
      this.#lastError = { ...unavailableErr };
      this.#renderValidationOrError(unavailableErr.message);
      this.#showToast(unavailableErr.message, 'error');
      return {
        ok: false,
        saved: false,
        alreadySaved: false,
        record: null,
        error: unavailableErr
      };
    }

    try {
      const record = this.#historyManager.save(this.#lastResult);
      this.#lastResultSaved = true;
      this.#lastError = null;
      this.#updateSaveButtonUi();
      this.#syncHistoryViews();
      this.#showToast('Hasil analisis berhasil disimpan ke riwayat lokal.', 'success');

      return {
        ok: true,
        saved: true,
        alreadySaved: false,
        record: record ? PhishGuardApp.#deepClonePlain(record) : null,
        error: null
      };
    } catch (err) {
      const safeErr = PhishGuardApp.#buildSafeUserError(
        err,
        'HISTORY_SAVE_FAILED',
        'Gagal menyimpan hasil analisis ke penyimpanan lokal.'
      );
      this.#lastError = { code: safeErr.code, message: safeErr.message };
      this.#renderValidationOrError(safeErr.message);
      this.#updateSaveButtonUi({ saveFailed: true });
      this.#showToast(safeErr.message, 'error');

      return {
        ok: false,
        saved: false,
        alreadySaved: false,
        record: null,
        error: safeErr
      };
    }
  }

  /**
   * Menempelkan teks dari Clipboard API ke textarea `#message-input` secara aman.
   * @returns {Promise<{ ok: boolean, text: string, error: Object|null }>}
   */
  async pasteFromClipboard() {
    if (this.#pasting || this.#scanning) {
      const busyErr = {
        code: 'CLIPBOARD_BUSY',
        message: 'Operasi tempel atau pemindaian masih berlangsung. Tunggu sebentar.'
      };
      this.#showToast(busyErr.message, 'info');
      return { ok: false, text: '', error: busyErr };
    }

    const focusMessageInput = () => {
      const messageInput = this.#getElement('message-input');
      if (messageInput && typeof messageInput.focus === 'function') {
        messageInput.focus();
      }
    };

    const clipboard = this.#navigator && this.#navigator.clipboard;
    if (!clipboard || typeof clipboard.readText !== 'function') {
      const err = {
        code: 'CLIPBOARD_UNAVAILABLE',
        message: 'Akses clipboard tidak tersedia di browser ini. Tempel pesan secara manual.'
      };
      this.#showToast(err.message, 'warning');
      focusMessageInput();
      return { ok: false, text: '', error: err };
    }

    const pasteBtn = this.#getElement('paste-btn');
    this.#pasting = true;
    if (pasteBtn && typeof pasteBtn.setAttribute === 'function') {
      pasteBtn.setAttribute('aria-busy', 'true');
    }

    try {
      const clipText = await clipboard.readText();
      if (
        typeof clipText !== 'string' ||
        !clipText
          .replace(PhishGuardApp.#INVISIBLE_CHARS_REGEX, '')
          .replace(PhishGuardApp.#CONTROL_CHARS_REGEX, '')
          .trim()
      ) {
        const emptyErr = {
          code: 'CLIPBOARD_EMPTY',
          message: 'Clipboard kosong atau tidak berisi teks yang dapat ditempel.'
        };
        this.#showToast(emptyErr.message, 'warning');
        focusMessageInput();
        return { ok: false, text: '', error: emptyErr };
      }

      const messageInput = this.#getElement('message-input');
      if (messageInput) {
        messageInput.value = clipText;
      }
      const isOverLimit = clipText.length > this.#maxLength;
      this.#updateCharacterCounter(clipText.length);
      this.#clearValidationAlert({ resetInvalid: !isOverLimit });
      if (isOverLimit) {
        this.#setMessageInputInvalid(true);
      }
      this.#clearActiveResultForFailure();
      focusMessageInput();
      this.#showToast('Teks dari clipboard berhasil ditempel.', 'success');

      return { ok: true, text: clipText, error: null };
    } catch {
      const err = {
        code: 'CLIPBOARD_PERMISSION_DENIED',
        message: 'Gagal membaca clipboard. Izinkan akses clipboard atau tempel pesan secara manual.'
      };
      this.#showToast(err.message, 'error');
      focusMessageInput();
      return { ok: false, text: '', error: err };
    } finally {
      this.#pasting = false;
      if (pasteBtn && typeof pasteBtn.setAttribute === 'function') {
        pasteBtn.setAttribute('aria-busy', 'false');
      }
    }
  }

  /**
   * Mengisi textarea scanner dengan contoh pesan yang sesuai atribut `data-sample`.
   * @param {string} sampleKey
   * @returns {boolean}
   */
  applySampleMessage(sampleKey) {
    if (this.#scanning) return false;
    if (typeof sampleKey !== 'string') return false;
    const key = sampleKey.trim().toLowerCase();
    if (!key || PhishGuardApp.#FORBIDDEN_KEYS.has(key)) {
      return false;
    }
    if (!Object.prototype.hasOwnProperty.call(this.#sampleMessages, key)) {
      return false;
    }

    const sampleText = this.#sampleMessages[key];
    const messageInput = this.#getElement('message-input');
    if (messageInput) {
      messageInput.value = sampleText;
      if (typeof messageInput.focus === 'function') {
        messageInput.focus();
      }
    }
    const isOverLimit = sampleText.length > this.#maxLength;
    this.#updateCharacterCounter(sampleText.length);
    this.#clearValidationAlert({ resetInvalid: !isOverLimit });
    if (isOverLimit) {
      this.#setMessageInputInvalid(true);
    }
    this.#clearActiveResultForFailure();
    this.#syncSelectedSampleChip(key);
    this.#showToast('Contoh pesan dimuat. Klik "Analisis Pesan" untuk memindai.', 'info');
    return true;
  }

  /**
   * Mengambil salinan defensif dari hasil scanning terakhir (tanpa pesan asli).
   * @returns {Object|null}
   */
  getLastResult() {
    return this.#lastResult ? PhishGuardApp.#cloneResultSnapshot(this.#lastResult) : null;
  }

  /**
   * Mengambil seluruh atau sebagian riwayat terfilter dari HistoryManager.
   * Mengembalikan array kosong secara aman bila HistoryManager tidak tersedia.
   * @param {string|Object} [query]
   * @returns {Array<Object>}
   */
  getHistory(query) {
    if (!this.#historyManager) {
      return [];
    }

    try {
      const list =
        query !== undefined && typeof this.#historyManager.search === 'function'
          ? this.#historyManager.search(query)
          : this.#historyManager.getAll();
      return Array.isArray(list) ? list.map((item) => PhishGuardApp.#deepClonePlain(item)) : [];
    } catch (err) {
      this.#lastError = PhishGuardApp.#buildSafeUserError(
        err,
        'HISTORY_READ_FAILED',
        'Gagal membaca riwayat dari penyimpanan lokal.'
      );
      return [];
    }
  }

  /**
   * Mengambil statistik riwayat dari HistoryManager (aman walaupun HistoryManager tidak tersedia).
   * @returns {Object}
   */
  getStatistics() {
    if (!this.#historyManager) {
      return {
        totalScans: 0,
        averageScore: 0,
        highAndCriticalCount: 0,
        riskLevelCounts: { Low: 0, Medium: 0, High: 0, Critical: 0 },
        categoryCounts: {}
      };
    }

    try {
      const stats = this.#historyManager.getStatistics();
      return PhishGuardApp.#deepClonePlain(stats);
    } catch (err) {
      this.#lastError = PhishGuardApp.#buildSafeUserError(
        err,
        'HISTORY_STATS_FAILED',
        'Gagal menghitung statistik riwayat.'
      );
      return {
        totalScans: 0,
        averageScore: 0,
        highAndCriticalCount: 0,
        riskLevelCounts: { Low: 0, Medium: 0, High: 0, Critical: 0 },
        categoryCounts: {}
      };
    }
  }

  /**
   * Menghapus seluruh riwayat melalui HistoryManager.
   * @returns {{ ok: boolean, cleared: boolean, error: Object|null }}
   */
  clearHistory() {
    if (!this.#historyManager || typeof this.#historyManager.clear !== 'function') {
      const err = {
        code: 'HISTORY_UNAVAILABLE',
        message: 'HistoryManager tidak tersedia untuk menghapus riwayat.'
      };
      this.#lastError = { ...err };
      return { ok: false, cleared: false, error: err };
    }

    try {
      const cleared = Boolean(this.#historyManager.clear());
      if (!cleared) {
        const failErr = {
          code: 'HISTORY_CLEAR_FAILED',
          message: 'Penghapusan riwayat gagal dilakukan.'
        };
        this.#lastError = { ...failErr };
        return { ok: false, cleared: false, error: failErr };
      }

      this.#lastError = null;
      this.#lastResultSaved = false;
      this.#clearActiveDetailMetadata();
      this.#lastModalTrigger = null;
      this.#historyFilter = 'all';
      this.#historyQuery = '';
      const searchInput = this.#getElement('history-search');
      if (searchInput) {
        searchInput.value = '';
      }
      this.#syncHistoryFilterButtons();
      this.#updateSaveButtonUi();
      this.#syncHistoryViews();
      this.#showToast('Seluruh riwayat pemindaian berhasil dihapus.', 'info');
      return { ok: true, cleared: true, error: null };
    } catch (err) {
      const safeErr = PhishGuardApp.#buildSafeUserError(
        err,
        'HISTORY_CLEAR_FAILED',
        'Gagal menghapus seluruh riwayat penyimpanan lokal.'
      );
      this.#lastError = { code: safeErr.code, message: safeErr.message };
      this.#showToast(safeErr.message, 'error');
      return { ok: false, cleared: false, error: safeErr };
    }
  }

  /**
   * Membuka detail satu entri riwayat berdasarkan ID secara aman ke `#detail-modal`.
   * Hanya menampilkan metadata aman yang tersimpan (tanpa pesan mentah).
   * @param {string} id
   * @returns {{ ok: boolean, record: Object|null, error: Object|null }}
   */
  openHistoryDetail(id) {
    if (typeof id !== 'string' || !id.trim()) {
      const err = { code: 'INVALID_ID', message: 'ID riwayat tidak valid.' };
      this.#showToast(err.message, 'warning');
      return { ok: false, record: null, error: err };
    }

    if (!this.#historyManager || typeof this.#historyManager.getById !== 'function') {
      const err = {
        code: 'HISTORY_UNAVAILABLE',
        message: 'HistoryManager tidak tersedia untuk memuat detail riwayat.'
      };
      this.#lastError = { ...err };
      this.#showToast(err.message, 'error');
      return { ok: false, record: null, error: err };
    }

    const cleanId = id.trim();
    try {
      const record = this.#historyManager.getById(cleanId);
      if (!record) {
        const err = { code: 'NOT_FOUND', message: 'Data detail riwayat tidak ditemukan.' };
        this.#showToast(err.message, 'warning');
        return { ok: false, record: null, error: err };
      }

      const safeRecord = PhishGuardApp.#deepClonePlain(record);
      this.#activeDetailId = safeRecord.id;
      this.#renderDetailModal(safeRecord);
      this.#openDialog(this.#getElement('detail-modal'));

      return { ok: true, record: safeRecord, error: null };
    } catch (err) {
      const safeErr = PhishGuardApp.#buildSafeUserError(
        err,
        'HISTORY_READ_FAILED',
        'Gagal memuat detail riwayat dari penyimpanan lokal.'
      );
      this.#lastError = { code: safeErr.code, message: safeErr.message };
      this.#showToast(safeErr.message, 'error');
      return { ok: false, record: null, error: safeErr };
    }
  }

  /**
   * Menghapus satu entri riwayat berdasarkan ID serta memperbarui tabel dan statistik.
   * @param {string} id
   * @returns {{ ok: boolean, deleted: boolean, error: Object|null }}
   */
  deleteHistoryItem(id) {
    if (typeof id !== 'string' || !id.trim()) {
      const err = { code: 'INVALID_ID', message: 'ID riwayat yang akan dihapus tidak valid.' };
      this.#showToast(err.message, 'warning');
      return { ok: false, deleted: false, error: err };
    }

    if (!this.#historyManager || typeof this.#historyManager.delete !== 'function') {
      const err = {
        code: 'HISTORY_UNAVAILABLE',
        message: 'HistoryManager tidak tersedia untuk menghapus riwayat.'
      };
      this.#lastError = { ...err };
      this.#showToast(err.message, 'error');
      return { ok: false, deleted: false, error: err };
    }

    const cleanId = id.trim();
    try {
      const deleted = Boolean(this.#historyManager.delete(cleanId));
      if (!deleted) {
        const notFoundErr = {
          code: 'NOT_FOUND',
          message: 'Riwayat tidak ditemukan atau sudah dihapus.'
        };
        this.#showToast(notFoundErr.message, 'warning');
        return { ok: false, deleted: false, error: notFoundErr };
      }

      if (this.#activeDetailId === cleanId) {
        this.#clearActiveDetailMetadata();
        this.#lastModalTrigger = null;
        this.#closeDialog(this.#getElement('detail-modal'));
      }

      this.#lastError = null;
      this.#syncHistoryViews();
      this.#showToast('Satu entri riwayat berhasil dihapus.', 'success');
      return { ok: true, deleted: true, error: null };
    } catch (err) {
      const safeErr = PhishGuardApp.#buildSafeUserError(
        err,
        'HISTORY_DELETE_FAILED',
        'Gagal menghapus entri riwayat dari penyimpanan lokal.'
      );
      this.#lastError = { code: safeErr.code, message: safeErr.message };
      this.#showToast(safeErr.message, 'error');
      return { ok: false, deleted: false, error: safeErr };
    }
  }

  /**
   * Mengatur ulang kata kunci pencarian dan filter tingkat risiko pada halaman riwayat.
   */
  resetHistoryFilters() {
    this.#historyFilter = 'all';
    this.#historyQuery = '';

    const searchInput = this.#getElement('history-search');
    if (searchInput) {
      searchInput.value = '';
    }

    this.#syncHistoryFilterButtons();

    this.#syncHistoryViews();
  }

  /**
   * Mengembalikan daftar preset simulasi dashboard beserta metadata sumbernya.
   * @returns {Array<{ key: string, sourceLabel: string, message: string }>}
   */
  getDemoPresets() {
    const presets = [];
    const sourceObj =
      PhishGuardApp.DEFAULT_SAMPLE_MESSAGES &&
      typeof PhishGuardApp.DEFAULT_SAMPLE_MESSAGES === 'object'
        ? PhishGuardApp.DEFAULT_SAMPLE_MESSAGES
        : {};

    const keys = new Set(Object.keys(sourceObj));
    if (this.#sampleMessages instanceof Map) {
      for (const k of this.#sampleMessages.keys()) {
        keys.add(k);
      }
    } else if (this.#sampleMessages && typeof this.#sampleMessages === 'object') {
      for (const k of Object.keys(this.#sampleMessages)) {
        keys.add(k);
      }
    }

    for (const key of keys) {
      const text = this.#resolveDemoMessage(key);
      if (text) {
        presets.push({
          key,
          sourceLabel: this.#getDemoSourceLabel(key),
          message: text
        });
      }
    }

    return presets;
  }

  /**
   * Menjalankan analisis simulasi interaktif dashboard untuk preset tertentu.
   * Hasil demo tidak memengaruhi #lastResult scanner dan tidak disimpan ke HistoryManager.
   * @param {string} presetKey
   * @param {{ force?: boolean }} [options]
   * @returns {{
   *   ok: boolean,
   *   status: string,
   *   preset: string,
   *   sourceLabel: string,
   *   message: string,
   *   cached: boolean,
   *   snapshot: Object | null,
   *   errorMessage: string | null
   * }}
   */
  runDashboardDemo(presetKey, options = {}) {
    const key = typeof presetKey === 'string' ? presetKey.trim().toLowerCase() : '';
    const message = this.#resolveDemoMessage(key);
    const sourceLabel = this.#getDemoSourceLabel(key);

    if (!key || !message) {
      return {
        ok: false,
        status: 'invalid_preset',
        preset: key,
        sourceLabel,
        message: '',
        cached: false,
        snapshot: null,
        errorMessage: 'Preset simulasi tidak valid.'
      };
    }

    const force = Boolean(options && options.force);
    const cached = this.#demoCache.get(key);
    if (!force && cached && cached.message === message) {
      const wasActive = this.#activeDemoPreset === key;
      this.#activeDemoPreset = key;

      if (!wasActive) {
        this.#renderDashboardDemo({
          presetKey: key,
          sourceLabel,
          message,
          ok: true,
          snapshot: cached.snapshot,
          errorMessage: null
        });
      }

      return this.#cloneDemoOutcome({
        ok: true,
        status: cached.status,
        preset: key,
        sourceLabel,
        message,
        cached: true,
        snapshot: cached.snapshot,
        errorMessage: null
      });
    }

    const demoBox = this.#getElement('demo-message-box');
    if (demoBox && typeof demoBox.setAttribute === 'function') {
      demoBox.setAttribute('aria-busy', 'true');
    }

    let evaluation;
    try {
      evaluation = this.#evaluateDemoMessage(message);
    } finally {
      if (demoBox && typeof demoBox.setAttribute === 'function') {
        demoBox.setAttribute('aria-busy', 'false');
      }
    }
    this.#activeDemoPreset = key;

    if (evaluation.ok && evaluation.snapshot) {
      this.#demoCache.set(key, {
        status: evaluation.status,
        message,
        snapshot: evaluation.snapshot
      });
    }

    this.#renderDashboardDemo({
      presetKey: key,
      sourceLabel,
      message,
      ok: evaluation.ok,
      snapshot: evaluation.snapshot,
      errorMessage: evaluation.errorMessage
    });

    return this.#cloneDemoOutcome({
      ok: evaluation.ok,
      status: evaluation.status,
      preset: key,
      sourceLabel,
      message,
      cached: false,
      snapshot: evaluation.snapshot,
      errorMessage: evaluation.errorMessage
    });
  }

  /**
   * Mengembalikan salinan defensif status aplikasi saat ini.
   * Mutasi objek hasil tidak memengaruhi state internal aplikasi.
   * @returns {{
   *   initialized: boolean,
   *   scanning: boolean,
   *   autoSave: boolean,
   *   lastResultSaved: boolean,
   *   hasDetectionEngine: boolean,
   *   hasHistoryManager: boolean,
   *   lastResult: Object|null,
   *   lastError: Object|null
   * }}
   */
  getState() {
    return {
      initialized: this.#initialized,
      scanning: this.#scanning,
      autoSave: this.#autoSave,
      lastResultSaved: this.#lastResultSaved,
      hasDetectionEngine: Boolean(this.#detectionEngine),
      hasHistoryManager: Boolean(this.#historyManager),
      lastResult: this.getLastResult(),
      lastError: this.#lastError ? { ...this.#lastError } : null
    };
  }

  #clearActiveResultForFailure() {
    this.#lastResult = null;
    this.#lastResultSaved = false;
    const resultSection = this.#getElement('result-section');
    if (resultSection && resultSection.classList) {
      resultSection.classList.remove('is-visible');
    }
    if (resultSection && typeof resultSection.setAttribute === 'function') {
      resultSection.setAttribute('aria-hidden', 'true');
    }
    this.#updateGaugeSvg(0, 'low');
    this.#updateSaveButtonUi();
  }

  /**
   * Mengadaptasi keluaran DetectionEngine.analyze() biasa ke format analyzeDetailed().
   * @param {Object} scanResult
   * @returns {Object}
   */
  #adaptPlainAnalyze(scanResult) {
    if (!scanResult || typeof scanResult !== 'object') {
      return { ok: false, status: 'failed', result: null, errors: [] };
    }
    return {
      ok: true,
      status: 'success',
      result: scanResult,
      calculation: {
        score: scanResult.score,
        category: scanResult.category,
        categoryKey: scanResult.categoryKey,
        summary: scanResult.summary,
        breakdown: scanResult.scoreBreakdown || []
      },
      urls: scanResult.urls || [],
      errors: []
    };
  }

  /**
   * Membentuk snapshot hasil yang aman bagi privasi (tidak menyimpan pesan mentah atau rahasia).
   * @param {Object} rawResult
   * @param {string} status
   * @returns {Object}
   */
  static #buildPrivacySafeAppResult(rawResult, status) {
    const plain = typeof rawResult.toJSON === 'function' ? rawResult.toJSON() : rawResult;
    const score =
      typeof plain.score === 'number' && Number.isFinite(plain.score)
        ? Math.min(100, Math.max(0, Math.round(plain.score))) || 0
        : 0;
    const categoryKey =
      typeof plain.categoryKey === 'string' && /^[a-z0-9-]+$/.test(plain.categoryKey.trim().toLowerCase())
        ? plain.categoryKey.trim().toLowerCase()
        : score >= 80
          ? 'critical'
          : score >= 55
            ? 'high'
            : score >= 25
              ? 'medium'
              : 'low';
    const riskLevel =
      categoryKey === 'critical'
        ? 'Critical'
        : categoryKey === 'high'
          ? 'High'
          : categoryKey === 'medium'
            ? 'Medium'
            : 'Low';
    const category =
      typeof plain.category === 'string' && plain.category.trim()
        ? plain.category.trim()
        : `${riskLevel} Risk`;

    const indicators = Array.isArray(plain.indicators)
      ? plain.indicators
          .filter((ind) => ind && typeof ind === 'object' && !Array.isArray(ind))
          .map((ind) => ({
            id: typeof ind.id === 'string' && !PhishGuardApp.#FORBIDDEN_KEYS.has(ind.id.trim()) ? ind.id.trim() : '',
            name: typeof ind.name === 'string' ? PhishGuardApp.#redactUiText(ind.name) : '',
            category: typeof ind.category === 'string' ? ind.category.trim() : '',
            detector: typeof ind.detector === 'string' ? ind.detector.trim() : '',
            severity: typeof ind.severity === 'string' ? ind.severity.trim() : 'Low',
            weight:
              typeof ind.weight === 'number' && Number.isFinite(ind.weight)
                ? Math.round(ind.weight)
                : 0,
            description: typeof ind.description === 'string' ? PhishGuardApp.#redactUiText(ind.description) : '',
            reason: typeof ind.reason === 'string' ? PhishGuardApp.#redactUiText(ind.reason) : '',
            recommendation:
              typeof ind.recommendation === 'string' ? PhishGuardApp.#redactUiText(ind.recommendation) : ''
          }))
      : [];

    const urls = Array.isArray(plain.urls)
      ? plain.urls
          .filter((u) => u && typeof u === 'object' && !Array.isArray(u))
          .map((u) => {
            let host = typeof u.hostname === 'string'
              ? u.hostname.replace(PhishGuardApp.#CONTROL_CHARS_REGEX, '').trim().toLowerCase()
              : '';
            if (host.includes('@')) {
              host = host.slice(host.lastIndexOf('@') + 1);
            }
            return {
              hostname: host,
              protocol:
                typeof u.protocol === 'string'
                  ? u.protocol.replace(/[^a-z0-9+.-]/gi, '').trim().toLowerCase() || 'unknown'
                  : 'unknown',
              flags: Array.isArray(u.flags)
                ? u.flags
                    .filter((f) => f && typeof f === 'object' && !Array.isArray(f))
                    .map((f) => ({
                      id: typeof f.id === 'string' ? f.id.trim() : '',
                      label: typeof f.label === 'string' ? PhishGuardApp.#redactUiText(f.label) : '',
                      severity: typeof f.severity === 'string' ? f.severity.trim() : 'Low',
                      detail: typeof f.detail === 'string' ? PhishGuardApp.#redactUiText(f.detail) : ''
                    }))
                : [],
              note: typeof u.note === 'string' ? PhishGuardApp.#redactUiText(u.note) : ''
            };
          })
      : [];

    const recommendations = Array.isArray(plain.recommendations)
      ? plain.recommendations
          .filter((r) => typeof r === 'string' && r.trim())
          .map((r) => PhishGuardApp.#redactUiText(r))
      : [];

    const scoreBreakdown = Array.isArray(plain.scoreBreakdown)
      ? plain.scoreBreakdown
          .filter((b) => b && typeof b === 'object' && !Array.isArray(b))
          .map((b) => ({
            id:
              typeof b.id === 'string' && !PhishGuardApp.#FORBIDDEN_KEYS.has(b.id.trim())
                ? b.id.replace(PhishGuardApp.#CONTROL_CHARS_REGEX, '').trim()
                : '',
            label: typeof b.label === 'string' ? PhishGuardApp.#redactUiText(b.label) : '',
            baseWeight:
              typeof b.baseWeight === 'number' && Number.isFinite(b.baseWeight)
                ? Math.round(b.baseWeight)
                : 0,
            appliedWeight:
              typeof b.appliedWeight === 'number' && Number.isFinite(b.appliedWeight)
                ? Math.round(b.appliedWeight)
                : 0,
            note: typeof b.note === 'string' ? PhishGuardApp.#redactUiText(b.note) : ''
          }))
      : [];

    return {
      id: typeof plain.id === 'string' ? plain.id : '',
      status,
      score,
      riskLevel,
      category,
      categoryKey,
      summary: typeof plain.summary === 'string' ? PhishGuardApp.#redactUiText(plain.summary) : '',
      indicatorCount: indicators.length,
      urlCount: urls.length,
      indicators,
      urls,
      recommendations,
      scoreBreakdown,
      timestamp:
        typeof plain.timestamp === 'string' && !Number.isNaN(Date.parse(plain.timestamp))
          ? plain.timestamp
          : new Date().toISOString()
    };
  }

  /**
   * Menyaring pesan error agar tidak membocorkan detail internal sensitif maupun token/OTP pengguna.
   * @param {unknown} err
   * @param {string} fallbackCode
   * @param {string} fallbackMessage
   * @returns {{ code: string, errorType: string, message: string }}
   */
  static #buildSafeUserError(err, fallbackCode, fallbackMessage) {
    const rawCode = err && typeof err === 'object' && typeof err.code === 'string' ? err.code : '';
    const errorType = err instanceof Error && err.name ? err.name : 'Error';

    if (rawCode === 'QUOTA_EXCEEDED') {
      return {
        code: 'QUOTA_EXCEEDED',
        errorType,
        message: 'Penyimpanan lokal penuh. Hapus sebagian riwayat agar hasil baru dapat disimpan.'
      };
    }
    if (rawCode === 'STORAGE_UNAVAILABLE') {
      return {
        code: 'STORAGE_UNAVAILABLE',
        errorType,
        message: 'Penyimpanan lokal browser tidak tersedia atau dinonaktifkan.'
      };
    }

    const candidateMsg = err instanceof Error && typeof err.message === 'string' ? err.message.trim() : '';
    const looksLikeInternalPathOrStack =
      /[a-z]:[\\/]|[\\/](?:Users|home|var|app|program|tests|src|tmp)[\\/]|\bat\s+\S+\s+\(|file:\/\//i.test(
        candidateMsg
      );
    if (!candidateMsg || looksLikeInternalPathOrStack || rawCode === 'ENGINE_EXCEPTION') {
      return {
        code: rawCode || fallbackCode,
        errorType,
        message: fallbackMessage
      };
    }

    const sanitizedMsg = PhishGuardApp.#redactUiText(candidateMsg);

    return {
      code: rawCode || fallbackCode,
      errorType,
      message: sanitizedMsg
    };
  }

  /**
   * Men-sanitasi array error detector dari engine sebelum diteruskan ke UI/pemanggil.
   * @param {unknown} errors
   * @returns {Array<{ detector: string, errorType: string, message: string }>}
   */
  static #sanitizeDetectorErrors(errors) {
    if (!Array.isArray(errors)) return [];
    return errors
      .filter((e) => e && typeof e === 'object' && !Array.isArray(e))
      .map((e) => ({
        detector: typeof e.detector === 'string' ? e.detector : 'UnknownDetector',
        errorType: typeof e.errorType === 'string' ? e.errorType : 'Error',
        message: 'Modul deteksi mengalami kesalahan internal.'
      }));
  }

  static #redactUiText(text) {
    if (typeof text !== 'string' || !text) return '';
    return text
      .replace(PhishGuardApp.#INVISIBLE_CHARS_REGEX, '')
      .replace(PhishGuardApp.#CONTROL_CHARS_REGEX, ' ')
      .trim()
      .replace(PhishGuardApp.#USERINFO_URL_REGEX, '$1[TERSEMBUNYI]@')
      .replace(PhishGuardApp.#BEARER_TOKEN_REGEX, '$1$2[TERSEMBUNYI]')
      .replace(PhishGuardApp.#SECRET_LEAK_REGEX, '$1$2[TERSEMBUNYI]');
  }

  static #cloneCalculation(calc) {
    if (!calc || typeof calc !== 'object') return null;
    return PhishGuardApp.#deepClonePlain(calc);
  }

  static #cloneResultSnapshot(snapshot) {
    return PhishGuardApp.#deepClonePlain(snapshot);
  }

  static #deepClonePlain(value) {
    if (value === null || value === undefined || typeof value !== 'object') {
      return value;
    }
    if (Array.isArray(value)) {
      return value.map((item) => PhishGuardApp.#deepClonePlain(item));
    }
    const clone = {};
    for (const key of Object.keys(value)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        continue;
      }
      clone[key] = PhishGuardApp.#deepClonePlain(value[key]);
    }
    return clone;
  }

  // ==================== Integrasi DOM Halaman Scanner & UI Aman XSS ====================

  #getElement(id) {
    if (!this.#document || typeof this.#document.getElementById !== 'function') {
      return null;
    }
    return this.#document.getElementById(id);
  }

  #clearElementChildren(el) {
    if (!el) return;
    if (typeof el.replaceChildren === 'function') {
      el.replaceChildren();
      return;
    }
    while (el.firstChild && typeof el.removeChild === 'function') {
      el.removeChild(el.firstChild);
    }
  }

  #createBatchTarget(container) {
    if (this.#document && typeof this.#document.createDocumentFragment === 'function') {
      return this.#document.createDocumentFragment();
    }
    return container;
  }

  #commitBatchTarget(container, batchTarget) {
    if (
      batchTarget &&
      batchTarget !== container &&
      typeof container.appendChild === 'function'
    ) {
      container.appendChild(batchTarget);
    }
  }

  #syncSelectedSampleChip(activeKey = '') {
    if (!this.#document || typeof this.#document.querySelectorAll !== 'function') {
      return;
    }
    const normalized = typeof activeKey === 'string' ? activeKey.trim().toLowerCase() : '';
    const sampleChips = this.#document.querySelectorAll('.sample-chip[data-sample]');
    for (const chip of sampleChips) {
      if (!chip) continue;
      const chipKey =
        typeof chip.getAttribute === 'function'
          ? (chip.getAttribute('data-sample') || '').trim().toLowerCase()
          : '';
      const isSelected = Boolean(normalized) && chipKey === normalized;
      if (chip.classList) {
        chip.classList.toggle('is-selected', isSelected);
      }
      if (typeof chip.setAttribute === 'function') {
        chip.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
      }
    }
  }

  #updateCharacterCounter(length) {
    const charCounter = this.#getElement('char-counter');
    if (charCounter) {
      const safeLen = Number.isInteger(length) && length >= 0 ? length : 0;
      const overLimit = safeLen > this.#maxLength;
      const nearLimit = !overLimit && safeLen >= Math.floor(this.#maxLength * 0.85);
      charCounter.textContent = `${safeLen.toLocaleString('id-ID')} / ${this.#maxLength.toLocaleString('id-ID')} karakter`;
      if (charCounter.classList) {
        charCounter.classList.toggle('char-counter--warn', nearLimit);
        charCounter.classList.toggle('char-counter--over', overLimit);
      }
      if (typeof charCounter.setAttribute === 'function') {
        charCounter.setAttribute('data-over-limit', overLimit ? 'true' : 'false');
        if (overLimit) {
          charCounter.setAttribute(
            'aria-label',
            `${safeLen} dari batas maksimum ${this.#maxLength} karakter (melebihi batas)`
          );
        } else {
          charCounter.setAttribute(
            'aria-label',
            `${safeLen} dari ${this.#maxLength} karakter`
          );
        }
      }
    }
  }

  #bindDomEventsOnce() {
    if (this.#domBound || !this.#document) return;
    this.#domBound = true;

    // 1. Toggle navigasi mobile (#nav-toggle + #nav-links)
    const navToggle = this.#getElement('nav-toggle');
    const navLinks = this.#getElement('nav-links');
    const syncNavToggleState = (expanded) => {
      if (navLinks && navLinks.classList) {
        navLinks.classList.toggle('is-open', Boolean(expanded));
      }
      if (navToggle && typeof navToggle.setAttribute === 'function') {
        navToggle.setAttribute('aria-expanded', expanded ? 'true' : 'false');
        navToggle.setAttribute(
          'aria-label',
          expanded ? 'Tutup menu navigasi' : 'Buka menu navigasi'
        );
      }
    };
    if (navToggle && navLinks && typeof navToggle.addEventListener === 'function') {
      syncNavToggleState(
        Boolean(navLinks.classList && typeof navLinks.classList.contains === 'function' && navLinks.classList.contains('is-open'))
      );
      navToggle.addEventListener('click', () => {
        const isOpen = Boolean(
          navLinks.classList &&
            typeof navLinks.classList.contains === 'function' &&
            navLinks.classList.contains('is-open')
        );
        syncNavToggleState(!isOpen);
      });
      if (typeof this.#document.addEventListener === 'function') {
        this.#document.addEventListener('keydown', (event) => {
          if (!event || event.key !== 'Escape') return;
          const isOpen = Boolean(
            navLinks.classList &&
              typeof navLinks.classList.contains === 'function' &&
              navLinks.classList.contains('is-open')
          );
          if (!isOpen) return;
          syncNavToggleState(false);
          if (typeof navToggle.focus === 'function') {
            navToggle.focus();
          }
        });
        this.#document.addEventListener('click', (event) => {
          const isOpen = Boolean(
            navLinks.classList &&
              typeof navLinks.classList.contains === 'function' &&
              navLinks.classList.contains('is-open')
          );
          if (!isOpen) return;
          const target = event ? event.target : null;
          const insideToggle =
            target === navToggle ||
            (typeof navToggle.contains === 'function' && navToggle.contains(target));
          const insideLinks =
            target === navLinks ||
            (typeof navLinks.contains === 'function' && navLinks.contains(target));
          if (!insideToggle && !insideLinks) {
            syncNavToggleState(false);
          }
        });
      }
      if (typeof navLinks.addEventListener === 'function') {
        navLinks.addEventListener('click', (event) => {
          const target = event ? event.target : null;
          if (
            target &&
            target.classList &&
            typeof target.classList.contains === 'function' &&
            target.classList.contains('nav-link')
          ) {
            syncNavToggleState(false);
          }
        });
      }
    }

    // 2. Elemen halaman Scanner (hanya diikat bila elemen tersedia di DOM)
    const scannerForm = this.#getElement('scanner-form');
    const messageInput = this.#getElement('message-input');
    const scanBtn = this.#getElement('scan-btn');
    const clearBtn = this.#getElement('clear-btn');
    const pasteBtn = this.#getElement('paste-btn');
    const rescanBtn = this.#getElement('rescan-btn');
    const saveResultBtn = this.#getElement('save-result-btn');

    if (scanBtn) {
      const shortcutTitle = 'Mulai analisis pesan (Ctrl+Enter / Cmd+Enter)';
      scanBtn.title = shortcutTitle;
      if (typeof scanBtn.setAttribute === 'function') {
        scanBtn.setAttribute('title', shortcutTitle);
      }
    }

    if (messageInput && typeof messageInput.addEventListener === 'function') {
      messageInput.addEventListener('compositionstart', () => {
        this.#isComposing = true;
      });
      messageInput.addEventListener('compositionend', () => {
        this.#isComposing = false;
      });
      messageInput.addEventListener('blur', () => {
        this.#isComposing = false;
      });
      messageInput.addEventListener('input', () => {
        const len = typeof messageInput.value === 'string' ? messageInput.value.length : 0;
        const isOverLimit = len > this.#maxLength;
        this.#updateCharacterCounter(len);
        this.#syncSelectedSampleChip('');
        this.#clearValidationAlert({ resetInvalid: !isOverLimit });
        if (isOverLimit) {
          this.#setMessageInputInvalid(true);
        }
        this.#clearActiveResultForFailure();
      });
      messageInput.addEventListener('keydown', (event) => {
        if (
          !event ||
          this.#scanning ||
          this.#isComposing ||
          event.isComposing ||
          event.keyCode === 229 ||
          event.repeat ||
          event.altKey ||
          event.key !== 'Enter' ||
          (!event.ctrlKey && !event.metaKey)
        ) {
          return;
        }
        if (!scannerForm || typeof scannerForm.requestSubmit !== 'function') {
          return;
        }
        if (typeof event.preventDefault === 'function') {
          event.preventDefault();
        }
        scannerForm.requestSubmit();
      });
      if (typeof messageInput.setAttribute === 'function') {
        messageInput.setAttribute('aria-keyshortcuts', 'Control+Enter Meta+Enter');
      }
      const initialLen = typeof messageInput.value === 'string' ? messageInput.value.length : 0;
      this.#updateCharacterCounter(initialLen);
    }

    if (scannerForm && typeof scannerForm.addEventListener === 'function') {
      scannerForm.addEventListener('submit', (event) => {
        if (event && typeof event.preventDefault === 'function') {
          event.preventDefault();
        }
        const rawText = messageInput && typeof messageInput.value === 'string' ? messageInput.value : '';
        // Pemindaian dari UI tidak menyimpan otomatis; user wajib menekan "Simpan Hasil"
        const outcome = this.scan(rawText, { autoSave: false });
        if (
          outcome &&
          outcome.status === 'validation_error' &&
          messageInput &&
          typeof messageInput.focus === 'function'
        ) {
          messageInput.focus();
        }
      });
    }

    if (clearBtn && typeof clearBtn.addEventListener === 'function') {
      clearBtn.addEventListener('click', () => {
        if (this.#scanning) return;
        if (messageInput) messageInput.value = '';
        this.#lastError = null;
        this.#updateCharacterCounter(0);
        this.#syncSelectedSampleChip('');
        this.#clearValidationAlert();
        this.#clearActiveResultForFailure();
        if (messageInput && typeof messageInput.focus === 'function') {
          messageInput.focus();
        }
      });
    }

    if (pasteBtn && typeof pasteBtn.addEventListener === 'function') {
      pasteBtn.addEventListener('click', () => {
        this.pasteFromClipboard().catch(() => {});
      });
    }

    if (typeof this.#document.querySelectorAll === 'function') {
      const sampleChips = this.#document.querySelectorAll('.sample-chip[data-sample]');
      for (const chip of sampleChips) {
        if (chip && typeof chip.addEventListener === 'function') {
          chip.addEventListener('click', () => {
            const key = chip.getAttribute ? chip.getAttribute('data-sample') : '';
            this.applySampleMessage(key);
          });
        }
      }
    }

    if (rescanBtn && typeof rescanBtn.addEventListener === 'function') {
      rescanBtn.addEventListener('click', () => {
        if (this.#scanning) return;
        const rawText = messageInput && typeof messageInput.value === 'string' ? messageInput.value : '';
        const outcome = this.scan(rawText, { autoSave: false });
        if (
          outcome &&
          outcome.status === 'validation_error' &&
          messageInput &&
          typeof messageInput.focus === 'function'
        ) {
          messageInput.focus();
        }
      });
    }

    if (saveResultBtn && typeof saveResultBtn.addEventListener === 'function') {
      saveResultBtn.addEventListener('click', () => {
        this.saveLastResult();
      });
    }

    // 3. Elemen halaman History (hanya terikat bila elemen benar-benar ada)
    const searchInput = this.#getElement('history-search');
    if (searchInput && typeof searchInput.setAttribute === 'function') {
      searchInput.setAttribute('aria-controls', 'history-tbody');
    }
    if (searchInput && typeof searchInput.addEventListener === 'function') {
      const handleSearchInput = () => {
        const nextQuery = typeof searchInput.value === 'string' ? searchInput.value : '';
        if (nextQuery === this.#historyQuery) {
          return;
        }
        this.#historyQuery = nextQuery;
        this.#syncHistoryViews();
      };
      searchInput.addEventListener('input', handleSearchInput);
      searchInput.addEventListener('search', handleSearchInput);
      searchInput.addEventListener('keydown', (event) => {
        if (event && event.key === 'Escape' && searchInput.value) {
          searchInput.value = '';
          this.#historyQuery = '';
          this.#syncHistoryViews();
        }
      });
    }

    if (typeof this.#document.querySelectorAll === 'function') {
      const filterButtons = this.#document.querySelectorAll('.filter-btn[data-filter]');
      for (const btn of filterButtons) {
        if (!btn) continue;
        const filterValue =
          typeof btn.getAttribute === 'function' ? btn.getAttribute('data-filter') || 'all' : 'all';
        if (typeof btn.setAttribute === 'function') {
          btn.setAttribute('aria-controls', 'history-tbody');
          btn.setAttribute('aria-pressed', filterValue === this.#historyFilter ? 'true' : 'false');
        }
        if (typeof btn.addEventListener === 'function') {
          btn.addEventListener('click', () => {
            const nextFilter = btn.getAttribute ? btn.getAttribute('data-filter') || 'all' : 'all';
            if (nextFilter === this.#historyFilter) {
              return;
            }
            this.#historyFilter = nextFilter;
            this.#syncHistoryFilterButtons();
            this.#syncHistoryViews();
          });
        }
      }

      const closeModalButtons = this.#document.querySelectorAll('[data-close-modal]');
      for (const closeBtn of closeModalButtons) {
        if (closeBtn && typeof closeBtn.addEventListener === 'function') {
          closeBtn.addEventListener('click', () => {
            const modalId = closeBtn.getAttribute ? closeBtn.getAttribute('data-close-modal') : '';
            if (modalId === 'detail-modal') {
              this.#clearActiveDetailMetadata();
            }
            this.#closeDialog(this.#getElement(modalId));
          });
        }
      }
    }

    const resetFiltersBtn = this.#getElement('reset-history-filters-btn');
    if (resetFiltersBtn && typeof resetFiltersBtn.setAttribute === 'function') {
      resetFiltersBtn.setAttribute('aria-controls', 'history-tbody');
    }
    if (resetFiltersBtn && typeof resetFiltersBtn.addEventListener === 'function') {
      resetFiltersBtn.addEventListener('click', () => {
        this.resetHistoryFilters();
        if (searchInput && typeof searchInput.focus === 'function') {
          searchInput.focus();
        }
      });
    }

    const tbody = this.#getElement('history-tbody');
    if (tbody && typeof tbody.addEventListener === 'function') {
      tbody.addEventListener('click', (event) => {
        const actionEl = PhishGuardApp.#findActionNode(event?.target, tbody);
        if (!actionEl) return;

        const action = actionEl.getAttribute ? actionEl.getAttribute('data-action') : '';
        const historyId = actionEl.getAttribute ? actionEl.getAttribute('data-history-id') : '';
        if (!historyId) return;

        if (action === 'detail') {
          this.openHistoryDetail(historyId);
        } else if (action === 'delete') {
          const result = this.deleteHistoryItem(historyId);
          if (result && result.ok && searchInput && typeof searchInput.focus === 'function') {
            searchInput.focus();
          }
        }
      });
    }

    const detailDeleteBtn = this.#getElement('detail-delete-btn');
    if (detailDeleteBtn && typeof detailDeleteBtn.addEventListener === 'function') {
      detailDeleteBtn.addEventListener('click', () => {
        const modalEl = this.#getElement('detail-modal');
        if (modalEl && !modalEl.open) {
          return;
        }
        const targetId =
          this.#activeDetailId ||
          (detailDeleteBtn.getAttribute ? detailDeleteBtn.getAttribute('data-history-id') : '');
        if (!targetId) return;
        const result = this.deleteHistoryItem(targetId);
        if (result && result.ok && searchInput && typeof searchInput.focus === 'function') {
          searchInput.focus();
        }
      });
    }

    const clearAllBtn = this.#getElement('clear-all-history-btn');
    if (clearAllBtn && typeof clearAllBtn.setAttribute === 'function') {
      clearAllBtn.setAttribute('aria-controls', 'history-tbody');
    }
    if (clearAllBtn && typeof clearAllBtn.addEventListener === 'function') {
      clearAllBtn.addEventListener('click', () => {
        const confirmModal = this.#getElement('confirm-clear-modal');
        if (confirmModal) {
          this.#openDialog(confirmModal, clearAllBtn);
        }
      });
    }

    const confirmClearBtn = this.#getElement('confirm-clear-btn');
    if (confirmClearBtn && typeof confirmClearBtn.addEventListener === 'function') {
      confirmClearBtn.addEventListener('click', () => {
        const confirmModal = this.#getElement('confirm-clear-modal');
        if (confirmModal && !confirmModal.open) {
          return;
        }
        const result = this.clearHistory();
        this.#closeDialog(confirmModal);
        if (result && result.ok && searchInput && typeof searchInput.focus === 'function') {
          searchInput.focus();
        }
      });
    }

    const detailModal = this.#getElement('detail-modal');
    if (detailModal && typeof detailModal.addEventListener === 'function') {
      detailModal.addEventListener('click', (event) => {
        if (event && event.target === detailModal) {
          this.#clearActiveDetailMetadata();
          this.#closeDialog(detailModal);
        }
      });
      detailModal.addEventListener('close', () => {
        this.#clearActiveDetailMetadata();
        if (detailModal.classList) {
          detailModal.classList.remove('is-open');
        }
        this.#restoreModalTriggerFocus();
      });
    }

    const confirmClearModal = this.#getElement('confirm-clear-modal');
    if (confirmClearModal && typeof confirmClearModal.addEventListener === 'function') {
      confirmClearModal.addEventListener('click', (event) => {
        if (event && event.target === confirmClearModal) {
          this.#closeDialog(confirmClearModal);
        }
      });
      confirmClearModal.addEventListener('close', () => {
        if (confirmClearModal.classList) {
          confirmClearModal.classList.remove('is-open');
        }
        this.#restoreModalTriggerFocus();
      });
    }

    const demoTabs = this.#queryDashboardTabs();
    demoTabs.forEach((tab, index) => {
      if (!tab || typeof tab.addEventListener !== 'function') return;
      tab.addEventListener('click', () => {
        const preset =
          typeof tab.getAttribute === 'function'
            ? tab.getAttribute('data-demo-preset')
            : tab.dataset?.demoPreset;
        if (preset) {
          this.runDashboardDemo(preset);
        }
      });

      tab.addEventListener('keydown', (event) => {
        if (
          !event ||
          event.isComposing ||
          event.altKey ||
          event.ctrlKey ||
          event.metaKey ||
          event.shiftKey ||
          (event.key !== 'ArrowRight' &&
            event.key !== 'ArrowLeft' &&
            event.key !== 'Home' &&
            event.key !== 'End')
        ) {
          return;
        }
        if (typeof event.preventDefault === 'function') {
          event.preventDefault();
        }
        let nextIdx = index;
        if (event.key === 'Home') {
          nextIdx = 0;
        } else if (event.key === 'End') {
          nextIdx = demoTabs.length - 1;
        } else {
          const offset = event.key === 'ArrowRight' ? 1 : -1;
          nextIdx = (index + offset + demoTabs.length) % demoTabs.length;
        }
        const nextTab = demoTabs[nextIdx];
        if (!nextTab) return;
        const nextPreset =
          typeof nextTab.getAttribute === 'function'
            ? nextTab.getAttribute('data-demo-preset')
            : nextTab.dataset?.demoPreset;
        if (nextPreset) {
          this.runDashboardDemo(nextPreset);
        }
        if (typeof nextTab.focus === 'function') {
          nextTab.focus();
        }
      });
    });
  }

  /**
   * Menginisialisasi simulasi demo dashboard jika elemen halaman tersedia.
   */
  #initDashboardDemo() {
    const demoTabs = this.#queryDashboardTabs();
    const hasDemoSurface =
      demoTabs.length > 0 ||
      Boolean(this.#getElement('demo-message-text')) ||
      Boolean(this.#getElement('demo-score-num'));

    if (!hasDemoSurface) {
      return;
    }

    let initialPreset = '';
    for (const tab of demoTabs) {
      const isMarkedActive =
        (tab.classList &&
          typeof tab.classList.contains === 'function' &&
          (tab.classList.contains('is-active') || tab.classList.contains('active'))) ||
        (typeof tab.getAttribute === 'function' &&
          tab.getAttribute('aria-selected') === 'true');

      if (isMarkedActive) {
        initialPreset =
          (typeof tab.getAttribute === 'function'
            ? tab.getAttribute('data-demo-preset')
            : tab.dataset?.demoPreset) || '';
        if (initialPreset) {
          break;
        }
      }
    }

    if (!initialPreset || !this.#resolveDemoMessage(initialPreset)) {
      initialPreset = '';
      for (const tab of demoTabs) {
        const candidate =
          (typeof tab.getAttribute === 'function'
            ? tab.getAttribute('data-demo-preset')
            : tab.dataset?.demoPreset) || '';
        if (candidate && this.#resolveDemoMessage(candidate)) {
          initialPreset = candidate;
          break;
        }
      }
    }

    if (!initialPreset) {
      initialPreset = 'otp';
    }

    if (this.#resolveDemoMessage(initialPreset)) {
      this.runDashboardDemo(initialPreset, { force: true });
    }
  }

  /**
   * Mengambil daftar tombol tab simulasi dashboard secara aman.
   * @returns {Array<Object>}
   */
  #queryDashboardTabs() {
    if (!this.#document || typeof this.#document.querySelectorAll !== 'function') {
      return [];
    }

    try {
      const nodes = this.#document.querySelectorAll('.demo-tab[data-demo-preset]');
      return nodes ? Array.from(nodes) : [];
    } catch {
      return [];
    }
  }

  /**
   * Mencari teks pesan sampel untuk preset tertentu secara aman.
   * @param {string} presetKey
   * @returns {string}
   */
  #resolveDemoMessage(presetKey) {
    if (!presetKey || typeof presetKey !== 'string') {
      return '';
    }

    const normalized = presetKey.trim().toLowerCase();
    if (!normalized || PhishGuardApp.#FORBIDDEN_KEYS.has(normalized)) {
      return '';
    }

    if (this.#sampleMessages instanceof Map && this.#sampleMessages.has(normalized)) {
      const val = this.#sampleMessages.get(normalized);
      return typeof val === 'string' ? val : '';
    }

    if (
      this.#sampleMessages &&
      typeof this.#sampleMessages === 'object' &&
      Object.prototype.hasOwnProperty.call(this.#sampleMessages, normalized)
    ) {
      const val = this.#sampleMessages[normalized];
      if (typeof val === 'string') {
        return val;
      }
    }

    const defaults = PhishGuardApp.DEFAULT_SAMPLE_MESSAGES;
    if (
      defaults &&
      typeof defaults === 'object' &&
      Object.prototype.hasOwnProperty.call(defaults, normalized)
    ) {
      const val = defaults[normalized];
      return typeof val === 'string' ? val : '';
    }

    return '';
  }

  /**
   * Mengembalikan label sumber simulasi berdasarkan preset.
   * @param {string} presetKey
   * @returns {string}
   */
  #getDemoSourceLabel(presetKey) {
    const labels = Object.freeze({
      otp: 'Simulasi SMS / WhatsApp',
      prize: 'Simulasi Pesan Undian',
      threat: 'Simulasi Notifikasi Akun',
      education: 'Simulasi Pesan Edukasi',
      normal: 'Simulasi Chat Normal'
    });

    const normalized = typeof presetKey === 'string' ? presetKey.trim().toLowerCase() : '';
    if (!normalized || PhishGuardApp.#FORBIDDEN_KEYS.has(normalized)) {
      return 'Simulasi Pesan';
    }
    return Object.prototype.hasOwnProperty.call(labels, normalized)
      ? labels[normalized]
      : 'Simulasi Pesan';
  }

  /**
   * Menjalankan DetectionEngine pada teks demo tanpa memengaruhi state scanner maupun riwayat.
   * @param {string} message
   * @returns {{ ok: boolean, status: string, snapshot: Object | null, errorMessage: string | null }}
   */
  #evaluateDemoMessage(message) {
    if (!this.#detectionEngine) {
      return {
        ok: false,
        status: 'unavailable',
        snapshot: null,
        errorMessage: 'Mesin deteksi tidak tersedia saat ini.'
      };
    }

    try {
      let rawResult = null;
      let status = 'success';

      if (typeof this.#detectionEngine.analyzeDetailed === 'function') {
        const detailed = this.#detectionEngine.analyzeDetailed(message);
        if (!detailed || typeof detailed !== 'object') {
          return {
            ok: false,
            status: 'failed',
            snapshot: null,
            errorMessage: 'Hasil analisis simulasi tidak valid.'
          };
        }

        status = typeof detailed.status === 'string' ? detailed.status : 'failed';
        if (
          status === 'failed' ||
          status === 'validation_error' ||
          (detailed.ok === false && status !== 'partial_success')
        ) {
          return {
            ok: false,
            status,
            snapshot: null,
            errorMessage: 'Analisis simulasi tidak dapat diselesaikan.'
          };
        }

        rawResult = detailed.result;
      } else if (typeof this.#detectionEngine.analyze === 'function') {
        rawResult = this.#detectionEngine.analyze(message);
      } else {
        return {
          ok: false,
          status: 'unavailable',
          snapshot: null,
          errorMessage: 'Mesin deteksi tidak mendukung analisis pesan.'
        };
      }

      if (!rawResult || typeof rawResult !== 'object') {
        return {
          ok: false,
          status: 'failed',
          snapshot: null,
          errorMessage: 'Hasil analisis simulasi kosong.'
        };
      }

      return {
        ok: true,
        status,
        snapshot: this.#normalizeDemoSnapshot(rawResult),
        errorMessage: null
      };
    } catch {
      return {
        ok: false,
        status: 'failed',
        snapshot: null,
        errorMessage: 'Terjadi kesalahan saat menganalisis pesan simulasi.'
      };
    }
  }

  /**
   * Membangun snapshot hasil simulasi yang aman tanpa evidence mentah maupun data sensitif.
   * @param {Object} rawResult
   * @returns {Object}
   */
  #normalizeDemoSnapshot(rawResult) {
    const numericScore =
      typeof rawResult.score === 'number' || typeof rawResult.score === 'string'
        ? Number(rawResult.score)
        : NaN;
    const clampedScore = Number.isFinite(numericScore)
      ? Math.max(0, Math.min(100, Math.round(numericScore)))
      : 0;
    const score = clampedScore === 0 ? 0 : clampedScore;

    const derivedKey =
      score >= 80
        ? 'critical'
        : score >= 55
          ? 'high'
          : score >= 25
            ? 'medium'
            : 'low';

    const rawCategoryKey =
      typeof rawResult.categoryKey === 'string' && /^[a-z0-9-]+$/.test(rawResult.categoryKey.trim().toLowerCase())
        ? rawResult.categoryKey.trim().toLowerCase()
        : '';

    const validKeys = new Set(['low', 'medium', 'high', 'critical']);
    const categoryKey = validKeys.has(rawCategoryKey) ? rawCategoryKey : derivedKey;

    const riskLevelLabels = Object.freeze({
      low: 'Low',
      medium: 'Medium',
      high: 'High',
      critical: 'Critical'
    });
    const categoryLabels = Object.freeze({
      low: 'Low Risk',
      medium: 'Medium Risk',
      high: 'High Risk',
      critical: 'Critical Risk'
    });

    const rawCategory =
      typeof rawResult.category === 'string' && rawResult.category.trim()
        ? rawResult.category.trim()
        : '';
    const riskLevel =
      typeof rawResult.riskLevel === 'string' && rawResult.riskLevel.trim()
        ? rawResult.riskLevel.trim()
        : riskLevelLabels[categoryKey];
    const category = rawCategory || categoryLabels[categoryKey];

    const rawIndicators = Array.isArray(rawResult.indicators) ? rawResult.indicators : [];
    const indicators = rawIndicators
      .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
      .map((item) => {
        const cleanId =
          typeof item.id === 'string' && !PhishGuardApp.#FORBIDDEN_KEYS.has(item.id.trim())
            ? item.id.trim()
            : 'unknown';
        return {
          id: cleanId || 'unknown',
          name:
            typeof item.name === 'string' && item.name.trim()
              ? PhishGuardApp.#redactUiText(item.name)
              : 'Indikator Mencurigakan',
          category:
            typeof item.category === 'string' && item.category.trim()
              ? item.category.trim()
              : 'Umum',
          detector:
            typeof item.detector === 'string' && item.detector.trim()
              ? item.detector.trim()
              : 'PhishGuard',
          severity:
            typeof item.severity === 'string' && item.severity.trim()
              ? item.severity.trim()
              : 'Medium',
          weight: Number.isFinite(Number(item.weight)) ? Number(item.weight) : 0
        };
      });

    const recommendationSet = new Set();
    if (Array.isArray(rawResult.recommendations)) {
      for (const rec of rawResult.recommendations) {
        if (typeof rec === 'string' && rec.trim()) {
          recommendationSet.add(PhishGuardApp.#redactUiText(rec));
        }
      }
    }

    const summary =
      typeof rawResult.summary === 'string' && rawResult.summary.trim()
        ? PhishGuardApp.#redactUiText(rawResult.summary)
        : indicators.length === 0
          ? 'Tidak terdeteksi indikator phishing atau penipuan.'
          : `Terdeteksi ${indicators.length} indikator yang perlu diwaspadai.`;

    return {
      score,
      riskLevel,
      category,
      categoryKey,
      summary,
      indicatorCount: indicators.length,
      indicators,
      recommendations: Array.from(recommendationSet)
    };
  }

  /**
   * Memperbarui tampilan kartu demo dashboard secara aman tanpa innerHTML.
   * @param {Object} payload
   */
  #renderDashboardDemo(payload) {
    if (!this.#document) {
      return;
    }

    const { presetKey, sourceLabel, message, ok, snapshot, errorMessage } = payload;

    this.#renderDashboardDemoTabs(presetKey);

    const sourceEl = this.#getElement('demo-source');
    if (sourceEl) {
      sourceEl.textContent = sourceLabel;
    }

    const msgEl = this.#getElement('demo-message-text');
    if (msgEl) {
      msgEl.textContent = message;
    }

    const scoreEl = this.#getElement('demo-score-num');
    const captionEl = this.#getElement('demo-score-caption');
    const badgeEl = this.#getElement('demo-risk-badge');
    const tagsEl = this.#getElement('demo-tags');

    if (!ok || !snapshot) {
      if (scoreEl) {
        scoreEl.textContent = '--';
        if (typeof scoreEl.setAttribute === 'function') {
          scoreEl.setAttribute('data-risk', 'error');
          scoreEl.setAttribute('aria-label', 'Skor risiko tidak tersedia');
        }
      }
      if (captionEl) {
        captionEl.textContent = errorMessage || 'Analisis simulasi tidak tersedia.';
      }
      this.#updateBadgeStyle(badgeEl, 'Error', 'error');
      this.#renderDemoTags(tagsEl, {
        ok: false,
        errorMessage: errorMessage || 'Mesin deteksi tidak tersedia.'
      });
      return;
    }

    if (scoreEl) {
      scoreEl.textContent = String(snapshot.score);
      if (typeof scoreEl.setAttribute === 'function') {
        scoreEl.setAttribute('data-risk', snapshot.categoryKey || 'low');
        scoreEl.setAttribute('aria-label', `Skor risiko ${snapshot.score} dari 100`);
      }
    }

    if (captionEl) {
      const prefix =
        snapshot.indicatorCount === 0
          ? `${snapshot.category} • Aman (0 indikator)`
          : `${snapshot.category} • ${snapshot.indicatorCount} indikator`;
      captionEl.textContent = snapshot.summary ? `${prefix} — ${snapshot.summary}` : prefix;
    }

    this.#updateBadgeStyle(badgeEl, snapshot.category, snapshot.categoryKey);
    this.#renderDemoTags(tagsEl, {
      ok: true,
      snapshot
    });
  }

  /**
   * Menyinkronkan status aktif tombol tab preset simulasi.
   * @param {string} activeKey
   */
  #renderDashboardDemoTabs(activeKey) {
    const tabs = this.#queryDashboardTabs();
    if (tabs.length === 0) {
      return;
    }

    const prefersIsActive = tabs.some(
      (tab) =>
        tab.classList &&
        typeof tab.classList.contains === 'function' &&
        tab.classList.contains('is-active')
    );
    const activeClass = prefersIsActive ? 'is-active' : 'active';

    const messageBox = this.#getElement('demo-message-box');
    for (const tab of tabs) {
      const tabKey =
        (typeof tab.getAttribute === 'function'
          ? tab.getAttribute('data-demo-preset')
          : tab.dataset?.demoPreset) || '';
      const isSelected = tabKey.trim().toLowerCase() === activeKey;

      if (tab.classList) {
        if (isSelected) {
          if (typeof tab.classList.add === 'function') {
            tab.classList.add(activeClass);
          }
        } else if (typeof tab.classList.remove === 'function') {
          tab.classList.remove('active', 'is-active');
        }
      }

      if (typeof tab.setAttribute === 'function') {
        tab.setAttribute('aria-selected', isSelected ? 'true' : 'false');
        tab.setAttribute('tabindex', isSelected ? '0' : '-1');
      }

      if (isSelected && messageBox && typeof messageBox.setAttribute === 'function') {
        const tabId =
          (typeof tab.getAttribute === 'function' ? tab.getAttribute('id') : '') ||
          tab.id ||
          '';
        if (tabId) {
          messageBox.setAttribute('aria-labelledby', tabId);
        }
      }
    }
  }

  /**
   * Merender daftar tag indikator dan status aman demo menggunakan DOM API aman.
   * @param {Object | null} tagsEl
   * @param {Object} state
   */
  #renderDemoTags(tagsEl, state) {
    if (!tagsEl || !this.#document || typeof this.#document.createElement !== 'function') {
      return;
    }

    this.#clearElementChildren(tagsEl);
    if (Array.isArray(tagsEl.children) && tagsEl.children.length > 0 && typeof tagsEl.removeChild !== 'function') {
      tagsEl.children.length = 0;
    }

    const indBatch = this.#createBatchTarget(tagsEl);
    const appendTag = (text, extraClass) => {
      if (!text || typeof indBatch.appendChild !== 'function') {
        return;
      }
      const span = this.#document.createElement('span');
      span.className = extraClass ? `tag demo-tag ${extraClass}` : 'tag demo-tag';
      span.textContent = text;
      indBatch.appendChild(span);
    };

    if (!state.ok || !state.snapshot) {
      appendTag(state.errorMessage || 'Analisis gagal', 'demo-tag--error');
      this.#commitBatchTarget(tagsEl, indBatch);
      return;
    }

    const { snapshot } = state;
    if (snapshot.indicators.length === 0) {
      appendTag('Aman: Tidak ditemukan indikator ancaman', 'demo-tag--safe');
      this.#commitBatchTarget(tagsEl, indBatch);
      return;
    }

    for (const indicator of snapshot.indicators) {
      appendTag(
        `${indicator.name} (${indicator.category} • ${indicator.severity})`,
        'demo-tag--indicator'
      );
    }

    if (snapshot.recommendations.length > 0) {
      appendTag(`Saran: ${snapshot.recommendations[0]}`, 'demo-tag--recommendation');
    }
    this.#commitBatchTarget(tagsEl, indBatch);
  }

  /**
   * Membuat salinan defensif hasil runDashboardDemo agar state cache terlindungi.
   * @param {Object} outcome
   * @returns {Object}
   */
  #cloneDemoOutcome(outcome) {
    return {
      ok: Boolean(outcome.ok),
      status: outcome.status,
      preset: outcome.preset,
      sourceLabel: outcome.sourceLabel,
      message: outcome.message,
      cached: Boolean(outcome.cached),
      errorMessage: outcome.errorMessage || null,
      snapshot: outcome.snapshot
        ? {
            score: outcome.snapshot.score,
            riskLevel: outcome.snapshot.riskLevel,
            category: outcome.snapshot.category,
            categoryKey: outcome.snapshot.categoryKey,
            summary: outcome.snapshot.summary,
            indicatorCount: outcome.snapshot.indicatorCount,
            indicators: outcome.snapshot.indicators.map((item) => ({ ...item })),
            recommendations: [...outcome.snapshot.recommendations]
          }
        : null
    };
  }

  /**
   * Menemukan elemen ancestor terdekat (atau diri sendiri) yang memiliki atribut data-action.
   * Berfungsi baik di browser maupun fake DOM tanpa ketergantungan method Element.closest().
   * @param {Object|null} startNode
   * @param {Object|null} boundaryNode
   * @returns {Object|null}
   */
  static #findActionNode(startNode, boundaryNode) {
    let current = startNode;
    while (current && current !== boundaryNode) {
      if (
        typeof current.getAttribute === 'function' &&
        current.getAttribute('data-action')
      ) {
        return current;
      }
      current = current.parentNode || null;
    }
    return null;
  }

  #restoreModalTriggerFocus() {
    const trigger = this.#lastModalTrigger;
    this.#lastModalTrigger = null;
    if (trigger && typeof trigger.focus === 'function' && trigger.isConnected !== false) {
      trigger.focus();
    }
  }

  #openDialog(dialogEl, triggerEl = null) {
    if (!dialogEl) return;
    const fallbackActive =
      this.#document && this.#document.activeElement ? this.#document.activeElement : null;
    this.#lastModalTrigger = triggerEl || fallbackActive;
    if (typeof dialogEl.showModal === 'function') {
      if (!dialogEl.open) {
        try {
          dialogEl.showModal();
        } catch {
          dialogEl.open = true;
        }
      }
    } else {
      dialogEl.open = true;
    }
    if (dialogEl.classList) {
      dialogEl.classList.add('is-open');
    }
    const focusTarget =
      typeof dialogEl.querySelector === 'function'
        ? dialogEl.querySelector('[data-close-modal]') || dialogEl
        : dialogEl;
    if (focusTarget && typeof focusTarget.focus === 'function') {
      focusTarget.focus();
    }
  }

  #closeDialog(dialogEl) {
    if (!dialogEl) return;
    if (typeof dialogEl.close === 'function') {
      try {
        if (dialogEl.open) {
          dialogEl.close();
        }
      } catch {
        dialogEl.open = false;
      }
    } else {
      dialogEl.open = false;
    }
    if (dialogEl.classList) {
      dialogEl.classList.remove('is-open');
    }
    this.#restoreModalTriggerFocus();
  }

  static #formatHistoryTimestamp(rawTimestamp) {
    if (typeof rawTimestamp !== 'string' || !rawTimestamp.trim()) {
      return '-';
    }
    const ms = Date.parse(rawTimestamp);
    if (Number.isNaN(ms)) {
      return rawTimestamp.trim();
    }
    try {
      return new Intl.DateTimeFormat('id-ID', {
        dateStyle: 'medium',
        timeStyle: 'short'
      }).format(new Date(ms));
    } catch {
      return rawTimestamp.trim();
    }
  }

  #clearActiveDetailMetadata() {
    this.#activeDetailId = null;
    const deleteBtn = this.#getElement('detail-delete-btn');
    if (deleteBtn) {
      if (typeof deleteBtn.removeAttribute === 'function') {
        deleteBtn.removeAttribute('data-history-id');
      } else if (typeof deleteBtn.setAttribute === 'function') {
        deleteBtn.setAttribute('data-history-id', '');
      }
    }
  }

  #renderDetailModal(record) {
    const bodyEl = this.#getElement('detail-modal-body');
    const deleteBtn = this.#getElement('detail-delete-btn');
    if (deleteBtn) {
      deleteBtn.disabled = !this.#historyManager;
      if (typeof deleteBtn.setAttribute === 'function') {
        deleteBtn.setAttribute('data-history-id', record.id);
      }
    }

    if (!bodyEl || !this.#document || typeof this.#document.createElement !== 'function') {
      return;
    }

    this.#clearElementChildren(bodyEl);

    const score = typeof record.score === 'number' && Number.isFinite(record.score) ? record.score : 0;
    const riskLevel = record.riskLevel || (score >= 80 ? 'Critical' : score >= 55 ? 'High' : score >= 25 ? 'Medium' : 'Low');
    const categoryKey = record.categoryKey || riskLevel.toLowerCase();
    const indicators = Array.isArray(record.indicators) ? record.indicators : [];
    const recommendations = Array.isArray(record.recommendations) ? record.recommendations : [];
    const urls = Array.isArray(record.urls) ? record.urls : [];

    // 1. Ringkasan metadata aman
    const metaSection = this.#document.createElement('div');
    metaSection.className = 'detail-modal-meta';

    const badge = this.#document.createElement('span');
    badge.className = `risk-badge risk-badge--${categoryKey}`;
    badge.textContent = record.category || `${riskLevel} Risk`;
    if (typeof badge.setAttribute === 'function') {
      badge.setAttribute('data-risk', categoryKey);
    }

    const scoreLine = this.#document.createElement('p');
    scoreLine.textContent = `Skor Risiko: ${score} / 100 (${riskLevel}) • Waktu: ${PhishGuardApp.#formatHistoryTimestamp(record.timestamp)}`;

    const summaryLine = this.#document.createElement('p');
    const safeSummary =
      typeof record.summary === 'string' ? PhishGuardApp.#redactUiText(record.summary) : '';
    summaryLine.textContent =
      safeSummary || 'Ringkasan analisis tidak tersedia pada catatan versi lama.';

    metaSection.appendChild(badge);
    metaSection.appendChild(scoreLine);
    metaSection.appendChild(summaryLine);
    bodyEl.appendChild(metaSection);

    // 2. Indikator terdeteksi
    const indHeading = this.#document.createElement('h3');
    indHeading.textContent = `Indikator Terdeteksi (${indicators.length})`;
    bodyEl.appendChild(indHeading);

    if (indicators.length === 0) {
      const emptyInd = this.#document.createElement('p');
      emptyInd.textContent = 'Tidak ada indikator risiko yang tersimpan.';
      bodyEl.appendChild(emptyInd);
    } else {
      const indList = this.#document.createElement('ul');
      indList.className = 'detail-indicator-list';
      for (const ind of indicators) {
        const li = this.#document.createElement('li');
        const label = ind.name || ind.id || 'Indikator';
        const cat = ind.category ? ` [${ind.category}]` : '';
        const sev = ind.severity ? ` (${ind.severity})` : '';
        const reason = ind.reason ? ` — ${ind.reason}` : '';
        li.textContent = `${label}${cat}${sev}${reason}`;
        indList.appendChild(li);
      }
      bodyEl.appendChild(indList);
    }

    // 3. URL terdeteksi yang sudah disanitasi
    if (urls.length > 0) {
      const urlHeading = this.#document.createElement('h3');
      urlHeading.textContent = `Informasi URL Tersanitasi (${urls.length})`;
      bodyEl.appendChild(urlHeading);

      const urlList = this.#document.createElement('ul');
      urlList.className = 'detail-url-list';
      for (const u of urls) {
        const li = this.#document.createElement('li');
        const flagLabels =
          Array.isArray(u.flags) && u.flags.length > 0
            ? ` [${u.flags.map((f) => f.label).filter(Boolean).join(', ')}]`
            : '';
        const rawNote = typeof u.note === 'string' ? PhishGuardApp.#redactUiText(u.note) : '';
        li.textContent = `${u.hostname || '-'} (${u.protocol || 'unknown'})${flagLabels}${rawNote ? ` — ${rawNote}` : ''}`;
        urlList.appendChild(li);
      }
      bodyEl.appendChild(urlList);
    }

    // 4. Rekomendasi tindakan
    if (recommendations.length > 0) {
      const recHeading = this.#document.createElement('h3');
      recHeading.textContent = 'Rekomendasi Tindakan';
      bodyEl.appendChild(recHeading);

      const recUl = this.#document.createElement('ul');
      recUl.className = 'detail-recommendation-list';
      for (const rec of recommendations) {
        const li = this.#document.createElement('li');
        li.textContent = rec;
        recUl.appendChild(li);
      }
      bodyEl.appendChild(recUl);
    }
  }

  #renderLoadingState(isLoading) {
    const loadingEl = this.#getElement('scan-loading');
    const stepEl = this.#getElement('scan-loading-step');
    const scanBtn = this.#getElement('scan-btn');
    const rescanBtn = this.#getElement('rescan-btn');
    const scannerForm = this.#getElement('scanner-form');
    const busyStr = isLoading ? 'true' : 'false';
    if (loadingEl) {
      if (loadingEl.classList) {
        loadingEl.classList.toggle('is-visible', Boolean(isLoading));
      }
      if (typeof loadingEl.setAttribute === 'function') {
        loadingEl.setAttribute('aria-hidden', isLoading ? 'false' : 'true');
      }
    }
    if (scannerForm && typeof scannerForm.setAttribute === 'function') {
      scannerForm.setAttribute('aria-busy', busyStr);
    }
    if (stepEl) {
      stepEl.textContent = isLoading
        ? 'Memeriksa konteks kalimat, pola penipuan, dan struktur URL...'
        : 'Memeriksa konteks kalimat dan pola risiko';
    }
    if (scanBtn) {
      scanBtn.disabled = Boolean(isLoading);
      if (scanBtn.classList) {
        scanBtn.classList.toggle('is-loading', Boolean(isLoading));
      }
      if (typeof scanBtn.setAttribute === 'function') {
        scanBtn.setAttribute('aria-busy', busyStr);
      }
    }
    if (rescanBtn) {
      rescanBtn.disabled = Boolean(isLoading);
      if (rescanBtn.classList) {
        rescanBtn.classList.toggle('is-loading', Boolean(isLoading));
      }
      if (typeof rescanBtn.setAttribute === 'function') {
        rescanBtn.setAttribute('aria-busy', busyStr);
      }
    }
  }

  #setMessageInputInvalid(isInvalid) {
    const messageInput = this.#getElement('message-input');
    if (messageInput && typeof messageInput.setAttribute === 'function') {
      messageInput.setAttribute('aria-invalid', isInvalid ? 'true' : 'false');
    }
  }

  #renderValidationOrError(message, { invalidInput = false } = {}) {
    const alertEl = this.#getElement('validation-alert');
    const msgEl = this.#getElement('validation-message');
    if (msgEl) {
      msgEl.textContent = typeof message === 'string' ? message : '';
    }
    if (alertEl && alertEl.classList) {
      alertEl.classList.add('is-visible');
    }
    if (alertEl && typeof alertEl.setAttribute === 'function') {
      alertEl.setAttribute('aria-hidden', 'false');
    }
    if (invalidInput) {
      this.#setMessageInputInvalid(true);
    }
  }

  #clearValidationAlert({ resetInvalid = true } = {}) {
    const alertEl = this.#getElement('validation-alert');
    const msgEl = this.#getElement('validation-message');
    if (msgEl) {
      msgEl.textContent = '';
    }
    if (alertEl && alertEl.classList) {
      alertEl.classList.remove('is-visible');
    }
    if (alertEl && typeof alertEl.setAttribute === 'function') {
      alertEl.setAttribute('aria-hidden', 'true');
    }
    if (resetInvalid) {
      this.#setMessageInputInvalid(false);
    }
  }

  #updateGaugeSvg(score, categoryKey) {
    const gaugeEl = this.#getElement('gauge-progress');
    if (!gaugeEl) return;

    const rawRadius =
      typeof gaugeEl.getAttribute === 'function' ? Number(gaugeEl.getAttribute('r')) : NaN;
    const radius = Number.isFinite(rawRadius) && rawRadius > 0 ? rawRadius : 54;
    const circumference = 2 * Math.PI * radius;
    const safeScore =
      typeof score === 'number' && Number.isFinite(score)
        ? Math.min(100, Math.max(0, Math.round(score))) || 0
        : 0;
    const dashOffset = circumference * (1 - safeScore / 100);

    if (gaugeEl.style) {
      gaugeEl.style.strokeDasharray = circumference.toFixed(2);
      gaugeEl.style.strokeDashoffset = dashOffset.toFixed(2);
    }
    if (typeof gaugeEl.setAttribute === 'function') {
      gaugeEl.setAttribute('data-score', String(safeScore));
      gaugeEl.setAttribute('data-risk', categoryKey || 'low');
      gaugeEl.setAttribute('role', 'progressbar');
      gaugeEl.setAttribute('aria-valuemin', '0');
      gaugeEl.setAttribute('aria-valuemax', '100');
      gaugeEl.setAttribute('aria-valuenow', String(safeScore));
      gaugeEl.setAttribute('aria-label', `Skor risiko ${safeScore} dari 100`);
    }
  }

  #updateBadgeStyle(badgeEl, label, categoryKey) {
    if (!badgeEl) return;
    const safeKey =
      typeof categoryKey === 'string' && categoryKey.trim()
        ? categoryKey.trim().toLowerCase()
        : 'low';
    badgeEl.textContent =
      typeof label === 'string' && label.trim() ? label.trim() : 'Low Risk';
    if (badgeEl.classList) {
      badgeEl.classList.remove(
        'risk-badge--low',
        'risk-badge--medium',
        'risk-badge--high',
        'risk-badge--critical',
        'risk-badge--error'
      );
      badgeEl.classList.add(`risk-badge--${safeKey}`);
    }
    if (typeof badgeEl.setAttribute === 'function') {
      badgeEl.setAttribute('data-risk', safeKey);
    }
  }

  #updateSaveButtonUi({ saveFailed = false } = {}) {
    const saveResultBtn = this.#getElement('save-result-btn');
    const saveBtnText = this.#getElement('save-btn-text');

    if (!this.#lastResult) {
      if (saveResultBtn) saveResultBtn.disabled = true;
      if (saveBtnText) saveBtnText.textContent = 'Simpan Hasil';
      return;
    }

    if (this.#lastResultSaved) {
      if (saveResultBtn) saveResultBtn.disabled = true;
      if (saveBtnText) saveBtnText.textContent = 'Tersimpan';
      return;
    }

    if (saveResultBtn) saveResultBtn.disabled = false;
    if (saveBtnText) {
      saveBtnText.textContent = saveFailed ? 'Gagal Simpan (Coba Lagi)' : 'Simpan Hasil';
    }
  }

  #renderScanResult(result, { historyError } = {}) {
    const resultSection = this.#getElement('result-section');
    if (!resultSection) return;

    if (resultSection.classList) {
      resultSection.classList.add('is-visible');
    }
    if (typeof resultSection.setAttribute === 'function') {
      resultSection.setAttribute('aria-hidden', 'false');
    }

    const setText = (id, value) => {
      const el = this.#getElement(id);
      if (el) el.textContent = String(value);
    };

    setText('result-score-value', result.score);
    const scoreValueEl = this.#getElement('result-score-value');
    if (scoreValueEl && typeof scoreValueEl.setAttribute === 'function') {
      scoreValueEl.setAttribute('data-risk', result.categoryKey || 'low');
    }
    setText('detail-score-text', `${result.score} / 100`);
    this.#updateBadgeStyle(this.#getElement('result-category-badge'), result.category, result.categoryKey);
    this.#updateBadgeStyle(this.#getElement('detail-category-badge'), result.category, result.categoryKey);
    setText('result-heading', `Ringkasan Risiko — ${result.riskLevel}`);
    setText('result-summary-text', result.summary);
    setText('detail-indicator-count', result.indicatorCount);
    setText('indicator-count', result.indicatorCount);
    setText('detail-url-count', result.urlCount);
    setText('url-count', result.urlCount);

    this.#updateGaugeSvg(result.score, result.categoryKey);
    this.#updateSaveButtonUi({ saveFailed: Boolean(historyError) });

    const indicatorsContainer = this.#getElement('indicators-container');
    if (indicatorsContainer && typeof this.#document.createElement === 'function') {
      this.#clearElementChildren(indicatorsContainer);
      const indFragment = this.#createBatchTarget(indicatorsContainer);
      if (result.indicators.length === 0) {
        const emptyInfo = this.#document.createElement('p');
        emptyInfo.className = 'empty-indicator-note';
        emptyInfo.textContent = 'Tidak ada indikator risiko yang terdeteksi oleh aturan lokal.';
        indFragment.appendChild(emptyInfo);
      } else {
        for (const ind of result.indicators) {
          const card = this.#document.createElement('div');
          card.className = 'indicator-card';
          const sevKey =
            typeof ind.severity === 'string' && ind.severity.trim()
              ? ind.severity.trim().toLowerCase()
              : 'medium';
          if (typeof card.setAttribute === 'function') {
            card.setAttribute('data-severity', sevKey);
          }

          const header = this.#document.createElement('div');
          header.className = 'indicator-card-header';

          const title = this.#document.createElement('strong');
          title.textContent = ind.name;

          const meta = this.#document.createElement('span');
          meta.className = 'indicator-meta';
          meta.textContent = `${ind.severity} • ${ind.category}`;
          if (typeof meta.setAttribute === 'function') {
            meta.setAttribute('data-severity', sevKey);
          }

          const reason = this.#document.createElement('p');
          reason.textContent = ind.reason;

          header.appendChild(title);
          header.appendChild(meta);
          card.appendChild(header);
          card.appendChild(reason);
          indFragment.appendChild(card);
        }
      }
      this.#commitBatchTarget(indicatorsContainer, indFragment);
    }

    const urlsContainer = this.#getElement('urls-container');
    if (urlsContainer && typeof this.#document.createElement === 'function') {
      this.#clearElementChildren(urlsContainer);
      const urlFragment = this.#createBatchTarget(urlsContainer);
      if (result.urls.length === 0) {
        const noUrl = this.#document.createElement('p');
        noUrl.className = 'empty-url-note';
        noUrl.textContent = 'Tidak ditemukan URL pada pesan ini.';
        urlFragment.appendChild(noUrl);
      } else {
        for (const urlInfo of result.urls) {
          const row = this.#document.createElement('div');
          row.className = 'url-item';
          const flagLabels =
            Array.isArray(urlInfo.flags) && urlInfo.flags.length > 0
              ? ` [${urlInfo.flags.map((f) => f.label).filter(Boolean).join(', ')}]`
              : '';
          const noteText =
            typeof urlInfo.note === 'string' && urlInfo.note.trim() ? ` — ${urlInfo.note.trim()}` : '';
          row.textContent = `${urlInfo.hostname || '-'} (${urlInfo.protocol || 'unknown'})${flagLabels}${noteText}`;
          urlFragment.appendChild(row);
        }
      }
      this.#commitBatchTarget(urlsContainer, urlFragment);
    }

    const recList = this.#getElement('recommendations-list');
    if (recList && typeof this.#document.createElement === 'function') {
      this.#clearElementChildren(recList);
      const recFragment = this.#createBatchTarget(recList);
      const recs =
        result.recommendations.length > 0
          ? result.recommendations
          : ['Tetap verifikasi identitas pengirim melalui kanal resmi sebelum mengambil tindakan.'];
      for (const rec of recs) {
        const li = this.#document.createElement('li');
        li.textContent = rec;
        recFragment.appendChild(li);
      }
      this.#commitBatchTarget(recList, recFragment);
    }

    const breakdownEl = this.#getElement('score-breakdown');
    if (breakdownEl && typeof this.#document.createElement === 'function') {
      this.#clearElementChildren(breakdownEl);
      const breakdownFragment = this.#createBatchTarget(breakdownEl);
      for (const b of result.scoreBreakdown) {
        const row = this.#document.createElement('div');
        row.className = 'breakdown-row';
        row.textContent = `${b.label}: ${b.appliedWeight} poin (${b.note})`;
        breakdownFragment.appendChild(row);
      }
      this.#commitBatchTarget(breakdownEl, breakdownFragment);
    }
  }

  #showToast(message, type = 'info') {
    const container = this.#getElement('toast-container');
    if (!container || !this.#document || typeof this.#document.createElement !== 'function') {
      return;
    }

    while (
      container.children &&
      container.children.length >= 4 &&
      container.firstChild &&
      typeof container.removeChild === 'function'
    ) {
      container.removeChild(container.firstChild);
    }

    const safeType =
      type === 'success' || type === 'warning' || type === 'error' || type === 'info' ? type : 'info';
    const toast = this.#document.createElement('div');
    toast.className = `toast toast--${safeType}`;
    if (typeof toast.setAttribute === 'function') {
      toast.setAttribute('role', safeType === 'error' ? 'alert' : 'status');
      toast.setAttribute('data-toast-type', safeType);
    }
    toast.textContent = typeof message === 'string' ? message : '';
    container.appendChild(toast);

    if (this.#toastDurationMs > 0 && typeof setTimeout === 'function') {
      const timer = setTimeout(() => {
        if (
          typeof container.removeChild === 'function' &&
          (!toast.parentNode || toast.parentNode === container)
        ) {
          try {
            container.removeChild(toast);
          } catch {
            // Abaikan jika toast sudah dihapus lebih awal
          }
        }
      }, this.#toastDurationMs);
      if (timer && typeof timer.unref === 'function') {
        timer.unref();
      }
    }
  }

  #syncHistoryFilterButtons() {
    if (!this.#document || typeof this.#document.querySelectorAll !== 'function') {
      return;
    }
    const activeFilter = this.#historyFilter || 'all';
    const filterButtons = this.#document.querySelectorAll('.filter-btn[data-filter]');
    for (const btn of filterButtons) {
      if (!btn) continue;
      const val = typeof btn.getAttribute === 'function' ? btn.getAttribute('data-filter') || 'all' : '';
      const isActive = val === activeFilter;
      if (btn.classList) {
        btn.classList.toggle('active', isActive);
      }
      if (typeof btn.setAttribute === 'function') {
        btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
      }
    }
  }

  #syncHistoryViews() {
    if (!this.#document) return;

    const stats = this.getStatistics();
    const riskCounts = stats.riskLevelCounts || { Low: 0, Medium: 0, High: 0, Critical: 0 };

    if (typeof this.#document.querySelectorAll === 'function') {
      const badges = this.#document.querySelectorAll('[data-history-count]');
      for (const badge of badges) {
        if (badge) {
          badge.textContent = stats.totalScans > 0 ? String(stats.totalScans) : '';
          if (typeof badge.setAttribute === 'function') {
            badge.setAttribute('data-count', String(stats.totalScans));
            badge.setAttribute('role', 'status');
            badge.setAttribute('aria-live', 'polite');
            badge.setAttribute('aria-label', `Jumlah riwayat pemindaian: ${stats.totalScans}`);
          }
        }
      }
    }

    const statTotal = this.#getElement('stat-total');
    const statHigh = this.#getElement('stat-high-risk');
    const statAvg = this.#getElement('stat-avg-score');
    const statLowCount = this.#getElement('stat-low-count');
    const statMediumCount = this.#getElement('stat-medium-count');
    const statHighCount = this.#getElement('stat-high-count');
    const statCriticalCount = this.#getElement('stat-critical-count');

    if (statTotal) statTotal.textContent = String(stats.totalScans);
    if (statHigh) statHigh.textContent = String(stats.highAndCriticalCount || 0);
    if (statAvg) statAvg.textContent = String(stats.averageScore);
    if (statLowCount) statLowCount.textContent = String(riskCounts.Low || 0);
    if (statMediumCount) statMediumCount.textContent = String(riskCounts.Medium || 0);
    if (statHighCount) statHighCount.textContent = String(riskCounts.High || 0);
    if (statCriticalCount) statCriticalCount.textContent = String(riskCounts.Critical || 0);

    const tbody = this.#getElement('history-tbody');
    const tableWrap = this.#getElement('history-table-wrap');
    const emptyState = this.#getElement('history-empty');
    const emptyTitle = this.#getElement('history-empty-title');
    const emptyDesc = this.#getElement('history-empty-desc');
    if (emptyDesc && typeof emptyDesc.setAttribute === 'function') {
      emptyDesc.setAttribute('role', 'status');
      emptyDesc.setAttribute('aria-live', 'polite');
    }
    const clearAllBtn = this.#getElement('clear-all-history-btn');
    const resetFiltersBtn = this.#getElement('reset-history-filters-btn');

    if (clearAllBtn) {
      clearAllBtn.disabled = !this.#historyManager || stats.totalScans === 0;
    }

    // Deteksi kendala pembacaan localStorage (mis. storage unavailable atau JSON rusak) secara aman
    const storageError =
      this.#historyManager && typeof this.#historyManager.getLastError === 'function'
        ? this.#historyManager.getLastError()
        : null;

    if (
      stats.totalScans === 0 &&
      !storageError &&
      (this.#historyFilter !== 'all' ||
        (typeof this.#historyQuery === 'string' && this.#historyQuery.length > 0))
    ) {
      this.#historyFilter = 'all';
      this.#historyQuery = '';
      const searchInput = this.#getElement('history-search');
      if (searchInput) {
        searchInput.value = '';
      }
      this.#syncHistoryFilterButtons();
    }

    const hasActiveFilter =
      (this.#historyFilter && this.#historyFilter !== 'all') ||
      (typeof this.#historyQuery === 'string' && this.#historyQuery.trim().length > 0);
    if (resetFiltersBtn && resetFiltersBtn.classList) {
      resetFiltersBtn.classList.toggle('is-hidden', !hasActiveFilter || stats.totalScans === 0);
    }

    if (!tbody || typeof this.#document.createElement !== 'function') return;

    const criteria = {
      query: this.#historyQuery
    };
    if (this.#historyFilter && this.#historyFilter !== 'all') {
      criteria.riskLevel = this.#historyFilter;
    }
    const records = this.getHistory(criteria);

    const resultCountEl = this.#getElement('history-result-count');
    if (resultCountEl) {
      const showCount = stats.totalScans > 0 && hasActiveFilter && !storageError;
      if (resultCountEl.classList) {
        resultCountEl.classList.toggle('is-hidden', !showCount);
      }
      resultCountEl.textContent = showCount
        ? `Menampilkan ${records.length} dari ${stats.totalScans} riwayat tersimpan.`
        : '';
    }

    if (storageError) {
      this.#lastError = {
        code: storageError.code || 'STORAGE_READ_FAILED',
        message: 'Penyimpanan lokal tidak tersedia atau data riwayat rusak.'
      };
    }

    this.#clearElementChildren(tbody);
    if (records.length === 0) {
      if (tableWrap && tableWrap.classList) tableWrap.classList.add('is-hidden');
      if (emptyState && emptyState.classList) emptyState.classList.remove('is-hidden');

      if (emptyTitle && emptyDesc) {
        if (storageError) {
          emptyTitle.textContent = 'Riwayat tidak dapat dimuat';
          emptyDesc.textContent =
            storageError.code === 'STORAGE_UNAVAILABLE'
              ? 'Penyimpanan lokal (localStorage) tidak tersedia atau diblokir oleh browser Anda.'
              : 'Data riwayat di penyimpanan lokal rusak atau tidak dapat dibaca.';
        } else if (hasActiveFilter && stats.totalScans > 0) {
          emptyTitle.textContent = 'Tidak ada riwayat yang cocok';
          emptyDesc.textContent =
            'Coba ubah kata kunci pencarian atau tekan Reset Filter untuk menampilkan seluruh riwayat.';
        } else {
          emptyTitle.textContent = 'Belum ada riwayat pemeriksaan';
          emptyDesc.textContent =
            'Pesan yang Anda analisis tidak disimpan secara otomatis. Gunakan tombol "Simpan Hasil" di halaman Scanner untuk menyimpan hasil ke sini.';
        }
      }
      return;
    }

    if (tableWrap && tableWrap.classList) tableWrap.classList.remove('is-hidden');
    if (emptyState && emptyState.classList) emptyState.classList.add('is-hidden');

    const rowsBatch = this.#createBatchTarget(tbody);
    records.forEach((record, index) => {
      const tr = this.#document.createElement('tr');
      const indicators = Array.isArray(record.indicators) ? record.indicators : [];
      const indCount =
        typeof record.indicatorCount === 'number' && Number.isFinite(record.indicatorCount)
          ? record.indicatorCount
          : indicators.length;
      const scoreVal =
        typeof record.score === 'number' && Number.isFinite(record.score) ? record.score : 0;
      const riskLevel =
        record.riskLevel ||
        (scoreVal >= 80 ? 'Critical' : scoreVal >= 55 ? 'High' : scoreVal >= 25 ? 'Medium' : 'Low');
      const categoryKey = record.categoryKey || riskLevel.toLowerCase();
      const categoryLabel = record.category || `${riskLevel} Risk`;

      // Kolom 1: Nomor urut
      const tdNo = this.#document.createElement('td');
      tdNo.className = 'col-no';
      tdNo.textContent = String(index + 1);
      if (typeof tdNo.setAttribute === 'function') {
        tdNo.setAttribute('data-label', 'No.');
      }
      tr.appendChild(tdNo);

      // Kolom 2: Ringkasan analisis & kategori indikator aman (tanpa pesan asli)
      const tdSummary = this.#document.createElement('td');
      if (typeof tdSummary.setAttribute === 'function') {
        tdSummary.setAttribute('data-label', 'Ringkasan');
      }
      const summaryTitle = this.#document.createElement('div');
      summaryTitle.className = 'history-summary-title';
      summaryTitle.textContent =
        record.summary || `Skor ${scoreVal}/100 (${riskLevel}) tanpa ringkasan tambahan.`;
      const summaryMeta = this.#document.createElement('small');
      summaryMeta.className = 'history-summary-meta';
      const indCategories = Array.from(
        new Set(indicators.map((i) => i.category).filter(Boolean))
      ).join(', ');
      summaryMeta.textContent = indCategories
        ? `${indCategories} • ${indCount} indikator`
        : `${indCount} indikator terdeteksi`;
      tdSummary.appendChild(summaryTitle);
      tdSummary.appendChild(summaryMeta);
      tr.appendChild(tdSummary);

      // Kolom 3: Skor risiko
      const tdScore = this.#document.createElement('td');
      tdScore.className = `history-score history-score--${categoryKey}`;
      tdScore.textContent = `${scoreVal} / 100`;
      if (typeof tdScore.setAttribute === 'function') {
        tdScore.setAttribute('data-label', 'Skor Risiko');
      }
      tr.appendChild(tdScore);

      // Kolom 4: Kategori & level risiko
      const tdCat = this.#document.createElement('td');
      if (typeof tdCat.setAttribute === 'function') {
        tdCat.setAttribute('data-label', 'Kategori');
      }
      const badge = this.#document.createElement('span');
      badge.className = `risk-badge risk-badge--${categoryKey}`;
      if (typeof badge.setAttribute === 'function') {
        badge.setAttribute('data-risk', categoryKey);
      }
      badge.textContent = categoryLabel;
      tdCat.appendChild(badge);
      tr.appendChild(tdCat);

      // Kolom 5: Waktu
      const tdTime = this.#document.createElement('td');
      tdTime.textContent = PhishGuardApp.#formatHistoryTimestamp(record.timestamp);
      if (typeof tdTime.setAttribute === 'function') {
        tdTime.setAttribute('data-label', 'Waktu');
      }
      tr.appendChild(tdTime);

      // Kolom 6: Tombol aksi (Detail & Hapus satuan)
      const tdActions = this.#document.createElement('td');
      tdActions.className = 'history-actions-cell';

      const detailBtn = this.#document.createElement('button');
      detailBtn.className = 'btn btn-secondary btn-sm history-detail-btn';
      detailBtn.textContent = 'Detail';
      if (typeof detailBtn.setAttribute === 'function') {
        detailBtn.setAttribute('type', 'button');
        detailBtn.setAttribute('data-action', 'detail');
        detailBtn.setAttribute('data-history-id', record.id);
        detailBtn.setAttribute('aria-label', `Lihat detail riwayat nomor ${index + 1} (${riskLevel})`);
      }

      const deleteBtn = this.#document.createElement('button');
      deleteBtn.className = 'btn btn-danger btn-sm history-delete-btn';
      deleteBtn.textContent = 'Hapus';
      if (typeof deleteBtn.setAttribute === 'function') {
        deleteBtn.setAttribute('type', 'button');
        deleteBtn.setAttribute('data-action', 'delete');
        deleteBtn.setAttribute('data-history-id', record.id);
        deleteBtn.setAttribute('aria-label', `Hapus riwayat nomor ${index + 1}`);
      }

      tdActions.appendChild(detailBtn);
      tdActions.appendChild(deleteBtn);
      tr.appendChild(tdActions);

      rowsBatch.appendChild(tr);
    });
    this.#commitBatchTarget(tbody, rowsBatch);
  }
}

// Kompatibilitas browser (global + bootstrap tunggal aman) dan Node.js
if (typeof window !== 'undefined') {
  window.PhishGuardApp = PhishGuardApp;

  if (typeof document !== 'undefined') {
    const startBrowserApp = () => {
      if (!window.phishGuardApp) {
        window.phishGuardApp = PhishGuardApp.bootstrap({ document });
      }
    };

    if (document.readyState === 'loading' && typeof document.addEventListener === 'function') {
      document.addEventListener('DOMContentLoaded', startBrowserApp, { once: true });
    } else {
      startBrowserApp();
    }
  }
}
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { PhishGuardApp };
}
