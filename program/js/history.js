/**
 * PhishGuard — HistoryManager (Privacy-First Local Persistence)
 *
 * Mengelola penyimpanan, pembacaan, pencarian, statistik, dan penghapusan riwayat
 * hasil pemindaian pada localStorage tanpa menyimpan pesan asli maupun rahasia
 * (OTP, PIN, password, CVV) demi menjaga privasi pengguna.
 */

'use strict';

/**
 * Class HistoryManager
 * Mengenkapsulasi siklus hidup riwayat pemindaian lokal dengan defensive copying,
 * dependency injection storage untuk pengujian, serta ketahanan terhadap JSON rusak,
 * localStorage tidak tersedia, dan error kuota penuh (QuotaExceededError).
 */
class HistoryManager {
  static DEFAULT_STORAGE_KEY = 'phishguard_scan_history_v1';
  static DEFAULT_MAX_ITEMS = 100;
  static #INVISIBLE_OR_CONTROL_REGEX =
    /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u00AD\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/g;
  static #FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
  static #VALID_CATEGORY_KEY_PATTERN = /^[a-z0-9-]+$/;
  static #EXPLICIT_SECRET_ASSIGNMENT_REGEX =
    /\b(otp|kode\s+otp|kode\s+verifikasi|kode\s+autentikasi|kode\s+otentikasi|kode\s+akses|kode\s+rahasia|kode\s+2fa|kode\s+mfa|m-?pin|pin|password|kata\s+sandi|sandi|passcode|passphrase|cvv|cvc|nik|token|secret|api[_-]?key)\b(\s*(?::|=|\badalah\b|\byaitu\b)\s*)([^\s,;]+)/gi;
  static #KEYWORD_WITH_SECRET_VALUE_REGEX =
    /\b(otp|kode\s+otp|kode\s+verifikasi|kode\s+autentikasi|kode\s+otentikasi|kode\s+akses|m-?pin|pin|password|kata\s+sandi|passcode|passphrase|cvv|cvc|nik)\b(\s+)(?=\S*\d)([a-z0-9!@#$%^&*._-]{4,24})/gi;
  static #BEARER_TOKEN_REGEX = /\b(bearer)(\s+)([a-z0-9._~+/-]{8,}=*)/gi;
  static #LONG_DIGIT_CODE_REGEX = /\b\d{5,19}\b/g;
  static #USERINFO_URL_REGEX = /(https?:\/\/)([^/\s:@]+):([^/\s@]+)@/gi;
  static #CARD_NUMBER_REGEX = /\b(?:\d[ -]?){13,19}\b/g;

  #storage;
  #storageKey;
  #maxItems;
  #idCounter;
  #lastError;
  #cachedRawSnapshot;
  #cachedEntries;

  /**
   * @param {Object} [options={}]
   * @param {Object|null} [options.storage] - Implementasi storage (getItem, setItem, removeItem) untuk DI; default localStorage browser
   * @param {string} [options.storageKey='phishguard_scan_history_v1'] - Kunci penyimpanan konsisten di localStorage
   * @param {number} [options.maxItems=100] - Batas maksimum jumlah entri riwayat tersimpan
   */
  constructor(options = {}) {
    if (options !== undefined && options !== null && (typeof options !== 'object' || Array.isArray(options))) {
      throw new TypeError('Opsi konstruktor HistoryManager harus berupa objek.');
    }

    const opts = options || {};
    const resolvedKey =
      opts.storageKey !== undefined ? opts.storageKey : HistoryManager.DEFAULT_STORAGE_KEY;
    if (typeof resolvedKey !== 'string' || !resolvedKey.trim()) {
      throw new TypeError('storageKey pada HistoryManager harus berupa string non-kosong.');
    }

    const resolvedMaxItems =
      opts.maxItems !== undefined ? opts.maxItems : HistoryManager.DEFAULT_MAX_ITEMS;
    if (!Number.isInteger(resolvedMaxItems) || resolvedMaxItems < 1) {
      throw new RangeError('maxItems pada HistoryManager harus berupa bilangan bulat positif (>= 1).');
    }

    if (opts.storage !== undefined) {
      this.#storage = HistoryManager.#validateStorageInterface(opts.storage);
    } else {
      this.#storage = HistoryManager.#resolveBrowserLocalStorage();
    }

    this.#storageKey = resolvedKey.trim();
    this.#maxItems = resolvedMaxItems;
    this.#idCounter = 0;
    this.#lastError = null;
    this.#cachedRawSnapshot = undefined;
    this.#cachedEntries = null;
  }

  /**
   * Mengatasi window/globalThis.localStorage secara aman tanpa crash pada mode sandbox atau Node.js.
   * @returns {Object|null}
   */
  static #resolveBrowserLocalStorage() {
    const scope =
      typeof window !== 'undefined'
        ? window
        : typeof globalThis !== 'undefined'
          ? globalThis
          : null;
    if (!scope) return null;

    try {
      const candidate = scope.localStorage;
      return HistoryManager.#validateStorageInterface(candidate);
    } catch {
      return null;
    }
  }

  /**
   * Memvalidasi bahwa objek storage menyediakan API minimal getItem & setItem (serta removeItem opsional).
   * @param {unknown} candidate
   * @returns {Object|null}
   */
  static #validateStorageInterface(candidate) {
    if (!candidate || typeof candidate !== 'object') {
      return null;
    }
    if (typeof candidate.getItem !== 'function' || typeof candidate.setItem !== 'function') {
      return null;
    }
    return candidate;
  }

  /**
   * Mengembalikan kunci penyimpanan yang digunakan.
   * @returns {string}
   */
  getStorageKey() {
    return this.#storageKey;
  }

  /**
   * Mengembalikan batas maksimum item tersimpan.
   * @returns {number}
   */
  getMaxItems() {
    return this.#maxItems;
  }

  /**
   * Menginformasikan apakah backend storage tersedia dan dapat diakses.
   * @returns {boolean}
   */
  isStorageAvailable() {
    return this.#storage !== null;
  }

  /**
   * Mengembalikan salinan error terakhir (mis. JSON korup atau kegagalan tulis storage).
   * @returns {{ code: string, message: string }|null}
   */
  getLastError() {
    return this.#lastError ? { ...this.#lastError } : null;
  }

  /**
   * Menyimpan satu hasil pemindaian (ScanResult, output analyzeDetailed, atau objek hasil valid)
   * ke localStorage tanpa menyimpan pesan asli maupun rahasia sensitif.
   * Mengembalikan salinan defensif entri yang berhasil disimpan.
   * @param {Object} result
   * @returns {Object}
   */
  save(result) {
    this.#requireAvailableStorage('menyimpan riwayat pemindaian');

    const candidate = HistoryManager.#unwrapScanResultInput(result);
    const existingEntries = this.#readAndSortEntries();
    const record = this.#buildPrivacySafeRecord(candidate);

    const nextEntries = HistoryManager.#sortEntriesNewestFirst([record, ...existingEntries]).slice(
      0,
      this.#maxItems
    );

    this.#writeEntries(nextEntries);
    return HistoryManager.#cloneRecord(record);
  }

  /**
   * Mengambil seluruh riwayat tersimpan dalam urutan terbaru ke terlama (defensive copy).
   * Menangani storage tidak tersedia maupun JSON rusak secara aman.
   * @returns {Array<Object>}
   */
  getAll() {
    if (!this.isStorageAvailable()) {
      this.#lastError = {
        code: 'STORAGE_UNAVAILABLE',
        message: 'LocalStorage tidak tersedia; mengembalikan daftar riwayat kosong.'
      };
      return [];
    }

    const entries = this.#readAndSortEntries();
    return entries.map((entry) => HistoryManager.#cloneRecord(entry));
  }

  /**
   * Mengambil satu entri riwayat berdasarkan ID (defensive copy), atau null jika tidak ditemukan.
   * @param {string} id
   * @returns {Object|null}
   */
  getById(id) {
    if (typeof id !== 'string' || !id.trim()) {
      return null;
    }
    const cleanId = id.trim();
    const entries = this.#getInternalEntries();
    const found = entries.find((entry) => entry.id === cleanId);
    return found ? HistoryManager.#cloneRecord(found) : null;
  }

  /**
   * Menghapus satu entri riwayat berdasarkan ID.
   * Mengembalikan true bila ditemukan dan terhapus, false bila ID tidak ada.
   * @param {string} id
   * @returns {boolean}
   */
  delete(id) {
    this.#requireAvailableStorage('menghapus riwayat pemindaian');
    if (typeof id !== 'string' || !id.trim()) {
      return false;
    }

    const cleanId = id.trim();
    const entries = this.#readAndSortEntries();
    const filtered = entries.filter((entry) => entry.id !== cleanId);

    if (filtered.length === entries.length) {
      return false;
    }

    this.#writeEntries(filtered);
    return true;
  }

  /**
   * Menghapus seluruh riwayat PhishGuard yang tersimpan pada storageKey aktif.
   * @returns {boolean}
   */
  clear() {
    this.#requireAvailableStorage('menghapus seluruh riwayat pemindaian');

    try {
      if (typeof this.#storage.removeItem === 'function') {
        this.#storage.removeItem(this.#storageKey);
      } else {
        this.#storage.setItem(this.#storageKey, '[]');
      }
      this.#cachedRawSnapshot = undefined;
      this.#cachedEntries = [];
      this.#lastError = null;
      return true;
    } catch (err) {
      const wrapped = HistoryManager.#translateStorageError(err, 'menghapus seluruh riwayat');
      this.#lastError = { code: wrapped.code, message: wrapped.message };
      throw wrapped;
    }
  }

  /**
   * Mencari riwayat berdasarkan field yang aman (kategori, level risiko, ringkasan,
   * nama/kategori indikator, hostname URL, atau filter objek terstruktur).
   * Tidak melakukan pencocokan terhadap isi pesan asli karena pesan asli tidak disimpan.
   * @param {string|Object} [query='']
   * @returns {Array<Object>}
   */
  search(query = '') {
    const entries = this.#getInternalEntries();

    if (query === undefined || query === null) {
      return entries.map((entry) => HistoryManager.#cloneRecord(entry));
    }

    if (typeof query === 'string') {
      const needle = query
        .replace(HistoryManager.#INVISIBLE_OR_CONTROL_REGEX, '')
        .trim()
        .toLowerCase();
      if (!needle) {
        return entries.map((entry) => HistoryManager.#cloneRecord(entry));
      }
      return entries
        .filter((entry) => HistoryManager.#matchesKeyword(entry, needle))
        .map((entry) => HistoryManager.#cloneRecord(entry));
    }

    if (typeof query === 'object' && !Array.isArray(query)) {
      return HistoryManager.#filterByCriteria(entries, query).map((entry) =>
        HistoryManager.#cloneRecord(entry)
      );
    }

    return [];
  }

  /**
   * Menghitung statistik riwayat tersimpan: jumlah total pemindaian,
   * distribusi level risiko (Low/Medium/High/Critical), jumlah High+Critical,
   * rata-rata skor, dan jumlah deteksi berdasarkan kategori indikator.
   * @returns {{
   *   totalScans: number,
   *   averageScore: number,
   *   highAndCriticalCount: number,
   *   riskLevelCounts: { Low: number, Medium: number, High: number, Critical: number },
   *   categoryCounts: Object<string, number>
   * }}
   */
  getStatistics() {
    const entries = this.#getInternalEntries();
    const riskLevelCounts = {
      Low: 0,
      Medium: 0,
      High: 0,
      Critical: 0
    };
    const categoryCounts = {};

    if (entries.length === 0) {
      return {
        totalScans: 0,
        averageScore: 0,
        highAndCriticalCount: 0,
        riskLevelCounts,
        categoryCounts
      };
    }

    let scoreSum = 0;

    for (const entry of entries) {
      scoreSum += entry.score;

      if (Object.prototype.hasOwnProperty.call(riskLevelCounts, entry.riskLevel)) {
        riskLevelCounts[entry.riskLevel] += 1;
      }

      if (Array.isArray(entry.indicators)) {
        for (const ind of entry.indicators) {
          const cat =
            ind && typeof ind.category === 'string' && ind.category.trim()
              ? ind.category.trim()
              : 'Lainnya';
          if (HistoryManager.#FORBIDDEN_KEYS.has(cat)) continue;
          const prev = Object.prototype.hasOwnProperty.call(categoryCounts, cat)
            ? categoryCounts[cat]
            : 0;
          categoryCounts[cat] = prev + 1;
        }
      }
    }

    const averageScore = Math.round((scoreSum / entries.length) * 10) / 10;

    return {
      totalScans: entries.length,
      averageScore: Number.isFinite(averageScore) ? averageScore : 0,
      highAndCriticalCount: riskLevelCounts.High + riskLevelCounts.Critical,
      riskLevelCounts,
      categoryCounts
    };
  }

  /**
   * Memastikan storage tersedia sebelum operasi tulis (save, delete, clear).
   * @param {string} actionLabel
   */
  #requireAvailableStorage(actionLabel) {
    if (!this.isStorageAvailable()) {
      const err = new Error(
        `Gagal ${actionLabel}: penyimpanan lokal (localStorage) tidak tersedia.`
      );
      err.code = 'STORAGE_UNAVAILABLE';
      this.#lastError = { code: err.code, message: err.message };
      throw err;
    }
  }

  /**
   * Membuka pembungkus hasil dari ScanResult (baik instance ber-method toJSON maupun objek biasa).
   * Menolak data kosong, non-objek, maupun skor tidak valid.
   * @param {unknown} input
   * @returns {Object}
   */
  static #unwrapScanResultInput(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new TypeError('Hasil pemindaian untuk HistoryManager.save() harus berupa objek yang valid.');
    }

    // Dukung pembungkus hasil dari DetectionEngine.analyzeDetailed() jika berhasil
    let target = input;
    if (
      Object.prototype.hasOwnProperty.call(input, 'ok') &&
      Object.prototype.hasOwnProperty.call(input, 'result')
    ) {
      if (!input.ok || !input.result || typeof input.result !== 'object') {
        throw new Error('Tidak dapat menyimpan hasil analyzeDetailed() yang gagal atau kosong.');
      }
      target = input.result;
    }

    const plain = typeof target.toJSON === 'function' ? target.toJSON() : target;
    if (!plain || typeof plain !== 'object' || Array.isArray(plain)) {
      throw new TypeError('Data ScanResult harus berupa objek valid.');
    }

    if (typeof plain.score !== 'number' || !Number.isFinite(plain.score)) {
      throw new RangeError('Skor risiko pada hasil pemindaian wajib berupa angka finite (0–100).');
    }
    if (plain.score < 0 || plain.score > 100) {
      throw new RangeError('Skor risiko pada hasil pemindaian harus berada di rentang 0 hingga 100.');
    }

    return plain;
  }

  /**
   * Membangun objek riwayat aman privasi tanpa menyimpan pesan asli maupun rahasia sensitif.
   * @param {Object} data
   * @returns {Object}
   */
  #buildPrivacySafeRecord(data) {
    const clamped = Math.min(100, Math.max(0, Math.round(data.score)));
    const score = clamped === 0 ? 0 : clamped;
    const { riskLevel, category, categoryKey } = HistoryManager.#resolveClassification(data, score);
    const rawOriginalMessage = typeof data.message === 'string' ? data.message.trim() : '';

    const safeIndicators = HistoryManager.#sanitizeIndicators(data.indicators, rawOriginalMessage);
    const safeUrls = HistoryManager.#sanitizeUrls(data.urls, rawOriginalMessage);
    const safeRecommendations = HistoryManager.#sanitizeRecommendations(
      data.recommendations,
      rawOriginalMessage
    );
    const safeBreakdown = HistoryManager.#sanitizeBreakdown(
      data.scoreBreakdown,
      rawOriginalMessage
    );
    const safeSummary = HistoryManager.#buildSafeSummary(
      data.summary,
      score,
      riskLevel,
      safeIndicators.length,
      rawOriginalMessage
    );

    return {
      id: this.#generateUniqueHistoryId(),
      score,
      riskLevel,
      category,
      categoryKey,
      summary: safeSummary,
      indicatorCount: safeIndicators.length,
      urlCount: safeUrls.length,
      indicators: safeIndicators,
      urls: safeUrls,
      recommendations: safeRecommendations,
      scoreBreakdown: safeBreakdown,
      timestamp: HistoryManager.#sanitizeTimestamp(data.timestamp)
    };
  }

  /**
   * Menghasilkan ID riwayat unik yang tidak bertabrakan meski disimpan dalam milidetik yang sama.
   * @returns {string}
   */
  #generateUniqueHistoryId() {
    this.#idCounter += 1;
    let randPart = '';
    if (
      typeof globalThis !== 'undefined' &&
      globalThis.crypto &&
      typeof globalThis.crypto.randomUUID === 'function'
    ) {
      randPart = globalThis.crypto.randomUUID().slice(0, 8);
    } else {
      randPart = Math.random().toString(36).slice(2, 8);
    }
    return `hist_${Date.now()}_${this.#idCounter}_${randPart}`;
  }

  /**
   * Menentukan riskLevel ('Low'|'Medium'|'High'|'Critical'), category label, dan categoryKey.
   * Mendukung kompatibilitas baik dari ScanResult maupun data lama yang hanya menyimpan skor/label.
   * @param {Object} data
   * @param {number} score
   * @returns {{ riskLevel: string, category: string, categoryKey: string }}
   */
  static #resolveClassification(data, score) {
    const inferFromScore = (val) => {
      if (val >= 80) return { level: 'Critical', label: 'Critical Risk', key: 'critical' };
      if (val >= 55) return { level: 'High', label: 'High Risk', key: 'high' };
      if (val >= 25) return { level: 'Medium', label: 'Medium Risk', key: 'medium' };
      return { level: 'Low', label: 'Low Risk', key: 'low' };
    };

    const inferred = inferFromScore(score);

    const normalizeLevel = (raw) => {
      if (typeof raw !== 'string') return '';
      const clean = raw.trim().toLowerCase();
      if (
        clean === 'critical' ||
        clean === 'critical risk' ||
        clean === 'sangat tinggi' ||
        clean === 'very high' ||
        clean === 'very-high' ||
        clean === 'very_high'
      ) {
        return 'Critical';
      }
      if (clean === 'high' || clean === 'high risk' || clean === 'tinggi') return 'High';
      if (clean === 'medium' || clean === 'medium risk' || clean === 'sedang') return 'Medium';
      if (clean === 'low' || clean === 'low risk' || clean === 'rendah') return 'Low';
      return '';
    };

    const rawCategoryKey =
      typeof data.categoryKey === 'string' && HistoryManager.#VALID_CATEGORY_KEY_PATTERN.test(data.categoryKey.trim().toLowerCase())
        ? data.categoryKey.trim().toLowerCase()
        : '';

    const resolvedLevel =
      normalizeLevel(data.riskLevel) ||
      normalizeLevel(rawCategoryKey) ||
      normalizeLevel(data.category) ||
      inferred.level;

    const categoryKey =
      rawCategoryKey || resolvedLevel.toLowerCase();

    const rawCleanCat =
      typeof data.category === 'string'
        ? data.category.replace(HistoryManager.#INVISIBLE_OR_CONTROL_REGEX, '').trim()
        : '';
    const category =
      rawCleanCat && !HistoryManager.#FORBIDDEN_KEYS.has(rawCleanCat)
        ? HistoryManager.#redactSensitiveText(rawCleanCat, '')
        : `${resolvedLevel} Risk`;

    return {
      riskLevel: resolvedLevel,
      category,
      categoryKey: HistoryManager.#VALID_CATEGORY_KEY_PATTERN.test(categoryKey) ? categoryKey : 'low'
    };
  }

  /**
   * Memastikan timestamp selalu berupa string ISO yang valid, termasuk dukungan data lama (epoch ms).
   * @param {unknown} value
   * @returns {string}
   */
  static #sanitizeTimestamp(value) {
    if (typeof value === 'number' && Number.isFinite(value)) {
      const fromNum = new Date(value);
      if (!Number.isNaN(fromNum.getTime())) {
        return fromNum.toISOString();
      }
    }
    if (typeof value === 'string' && value.trim()) {
      const trimmed = value.trim();
      const parsed = Date.parse(trimmed);
      if (!Number.isNaN(parsed)) {
        return new Date(parsed).toISOString();
      }
    }
    return new Date().toISOString();
  }

  /**
   * Menyaring field indikator yang aman disimpan (menghilangkan evidence pesan mentah).
   * @param {unknown} list
   * @param {string} rawOriginalMessage
   * @returns {Array<Object>}
   */
  static #sanitizeIndicators(list, rawOriginalMessage) {
    if (!Array.isArray(list)) return [];
    const safe = [];

    for (const item of list) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      const id = typeof item.id === 'string' ? item.id.trim() : '';
      if (!id || HistoryManager.#FORBIDDEN_KEYS.has(id)) continue;

      const weight =
        typeof item.weight === 'number' && Number.isFinite(item.weight)
          ? Math.min(100, Math.max(0, Math.round(item.weight)))
          : 0;

      const rawCategory =
        typeof item.category === 'string'
          ? item.category.replace(HistoryManager.#INVISIBLE_OR_CONTROL_REGEX, '').trim()
          : '';
      const safeCategory =
        rawCategory && !HistoryManager.#FORBIDDEN_KEYS.has(rawCategory) ? rawCategory : 'Umum';
      const rawDetector =
        typeof item.detector === 'string'
          ? item.detector.replace(HistoryManager.#INVISIBLE_OR_CONTROL_REGEX, '').trim()
          : '';
      const safeDetector =
        rawDetector && !HistoryManager.#FORBIDDEN_KEYS.has(rawDetector)
          ? rawDetector
          : 'UnknownDetector';

      safe.push({
        id,
        name:
          typeof item.name === 'string' && item.name.trim()
            ? HistoryManager.#redactSensitiveText(item.name.trim(), rawOriginalMessage)
            : id,
        category: safeCategory,
        detector: safeDetector,
        severity:
          typeof item.severity === 'string' && item.severity.trim()
            ? item.severity.replace(HistoryManager.#INVISIBLE_OR_CONTROL_REGEX, '').trim()
            : 'Low',
        weight,
        description:
          typeof item.description === 'string'
            ? HistoryManager.#redactSensitiveText(item.description.trim(), rawOriginalMessage)
            : '',
        reason:
          typeof item.reason === 'string'
            ? HistoryManager.#redactSensitiveText(item.reason.trim(), rawOriginalMessage)
            : '',
        recommendation:
          typeof item.recommendation === 'string'
            ? HistoryManager.#redactSensitiveText(item.recommendation.trim(), rawOriginalMessage)
            : ''
      });
    }

    return safe;
  }

  /**
   * Menyimpan metadata URL aman (hostname, protocol, flag IDs) tanpa query string mentah atau kredensial URL.
   * @param {unknown} urls
   * @returns {Array<Object>}
   */
  static #sanitizeUrls(urls, rawOriginalMessage = '') {
    if (!Array.isArray(urls)) return [];
    const safe = [];

    for (const entry of urls) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;

      let hostname =
        typeof entry.hostname === 'string'
          ? entry.hostname
              .replace(HistoryManager.#INVISIBLE_OR_CONTROL_REGEX, '')
              .trim()
              .toLowerCase()
          : '';
      if (hostname.includes('://')) {
        hostname = hostname.slice(hostname.indexOf('://') + 3);
      }
      if (hostname.includes('@')) {
        hostname = hostname.slice(hostname.lastIndexOf('@') + 1);
      }
      hostname = hostname.split(/[/?#]/)[0];
      let protocol =
        typeof entry.protocol === 'string'
          ? entry.protocol.replace(/[^a-z0-9+.-]/gi, '').trim().toLowerCase() || 'unknown'
          : 'unknown';

      if (!hostname && typeof entry.raw === 'string' && entry.raw.trim()) {
        try {
          const parsed = new URL(
            /^[a-z][a-z0-9+.-]*:\/\//i.test(entry.raw.trim())
              ? entry.raw.trim()
              : `https://${entry.raw.trim()}`
          );
          hostname = parsed.hostname.toLowerCase();
          if (protocol === 'unknown' && /^[a-z][a-z0-9+.-]*:\/\//i.test(entry.raw.trim())) {
            protocol = parsed.protocol.replace(/:$/, '').toLowerCase();
          }
        } catch {
          // Abaikan URL yang tidak dapat di-parse tanpa menyimpan raw query/userinfo
        }
      }

      const flags = Array.isArray(entry.flags)
        ? entry.flags
            .filter((flag) => flag && typeof flag === 'object' && !Array.isArray(flag))
            .map((flag) => ({
              id: typeof flag.id === 'string' ? flag.id.trim() : '',
              label: typeof flag.label === 'string' ? flag.label.trim() : '',
              severity: typeof flag.severity === 'string' ? flag.severity.trim() : 'Low'
            }))
            .filter((flag) => flag.id && !HistoryManager.#FORBIDDEN_KEYS.has(flag.id))
        : [];

      if (!hostname && flags.length === 0) continue;

      safe.push({
        hostname,
        protocol,
        flags,
        note:
          typeof entry.note === 'string'
            ? HistoryManager.#redactSensitiveText(entry.note.trim(), rawOriginalMessage)
            : ''
      });
    }

    return safe;
  }

  /**
   * Membersihkan daftar rekomendasi unik yang aman.
   * @param {unknown} list
   * @returns {Array<string>}
   */
  static #sanitizeRecommendations(list, rawOriginalMessage = '') {
    if (!Array.isArray(list)) return [];
    const seen = new Set();
    const out = [];

    for (const item of list) {
      if (typeof item !== 'string') continue;
      const cleaned = HistoryManager.#redactSensitiveText(item.trim(), rawOriginalMessage);
      if (!cleaned) continue;
      const key = cleaned.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        out.push(cleaned);
      }
    }

    return out;
  }

  /**
   * Menyalin rincian skor dari RiskCalculator secara aman.
   * @param {unknown} list
   * @returns {Array<Object>}
   */
  static #sanitizeBreakdown(list, rawOriginalMessage = '') {
    if (!Array.isArray(list)) return [];
    const safe = [];

    for (const item of list) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      const id = typeof item.id === 'string' ? item.id.trim() : '';
      if (!id || HistoryManager.#FORBIDDEN_KEYS.has(id)) continue;

      safe.push({
        id,
        label:
          typeof item.label === 'string' && item.label.trim()
            ? HistoryManager.#redactSensitiveText(item.label.trim(), rawOriginalMessage)
            : id,
        baseWeight:
          typeof item.baseWeight === 'number' && Number.isFinite(item.baseWeight)
            ? Math.round(item.baseWeight)
            : 0,
        appliedWeight:
          typeof item.appliedWeight === 'number' && Number.isFinite(item.appliedWeight)
            ? Math.round(item.appliedWeight)
            : 0,
        note:
          typeof item.note === 'string'
            ? HistoryManager.#redactSensitiveText(item.note.trim(), rawOriginalMessage)
            : ''
      });
    }

    return safe;
  }

  /**
   * Membangun ringkasan aman yang tidak membocorkan pesan asli atau kredensial.
   * @param {unknown} rawSummary
   * @param {number} score
   * @param {string} riskLevel
   * @param {number} indicatorCount
   * @param {string} rawOriginalMessage
   * @returns {string}
   */
  static #buildSafeSummary(rawSummary, score, riskLevel, indicatorCount, rawOriginalMessage) {
    if (typeof rawSummary === 'string' && rawSummary.trim()) {
      const redacted = HistoryManager.#redactSensitiveText(rawSummary.trim(), rawOriginalMessage);
      if (redacted && redacted !== '[PESAN DISENSOR]') {
        return redacted;
      }
    }

    if (indicatorCount === 0) {
      return `Skor ${score}/100 (${riskLevel}): Tidak ditemukan indikator penipuan menonjol berdasarkan aturan lokal.`;
    }
    return `Skor ${score}/100 (${riskLevel}): Terdeteksi ${indicatorCount} indikator risiko lokal.`;
  }

  /**
   * Menghilangkan isi pesan asli, kode OTP/PIN/password/CVV/NIK, nomor kartu,
   * serta kredensial user:pass pada URL bila muncul dalam ringkasan atau alasan.
   * @param {string} text
   * @param {string} rawOriginalMessage
   * @returns {string}
   */
  static #redactSensitiveText(text, rawOriginalMessage) {
    if (typeof text !== 'string' || !text) return '';

    let safe = text.replace(HistoryManager.#INVISIBLE_OR_CONTROL_REGEX, '');
    if (rawOriginalMessage) {
      const cleanOriginal = rawOriginalMessage
        .replace(HistoryManager.#INVISIBLE_OR_CONTROL_REGEX, '')
        .trim();
      if (cleanOriginal.length >= 6 && safe.includes(cleanOriginal)) {
        safe = safe.split(cleanOriginal).join('[PESAN DISENSOR]');
      }
      const collapsedOriginal = cleanOriginal.replace(/\s+/g, ' ');
      if (collapsedOriginal.length >= 6 && safe.includes(collapsedOriginal)) {
        safe = safe.split(collapsedOriginal).join('[PESAN DISENSOR]');
      }
    }

    safe = safe.replace(HistoryManager.#USERINFO_URL_REGEX, '$1[TERSEMBUNYI]@');
    safe = safe.replace(HistoryManager.#BEARER_TOKEN_REGEX, '$1$2[TERSEMBUNYI]');
    safe = safe.replace(HistoryManager.#EXPLICIT_SECRET_ASSIGNMENT_REGEX, '$1$2[TERSEMBUNYI]');
    safe = safe.replace(HistoryManager.#KEYWORD_WITH_SECRET_VALUE_REGEX, '$1$2[TERSEMBUNYI]');
    safe = safe.replace(HistoryManager.#CARD_NUMBER_REGEX, '[NOMOR TERSEMBUNYI]');
    safe = safe.replace(HistoryManager.#LONG_DIGIT_CODE_REGEX, '[KODE TERSEMBUNYI]');
    return safe;
  }

  /**
   * Membaca dan menormalisasi seluruh entri dari localStorage dengan perlindungan terhadap JSON rusak
   * serta kompatibilitas terhadap format data lama.
   * @returns {Array<Object>}
   */
  #getInternalEntries() {
    if (!this.isStorageAvailable()) {
      this.#cachedRawSnapshot = undefined;
      this.#cachedEntries = null;
      this.#lastError = {
        code: 'STORAGE_UNAVAILABLE',
        message: 'LocalStorage tidak tersedia; mengembalikan daftar riwayat kosong.'
      };
      return [];
    }

    return this.#readAndSortEntries();
  }

  #readAndSortEntries() {
    let raw = null;
    try {
      raw = this.#storage.getItem(this.#storageKey);
    } catch (err) {
      this.#cachedRawSnapshot = undefined;
      this.#cachedEntries = null;
      const msg =
        err instanceof Error
          ? err.message
          : typeof err === 'string'
            ? err
            : 'kesalahan baca penyimpanan';
      this.#lastError = {
        code: 'STORAGE_READ_FAILED',
        message: `Gagal membaca riwayat dari localStorage: ${msg}`
      };
      return [];
    }

    if (raw === null || raw === undefined || raw === '') {
      this.#cachedRawSnapshot = raw;
      this.#cachedEntries = [];
      this.#lastError = null;
      return [];
    }

    if (raw === this.#cachedRawSnapshot && Array.isArray(this.#cachedEntries)) {
      this.#lastError = null;
      return this.#cachedEntries;
    }

    if (typeof raw !== 'string') {
      this.#cachedRawSnapshot = undefined;
      this.#cachedEntries = null;
      this.#lastError = {
        code: 'CORRUPT_STORAGE_DATA',
        message: 'Data riwayat di localStorage bukan berupa string JSON.'
      };
      return [];
    }

    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      this.#cachedRawSnapshot = undefined;
      this.#cachedEntries = null;
      this.#lastError = {
        code: 'CORRUPT_JSON',
        message: `JSON riwayat rusak dan diabaikan secara aman: ${err instanceof Error ? err.message : String(err)}`
      };
      return [];
    }

    // Dukung format array langsung maupun pembungkus lama { items: [...] } / { history: [...] }
    const rawList = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && Array.isArray(parsed.items)
        ? parsed.items
        : parsed && typeof parsed === 'object' && Array.isArray(parsed.history)
          ? parsed.history
          : null;

    if (!rawList) {
      this.#cachedRawSnapshot = undefined;
      this.#cachedEntries = null;
      this.#lastError = {
        code: 'INVALID_STORAGE_SCHEMA',
        message: 'Struktur JSON riwayat tidak berupa array yang valid.'
      };
      return [];
    }

    this.#lastError = null;
    const seenIds = new Set();
    const normalized = [];

    for (const item of rawList) {
      const record = this.#normalizeStoredRecord(item, seenIds);
      if (record) {
        seenIds.add(record.id);
        normalized.push(record);
      }
    }

    const sorted = HistoryManager.#sortEntriesNewestFirst(normalized);
    this.#cachedRawSnapshot = raw;
    this.#cachedEntries = sorted;
    return sorted;
  }

  /**
   * Menormalisasi satu entri tersimpan (termasuk data versi lama) tanpa mengekspose pesan asli.
   * @param {unknown} rawItem
   * @param {Set<string>} seenIds
   * @returns {Object|null}
   */
  #normalizeStoredRecord(rawItem, seenIds) {
    if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
      return null;
    }

    if (typeof rawItem.score !== 'number' || !Number.isFinite(rawItem.score)) {
      return null;
    }

    const clamped = Math.min(100, Math.max(0, Math.round(rawItem.score)));
    const score = clamped === 0 ? 0 : clamped;
    const { riskLevel, category, categoryKey } = HistoryManager.#resolveClassification(rawItem, score);

    let cleanId = typeof rawItem.id === 'string' && rawItem.id.trim() ? rawItem.id.trim() : '';
    if (!cleanId || HistoryManager.#FORBIDDEN_KEYS.has(cleanId) || seenIds.has(cleanId)) {
      cleanId = this.#generateUniqueHistoryId();
    }

    const rawLegacyMessage = typeof rawItem.message === 'string' ? rawItem.message.trim() : '';
    const safeIndicators = HistoryManager.#sanitizeIndicators(rawItem.indicators, rawLegacyMessage);
    const safeUrls = HistoryManager.#sanitizeUrls(rawItem.urls, rawLegacyMessage);
    const safeRecommendations = HistoryManager.#sanitizeRecommendations(
      rawItem.recommendations,
      rawLegacyMessage
    );
    const safeBreakdown = HistoryManager.#sanitizeBreakdown(
      rawItem.scoreBreakdown,
      rawLegacyMessage
    );
    const safeSummary = HistoryManager.#buildSafeSummary(
      rawItem.summary,
      score,
      riskLevel,
      safeIndicators.length,
      rawLegacyMessage
    );

    return {
      id: cleanId,
      score,
      riskLevel,
      category,
      categoryKey,
      summary: safeSummary,
      indicatorCount:
        Array.isArray(rawItem.indicators)
          ? safeIndicators.length
          : typeof rawItem.indicatorCount === 'number' &&
              Number.isInteger(rawItem.indicatorCount) &&
              rawItem.indicatorCount >= 0
            ? rawItem.indicatorCount
            : safeIndicators.length,
      urlCount:
        Array.isArray(rawItem.urls)
          ? safeUrls.length
          : typeof rawItem.urlCount === 'number' &&
              Number.isInteger(rawItem.urlCount) &&
              rawItem.urlCount >= 0
            ? rawItem.urlCount
            : safeUrls.length,
      indicators: safeIndicators,
      urls: safeUrls,
      recommendations: safeRecommendations,
      scoreBreakdown: safeBreakdown,
      timestamp: HistoryManager.#sanitizeTimestamp(rawItem.timestamp)
    };
  }

  /**
   * Menyimpan daftar entri ke localStorage serta menerjemahkan error kuota penuh dan error tulis lainnya.
   * @param {Array<Object>} entries
   */
  #writeEntries(entries) {
    let serialized;
    try {
      serialized = JSON.stringify(entries);
    } catch (err) {
      const error = new Error(
        `Gagal melakukan serialisasi JSON riwayat: ${err instanceof Error ? err.message : String(err)}`
      );
      error.code = 'SERIALIZATION_FAILED';
      error.cause = err;
      this.#lastError = { code: error.code, message: error.message };
      throw error;
    }

    try {
      this.#storage.setItem(this.#storageKey, serialized);
      this.#cachedRawSnapshot = serialized;
      this.#cachedEntries = entries.map((entry) => HistoryManager.#cloneRecord(entry));
      this.#lastError = null;
    } catch (err) {
      this.#cachedRawSnapshot = undefined;
      this.#cachedEntries = null;
      const translated = HistoryManager.#translateStorageError(err, 'menyimpan riwayat');
      this.#lastError = { code: translated.code, message: translated.message };
      throw translated;
    }
  }

  /**
   * Mengklasifikasikan error storage (khususnya QuotaExceededError) menjadi pesan error jelas.
   * @param {unknown} err
   * @param {string} actionLabel
   * @returns {Error}
   */
  static #translateStorageError(err, actionLabel) {
    const rawMsg =
      err instanceof Error
        ? err.message
        : typeof err === 'string'
          ? err
          : err && typeof err === 'object' && typeof err.message === 'string'
            ? err.message
            : '';
    const errName = err && typeof err === 'object' && typeof err.name === 'string' ? err.name : '';
    const errCode = err && typeof err === 'object' ? err.code : undefined;

    const isQuotaExceeded =
      errName === 'QuotaExceededError' ||
      errName === 'NS_ERROR_DOM_QUOTA_REACHED' ||
      errCode === 22 ||
      errCode === 1014 ||
      /quota|exceeded|storage\s*full|penuh/i.test(rawMsg);

    const wrapped = new Error(
      isQuotaExceeded
        ? `Gagal ${actionLabel}: kapasitas localStorage penuh (QuotaExceededError). Hapus sebagian riwayat terlebih dahulu.`
        : `Gagal ${actionLabel}: ${rawMsg || 'kesalahan penyimpanan lokal.'}`
    );
    wrapped.code = isQuotaExceeded ? 'QUOTA_EXCEEDED' : 'STORAGE_WRITE_FAILED';
    wrapped.cause = err;
    return wrapped;
  }

  /**
   * Mengurutkan daftar riwayat dari terbaru ke terlama secara stabil.
   * @param {Array<Object>} entries
   * @returns {Array<Object>}
   */
  static #sortEntriesNewestFirst(entries) {
    if (entries.length <= 1) {
      return entries;
    }
    return entries
      .map((item, idx) => {
        const parsed = Date.parse(item.timestamp);
        return { item, idx, ms: Number.isNaN(parsed) ? 0 : parsed };
      })
      .sort((a, b) => {
        if (b.ms !== a.ms) {
          return b.ms - a.ms;
        }
        return a.idx - b.idx;
      })
      .map((wrapper) => wrapper.item);
  }

  /**
   * Mencocokkan kata kunci pencarian hanya pada metadata dan hasil analisis yang aman disimpan.
   * @param {Object} entry
   * @param {string} needle
   * @returns {boolean}
   */
  static #matchesKeyword(entry, needle) {
    const safeTextFields = [
      entry.id,
      entry.riskLevel,
      entry.category,
      entry.categoryKey,
      entry.summary,
      String(entry.score)
    ];

    if (
      safeTextFields.some(
        (field) => typeof field === 'string' && field.toLowerCase().includes(needle)
      )
    ) {
      return true;
    }

    if (Array.isArray(entry.indicators)) {
      const matchedIndicator = entry.indicators.some((ind) =>
        [ind.id, ind.name, ind.category, ind.detector, ind.reason].some(
          (val) => typeof val === 'string' && val.toLowerCase().includes(needle)
        )
      );
      if (matchedIndicator) return true;
    }

    if (Array.isArray(entry.urls)) {
      const matchedUrl = entry.urls.some(
        (u) =>
          (typeof u.hostname === 'string' && u.hostname.toLowerCase().includes(needle)) ||
          (typeof u.note === 'string' && u.note.toLowerCase().includes(needle)) ||
          (Array.isArray(u.flags) &&
            u.flags.some(
              (f) =>
                (typeof f.label === 'string' && f.label.toLowerCase().includes(needle)) ||
                (typeof f.id === 'string' && f.id.toLowerCase().includes(needle))
            ))
      );
      if (matchedUrl) return true;
    }

    return false;
  }

  /**
   * Memfilter riwayat berdasarkan kriteria terstruktur (riskLevel, categoryKey, category, query, rentang skor).
   * @param {Array<Object>} entries
   * @param {Object} criteria
   * @returns {Array<Object>}
   */
  static #filterByCriteria(entries, criteria) {
    const rawRiskFilter =
      typeof criteria.riskLevel === 'string' ? criteria.riskLevel.trim().toLowerCase() : '';
    const riskFilter = rawRiskFilter === 'all' ? '' : rawRiskFilter;
    const keyFilter =
      typeof criteria.categoryKey === 'string' ? criteria.categoryKey.trim().toLowerCase() : '';
    const categoryFilter =
      typeof criteria.category === 'string' ? criteria.category.trim().toLowerCase() : '';
    const textFilter =
      typeof criteria.query === 'string'
        ? criteria.query
            .replace(HistoryManager.#INVISIBLE_OR_CONTROL_REGEX, '')
            .trim()
            .toLowerCase()
        : '';
    const minScore =
      typeof criteria.minScore === 'number' && Number.isFinite(criteria.minScore)
        ? criteria.minScore
        : null;
    const maxScore =
      typeof criteria.maxScore === 'number' && Number.isFinite(criteria.maxScore)
        ? criteria.maxScore
        : null;

    return entries.filter((entry) => {
      if (riskFilter && entry.riskLevel.toLowerCase() !== riskFilter) return false;
      if (keyFilter && entry.categoryKey.toLowerCase() !== keyFilter) return false;
      if (categoryFilter) {
        const matchesMainCat = entry.category.toLowerCase().includes(categoryFilter);
        const matchesIndCat =
          Array.isArray(entry.indicators) &&
          entry.indicators.some(
            (ind) =>
              typeof ind.category === 'string' && ind.category.toLowerCase().includes(categoryFilter)
          );
        if (!matchesMainCat && !matchesIndCat) return false;
      }
      if (minScore !== null && entry.score < minScore) return false;
      if (maxScore !== null && entry.score > maxScore) return false;
      if (textFilter && !HistoryManager.#matchesKeyword(entry, textFilter)) return false;
      return true;
    });
  }

  /**
   * Membuat salinan mendalam satu entri riwayat agar mutasi pemanggil tidak mengubah storage/state.
   * @param {Object} record
   * @returns {Object}
   */
  static #cloneRecord(record) {
    return {
      ...record,
      indicators: Array.isArray(record.indicators)
        ? record.indicators.map((ind) => ({ ...ind }))
        : [],
      urls: Array.isArray(record.urls)
        ? record.urls.map((u) => ({
            ...u,
            flags: Array.isArray(u.flags) ? u.flags.map((f) => ({ ...f })) : []
          }))
        : [],
      recommendations: Array.isArray(record.recommendations) ? [...record.recommendations] : [],
      scoreBreakdown: Array.isArray(record.scoreBreakdown)
        ? record.scoreBreakdown.map((b) => ({ ...b }))
        : []
    };
  }
}

// Kompatibilitas browser (global) dan Node.js (untuk automated unit testing)
if (typeof window !== 'undefined') {
  window.HistoryManager = HistoryManager;
}
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { HistoryManager };
}
