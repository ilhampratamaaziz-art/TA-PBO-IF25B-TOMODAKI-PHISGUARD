/**
 * PhishGuard — RiskCalculator & ScanResult
 *
 * Modul model data hasil analisis dan mesin kalkulasi skor risiko.
 * Tahap 1 (Data Model): ScanResult dengan enkapsulasi penuh (#private fields),
 * sanitasi nilai numerik/timestamp, serta serialisasi JSON yang aman.
 */

'use strict';

/**
 * Class ScanResult
 * Merepresentasikan satu hasil pemeriksaan pesan secara terstruktur dan terenkapsulasi.
 * State internal dilindungi menggunakan private fields (#) dan defensive cloning.
 */
class ScanResult {
  static #VALID_CATEGORY_KEY_PATTERN = /^[a-z0-9-]+$/;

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

    this.#id =
      typeof id === 'string' && id.trim().length > 0 ? id.trim() : ScanResult.#generateId();
    this.#message = typeof message === 'string' ? message : String(message ?? '');
    this.#score = ScanResult.#sanitizeScore(score);
    this.#category =
      typeof category === 'string' && category.trim().length > 0 ? category.trim() : 'Low Risk';
    this.#categoryKey = ScanResult.#sanitizeCategoryKey(categoryKey);
    this.#summary = typeof summary === 'string' ? summary : String(summary ?? '');
    this.#indicators = ScanResult.#cloneObjectArray(indicators);
    this.#urls = ScanResult.#cloneUrlArray(urls);
    this.#recommendations = Array.isArray(recommendations)
      ? recommendations
          .filter((item) => item !== null && item !== undefined)
          .map((item) => String(item).trim())
          .filter(Boolean)
      : [];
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
    if (value === null || value === undefined || value === '' || typeof value === 'boolean') {
      return 0;
    }
    const numeric = Number(value);
    if (!Number.isFinite(numeric)) {
      return 0;
    }
    return Math.min(100, Math.max(0, Math.round(numeric)));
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
    if (typeof value === 'string' && value.trim().length > 0) {
      const trimmed = value.trim();
      const parsed = Date.parse(trimmed);
      if (!Number.isNaN(parsed)) {
        return trimmed;
      }
    }
    return new Date().toISOString();
  }

  /**
   * Menyalin objek polos secara aman tanpa membawa properti berbahaya (__proto__, constructor).
   * @param {Object} source
   * @returns {Object}
   */
  static #cloneSafeObject(source) {
    const clean = {};
    for (const key of Object.keys(source)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        continue;
      }
      clean[key] = source[key];
    }
    return clean;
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

// Kompatibilitas browser (global) dan Node.js (untuk automated unit testing)
if (typeof window !== 'undefined') {
  window.ScanResult = ScanResult;
}
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { ScanResult };
}
