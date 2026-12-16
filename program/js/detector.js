/**
 * PhishGuard — OOP Detection Architecture
 *
 * Fondasi arsitektur deteksi phishing berbasis Object-Oriented Programming (OOP):
 * 1. Abstraction   : DetectionStrategy mendefinisikan kontrak seragam bagi seluruh detector.
 * 2. Inheritance   : BaseDetector mewarisi DetectionStrategy dan menyediakan helper bersama.
 * 3. Encapsulation : Private fields (#) menjaga konfigurasi internal agar tidak dimutasi langsung.
 * 4. Polymorphism  : Setiap detector turunan mengimplementasikan detect(message) dengan perilaku spesifik
 *                    dan menghasilkan struktur indikator terstandar yang kompatibel dengan RiskCalculator.
 */

'use strict';

/**
 * 1. DetectionStrategy (Abstract Contract)
 * Kontrak dasar strategi deteksi. Tidak dapat diinstansiasi secara langsung.
 */
class DetectionStrategy {
  constructor() {
    if (new.target === DetectionStrategy) {
      throw new TypeError(
        'DetectionStrategy adalah abstract class dan tidak dapat diinstansiasi langsung.'
      );
    }
  }

  /**
   * Menganalisis pesan dan mengembalikan daftar indikator risiko yang ditemukan.
   * Wajib di-override oleh subclass.
   * @param {string} _message
   * @returns {Array<Object>}
   */
  detect(_message) {
    throw new Error('Metode detect(message) harus diimplementasikan oleh subclass.');
  }

  /**
   * Mengembalikan nama unik detector.
   * Wajib di-override oleh subclass.
   * @returns {string}
   */
  getName() {
    throw new Error('Metode getName() harus diimplementasikan oleh subclass.');
  }

  /**
   * Mengembalikan kategori domain analisis detector.
   * Wajib di-override oleh subclass.
   * @returns {string}
   */
  getCategory() {
    throw new Error('Metode getCategory() harus diimplementasikan oleh subclass.');
  }
}

/**
 * 2. BaseDetector (Parent Class)
 * Menyediakan validasi input, normalisasi karakter tak terlihat, pemecahan kalimat,
 * deteksi konteks edukasi/peringatan, serta pembentuk objek indikator standar
 * yang kompatibel langsung dengan RiskCalculator dan ScanResult.
 */
class BaseDetector extends DetectionStrategy {
  static DEFAULT_MAX_LENGTH = 5000;
  static VALID_SEVERITIES = Object.freeze(['Low', 'Medium', 'High', 'Critical']);
  static #FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
  static #INVISIBLE_CHARS_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u00AD]/g;
  static #CONTROL_CHARS_REGEX = /[\x00-\x1F\x7F]+/g;
  static #PREVENTIVE_CONTEXT_PATTERNS = [
    /\bjangan\s+pernah\s+(memberikan|memberi|bagikan|membagikan|berikan|kirim|kirimkan|sebutkan|kasih|klik|transfer|isi|masukkan)\b/i,
    /\bjangan\s+(berikan|bagikan|membagikan|kasih|kirim|kirimkan|sebutkan|percaya|klik|membuka|buka|mengklik|transfer)\b/i,
    /\b(tidak|tak)\s+pernah\s+meminta\b/i,
    /\bhindari\s+(memberikan|membagikan|mengklik|mengirim|membuka)\b/i,
    /\b(waspada|waspadai|hati-hati|berhati-hati|awas)\s+(terhadap\s+)?(penipuan|modus|phishing|tautan|link|pesan)\b/i,
    /\b(tips|edukasi|imbauan|himbauan|peringatan\s+keamanan|literasi\s+digital)\b/i,
    /\b(never|do\s+not|don't)\s+(share|give|send|click|reveal|disclose|enter)\b/i,
    /\bwill\s+never\s+ask\s+(you\s+)?for\b/i,
    /\b(bersifat\s+rahasia|rahasia\s+pribadi)\s*(,|dan)?\s*(jangan|tidak\s+boleh)\b/i
  ];
  static #DIRECT_SOLICITATION_PATTERN =
    /\b(kirim(kan)?\s+(ke|via|melalui)|balas\s+(dengan|pesan\s+ini)|masukkan\s+(di|pada)\s+(link|tautan|situs)|klik\s+(link|tautan)\s+(berikut|ini|di\s+bawah)|hubungi\s+wa|transfer\s+ke\s+rekening)\b/i;

  #name;
  #category;
  #description;
  #maxLength;

  /**
   * @param {string} name
   * @param {string} category
   * @param {string} [description='']
   * @param {Object} [options={}]
   * @param {number} [options.maxLength=5000]
   */
  constructor(name, category, description = '', options = {}) {
    super();
    if (new.target === BaseDetector) {
      throw new TypeError(
        'BaseDetector adalah abstract parent class; gunakan subclass detector spesifik.'
      );
    }

    if (typeof name !== 'string' || !name.trim()) {
      throw new TypeError('Nama detector harus berupa string non-kosong.');
    }
    if (typeof category !== 'string' || !category.trim()) {
      throw new TypeError('Kategori detector harus berupa string non-kosong.');
    }
    if (description !== undefined && description !== null && typeof description !== 'string') {
      throw new TypeError('Deskripsi detector harus berupa string.');
    }
    if (options !== undefined && options !== null && (typeof options !== 'object' || Array.isArray(options))) {
      throw new TypeError('Opsi konfigurasi BaseDetector harus berupa objek.');
    }

    const resolvedMaxLength =
      options && options.maxLength !== undefined ? options.maxLength : BaseDetector.DEFAULT_MAX_LENGTH;
    if (!Number.isInteger(resolvedMaxLength) || resolvedMaxLength < 1) {
      throw new RangeError('maxLength detector harus berupa bilangan bulat positif (>= 1).');
    }

    this.#name = name.trim();
    this.#category = category.trim();
    this.#description = typeof description === 'string' ? description.trim() : '';
    this.#maxLength = resolvedMaxLength;
  }

  getName() {
    return this.#name;
  }

  getCategory() {
    return this.#category;
  }

  getDescription() {
    return this.#description;
  }

  getMaxLength() {
    return this.#maxLength;
  }

  /**
   * Memvalidasi input teks pesan sebelum diproses oleh detector.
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

    const cleaned = message.replace(BaseDetector.#INVISIBLE_CHARS_REGEX, '').trim();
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
   * Memastikan input pesan valid atau melempar error bertipe yang jelas.
   * @param {unknown} message
   * @returns {string}
   */
  assertValidInput(message) {
    const check = this.validateInput(message);
    if (!check.valid) {
      if (check.errorType === 'type') {
        throw new TypeError(check.error);
      }
      throw new RangeError(check.error);
    }
    return check.normalized;
  }

  /**
   * Menjalankan deteksi secara polimorfik dengan validasi input dan verifikasi output indikator.
   * Memungkinkan detector baru ditambahkan secara aman tanpa mengubah orkestrator utama.
   * @param {string} message
   * @returns {Array<Object>}
   */
  execute(message) {
    const normalized = this.assertValidInput(message);
    const indicators = this.detect(normalized);

    if (!Array.isArray(indicators)) {
      throw new TypeError(
        `Detector "${this.#name}" harus mengembalikan array indikator dari metode detect().`
      );
    }

    return indicators.map((indicator) => this.#validateAndNormalizeIndicator(indicator));
  }

  /**
   * Menghapus karakter tersembunyi (zero-width/bidi) dan menormalkan spasi berlebih.
   * @param {string} text
   * @returns {string}
   */
  normalizeText(text) {
    if (typeof text !== 'string') {
      throw new TypeError('normalizeText() membutuhkan parameter bertipe string.');
    }
    return text
      .replace(BaseDetector.#INVISIBLE_CHARS_REGEX, '')
      .replace(/\s+/g, ' ')
      .trim();
  }

  /**
   * Memecah teks menjadi daftar kalimat/baris untuk analisis kontekstual per kalimat.
   * @param {string} text
   * @returns {Array<string>}
   */
  splitSentences(text) {
    if (typeof text !== 'string') {
      throw new TypeError('splitSentences() membutuhkan parameter bertipe string.');
    }
    const cleaned = text.replace(BaseDetector.#INVISIBLE_CHARS_REGEX, '');
    return cleaned
      .split(/(?<=[.!?])\s+|\r?\n+/)
      .map((sentence) => sentence.trim())
      .filter(Boolean);
  }

  /**
   * Memeriksa apakah sebuah kalimat bersifat edukasi, imbauan pencegahan,
   * atau larangan membagikan data (untuk meminimalkan false positive).
   * @param {string} sentence
   * @returns {boolean}
   */
  hasEducationalOrWarningContext(sentence) {
    if (typeof sentence !== 'string' || !sentence.trim()) {
      return false;
    }

    const normalized = sentence.replace(BaseDetector.#INVISIBLE_CHARS_REGEX, '').toLowerCase();
    const isPreventive = BaseDetector.#PREVENTIVE_CONTEXT_PATTERNS.some((regex) =>
      regex.test(normalized)
    );
    if (!isPreventive) return false;

    const hasDirectSolicitation = BaseDetector.#DIRECT_SOLICITATION_PATTERN.test(normalized);
    return !hasDirectSolicitation;
  }

  /**
   * Memeriksa indikasi keberadaan URL atau pola tautan pada potongan teks.
   * @param {string} text
   * @returns {boolean}
   */
  containsUrlHint(text) {
    if (typeof text !== 'string' || !text.trim()) {
      return false;
    }
    return /https?:\/\/|www\.|\.[a-z]{2,}\//i.test(text);
  }

  /**
   * Membuat objek indikator standar dengan validasi ketat agar konsisten
   * dan siap diproses oleh RiskCalculator.
   * @param {Object} params
   * @returns {Object}
   */
  createIndicator(params) {
    if (!params || typeof params !== 'object' || Array.isArray(params)) {
      throw new TypeError('Parameter createIndicator() harus berupa objek.');
    }

    const {
      id,
      name,
      category,
      severity = 'Low',
      weight = 10,
      description,
      reason,
      evidence = '',
      recommendation
    } = params;

    if (typeof id !== 'string' || !id.trim()) {
      throw new TypeError('ID indikator harus berupa string non-kosong.');
    }
    const cleanId = id.trim();
    if (BaseDetector.#FORBIDDEN_KEYS.has(cleanId)) {
      throw new Error(`ID indikator "${cleanId}" tidak diizinkan.`);
    }

    if (typeof name !== 'string' || !name.trim()) {
      throw new TypeError('Nama indikator harus berupa string non-kosong.');
    }
    if (typeof description !== 'string' || !description.trim()) {
      throw new TypeError('Deskripsi indikator harus berupa string non-kosong.');
    }
    if (typeof reason !== 'string' || !reason.trim()) {
      throw new TypeError('Alasan deteksi (reason) indikator harus berupa string non-kosong.');
    }
    if (typeof recommendation !== 'string' || !recommendation.trim()) {
      throw new TypeError('Rekomendasi indikator harus berupa string non-kosong.');
    }

    const normalizedSeverity = BaseDetector.#normalizeSeverity(severity);
    if (typeof weight !== 'number' || !Number.isFinite(weight) || weight < 0 || weight > 100) {
      throw new RangeError('Bobot indikator harus berupa angka finite antara 0 dan 100.');
    }

    const cleanEvidence =
      typeof evidence === 'string'
        ? evidence
            .replace(BaseDetector.#INVISIBLE_CHARS_REGEX, '')
            .replace(BaseDetector.#CONTROL_CHARS_REGEX, ' ')
            .trim()
            .slice(0, 140)
        : '';

    return {
      id: cleanId,
      name: name.trim(),
      category: typeof category === 'string' && category.trim() ? category.trim() : this.#category,
      detector: this.#name,
      severity: normalizedSeverity,
      weight: Math.round(weight),
      description: description.trim(),
      reason: reason.trim(),
      evidence: cleanEvidence,
      recommendation: recommendation.trim()
    };
  }

  /**
   * Menormalisasi tingkat keparahan ke nilai standar Low/Medium/High/Critical.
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
    if (!BaseDetector.VALID_SEVERITIES.includes(clean)) {
      throw new RangeError(
        `Severity "${clean}" tidak valid. Gunakan salah satu dari: ${BaseDetector.VALID_SEVERITIES.join(', ')}.`
      );
    }
    return clean;
  }

  /**
   * Memastikan setiap item yang dikembalikan detect() memenuhi struktur indikator standar.
   * @param {Object} indicator
   * @returns {Object}
   */
  #validateAndNormalizeIndicator(indicator) {
    return this.createIndicator(indicator);
  }
}

/**
 * 3. OTPDetector (Turunan BaseDetector)
 * Mendeteksi permintaan kode OTP/verifikasi/autentikasi, pencurian PIN/password/username,
 * upaya pengambilalihan akun, serta permintaan data pribadi sensitif secara kontekstual
 * untuk meminimalkan false positive pada pesan edukasi atau percakapan normal.
 */
class OTPDetector extends BaseDetector {
  static #REQUEST_VERBS_REGEX =
    /\b(kirim(kan|lah)?|balas|sebutkan|berikan|kasih|infokan|informasikan|masukkan|input(kan)?|isi(kan)?|ketik(kan)?|konfirmasikan|konfirmasi\s+(?:akun|data|kode|otp|pin|identitas|ulang|segera|sekarang)|(?:mem)?verifikasi(?:kan)?\s+(?:akun|data|kode|otp|pin|identitas|kartu|rekening|transaksi|ulang|segera|sekarang|di|pada|melalui|via)|teruskan|forward(kan)?|bacakan|bagikan|screenshot|ss|share|send|reply|enter|provide|submit|butuh|minta|tolong|harap|mohon|silakan|segera|lampirkan|unggah|upload|lengkapi|login\s+ulang|masuk\s+ulang|pulihkan|amankan)\b/i;

  static #QUESTION_PRETEXT_REGEX =
    /\b(berapa|apa\s+(?:isi\s+)?(?:kode|otp|pin|password|kata\s+sandi|cvv|nomor|nik)|boleh\s+minta|minta\s+tolong|salah\s+kirim|nyasar|terkirim\s+ke\s+(nomor|hp|wa)|masuk\s+ke\s+(sms|hp|wa))\b/i;

  static #SOCIAL_URGENCY_REGEX =
    /\b(segera|sekarang(\s+juga)?|cepat|darurat|penting(\s+sekali)?|batas\s+waktu|1\s*x\s*24\s*jam|24\s*jam|diblokir|terblokir|disuspend|ditangguhkan|dibekukan|hangus|salah\s+kirim|nyasar|ambil\s+alih|diambil\s+alih|peretasan|aktivitas\s+mencurigakan|petugas|admin|cs\s+resmi)\b/i;

  static #OTP_TERM_REGEX =
    /\b(otp|kode\s+otp|kode\s+verifikasi|kode\s+otentikasi|kode\s+autentikasi|kode\s+rahasia|kode\s+konfirmasi|kode\s+masuk|kode\s+akses|kode\s+keamanan|kode\s+2fa|kode\s+mfa|2fa|mfa|token\s+sms|kode\s+token|(?:4|6)[\s-]*digit|one[\s-]*time\s+password|verification\s+code|auth(?:entication)?\s+code)\b/i;

  static #ACCIDENTAL_CODE_REGEX =
    /\b(salah\s+kirim|nyasar|terkirim\s+ke\s+nomor|masuk\s+ke\s+(sms|hp))\b[\s\S]{0,45}\bkode\b|\bkode\b[\s\S]{0,45}\b(salah\s+kirim|nyasar|terkirim\s+ke\s+nomor|masuk\s+ke\s+(sms|hp))\b/i;

  static #NON_CREDENTIAL_PIN_REGEX =
    /\bpin\s+(lokasi|map|maps|peta|alamat|baju|bros|rambut|kerudung|hijab)\b/gi;

  static #CREDENTIAL_TERM_REGEX =
    /\b(pin(?:\s+(?:atm|kartu|bank|dana|ovo|gopay|shopeepay|transaksi|m-?banking|akun))?|m-?pin|password|kata\s+sandi|sandi\s+akun|passcode|passphrase|cvv|cvc|kode\s+cvv|kode\s+keamanan\s+kartu|(?:username|user\s*id|nama\s+pengguna|email)\s+(?:dan|&|serta|\+|\/)\s+(?:pin|password|kata\s+sandi|sandi)|(?:username|user\s*id)\s+akun|akses\s+login|detail\s+login|data\s+login|kredensial\s+(?:akun|login))\b/i;

  static #PERSONAL_INFO_REGEX =
    /\b((?:(?:foto|scan|selfie|upload|unggah|lampirkan|nomor|no\.?|nik)\s+)?(?:e-?)?ktp|nik(?:\s+dan\s+kk)?|nama\s+ibu\s+kandung|nomor\s+kartu\s+(?:debit|kredit|atm)|masa\s+berlaku\s+kartu|expired\s+date\s+kartu|data\s+diri\s+lengkap|identitas\s+pribadi(?:\s+lengkap)?|kartu\s+keluarga)\b/i;

  /**
   * @param {Object} [options={}]
   */
  constructor(options = {}) {
    super(
      'OTPDetector',
      'Kredensial & Data Sensitif',
      'Mendeteksi permintaan kode OTP/autentikasi, PIN, password, kredensial akun, dan data identitas sensitif secara kontekstual.',
      options
    );
  }

  /**
   * Implementasi polimorfik detect() khusus pencurian OTP, kredensial, dan data pribadi sensitif.
   * @param {string} message
   * @returns {Array<Object>}
   */
  detect(message) {
    const check = this.validateInput(message);
    if (!check.valid) {
      return [];
    }

    const sentences = this.splitSentences(check.normalized);
    const hasGlobalUrgencyOrSocialCue = sentences.some(
      (sentence) =>
        !this.hasEducationalOrWarningContext(sentence) &&
        OTPDetector.#SOCIAL_URGENCY_REGEX.test(sentence)
    );

    let otpMatch = null;
    let credentialMatch = null;
    let personalInfoMatch = null;

    for (const sentence of sentences) {
      if (this.hasEducationalOrWarningContext(sentence)) {
        continue;
      }

      const normalizedSentence = this.normalizeText(sentence);
      const hasRequestVerb = OTPDetector.#REQUEST_VERBS_REGEX.test(normalizedSentence);
      const hasQuestionOrPretext = OTPDetector.#QUESTION_PRETEXT_REGEX.test(normalizedSentence);
      const hasLinkInSentence = this.containsUrlHint(normalizedSentence);
      const hasSocialUrgency =
        OTPDetector.#SOCIAL_URGENCY_REGEX.test(normalizedSentence) || hasGlobalUrgencyOrSocialCue;

      // 1. Permintaan kode OTP / verifikasi / autentikasi (termasuk dalih salah kirim)
      if (!otpMatch) {
        const hasOtpTerm = OTPDetector.#OTP_TERM_REGEX.test(normalizedSentence);
        const isAccidentalCodeScam = OTPDetector.#ACCIDENTAL_CODE_REGEX.test(normalizedSentence);

        if (
          (hasOtpTerm && (hasRequestVerb || hasQuestionOrPretext || hasLinkInSentence)) ||
          (isAccidentalCodeScam && (hasRequestVerb || hasQuestionOrPretext))
        ) {
          otpMatch = {
            evidence: normalizedSentence,
            hasSocialUrgency,
            isAccidental: isAccidentalCodeScam,
            hasLink: hasLinkInSentence
          };
        }
      }

      // 2. Permintaan PIN / Password / Username+Kredensial / CVV / Upaya ambil alih login
      if (!credentialMatch) {
        const scrubbedForPin = normalizedSentence.replace(
          OTPDetector.#NON_CREDENTIAL_PIN_REGEX,
          ' '
        );
        if (
          OTPDetector.#CREDENTIAL_TERM_REGEX.test(scrubbedForPin) &&
          (hasRequestVerb || hasQuestionOrPretext || hasLinkInSentence)
        ) {
          credentialMatch = {
            evidence: normalizedSentence,
            hasSocialUrgency,
            hasLink: hasLinkInSentence
          };
        }
      }

      // 3. Permintaan informasi pribadi sensitif (KTP, NIK, nama ibu kandung, nomor kartu)
      if (!personalInfoMatch) {
        if (
          OTPDetector.#PERSONAL_INFO_REGEX.test(normalizedSentence) &&
          (hasRequestVerb || hasQuestionOrPretext || hasLinkInSentence)
        ) {
          personalInfoMatch = {
            evidence: normalizedSentence,
            hasSocialUrgency,
            hasLink: hasLinkInSentence
          };
        }
      }
    }

    const indicators = [];

    if (otpMatch) {
      const contextNotes = [];
      if (otpMatch.isAccidental) contextNotes.push('dalih salah kirim');
      if (otpMatch.hasSocialUrgency) contextNotes.push('tekanan urgensi/manipulasi sosial');
      if (otpMatch.hasLink) contextNotes.push('tautan pengisian');

      indicators.push(
        this.createIndicator({
          id: 'otp_request',
          name: 'Permintaan Kode OTP atau Autentikasi',
          severity: 'Critical',
          weight: 45,
          description:
            'Pesan meminta atau mengarahkan Anda untuk mengirimkan, membacakan, maupun memasukkan kode OTP/verifikasi/autentikasi.',
          reason:
            contextNotes.length > 0
              ? `Terdeteksi permintaan kode OTP/autentikasi yang disertai ${contextNotes.join(' dan ')}.`
              : 'Terdeteksi penyebutan kode OTP/verifikasi yang disertai kata kerja permintaan atau instruksi pengisian.',
          evidence: otpMatch.evidence,
          recommendation:
            'Jangan pernah membagikan kode OTP, kode verifikasi, atau kode 2FA kepada siapa pun, termasuk pihak yang mengaku petugas resmi atau berdalih salah kirim.'
        })
      );
    }

    if (credentialMatch) {
      const contextNotes = [];
      if (credentialMatch.hasSocialUrgency) contextNotes.push('tekanan urgensi/ancaman akun');
      if (credentialMatch.hasLink) contextNotes.push('tautan login');

      indicators.push(
        this.createIndicator({
          id: 'credential_request',
          name: 'Permintaan PIN, Password, atau Kredensial Login',
          severity: 'Critical',
          weight: 42,
          description:
            'Pesan meminta PIN, kata sandi (password), kombinasi username/email dan kredensial, CVV, atau akses login akun.',
          reason:
            contextNotes.length > 0
              ? `Terdeteksi permintaan kredensial rahasia akun disertai ${contextNotes.join(' dan ')}.`
              : 'Terdeteksi permintaan kredensial akun (PIN/password/username/CVV) dengan instruksi pengiriman atau pengisian.',
          evidence: credentialMatch.evidence,
          recommendation:
            'Layanan resmi tidak pernah meminta PIN, password, username+sandi, atau CVV melalui chat, SMS, maupun tautan di luar aplikasi resmi.'
        })
      );
    }

    if (personalInfoMatch) {
      const contextNotes = [];
      if (personalInfoMatch.hasSocialUrgency) contextNotes.push('tekanan urgensi');
      if (personalInfoMatch.hasLink) contextNotes.push('tautan formulir');

      indicators.push(
        this.createIndicator({
          id: 'personal_info_request',
          name: 'Permintaan Informasi Pribadi Sensitif',
          severity: 'High',
          weight: 26,
          description:
            'Pesan meminta data identitas sensitif seperti foto KTP, NIK, nama ibu kandung, atau detail kartu pembayaran.',
          reason:
            contextNotes.length > 0
              ? `Terdeteksi permintaan data identitas pribadi sensitif disertai ${contextNotes.join(' dan ')}.`
              : 'Terdeteksi permintaan pengiriman atau pengunggahan data identitas pribadi yang rawan disalahgunakan.',
          evidence: personalInfoMatch.evidence,
          recommendation:
            'Jangan mengirimkan foto KTP, NIK, nomor kartu, atau nama ibu kandung melalui pesan singkat sebelum memverifikasi instansi tujuan secara langsung.'
        })
      );
    }

    return indicators;
  }
}

// Kompatibilitas browser (global) dan Node.js (untuk automated unit testing)
if (typeof window !== 'undefined') {
  window.DetectionStrategy = DetectionStrategy;
  window.BaseDetector = BaseDetector;
  window.OTPDetector = OTPDetector;
}
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    DetectionStrategy,
    BaseDetector,
    OTPDetector
  };
}
