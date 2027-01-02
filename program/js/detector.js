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
  static #INVISIBLE_CHARS_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u00AD]/g;
  static #CONTROL_CHARS_REGEX = /[\x00-\x1F\x7F]+/g;
  static #NON_WHITESPACE_CONTROL_CHARS_REGEX = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/g;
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

    const cleanName =
      typeof name === 'string'
        ? name
            .replace(BaseDetector.#INVISIBLE_CHARS_REGEX, '')
            .replace(BaseDetector.#CONTROL_CHARS_REGEX, ' ')
            .trim()
        : '';
    if (!cleanName) {
      throw new TypeError('Nama detector harus berupa string non-kosong.');
    }

    const cleanCategory =
      typeof category === 'string'
        ? category
            .replace(BaseDetector.#INVISIBLE_CHARS_REGEX, '')
            .replace(BaseDetector.#CONTROL_CHARS_REGEX, ' ')
            .trim()
        : '';
    if (!cleanCategory) {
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

    this.#name = cleanName;
    this.#category = cleanCategory;
    this.#description =
      typeof description === 'string'
        ? description
            .replace(BaseDetector.#INVISIBLE_CHARS_REGEX, '')
            .replace(BaseDetector.#CONTROL_CHARS_REGEX, ' ')
            .trim()
        : '';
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

    const cleaned = message
      .replace(BaseDetector.#INVISIBLE_CHARS_REGEX, '')
      .replace(BaseDetector.#NON_WHITESPACE_CONTROL_CHARS_REGEX, '')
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
      .replace(BaseDetector.#NON_WHITESPACE_CONTROL_CHARS_REGEX, '')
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

    const normalized = sentence
      .replace(BaseDetector.#INVISIBLE_CHARS_REGEX, '')
      .replace(BaseDetector.#NON_WHITESPACE_CONTROL_CHARS_REGEX, '')
      .replace(/\s+/g, ' ')
      .trim()
      .toLowerCase();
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

    const sanitizeField = (val) =>
      val
        .replace(BaseDetector.#INVISIBLE_CHARS_REGEX, '')
        .replace(BaseDetector.#CONTROL_CHARS_REGEX, ' ')
        .trim();

    if (typeof id !== 'string' || !id.trim()) {
      throw new TypeError('ID indikator harus berupa string non-kosong.');
    }
    const cleanId = sanitizeField(id);
    if (!cleanId) {
      throw new TypeError('ID indikator harus berupa string non-kosong.');
    }
    if (BaseDetector.#FORBIDDEN_KEYS.has(cleanId)) {
      throw new Error(`ID indikator "${cleanId}" tidak diizinkan.`);
    }

    const cleanName = typeof name === 'string' ? sanitizeField(name) : '';
    const cleanDescription = typeof description === 'string' ? sanitizeField(description) : '';
    const cleanReason = typeof reason === 'string' ? sanitizeField(reason) : '';
    const cleanRecommendation =
      typeof recommendation === 'string' ? sanitizeField(recommendation) : '';

    if (!cleanName) {
      throw new TypeError('Nama indikator harus berupa string non-kosong.');
    }
    if (!cleanDescription) {
      throw new TypeError('Deskripsi indikator harus berupa string non-kosong.');
    }
    if (!cleanReason) {
      throw new TypeError('Alasan deteksi (reason) indikator harus berupa string non-kosong.');
    }
    if (!cleanRecommendation) {
      throw new TypeError('Rekomendasi indikator harus berupa string non-kosong.');
    }

    const normalizedSeverity = BaseDetector.#normalizeSeverity(severity);
    if (typeof weight !== 'number' || !Number.isFinite(weight) || weight < 0 || weight > 100) {
      throw new RangeError('Bobot indikator harus berupa angka finite antara 0 dan 100.');
    }

    const cleanEvidence =
      typeof evidence === 'string'
        ? sanitizeField(evidence).slice(0, 140)
        : '';

    const cleanCategory =
      typeof category === 'string' && sanitizeField(category)
        ? sanitizeField(category)
        : this.#category;

    return {
      id: cleanId,
      name: cleanName,
      category: cleanCategory,
      detector: this.#name,
      severity: normalizedSeverity,
      weight: Math.round(weight) === 0 ? 0 : Math.round(weight),
      description: cleanDescription,
      reason: cleanReason,
      evidence: cleanEvidence,
      recommendation: cleanRecommendation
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
    /\b(berapa\s+(?:angka|nomor|kode|otp|pin|isi|digitnya)|apa\s+(?:isi\s+)?(?:kode|otp|pin|password|kata\s+sandi|cvv|nomor|nik)|boleh\s+minta|minta\s+tolong|salah\s+kirim|nyasar|terkirim\s+ke\s+(nomor|hp|wa)|masuk\s+ke\s+(sms|hp|wa))\b/i;

  static #SOCIAL_URGENCY_REGEX =
    /\b(segera|sekarang(\s+juga)?|cepat|darurat|penting(\s+sekali)?|batas\s+waktu|1\s*x\s*24\s*jam|24\s*jam|diblokir|terblokir|disuspend|ditangguhkan|dibekukan|hangus|salah\s+kirim|nyasar|ambil\s+alih|diambil\s+alih|peretasan|aktivitas\s+mencurigakan|petugas|admin|cs\s+resmi)\b/i;

  static #OTP_TERM_REGEX =
    /\b(otp|kode\s+otp|kode\s+verifikasi|kode\s+otentikasi|kode\s+autentikasi|kode\s+rahasia|kode\s+konfirmasi|kode\s+masuk|kode\s+akses|kode\s+keamanan|kode\s+pemulihan|kode\s+cadangan|kode\s+2fa|kode\s+mfa|2fa|mfa|token\s+sms|kode\s+token|(?:4|6)[\s-]*digit|one[\s-]*time\s+password|verification\s+code|auth(?:entication)?\s+code|recovery\s+code|backup\s+code)\b/i;

  static #ACCIDENTAL_CODE_REGEX =
    /\b(salah\s+kirim|nyasar|terkirim\s+ke\s+nomor|masuk\s+ke\s+(sms|hp))\b[\s\S]{0,45}\bkode\b|\bkode\b[\s\S]{0,45}\b(salah\s+kirim|nyasar|terkirim\s+ke\s+nomor|masuk\s+ke\s+(sms|hp))\b/i;

  static #NON_CREDENTIAL_PIN_REGEX =
    /\bpin\s+(?:google\s+maps?|lokasi|posisi|titik(?:\s+(?:jemput(?:an)?|antar|pengiriman))?|jemput(?:an)?|antar|pengiriman|maps?|peta|alamat|baju|kemeja|topi|bros|rambut|kerudung|hijab)\b/gi;

  static #CREDENTIAL_HYGIENE_ADVICE_REGEX =
    /\b(?:ganti|ubah|perbarui|atur\s+ulang|reset|change|update)\s+(?:pin|password|kata\s+sandi|passcode)\s+(?:anda\s+)?(?:secara\s+berkala|melalui\s+aplikasi\s+resmi|di\s+(?:menu\s+)?pengaturan|agar\s+lebih\s+aman|regularly|in\s+(?:your\s+)?settings)\b/i;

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
        const isSelfServiceHygieneAdvice =
          !hasLinkInSentence && OTPDetector.#CREDENTIAL_HYGIENE_ADVICE_REGEX.test(scrubbedForPin);
        if (
          !isSelfServiceHygieneAdvice &&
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

/**
 * 4. URLDetector (Turunan BaseDetector)
 * Mengekstrak dan menganalisis karakteristik URL secara lokal (tanpa request jaringan)
 * untuk mendeteksi indikasi IP address, brand lookalike, homograph/Unicode/punycode,
 * pola URL mencurigakan, subdomain berlebih, URL shortener, dan HTTP tanpa HTTPS.
 */
class URLDetector extends BaseDetector {
  static DEFAULT_MAX_SUBDOMAINS = 3;

  static DEFAULT_SHORTENER_DOMAINS = Object.freeze([
    'bit.ly',
    'tinyurl.com',
    't.co',
    'cutt.ly',
    'shorturl.at',
    's.id',
    'rb.gy',
    'is.gd',
    'tiny.cc',
    'ow.ly',
    'rebrand.ly',
    'linktr.ee',
    'surl.li',
    'short.gy',
    'gg.gg',
    'v.gd',
    'goo.gl'
  ]);

  static DEFAULT_SUSPICIOUS_TLDS = Object.freeze([
    'xyz',
    'top',
    'click',
    'tk',
    'ml',
    'ga',
    'cf',
    'gq',
    'buzz',
    'work',
    'icu',
    'vip',
    'loan',
    'win',
    'monster',
    'cfd',
    'sbs'
  ]);

  static DEFAULT_BRAND_RULES = Object.freeze([
    { brand: 'Google', tokens: ['google', 'gmail'], official: ['google.com', 'google.co.id', 'gmail.com'] },
    { brand: 'PayPal', tokens: ['paypal'], official: ['paypal.com'] },
    { brand: 'Facebook', tokens: ['facebook'], official: ['facebook.com', 'fb.com'] },
    { brand: 'Microsoft', tokens: ['microsoft', 'office365', 'outlook'], official: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'] },
    { brand: 'BCA', tokens: ['bca', 'klikbca', 'mybca'], official: ['bca.co.id', 'klikbca.com'] },
    { brand: 'BRI', tokens: ['bri', 'brimo'], official: ['bri.co.id'] },
    { brand: 'BNI', tokens: ['bni', 'wondr'], official: ['bni.co.id'] },
    { brand: 'Bank Mandiri', tokens: ['mandiri', 'livin'], official: ['bankmandiri.co.id'] },
    { brand: 'BSI', tokens: ['bankbsi', 'bsimobile'], official: ['bankbsi.co.id'] },
    { brand: 'DANA', tokens: ['dana'], official: ['dana.id'] },
    { brand: 'OVO', tokens: ['ovo'], official: ['ovo.id'] },
    { brand: 'GoPay / Gojek', tokens: ['gopay', 'gojek'], official: ['gopay.co.id', 'gojek.com'] },
    { brand: 'Shopee', tokens: ['shopee', 'shopeepay'], official: ['shopee.co.id', 'shopee.com'] },
    { brand: 'Tokopedia', tokens: ['tokopedia'], official: ['tokopedia.com'] },
    { brand: 'WhatsApp', tokens: ['whatsapp'], official: ['whatsapp.com', 'wa.me'] },
    { brand: 'DJP / Pajak', tokens: ['pajak', 'djp'], official: ['pajak.go.id'] },
    { brand: 'BPJS', tokens: ['bpjs'], official: ['bpjs-kesehatan.go.id', 'bpjsketenagakerjaan.go.id'] },
    { brand: 'JNE', tokens: ['jne'], official: ['jne.co.id'] },
    { brand: 'Telkomsel', tokens: ['telkomsel', 'mytelkomsel'], official: ['telkomsel.com'] }
  ]);

  static #MULTI_PART_PUBLIC_SUFFIXES = new Set([
    'co.id',
    'go.id',
    'ac.id',
    'or.id',
    'my.id',
    'web.id',
    'sch.id',
    'co.uk',
    'org.uk',
    'ac.uk',
    'com.au',
    'net.au',
    'co.jp',
    'com.sg',
    'co.kr',
    'com.my',
    'com.br'
  ]);

  static #PHISHING_PATH_KEYWORDS = [
    'login',
    'signin',
    'verify',
    'verifikasi',
    'aktivasi',
    'blokir',
    'unblock',
    'klaim',
    'hadiah',
    'undian',
    'update-akun',
    'konfirmasi',
    'otp',
    'tarif',
    'pencairan',
    'reset-pin',
    'security-check'
  ];

  static #REDIRECT_PARAM_KEYS = new Set([
    'redirect',
    'redirect_uri',
    'redirect_url',
    'next',
    'url',
    'target',
    'dest',
    'destination',
    'goto',
    'continue',
    'return',
    'return_to',
    'redir',
    'u'
  ]);

  static #URL_EDUCATIONAL_CONTEXT_PATTERNS = [
    /\bcontoh\s+(url|tautan|link)\b/i,
    /\b(materi|bahan|simulasi|tujuan)\s+(pembelajaran|edukasi|kelas|pelatihan)\b/i,
    /\bdigunakan\s+dalam\s+pembelajaran\b/i,
    /\bpelajari\s+cara\s+kerja\b/i,
    /\bperhatikan\s+perbedaan\s+domain\s+resmi\b/i
  ];

  static #URL_DIRECT_SOLICITATION_PATTERN =
    /\b(kirim(kan)?|masukkan|isi(kan)?|verifikasi\s+akun|konfirmasi\s+akun|klaim\s+hadiah|transfer|login\s+(di|sekarang)|klik\s+(link|tautan)\s+(ini|berikut|di\s+bawah)|hubungi\s+wa|segera\s+buka)\b/i;

  static #IPV4_PATTERN = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  static #CYRILLIC_PATTERN = /[\u0400-\u04FF]/;
  static #GREEK_PATTERN = /[\u0370-\u03FF]/;
  static #LATIN_LETTER_PATTERN = /[a-z]/i;
  static #NON_ASCII_PATTERN = /[^\x00-\x7F]/;
  static #PERCENT_ENCODING_PATTERN = /%[0-9a-f]{2}/gi;
  static #COMMON_BARE_TLDS = new Set([
    'com',
    'net',
    'org',
    'id',
    'co',
    'io',
    'me',
    'ly',
    'at',
    'gd',
    'gy',
    'ee',
    'li',
    'gl',
    'xyz',
    'top',
    'click',
    'tk',
    'ml',
    'ga',
    'cf',
    'gq',
    'buzz',
    'work',
    'icu',
    'vip',
    'loan',
    'win',
    'monster',
    'cfd',
    'sbs',
    'site',
    'online',
    'info',
    'biz',
    'example',
    'app',
    'dev',
    'tech',
    'edu',
    'gov'
  ]);

  static #INDICATOR_META = {
    url_brand_lookalike: {
      name: 'Kemiripan Domain dengan Layanan Populer',
      weight: 34,
      description:
        'Hostname domain menyerupai nama brand atau layanan resmi namun tidak cocok dengan domain resminya.',
      recommendation:
        'Jangan mengakses layanan lewat tautan tersebut. Buka situs resmi dengan mengetik alamatnya secara manual atau lewat aplikasi resmi.'
    },
    url_ip_address: {
      name: 'Tautan Menggunakan Alamat IP Langsung',
      weight: 28,
      description:
        'Hostname tautan berupa alamat IP numerik langsung alih-alih nama domain resmi yang terverifikasi.',
      recommendation:
        'Hindari memasukkan kredensial login atau data pribadi pada situs yang menggunakan alamat IP langsung.'
    },
    url_homograph: {
      name: 'Indikasi Karakter Homograph atau Punycode pada Domain',
      weight: 28,
      description:
        'Hostname mengandung karakter Unicode non-ASCII (seperti huruf Cyrillic/campuran) atau prefix punycode (xn--) yang dapat menyamarkan nama domain.',
      recommendation:
        'Periksa ejaan domain karakter demi karakter; serangan homograph meniru huruf Latin menggunakan aksara serupa.'
    },
    url_suspicious_pattern: {
      name: 'URL dengan Pola atau Struktur Mencurigakan',
      weight: 20,
      description:
        'Tautan memiliki pola berisiko seperti penyamaran "@", parameter redirect terbuka, encoding berlebihan, format malformed, atau path sensitif pada domain mencurigakan.',
      recommendation:
        'Periksa ulang alamat tujuan dan hindari mengisi formulir atau mengunduh berkas dari tautan tersebut.'
    },
    url_excessive_subdomains: {
      name: 'Subdomain Berlebihan pada URL',
      weight: 16,
      description:
        'Tautan menggunakan banyak tingkatan subdomain yang dapat menyamarkan domain utama di bagian belakang.',
      recommendation:
        'Periksa dua atau tiga segmen domain utama tepat sebelum akhiran ekstensi sebelum mempercayai tautan.'
    },
    url_shortener: {
      name: 'Penggunaan URL Shortener (Perlu Diperiksa)',
      weight: 15,
      description:
        'Pesan memakai layanan pemendek tautan sehingga alamat situs tujuan sebenarnya belum terlihat secara langsung.',
      recommendation:
        'URL shortener tidak otomatis berbahaya, namun pastikan pengirim dapat dipercaya sebelum membuka tautan.'
    },
    url_http_only: {
      name: 'Tautan HTTP Tanpa Enkripsi HTTPS',
      weight: 12,
      description:
        'Tautan menggunakan protokol http:// tanpa enkripsi HTTPS.',
      recommendation:
        'HTTP saja belum membuktikan penipuan, tetapi jangan pernah memasukkan password, OTP, atau data pembayaran pada halaman tanpa HTTPS.'
    }
  };

  #shortenerDomains;
  #suspiciousTlds;
  #brandRules;
  #maxSubdomains;

  /**
   * @param {Object} [options={}]
   * @param {Iterable<string>} [options.shortenerDomains]
   * @param {Iterable<string>} [options.suspiciousTlds]
   * @param {Array<Object>} [options.brandRules]
   * @param {number} [options.maxSubdomains=3]
   */
  constructor(options = {}) {
    super(
      'URLDetector',
      'Tautan & Domain',
      'Mengekstrak dan menganalisis URL secara lokal untuk mendeteksi IP address, brand lookalike, homograph/punycode, pola mencurigakan, subdomain berlebih, shortener, dan HTTP.',
      options
    );

    let shorteners = URLDetector.DEFAULT_SHORTENER_DOMAINS;
    if (options && options.shortenerDomains !== undefined) {
      if (
        !options.shortenerDomains ||
        typeof options.shortenerDomains[Symbol.iterator] !== 'function' ||
        typeof options.shortenerDomains === 'string'
      ) {
        throw new TypeError('shortenerDomains harus berupa iterable daftar domain.');
      }
      shorteners = Array.from(options.shortenerDomains, (d) => String(d).trim().toLowerCase()).filter(
        Boolean
      );
    }
    this.#shortenerDomains = new Set(shorteners);

    let tlds = URLDetector.DEFAULT_SUSPICIOUS_TLDS;
    if (options && options.suspiciousTlds !== undefined) {
      if (
        !options.suspiciousTlds ||
        typeof options.suspiciousTlds[Symbol.iterator] !== 'function' ||
        typeof options.suspiciousTlds === 'string'
      ) {
        throw new TypeError('suspiciousTlds harus berupa iterable daftar ekstensi domain.');
      }
      tlds = Array.from(options.suspiciousTlds, (t) =>
        String(t).trim().toLowerCase().replace(/^\./, '')
      ).filter(Boolean);
    }
    this.#suspiciousTlds = new Set(tlds);

    if (options && options.brandRules !== undefined) {
      if (!Array.isArray(options.brandRules)) {
        throw new TypeError('brandRules harus berupa array konfigurasi brand.');
      }
      this.#brandRules = options.brandRules.map((rule) => {
        if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
          throw new TypeError('Setiap entri pada brandRules harus berupa objek konfigurasi.');
        }
        return {
          brand: String(rule.brand || '').trim(),
          tokens: Array.isArray(rule.tokens)
            ? rule.tokens.map((t) => String(t).trim().toLowerCase()).filter(Boolean)
            : [],
          official: Array.isArray(rule.official)
            ? rule.official.map((d) => String(d).trim().toLowerCase()).filter(Boolean)
            : []
        };
      });
    } else {
      this.#brandRules = URLDetector.DEFAULT_BRAND_RULES.map((rule) => ({
        brand: rule.brand,
        tokens: [...rule.tokens],
        official: [...rule.official]
      }));
    }

    const maxSub =
      options && options.maxSubdomains !== undefined
        ? options.maxSubdomains
        : URLDetector.DEFAULT_MAX_SUBDOMAINS;
    if (!Number.isInteger(maxSub) || maxSub < 1) {
      throw new RangeError('maxSubdomains harus berupa bilangan bulat positif (>= 1).');
    }
    this.#maxSubdomains = maxSub;
  }

  getShortenerDomains() {
    return Array.from(this.#shortenerDomains);
  }

  getBrandRules() {
    return this.#brandRules.map((rule) => ({
      brand: rule.brand,
      tokens: [...rule.tokens],
      official: [...rule.official]
    }));
  }

  getMaxSubdomains() {
    return this.#maxSubdomains;
  }

  /**
   * Mengekstrak kandidat URL unik dari teks pesan tanpa melakukan akses jaringan.
   * Mendukung URL berprotokol, www., IPv4, domain dengan/tanpa port, dan Unicode host.
   * @param {string} text
   * @returns {Array<string>}
   */
  extractRawUrls(text) {
    if (typeof text !== 'string' || !text.trim()) {
      return [];
    }

    const cleanedText = text.replace(/[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u00AD]/g, '');
    const tokens = cleanedText.split(/\s+/);
    const seen = new Set();
    const urls = [];

    for (let token of tokens) {
      token = token
        .replace(/^[("'\[<{`*~‘“]+/, '')
        .replace(/[.,;:!?)'"\]}>`*~’”]+$/, '');
      if (!token) continue;

      if (!this.#looksLikeUrlToken(token)) {
        continue;
      }

      const dedupeKey = token.toLowerCase();
      if (!seen.has(dedupeKey)) {
        seen.add(dedupeKey);
        urls.push(token);
      }
    }

    return urls;
  }

  /**
   * Memeriksa apakah token teks merepresentasikan kandidat URL yang aman diekstrak
   * (mengabaikan alamat email biasa maupun angka desimal biasa).
   * @param {string} token
   * @returns {boolean}
   */
  #looksLikeUrlToken(token) {
    if (/^[a-z][a-z0-9+.-]{1,15}:\/\//i.test(token)) {
      // Abaikan protokol kosong seperti "http://" tanpa host apa pun
      return token.replace(/^[a-z][a-z0-9+.-]{1,15}:\/\//i, '').length > 0;
    }

    if (/^www\.[^\s/]+/i.test(token)) {
      return true;
    }

    // Abaikan alamat email biasa (tanpa skema dan tanpa path "/")
    if (token.includes('@') && !token.includes('/')) {
      return false;
    }

    const hostCandidate = token.split(/[/?#]/)[0].split(':')[0].toLowerCase();
    if (!hostCandidate || hostCandidate.length > 253) {
      return false;
    }

    if (this.#isValidIPv4(hostCandidate)) {
      return true;
    }

    const parts = hostCandidate.split('.');
    if (parts.length < 2) {
      return false;
    }

    const tld = parts[parts.length - 1];
    if (!tld || /^\d+$/.test(tld)) {
      return false;
    }

    // Domain tanpa protokol harus memiliki akhiran TLD umum/valid atau path eksplisit
    return (
      URLDetector.#COMMON_BARE_TLDS.has(tld) ||
      this.#suspiciousTlds.has(tld) ||
      token.includes('/')
    );
  }

  /**
   * Menentukan apakah satu kalimat murni bersifat edukasi/pembelajaran terkait URL
   * tanpa mengandung ajakan klik/verifikasi berbahaya.
   * @param {string} sentence
   * @returns {boolean}
   */
  #isEducationalUrlSentence(sentence) {
    if (this.hasEducationalOrWarningContext(sentence)) {
      return true;
    }
    const lower = String(sentence || '').toLowerCase();
    const hasUrlEduCue = URLDetector.#URL_EDUCATIONAL_CONTEXT_PATTERNS.some((re) => re.test(lower));
    if (!hasUrlEduCue) return false;
    return !URLDetector.#URL_DIRECT_SOLICITATION_PATTERN.test(lower);
  }

  /**
   * Mengekstrak URL unik beserta konteks apakah URL hanya muncul di kalimat edukasi.
   * @param {string} normalizedMessage
   * @returns {Array<{ raw: string, isEducationalOnly: boolean }>}
   */
  #extractUrlsWithContext(normalizedMessage) {
    const sentences = this.splitSentences(normalizedMessage);
    const urlMap = new Map();

    for (const sentence of sentences) {
      const eduSentence = this.#isEducationalUrlSentence(sentence);
      const rawUrls = this.extractRawUrls(sentence);

      for (const raw of rawUrls) {
        const key = raw.toLowerCase();
        if (!urlMap.has(key)) {
          urlMap.set(key, { raw, isEducationalOnly: eduSentence });
        } else if (!eduSentence) {
          // Jika URL yang sama muncul di kalimat non-edukasi, wajib dianalisis penuh
          urlMap.get(key).isEducationalOnly = false;
        }
      }
    }

    return Array.from(urlMap.values());
  }

  /**
   * Menginspeksi satu URL secara lokal tanpa melakukan permintaan jaringan.
   * @param {string} rawUrl
   * @param {Object} [context={}]
   * @param {boolean} [context.isEducational=false]
   * @returns {Object}
   */
  inspectSingleUrl(rawUrl, context = {}) {
    if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
      return {
        raw: '',
        hostname: '',
        protocol: 'unknown',
        flags: [],
        note: 'URL kosong atau tidak valid.'
      };
    }

    const trimmed = rawUrl
      .replace(/[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u00AD]/g, '')
      .trim();
    if (!trimmed) {
      return {
        raw: '',
        hostname: '',
        protocol: 'unknown',
        flags: [],
        note: 'URL kosong atau tidak valid.'
      };
    }
    const isEducational = Boolean(context.isEducational);
    const explicitSchemeMatch = trimmed.match(/^([a-z][a-z0-9+.-]*):\/\//i);
    const hasExplicitProtocol = Boolean(explicitSchemeMatch);
    const explicitScheme = explicitSchemeMatch ? explicitSchemeMatch[1].toLowerCase() : '';
    const parseTarget = hasExplicitProtocol ? trimmed : `https://${trimmed}`;

    // Pisahkan authority mentah sebelum path/query/fragment untuk mendeteksi Unicode homograph & '@'
    const withoutScheme = hasExplicitProtocol
      ? trimmed.slice(explicitSchemeMatch[0].length)
      : trimmed;
    const rawAuthority = withoutScheme.split(/[/?#]/)[0] || '';
    const rawHostWithPort = rawAuthority.includes('@')
      ? rawAuthority.slice(rawAuthority.lastIndexOf('@') + 1)
      : rawAuthority;
    const rawHostname = rawHostWithPort.startsWith('[')
      ? rawHostWithPort
      : rawHostWithPort.split(':')[0];

    let parsed = null;
    let parseFailed = false;
    try {
      parsed = new URL(parseTarget);
      if (!parsed.hostname) {
        parseFailed = true;
      }
    } catch {
      parseFailed = true;
    }

    const rawParsedHostname = parsed ? parsed.hostname.toLowerCase() : rawHostname.toLowerCase();
    const hostname =
      rawParsedHostname.length > 1 ? rawParsedHostname.replace(/\.+$/, '') : rawParsedHostname;
    const flags = [];

    // Jika kalimat murni edukasi/pembelajaran tanpa ajakan berbahaya, kurangi false positive
    if (isEducational) {
      return {
        raw: trimmed,
        hostname,
        protocol: hasExplicitProtocol ? explicitScheme : 'tidak dicantumkan',
        flags: [],
        note: 'Tautan berada dalam konteks edukasi/pembelajaran tanpa ajakan berisiko.'
      };
    }

    // Jika URL malformed, tetap periksa homograph/IP mentah dan tandai pola tidak standar
    if (parseFailed) {
      const homographFlag = this.#checkHomograph(rawHostname, hostname);
      if (homographFlag) flags.push(homographFlag);

      if (this.#isValidIPv4(rawHostname)) {
        flags.push(this.#buildIpFlag(rawHostname));
      }

      flags.push({
        id: 'url_suspicious_pattern',
        label: 'Format URL tidak standar (malformed)',
        severity: 'Medium',
        detail:
          'Struktur URL tidak valid menurut standar parser URL sehingga berpotensi menyembunyikan tujuan sebenarnya.'
      });

      return {
        raw: trimmed,
        hostname,
        protocol: hasExplicitProtocol ? explicitScheme : 'unknown',
        flags,
        note: 'Struktur tautan tidak standar; hindari membuka link ini sebelum diverifikasi.'
      };
    }

    const isHttpScheme = parsed.protocol === 'http:' || parsed.protocol === 'https:';
    const isLoopback = this.#isLoopbackHostname(hostname);
    const isIPv4 = this.#isValidIPv4(hostname);
    const isIPv6 = hostname.startsWith('[') && hostname.endsWith(']');
    const isOfficial = !isIPv4 && !isIPv6 && this.#isOfficialKnownDomain(hostname);

    // 1. IP Address Detection
    if ((isIPv4 || isIPv6) && !isLoopback) {
      flags.push(this.#buildIpFlag(hostname));
    }

    // 2. Homograph / Unicode / Punycode pada hostname (bukan path)
    const homographFlag = this.#checkHomograph(rawHostname, hostname);
    if (homographFlag) {
      flags.push(homographFlag);
    }

    // 3. Brand Lookalike Detection
    let hasLookalike = false;
    if (!isIPv4 && !isIPv6 && !isLoopback) {
      const lookalike = this.#detectBrandLookalike(hostname);
      if (lookalike) {
        hasLookalike = true;
        flags.push({
          id: 'url_brand_lookalike',
          label: `Mirip layanan ${lookalike.brand}`,
          severity: 'Critical',
          detail: `Hostname "${hostname}" menyerupai layanan "${lookalike.brand}" namun bukan domain resmi (${lookalike.official.join(', ')}). Perlu verifikasi melalui kanal resmi.`
        });
      }
    }

    // 4. Excessive Subdomain Detection (tidak menghitung public suffix / TLD)
    let hasExcessiveSubdomains = false;
    if (!isIPv4 && !isIPv6 && !isLoopback) {
      const subdomainCheck = this.#checkExcessiveSubdomains(hostname);
      if (subdomainCheck) {
        hasExcessiveSubdomains = true;
        flags.push(subdomainCheck);
      }
    }

    // 5. URL Shortener Detection
    const shortenerFlag = this.#checkShortener(hostname);
    if (shortenerFlag) {
      flags.push(shortenerFlag);
    }

    // 6. HTTP Without HTTPS Detection (kecuali localhost, loopback, dan non-HTTP/HTTPS)
    if (hasExplicitProtocol && explicitScheme === 'http' && isHttpScheme && !isLoopback) {
      flags.push({
        id: 'url_http_only',
        label: 'HTTP tanpa HTTPS',
        severity: 'Low',
        detail:
          'Tautan menggunakan protokol http:// tanpa enkripsi HTTPS. Ini bukan bukti pasti penipuan, namun tidak aman untuk login atau transaksi sensitif.'
      });
    }

    // 7. Suspicious URL Pattern Detection
    const suspiciousFlag = this.#checkSuspiciousPatterns({
      rawUrl: trimmed,
      rawAuthority,
      parsed,
      hostname,
      isOfficial,
      hasDomainAnomaly:
        isIPv4 || isIPv6 || Boolean(homographFlag) || hasLookalike || hasExcessiveSubdomains
    });
    if (suspiciousFlag) {
      flags.push(suspiciousFlag);
    }

    const note =
      flags.length === 0
        ? 'Tidak ditemukan anomali struktur pada URL ini menurut aturan lokal. Tetap pastikan domain milik pengirim resmi.'
        : `Ditemukan ${flags.length} karakteristik URL yang perlu diperiksa secara cermat sebelum membuka tautan.`;

    return {
      raw: trimmed,
      hostname,
      protocol: hasExplicitProtocol ? explicitScheme : 'tidak dicantumkan',
      flags,
      note
    };
  }

  /**
   * Mengekstrak dan menginspeksi seluruh URL pada pesan.
   * @param {string} message
   * @returns {Array<Object>}
   */
  extractAndInspectUrls(message) {
    const check = this.validateInput(message);
    if (!check.valid) return [];

    const extracted = this.#extractUrlsWithContext(check.normalized);
    return extracted.map((entry) =>
      this.inspectSingleUrl(entry.raw, { isEducational: entry.isEducationalOnly })
    );
  }

  /**
   * Menghasilkan indikator terdeduplikasi beserta daftar hasil inspeksi tiap URL.
   * @param {string} message
   * @returns {{ indicators: Array<Object>, urls: Array<Object> }}
   */
  analyzeMessage(message) {
    const inspectedUrls = this.extractAndInspectUrls(message);
    if (inspectedUrls.length === 0) {
      return { indicators: [], urls: [] };
    }

    const severityRank = { Low: 1, Medium: 2, High: 3, Critical: 4 };
    const groupedFlags = new Map();

    for (const urlInfo of inspectedUrls) {
      for (const flag of urlInfo.flags) {
        if (!groupedFlags.has(flag.id)) {
          groupedFlags.set(flag.id, {
            flag,
            reasons: [flag.detail],
            urls: [urlInfo.raw]
          });
        } else {
          const group = groupedFlags.get(flag.id);
          if ((severityRank[flag.severity] || 0) > (severityRank[group.flag.severity] || 0)) {
            group.flag = flag;
          }
          if (!group.reasons.includes(flag.detail)) {
            group.reasons.push(flag.detail);
          }
          group.urls.push(urlInfo.raw);
        }
      }
    }

    const redactUrlCredentials = (raw) =>
      String(raw || '').replace(/(https?:\/\/)([^/\s:@]+):([^/\s@]+)@/gi, '$1[TERSEMBUNYI]@');

    const indicators = [];
    for (const [flagId, entry] of groupedFlags.entries()) {
      const meta = URLDetector.#INDICATOR_META[flagId];
      if (!meta) continue;
      indicators.push(
        this.createIndicator({
          id: flagId,
          name: meta.name,
          severity: entry.flag.severity,
          weight: meta.weight,
          description: meta.description,
          reason: entry.reasons[0],
          evidence: entry.urls.map(redactUrlCredentials).join(', '),
          recommendation: meta.recommendation
        })
      );
    }

    indicators.sort((a, b) => b.weight - a.weight || a.id.localeCompare(b.id));
    return { indicators, urls: inspectedUrls };
  }

  /**
   * Implementasi polimorfik detect() yang mengembalikan daftar indikator URL standar.
   * @param {string} message
   * @returns {Array<Object>}
   */
  detect(message) {
    return this.analyzeMessage(message).indicators;
  }

  #buildIpFlag(hostname) {
    return {
      id: 'url_ip_address',
      label: 'Domain berupa IP Address',
      severity: 'High',
      detail: `Tautan mengarah langsung ke alamat IP (${hostname}) alih-alih nama domain resmi yang umum digunakan layanan terpercaya.`
    };
  }

  #isValidIPv4(host) {
    if (!URLDetector.#IPV4_PATTERN.test(host)) return false;
    return host.split('.').every((octet) => {
      const num = Number(octet);
      return num >= 0 && num <= 255;
    });
  }

  #isLoopbackHostname(hostname) {
    if (!hostname) return false;
    if (hostname === 'localhost' || hostname.endsWith('.localhost')) return true;
    if (hostname === '[::1]' || hostname === '::1' || hostname === '0.0.0.0') return true;
    if (this.#isValidIPv4(hostname) && hostname.startsWith('127.')) return true;
    return false;
  }

  #isOfficialKnownDomain(hostname) {
    return this.#brandRules.some((entry) =>
      entry.official.some((dom) => hostname === dom || hostname.endsWith(`.${dom}`))
    );
  }

  /**
   * Memeriksa homograph/Unicode/punycode hanya pada hostname (membedakan hostname dari path).
   * @param {string} rawHostname
   * @param {string} parsedHostname
   * @returns {Object|null}
   */
  #checkHomograph(rawHostname, parsedHostname) {
    const cleanRawHost = String(rawHostname || '').trim();
    const cleanParsedHost = String(parsedHostname || '').toLowerCase();

    const hasCyrillic = URLDetector.#CYRILLIC_PATTERN.test(cleanRawHost);
    const hasGreek = URLDetector.#GREEK_PATTERN.test(cleanRawHost);
    const hasLatin = URLDetector.#LATIN_LETTER_PATTERN.test(cleanRawHost);
    const hasNonAsciiHost = URLDetector.#NON_ASCII_PATTERN.test(cleanRawHost);
    const isPunycode = cleanParsedHost.split('.').some((label) => label.startsWith('xn--'));

    if (!hasNonAsciiHost && !isPunycode) {
      return null;
    }

    const reasons = [];
    if (hasCyrillic && hasLatin) {
      reasons.push('mencampur huruf Latin dan aksara Cyrillic dalam satu hostname');
    } else if (hasCyrillic) {
      reasons.push('menggunakan aksara Cyrillic pada hostname yang dapat menyerupai huruf Latin');
    } else if (hasGreek) {
      reasons.push('menggunakan aksara Yunani pada hostname yang dapat menyerupai huruf Latin');
    } else if (hasNonAsciiHost) {
      reasons.push('menggunakan karakter Unicode non-ASCII pada hostname');
    }

    if (isPunycode) {
      reasons.push(`memakai encoding punycode (${cleanParsedHost})`);
    }

    return {
      id: 'url_homograph',
      label: 'Indikasi Homograph / Punycode',
      severity: 'High',
      detail: `Hostname ${reasons.join(' serta ')}. Perlu verifikasi ejaan domain secara teliti.`
    };
  }

  /**
   * Memisahkan registrable domain dan subdomain tanpa menghitung public suffix/TLD sebagai subdomain.
   * @param {string} hostname
   * @returns {Object|null}
   */
  #checkExcessiveSubdomains(hostname) {
    const labels = hostname.split('.').filter(Boolean);
    if (labels.length < 3) return null;

    const lastTwo = labels.slice(-2).join('.');
    const baseLabelCount = URLDetector.#MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) ? 3 : 2;
    const subdomainCount = Math.max(0, labels.length - baseLabelCount);

    if (subdomainCount < this.#maxSubdomains) {
      return null;
    }

    const subdomainPart = labels.slice(0, subdomainCount).join('.');
    return {
      id: 'url_excessive_subdomains',
      label: 'Subdomain berlebihan',
      severity: 'Medium',
      detail: `Domain memiliki ${subdomainCount} tingkatan subdomain (${subdomainPart}) di atas batas wajar (${this.#maxSubdomains - 1}) yang dapat mengaburkan domain utama.`
    };
  }

  /**
   * Memeriksa penggunaan domain pemendek tautan (shortener).
   * @param {string} hostname
   * @returns {Object|null}
   */
  #checkShortener(hostname) {
    const labels = hostname.split('.').filter(Boolean);
    const rootTwo = labels.slice(-2).join('.');
    if (!this.#shortenerDomains.has(hostname) && !this.#shortenerDomains.has(rootTwo)) {
      return null;
    }

    return {
      id: 'url_shortener',
      label: 'URL Shortener',
      severity: 'Low',
      detail:
        'Tautan menggunakan layanan URL shortener sehingga alamat tujuan akhir belum terlihat. Shortener tidak otomatis berbahaya, namun tujuan akhirnya perlu diperiksa terlebih dahulu.'
    };
  }

  /**
   * Mendeteksi kemiripan domain dengan brand populer (brand spoofing / typosquatting / leetspeak).
   * @param {string} hostname
   * @returns {Object|null}
   */
  #detectBrandLookalike(hostname) {
    const deleetVariants = (str) => {
      const base = str
        .replace(/0/g, 'o')
        .replace(/3/g, 'e')
        .replace(/4/g, 'a')
        .replace(/5/g, 's')
        .replace(/7/g, 't')
        .replace(/8/g, 'b')
        .replace(/rn/g, 'm')
        .replace(/vv/g, 'w');
      return [base.replace(/1/g, 'l'), base.replace(/1/g, 'i')];
    };

    const labels = hostname.split('.').filter(Boolean);
    const lastTwo = labels.slice(-2).join('.');
    const baseLabelCount = URLDetector.#MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) ? 3 : 2;
    const hostTokensRaw = hostname.split(/[.-]/).filter((t) => t.length >= 3);
    const tld = labels[labels.length - 1] || '';

    for (const entry of this.#brandRules) {
      const isOfficial = entry.official.some(
        (dom) => hostname === dom || hostname.endsWith(`.${dom}`)
      );
      if (isOfficial) continue;

      for (const variantHost of deleetVariants(hostname)) {
        const variantTokens = variantHost.split(/[.-]/).filter((t) => t.length >= 3);

        for (const brandToken of entry.tokens) {
          if (!brandToken || brandToken.length < 2) continue;
          // 1. Token brand muncul utuh pada domain tidak resmi
          //    (contoh: g00gle-login.example, paypa1-security.example, microsoft-security-check.example)
          if (variantTokens.includes(brandToken)) {
            const hasMoreSpecificContext =
              hostTokensRaw.length > baseLabelCount ||
              this.#suspiciousTlds.has(tld) ||
              variantHost !== hostname ||
              tld === 'example' ||
              variantTokens.some(
                (t) => t !== brandToken && URLDetector.#PHISHING_PATH_KEYWORDS.includes(t)
              ) ||
              labels.some((label) => label.includes('-') && label.includes(brandToken));

            if (hasMoreSpecificContext || brandToken.length >= 5) {
              return entry;
            }
          }

          // 2. Token brand menempel pada kata gabungan panjang (contoh: klikbcalogin.com, paypallogin.xyz)
          if (
            brandToken.length >= 5 &&
            variantTokens.some((t) => t.includes(brandToken) && t !== brandToken)
          ) {
            return entry;
          }

          // 3. Typosquatting dengan jarak edit Levenshtein = 1 (contoh: gogle, payapl, microsof)
          if (brandToken.length >= 5) {
            const hasTypo = variantTokens.some(
              (t) =>
                Math.abs(t.length - brandToken.length) <= 1 &&
                this.#levenshtein(t, brandToken) === 1
            );
            if (hasTypo) {
              return entry;
            }
          }
        }
      }
    }

    return null;
  }

  /**
   * Menghitung jarak edit Levenshtein untuk string pendek.
   * @param {string} a
   * @param {string} b
   * @returns {number}
   */
  #levenshtein(a, b) {
    const dp = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
    for (let i = 0; i <= a.length; i++) dp[i][0] = i;
    for (let j = 0; j <= b.length; j++) dp[0][j] = j;

    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      }
    }
    return dp[a.length][b.length];
  }

  /**
   * Mendeteksi pola mencurigakan pada struktur URL:
   * - penggunaan '@' pada authority
   * - parameter redirect ke URL lain
   * - encoding berlebihan / double-encoding
   * - kombinasi domain mencurigakan dengan path login/verifikasi
   * - TLD berisiko, banyak tanda hubung pada hostname, atau tautan .apk
   * @param {Object} params
   * @returns {Object|null}
   */
  #checkSuspiciousPatterns({
    rawUrl,
    rawAuthority,
    parsed,
    hostname,
    isOfficial,
    hasDomainAnomaly
  }) {
    const reasons = [];
    const labels = hostname.split('.').filter(Boolean);
    const tld = labels[labels.length - 1] || '';
    const pathnameAndSearch = `${parsed.pathname}${parsed.search}`.toLowerCase();

    // 1. '@' pada authority URL (bukan di query string email)
    if (
      parsed.username !== '' ||
      parsed.password !== '' ||
      rawAuthority.includes('@') ||
      /%40/i.test(rawAuthority)
    ) {
      reasons.push('menggunakan simbol "@" pada authority URL untuk menyamarkan host tujuan');
    }

    // 2. Parameter redirect mencurigakan yang mengarah ke URL eksternal
    for (const [paramKey, paramValue] of parsed.searchParams.entries()) {
      const normalizedKey = paramKey.toLowerCase();
      if (!URLDetector.#REDIRECT_PARAM_KEYS.has(normalizedKey)) continue;
      let decodedVal = String(paramValue || '').trim().toLowerCase();
      try {
        decodedVal = decodeURIComponent(decodedVal).trim().toLowerCase();
      } catch {
        // Biarkan nilai mentah jika encoding tidak valid
      }
      if (/^(?:https?:)?\/\/|^www\./i.test(decodedVal)) {
        reasons.push(`memuat parameter redirect "${paramKey}" yang mengarah ke URL eksternal`);
        break;
      }
    }

    // 3. Encoding berlebihan atau double-encoding untuk menyamarkan URL
    const percentMatches = rawUrl.match(URLDetector.#PERCENT_ENCODING_PATTERN) || [];
    if (/%25(?:2f|3a|40|3f)/i.test(rawUrl) || percentMatches.length >= 6) {
      reasons.push('mengandung encoding karakter berlebih yang berpotensi menyamarkan struktur URL');
    }

    // 4. Banyak tanda hubung pada hostname
    if ((hostname.match(/-/g) || []).length >= 3) {
      reasons.push('memiliki banyak tanda hubung (-) pada hostname');
    }

    // 5. TLD yang sering disalahgunakan
    const hasSuspiciousTld = this.#suspiciousTlds.has(tld);
    if (hasSuspiciousTld) {
      reasons.push(`menggunakan ekstensi domain (.${tld}) yang sering dipakai tautan sementara`);
    }

    // 6. Path login/verifikasi sensitif HANYA bila dikombinasikan dengan domain mencurigakan
    const matchedPathKeyword = URLDetector.#PHISHING_PATH_KEYWORDS.find((kw) =>
      pathnameAndSearch.includes(kw)
    );
    const hasSuspiciousDomainCombo =
      !isOfficial &&
      (hasDomainAnomaly || hasSuspiciousTld || (hostname.match(/-/g) || []).length >= 2);
    if (matchedPathKeyword && hasSuspiciousDomainCombo) {
      reasons.push(
        `menggabungkan jalur sensitif ("${matchedPathKeyword}") dengan domain mencurigakan`
      );
    }

    // 7. Tautan mengarah langsung ke berkas .apk
    if (/\.apk(?:\?|$)/i.test(pathnameAndSearch)) {
      reasons.push('mengarah langsung ke berkas instalasi Android (.apk)');
    }

    if (reasons.length === 0) {
      return null;
    }

    return {
      id: 'url_suspicious_pattern',
      label: 'Pola URL mencurigakan',
      severity: reasons.length >= 2 ? 'High' : 'Medium',
      detail: `Tautan ${reasons.join('; ')}.`
    };
  }
}

/**
 * 5. ScamDetector (Turunan BaseDetector)
 * Mendeteksi pola penipuan dan rekayasa sosial secara kontekstual
 * berdasarkan arsitektur rule yang terenkapsulasi dan ekstensibel.
 * Tahap aktif:
 * - Account Threat Detection (account_threat)
 * - Fake Prize & Lottery Detection (fake_prize)
 * - Money Transfer Scam Detection (money_transfer)
 * - Social Engineering Detection (social_engineering)
 * - Job Offer Scam Detection (job_offer_scam)
 * - Investment Scam Detection (investment_scam)
 * - Parcel & Delivery Scam Detection (parcel_scam)
 */
class ScamDetector extends BaseDetector {
  static #DESCRIPTIVE_SCAM_EDUCATION_PATTERNS = [
    /\b(?:penipuan|modus|phishing|scam|pelaku|oknum)\s+(?:ini\s+|online\s+)?(?:sering|biasa(?:nya)?|kerap|umumnya|cenderung|dapat)\s+(?:menggunakan|memakai|mengirim|memanfaatkan|membuat)\b/i,
    /\b(?:waspadai|waspada|kenali|hindari|ciri(?:-ciri)?|contoh|pelajari)\s+(?:pesan\s+)?(?:palsu|penipuan|ancaman|modus|cara\s+mengamankan)\b/i,
    /\b(?:scammers?|phishers?|fraudsters?)\s+(?:often|usually|commonly|frequently)\s+(?:use|send|threaten)\b/i
  ];

  static #DIRECT_SOLICITATION_OR_URL_PATTERN =
    /\b(?:kirim(?:kan)?\s+(?:kode|otp|pin|password|uang|data)|klik\s+(?:link|tautan)|verifikasi\s+di|konfirmasi\s+di)\b|https?:\/\/|www\./i;

  static #NEGATED_THREAT_REASSURANCE_PATTERN =
    /\b(?:tidak\s+(?:akan|pernah|sedang|mengalami)|bukan|aman\s+dari|sudah\s+terhindar\s+dari)\s+(?:diblokir|terblokir|dinonaktifkan|ditutup|dihentikan|dibekukan|dibatasi|ditangguhkan|disuspend|pemblokiran|penonaktifan|penutupan)\b|\bwill\s+not\s+be\s+(?:blocked|suspended|deactivated|disabled|closed|frozen|terminated|restricted)\b/i;

  static #CONDITIONAL_COERCION_PATTERN =
    /\b(?:agar|supaya|biar|jika\s+tidak|apabila\s+tidak|kalau\s+tidak|bila\s+tidak|unless|if\s+you\s+do\s+not|otherwise)\b/i;

  static #ACCOUNT_THREAT_PATTERNS = [
    /\b(?:akun|account|rekening|kartu|layanan|akses(?:\s+(?:akun|account|rekening|login|layanan))?|m-?banking|mobile\s+banking|dompet\s+digital|e-?wallet)\s+[\w\s./-]{0,35}?(?:(?:akan\s+(?:segera\s+|otomatis\s+)?|segera\s+|terancam\s+|telah\s+|sudah\s+|bakal\s+|terpaksa\s+)?(?:diblokir|terblokir|dinonaktifkan|ditutup|dihentikan|dibekukan|dibatasi|ditangguhkan|disuspend|dihapus)|akan\s+(?:kami\s+|sistem\s+)?(?:blokir|nonaktifkan|tutup|hentikan|bekukan|batasi|tangguhkan|hapus))\b/i,
    /\b(?:(?:kami|sistem|pihak\s+\w+|admin)\s+)?(?:akan(?:\s+segera)?|terpaksa)\s+(?:(?:mem)?blokir|(?:me)?nonaktifkan|(?:me)?nutup|(?:meng)?hentikan|(?:mem)?bekukan|(?:mem)?batasi|(?:me)?nangguhkan)\s+(?:[\w-]+\s+){0,2}(?:akun|account|rekening|kartu|akses|layanan)\b/i,
    /\b(?:memblokir|menonaktifkan|menutup|menghentikan|membekukan|membatasi|menangguhkan)\s+(?:[\w-]+\s+){0,2}(?:akun|account|rekening|akses|layanan)\s+(?:anda|nasabah|pengguna|sementara)\b/i,
    /\b(?:agar|supaya|biar)\s+(?:akun|account|rekening|akses|layanan|kartu)(?:\s+[\w-]+){0,3}\s+tidak\s+(?:diblokir|terblokir|dinonaktifkan|ditutup|dihentikan|dibekukan|dibatasi|ditangguhkan|disuspend)\b/i,
    /\b(?:jika|apabila|kalau|bila)\s+tidak\s+(?:segera\s+)?(?:melakukan\s+)?(?:verifikasi|konfirmasi|aktivasi|validasi|pembaruan|update|klik|login)[\s\S]{0,45}\b(?:akun|account|rekening|akses|layanan)\b/i,
    /\b(?:ancaman|risiko|tindakan)?\s*(?:pemblokiran|penonaktifan|penutupan|penghentian|pembekuan|pembatasan|penangguhan)\s+(?:sementara\s+|permanen\s+)?(?:pada\s+|terhadap\s+)?(?:akun|account|rekening|akses(?:\s+akun)?|layanan)\b/i,
    /\b(?:your\s+)?(?:bank\s+|user\s+)?(?:account|access(?:\s+to\s+your\s+account)?)\s+(?:has\s+been|will\s+be|may\s+be|is\s+(?:going\s+to\s+be|temporarily|permanently))\s+(?:blocked|suspended|deactivated|disabled|closed|terminated|frozen|locked|restricted)\b/i,
    /\b(?:verify|confirm|update|secure)\s+(?:your\s+)?account[\s\S]{0,40}\b(?:avoid|prevent|before)\s+(?:suspension|blocking|closure|deactivation|termination|restriction)\b/i,
    /\b(?:unless\s+you\s+(?:verify|confirm|update)|if\s+you\s+do\s+not\s+(?:verify|confirm|update))[\s\S]{0,45}\b(?:account|access)\s+(?:will\s+be|may\s+be)\s+(?:blocked|suspended|deactivated|closed|frozen|restricted|terminated)\b/i
  ];

  static #PRIZE_EDUCATIONAL_OR_OFFICIAL_PATTERNS = [
    /\b(?:cara\s+(?:mengenali|menghindari|membedakan)|waspadai|waspada|hati-hati|ciri(?:-ciri)?|edukasi|tips)\b[\s\S]{0,40}\b(?:undian|hadiah|giveaway|lotre|pemenang|palsu)\b/i,
    /\b(?:penipuan|scam|phishing|oknum)\b[\s\S]{0,40}\b(?:mengatasnamakan|berkedok|modus)\b[\s\S]{0,35}\b(?:hadiah|undian|giveaway|pemenang|lotre)\b/i,
    /\b(?:pemenang(?:\s+(?:lomba|undian|giveaway|kompetisi))?\s+(?:akan|sudah|telah)\s+diumumkan|program\s+(?:giveaway|undian|lomba)\s+(?:telah|sudah)\s+(?:selesai|berakhir|ditutup)|(?:giveaway|contest)\s+(?:has\s+ended|winners?\s+(?:have\s+been|will\s+be)\s+announced))\b/i
  ];

  static #PRIZE_NEGATED_WIN_PATTERN =
    /\b(?:saya|aku|kami|kita|anda|i|we|you)\s+(?:tidak|tak|belum|bukan|did\s+not|didn't|haven't|have\s+not)\s+(?:memenangkan|menang|terpilih|mendapatkan|win|won|selected)\b[\s\S]{0,35}\b(?:hadiah|undian|giveaway|lotre|lomba|prize|lottery|reward)\b/i;

  static #FAKE_PRIZE_PATTERNS = [
    /\b(?:selamat|congratulations|congrats)[\s,!.:-]+(?:anda|bapak\/ibu|kakak|saudara|nomor(?:\s+(?:hp|wa|whatsapp|telepon|anda))?|akun(?:\s+anda)?|id(?:\s+anda)?|you(?:'ve|'re|\s+have|\s+are)?)\b[\s\S]{0,45}\b(?:terpilih|dipilih|menang|memenangkan|menjadi\s+pemenang|berhak\s+(?:atas|mendapatkan)|mendapatkan\s+hadiah|mendapat\s+hadiah|won|winner|selected)\b/i,
    /\b(?:nomor(?:\s+(?:hp|telepon|wa|whatsapp|anda))?|akun(?:\s+anda)?|id\s+pelanggan|your\s+(?:phone\s+)?number|your\s+account)\s+(?:resmi\s+)?(?:telah\s+|sudah\s+|berhasil\s+|dinyatakan\s+)?(?:terpilih|dipilih|ditetapkan|terdaftar|selected|chosen)\s+(?:sebagai|menjadi|as(?:\s+the)?)\s+(?:(?:salah\s+satu\s+)?(?:lucky\s+)?)?(?:pemenang|juara|winner)\b/i,
    /\b(?:pemenang\s+(?:utama\s+)?(?:undian|gebyar|hadiah|giveaway|kupon|lotre|dana\s+kaget)|hadiah\s+uang\s+tunai|cek\s+tunai|undian\s+berhadiah\s+(?:uang|tunai|rp|juta|miliar)|saldo\s+(?:gratis|kaget)|kode\s+pin\s+pemenang|(?:cash\s+prize|lottery\s+winner|grand\s+prize\s+winner|you\s+(?:have\s+|'ve\s+)?won\s+(?:a|an|the|our|this|\$|rp|usd)))\b/i,
    /\b(?:segera|harus|wajib|silakan|buruan|immediately|urgently|hurry)\s+(?:untuk\s+)?(?:klaim|mengklaim|ambil|mengambil|konfirmasi|cairkan|mencairkan|claim|redeem|collect)\s+(?:(?:your|the|this)\s+)?(?:hadiah|bonus|saldo|voucher|giveaway|dana\s+kaget|prize|reward|winnings)\b|\b(?:klaim|mengklaim|claim)\s+(?:(?:your|the|this)\s+)?(?:hadiah|bonus|giveaway|prize|reward|winnings)\b[\s\S]{0,40}\b(?:segera|hari\s+ini|sekarang|batas\s+waktu|sebelum\s+(?:hangus|dibatalkan|kadaluarsa)|today|now|before\s+(?:it\s+)?expires?)\b/i,
    /\b(?:biaya\s+(?:admin(?:istrasi)?|pajak\s+hadiah|pencairan|pengiriman\s+hadiah|penebusan|registrasi\s+hadiah)|pajak\s+(?:pemenang|hadiah)|tebus\s+hadiah|(?:admin|processing|clearance|handling)\s+fee)\b[\s\S]{0,45}\b(?:hadiah|undian|giveaway|pemenang|lotre|prize|reward|lottery|winnings)\b|\b(?:hadiah|undian|giveaway|pemenang|lotre|prize|reward|lottery)\b[\s\S]{0,45}\b(?:biaya\s+(?:admin(?:istrasi)?|pajak|pencairan|pengiriman|aktivasi)|transfer\s+(?:biaya|dana|uang)|bayar\s+(?:biaya|pajak|ongkir)|(?:admin|processing|clearance)\s+fee|pay\s+(?:a\s+)?fee)\b/i,
    /\b(?:kirim(?:kan)?|isi|lengkapi|unggah|upload|serahkan|submit|provide|send)\b[\s\S]{0,45}\b(?:foto\s+ktp|ktp|nik|rekening|data\s+(?:diri|pribadi)|alamat\s+lengkap|pin|otp|personal\s+(?:details|info(?:rmation)?)|bank\s+account|id\s+card)\b[\s\S]{0,45}\b(?:klaim|mengklaim|pencairan|penerimaan|ambil|claim|receive)\s+(?:hadiah|undian|giveaway|prize|reward|winnings)\b/i
  ];

  static #PRIZE_CONTEXT_CUE_PATTERN =
    /\b(?:hadiah|undian|giveaway|lotre|gebyar|dana\s+kaget|prize|lottery|winnings)\b/i;

  static #PRIZE_COERCIVE_DEMAND_PATTERN =
    /\b(?:klaim|mengklaim|pencairan|cairkan|biaya\s+admin(?:istrasi)?|pajak\s+hadiah|foto\s+ktp|nik|data\s+(?:diri|pribadi)|rekening|claim\s+(?:now|your\s+prize)|processing\s+fee|admin\s+fee|personal\s+details)\b/i;

  static #TRANSFER_EDUCATIONAL_OR_BENIGN_PATTERNS = [
    /\bjangan\s+(?:pernah\s+)?(?:men)?(?:transfer|bayar|kirim(?:kan)?\s+(?:uang|dana|biaya|saldo))\b/i,
    /\b(?:waspada|waspadai|hindari|hati-hati|awas|never|do\s+not|don't)\b[\s\S]{0,35}\b(?:(?:men)?transfer|pembayaran|biaya\s+admin|penipu|scammer|send\s+money|wire\s+funds)\b/i,
    /\b(?:saya|aku|kami)\s+(?:baru\s+saja|sudah|telah|barusan|kemarin|tadi)\s+(?:men)?(?:transfer|kirim\s+uang|bayar|membayar)\b/i,
    /\b(?:pastikan|periksa|cek\s+ulang)\s+(?:nomor\s+)?rekening\s+(?:sudah\s+|telah\s+)?benar\s+sebelum\b/i,
    /\bbiaya\s+admin(?:istrasi)?\s+(?:tercantum|tertera|diatur|dijelaskan|dapat\s+dilihat)\s+(?:dalam|pada|di)\s+(?:dokumen|peraturan|ketentuan|halaman|situs)\s+resmi\b/i
  ];

  static #TRANSFER_COMPLETED_RECEIPT_PATTERN =
    /\b(?:pembayaran|transaksi|transfer)\b[\s\S]{0,35}\b(?:berhasil\s+dilakukan|berhasil\s+diproses|telah\s+diterima|sudah\s+lunas|sukses)\b|\b(?:bank\s+has\s+successfully\s+processed|successfully\s+processed\s+your\s+payment|payment\s+(?:has\s+been\s+)?(?:received|completed))\b/i;

  static #MONEY_TRANSFER_PATTERNS = [
    /\b(?:segera|harap|mohon|wajib|silakan|harus|tolong|diminta|untuk|agar|please|must|need\s+to|pay)\b[\s\S]{0,40}\b(?:biaya\s+(?:admin(?:istrasi)?|aktivasi(?:\s+akun)?|verifikasi(?:\s+akun)?|pencairan(?:\s+dana)?|pembukaan\s+blokir|registrasi\s+ulang|pajak(?:\s+(?:hadiah|pencairan|transaksi))?|materai|provisi|tebus|jaminan)|pajak\s+(?:palsu|pencairan|hadiah|bea\s+cukai)|(?:admin(?:istration)?|activation|verification|disbursement|release|processing|tax|clearance)\s+fee)\b/i,
    /\b(?:biaya\s+(?:admin(?:istrasi)?|aktivasi(?:\s+akun)?|verifikasi(?:\s+akun)?|pencairan(?:\s+dana)?|pembukaan\s+blokir|registrasi\s+ulang|pajak(?:\s+hadiah|pencairan)?|jaminan)|pajak\s+(?:hadiah|pencairan)|(?:admin(?:istration)?|activation|verification|disbursement|release|tax|clearance)\s+fee)\b[\s\S]{0,45}\b(?:ke\s+(?:nomor\s+)?rekening|via\s+(?:dana|ovo|gopay|shopeepay|transfer|e-?wallet)|sebesar|rp\.?\s*\d|\$\s*\d|transfer|bayar|lunasi|kirim(?:kan)?|segera|maksimal|hari\s+ini|pay|send|within\s+\d+)\b/i,
    /\b(?:segera|harap|mohon|wajib|silakan|tolong|cukup|harus|buruan|please|kindly|must|immediately)?\s*(?:(?:men)?transfer|kirim(?:kan)?|setor(?:kan)?|top\s*up|bayar|lunasi|send|wire|remit)\s+(?:uang|dana|saldo|biaya|nominal|pembayaran|denda|jaminan|rp\.?\s*\d|\$\s*\d|money|funds|payment)?[\w\s.,:/-]{0,35}?\b(?:ke\s+(?:nomor\s+)?rekening|ke\s+(?:no\.?\s*)?(?:rek|rekening)|(?:ke|melalui|via)\s+(?:akun\s+|nomor\s+|no\.?\s*)?(?:dana|ovo|gopay|shopeepay|linkaja|dompet\s+digital|e-?wallet)|to\s+(?:this\s+|the\s+)?(?:bank\s+)?account|via\s+(?:e-?wallet|digital\s+wallet))\b/i,
    /\b(?:segera|harap|mohon|wajib|harus|buruan|immediately|urgently|must)\s+(?:(?:men)?transfer|bayar|membayar|lunasi|melunasi|kirim(?:kan)?\s+(?:uang|dana|biaya)|pay|send\s+(?:money|funds|payment))\b[\s\S]{0,50}\b(?:dalam\s+(?:waktu\s+)?(?:\d+\s*x\s*)?\d+\s*(?:jam|menit|hari)|maksimal\s+hari\s+ini|sebelum\s+(?:pukul|jam|tanggal|batas\s+waktu|berakhir)|batas\s+waktu|1\s*x\s*24\s*jam|hari\s+ini\s+juga|within\s+\d+\s*(?:hours?|minutes?|days?)|before\s+(?:the\s+)?deadline|today)\b/i,
    /\b(?:(?:men)?transfer|kirim(?:kan)?|bayar|setor(?:kan)?|pay|send)\s+(?:uang|dana|biaya|deposit|jaminan|sejumlah|rp\.?\s*\d|\$\s*\d|money|funds|fee)?[\s\S]{0,45}\b(?:agar\s+(?:tidak|terhindar|bisa\s+cair|dana\s+cair|akun\s+aktif)|supaya\s+(?:tidak|bisa\s+cair)|untuk\s+(?:menghindari|pembukaan\s+blokir|pencairan\s+dana|mengaktifkan\s+(?:kembali\s+)?akun|mendapatkan\s+(?:bonus|keuntungan))|to\s+(?:avoid|prevent|unlock|release|claim))\b/i,
    /\b(?:pinjam\s+(?:uang|dana|duit)\s+(?:sebentar|dulu)|tolong\s+transfer\s+dulu[\s\S]{0,30}(?:nanti|besok|sore)\s+(?:saya\s+)?(?:ganti|kembalikan))\b/i
  ];

  static #TRANSFER_FEE_OR_TARGET_CUE_PATTERN =
    /\b(?:biaya\s+(?:admin(?:istrasi)?|aktivasi|verifikasi|pencairan)|pajak\s+(?:hadiah|pencairan)|nomor\s+rekening|(?:akun|nomor)\s+(?:dana|ovo|gopay|shopeepay|dompet\s+digital|e-?wallet)|bank\s+account|processing\s+fee)\b/i;

  static #TRANSFER_ACTION_URGENCY_CUE_PATTERN =
    /\b(?:segera\s+(?:(?:men)?transfer|bayar|lunasi|kirim(?:kan)?)|maksimal\s+hari\s+ini|dalam\s+(?:\d+\s*x\s*)?\d+\s*jam|batas\s+waktu|agar\s+(?:dana\s+cair|akun\s+(?:aktif|tidak))|immediately\s+(?:pay|transfer|send))\b/i;

  static #SE_SAFETY_OR_GUIDANCE_PATTERNS = [
    /\b(?:evakuasi|kebakaran|gempa(?:\s+bumi)?|banjir|tsunami|bencana|keadaan\s+darurat\s+keselamatan|emergency\s+evacuation)\b/i,
    /\b(?:polisi|aparat|pemerintah|petugas)\s+(?:mengimbau|menghimbau|meminta)\s+(?:masyarakat|warga|publik)\s+(?:untuk\s+)?(?:tetap\s+tenang|waspada|berhati-hati)\b/i,
    /\b(?:rahasiakan|jaga\s+kerahasiaan|jangan\s+(?:pernah\s+)?(?:membagikan|memberikan|sebutkan))\s+(?:kode\s+otp|otp|pin|password|kata\s+sandi|cvv|kredensial)\b/i,
    /\b(?:cara\s+(?:mengenali|menghindari)|waspadai|edukasi|tips)\b[\s\S]{0,40}\b(?:rekayasa\s+sosial|social\s+engineering|penyamaran|ancaman\s+hukum\s+palsu)\b/i
  ];

  static #SE_OFFICIAL_CONTACT_ADVISORY_PATTERN =
    /\b(?:hubungi|kontak|datangi|konfirmasi\s+ke|contact|call)\s+(?:pihak\s+|your\s+)?(?:bank|call\s+center|polisi|instansi\s+resmi)\s+(?:melalui|lewat|via|using|at)\s+(?:nomor|saluran|kanal|its\s+official)\s+(?:resmi|phone\s+number)\b/i;

  static #SE_LEGAL_THREAT_PATTERNS = [
    /\b(?:surat\s+(?:penangkapan|panggilan\s+(?:polisi|pengadilan|kejaksaan|resmi))|perintah\s+penangkapan|terancam\s+(?:hukuman\s+)?(?:penjara|pidana|hukum)|diproses\s+(?:secara\s+)?(?:hukum|pidana)|terlibat\s+(?:kasus\s+|tindak\s+)?(?:pidana|pencucian\s+uang|kejahatan|penipuan|judi\s+online)|masuk\s+(?:daftar\s+hitam|dpo)|tuntutan\s+pidana|sanksi\s+pidana)\b/i,
    /\b(?:warrant\s+for\s+(?:your\s+)?arrest|under\s+police\s+investigation|face\s+(?:criminal\s+charges|arrest|lawsuit|legal\s+action)|legal\s+consequences|be\s+arrested)\b/i
  ];

  static #SE_SECRECY_PATTERNS = [
    /\b(?:jangan|dilarang|tidak\s+boleh)\s+(?:beri\s*tahu|beritahu|ceritakan|sampaikan|laporkan|bilang)\s+(?:hal\s+ini\s+|masalah\s+ini\s+)?(?:kepada|ke)\s+(?:siapa\s+pun|siapapun|orang\s+lain|keluarga|teman|pihak\s+lain)\b/i,
    /\b(?:rahasiakan|jaga\s+kerahasiaan)\s+(?:komunikasi|percakapan|transaksi|proses|urusan|masalah|pembicaraan|hal)\s+ini\b/i,
    /\b(?:do\s+not|don't|never)\s+tell\s+anyone\b|\bkeep\s+(?:this|our)\s+(?:call|conversation|transaction|matter|process)\s+(?:strictly\s+)?(?:confidential|secret|between\s+us)\b/i
  ];

  static #SE_FORBID_OFFICIAL_CONTACT_PATTERNS = [
    /\b(?:jangan|dilarang|tidak\s+(?:perlu|boleh)|hindari|stop)\s+(?:menghubungi|menelepon|menelpon|konfirmasi\s+ke|datang\s+ke|bertanya\s+ke)\s+(?:pihak\s+)?(?:bank|call\s+center|cs\s+resmi|customer\s+service|kantor\s+cabang|polisi|instansi\s+resmi|petugas\s+resmi)\b/i,
    /\b(?:do\s+not|don't|never)\s+(?:contact|call|visit|check\s+with)\s+(?:your\s+)?(?:bank|official\s+(?:support|number)|customer\s+service|police|branch)\b/i
  ];

  static #SE_IMPERSONATION_CLAIMS_PATTERN =
    /\b(?:(?:saya|kami)\s+(?:adalah\s+|dari\s+)?(?:(?:petugas|pegawai|staf|admin|administrator|pejabat|penyidik|inspektur|perwakilan|tim\s+keamanan)\s+(?:resmi\s+)?(?:dari\s+)?(?:pihak\s+)?|pihak\s+)(?:bank|kepolisian|polri|kejaksaan|pengadilan|pemerintah|kementerian|djp|pajak|kominfo|dukcapil|keamanan\s+sistem)|petugas\s+(?:resmi\s+)?(?:kepolisian|polri|bank|pajak|pemerintah)|administrator\s+keamanan\s+resmi|(?:this\s+is\s+(?:an\s+)?official|speaking\s+from|officer\s+from)\s+(?:police|bank|government|security\s+department|tax\s+office))\b/i;

  static #SE_IMPERSONATION_CONTEXT_CUE_PATTERN =
    /\b(?:menangani\s+kasus|rekening\s+anda|identitas\s+anda|kasus\s+anda|pemeriksaan|ikuti\s+arahan|segera|wajib|verifikasi|rahasia|jangan\s+(?:hubungi|beri\s+tahu)|handle\s+your\s+case|follow\s+my\s+instructions|confidential|bank|arrest)\b/i;

  static #SE_FEAR_AND_OBEDIENCE_PATTERNS = [
    /\b(?:ikuti(?:\s+saja)?|patuhi|jalankan)\s+(?:semua\s+)?(?:arahan|instruksi|perintah|prosedur)\s+(?:saya|kami|petugas)(?:\s+tanpa\s+(?:perlu\s+)?(?:verifikasi|bertanya|cek|konfirmasi|ragu))?\b/i,
    /\blakukan\s+(?:persis\s+)?seperti\s+yang\s+(?:saya|kami)\s+(?:arahkan|perintahkan)\b/i,
    /\b(?:terhindar\s+dari\s+)?(?:akibat|konsekuensi|dampak)\s+(?:fatal|hukum\s+berat|serius)|(?:harta|aset|rekening)\s+anda\s+(?:dalam\s+bahaya|akan\s+disita)\b/i,
    /\bfollow\s+(?:all\s+)?(?:my|our)\s+instructions\s+without\s+(?:verifying|checking|questioning)\b|\bact\s+(?:now|immediately)\s+to\s+avoid\s+(?:severe|legal)\s+consequences\b/i
  ];

  static #SE_TIME_PRESSURE_PATTERN =
    /\b(?:dalam\s+(?:waktu\s+)?(?:\d+\s*(?:menit|jam)|1\s*x\s*24\s*jam)|(?:sekarang|detik\s+ini|saat\s+ini)\s+juga|jangan\s+tunda\s+(?:sedetik\s+pun|lagi)|within\s+\d+\s*(?:minutes?|hours?)|right\s+now|immediately)\b/i;

  static #JOB_EDUCATIONAL_OR_OFFICIAL_PATTERNS = [
    /\b(?:pelamar|kandidat|calon\s+karyawan)\s+(?:tidak|tak)\s+(?:pernah\s+)?(?:dipungut|dikenakan|dimintai)\s+biaya\b/i,
    /\b(?:proses\s+rekrutmen|lowongan\s+kerja(?:\s+ini)?)\s+(?:gratis|tidak\s+dipungut\s+biaya|tanpa\s+biaya)\b/i,
    /\bno\s+(?:recruitment|application|registration)\s+fee\b|\bfree\s+of\s+charge\b/i,
    /\b(?:lowongan\s+kerja\s+resmi|tersedia\s+melalui\s+situs\s+karier|official\s+career\s+(?:website|portal|page)|mengikuti\s+wawancara\s+sesuai\s+jadwal)\b/i,
    /\b(?:waspadai|waspada|cara\s+mengenali|ciri(?:-ciri)?|edukasi|tips)\b[\s\S]{0,40}\b(?:lowongan\s+kerja\s+palsu|penipuan\s+(?:lowongan|rekrutmen|kerja)|fake\s+job)\b/i
  ];

  static #JOB_OFFER_SCAM_PATTERNS = [
    /\b(?:lowongan(?:\s+kerja)?|kerja\s+(?:paruh\s+waktu|sampingan|dari\s+rumah|remote|online)|rekrutmen|part[\s-]*time\s+job|work\s+from\s+home)\b[\s\S]{0,55}\b(?:gaji|penghasilan|komisi|upah|salary|earn)\s+(?:rp\.?\s*(?:[5-9]\d{6}|\d+\s*juta)|(?:usd|\$)\s*[3-9]\d{2,})\s*(?:per|\/|\s+setiap)?\s*(?:hari|minggu|daily|weekly)\b/i,
    /\b(?:lowongan(?:\s+kerja)?|rekrutmen|lamaran\s+kerja|penerimaan\s+(?:karyawan|kerja)|pelamar|calon\s+(?:karyawan|pekerja)|job\s+(?:offer|application|recruitment))\b[\s\S]{0,55}\b(?:biaya\s+(?:pendaftaran|administrasi|admin|pelatihan|training|seragam|perlengkapan|aktivasi(?:\s+kerja)?|tes)|(?:registration|admin(?:istration)?|training|uniform|activation)\s+fee)\b/i,
    /\b(?:biaya\s+(?:pendaftaran|administrasi|pelatihan|training|seragam|aktivasi\s+kerja)|(?:registration|training|uniform|activation)\s+fee)\b[\s\S]{0,45}\b(?:lowongan|rekrutmen|kerja|pelamar|lamaran|diterima\s+kerja|mulai\s+bekerja|job|hiring)\b/i,
    /\b(?:langsung\s+diterima(?:\s+kerja)?\s+tanpa\s+(?:wawancara|interview|tes|seleksi)|diterima\s+otomatis\s+tanpa\s+seleksi|guaranteed\s+job\s+(?:offer\s+)?without\s+interview)\b/i,
    /\b(?:wajib|harus|diminta|silakan|segera|must|need\s+to)\s+(?:(?:men)?transfer|kirim(?:kan)?|bayar|setor(?:kan)?|send|pay)\s+(?:uang|dana|biaya|deposit|jaminan)?[\s\S]{0,45}\b(?:sebelum\s+(?:mulai\s+)?(?:bekerja|kerja|masuk\s+kerja)|untuk\s+(?:mulai\s+bekerja|aktivasi\s+kerja|seragam|pelatihan)|before\s+starting\s+work)\b/i,
    /\b(?:kirim(?:kan)?|unggah|upload|serahkan|isi|provide|send)\b[\s\S]{0,45}\b(?:foto\s+ktp|ktp|nik|pin|otp|nomor\s+kartu\s+atm|nama\s+ibu\s+kandung|bank\s+pin)\b[\s\S]{0,45}\b(?:proses\s+(?:rekrutmen|penerimaan\s+kerja|lamaran)|aktivasi\s+kerja|job\s+(?:offer|onboarding))\b/i,
    /\b(?:segera\s+bayar|bayar\s+hari\s+ini|transfer\s+sekarang)\b[\s\S]{0,50}\b(?:kehilangan\s+kesempatan\s+kerja|kuota\s+kerja|slot\s+pelamar|lowongan\s+hangus)\b/i
  ];

  static #JOB_CONTEXT_CUE_PATTERN =
    /\b(?:lowongan(?:\s+kerja)?|rekrutmen|pelamar|lamaran\s+kerja|mulai\s+bekerja|job\s+(?:offer|opening|application)|part[\s-]*time\s+job)\b/i;

  static #JOB_SCAM_DEMAND_PATTERN =
    /\b(?:biaya\s+(?:pendaftaran|administrasi|pelatihan|training|seragam|aktivasi)|transfer\s+(?:uang|dana|biaya|deposit)\s+sebelum\s+(?:mulai\s+)?bekerja|langsung\s+diterima\s+tanpa\s+wawancara|kehilangan\s+kesempatan\s+kerja|(?:registration|training|uniform)\s+fee)\b/i;

  static #INVESTMENT_EDUCATIONAL_OR_DISCLAIMER_PATTERNS = [
    /\b(?:keuntungan|imbal\s+hasil|profit|return)\s+(?:tidak|bukan|belum)\s+dijamin\b/i,
    /\b(?:returns?|profits?)\s+(?:are\s+)?not\s+guaranteed\b/i,
    /\b(?:investasi\s+memiliki\s+risiko|setiap\s+investasi\s+(?:mengandung|memiliki)\s+risiko|all\s+investments?\s+carry\s+risks?|pelajari\s+prospektus)\b/i,
    /\b(?:waspadai|waspada|hindari|hati-hati|cara\s+mengenali|ciri(?:-ciri)?|edukasi|tips)\b[\s\S]{0,45}\b(?:investasi|keuntungan\s+pasti|profit\s+pasti|bodong|tanpa\s+risiko)\b/i
  ];

  static #INVESTMENT_SCAM_PATTERNS = [
    /\b(?:janji|menjanjikan|dijamin|pasti)\s+(?:untung|keuntungan|profit|cuan|hasil|return)\s+(?:pasti|tetap|100%|setiap\s+(?:hari|minggu|bulan))?\b|\b(?:keuntungan|profit|return)\s+(?:pasti|dijamin|tetap|fixed|guaranteed)\b|\bguaranteed\s+(?:profit|returns?|income)\b/i,
    /\b(?:untung|keuntungan|profit|cuan|return|imbal\s+hasil)\s+(?:tinggi|besar|berlipat(?:\s+ganda)?|\d{2,3}%)\s+(?:dalam\s+(?:waktu\s+)?(?:singkat|sekejap|\d+\s*(?:jam|hari|minggu))|tiap\s+hari)\b|\b(?:double\s+your\s+money|\d{2,3}%\s+(?:profit|return)\s+(?:in|within)\s+\d+\s*(?:hours?|days?|weeks?))\b/i,
    /\b(?:investasi|trading|titip\s+dana|skema|investment)\s+(?:(?:100%\s+)?(?:tanpa\s+risiko|bebas\s+risiko|anti\s+rugi|pasti\s+untung)|risk[\s-]*free)\b|\brisk[\s-]*free\s+investment\b/i,
    /\b(?:segera|wajib|harus|buruan|immediately|urgently)\s+(?:setor(?:kan)?|transfer|deposit)\s+(?:dana|modal|uang|investasi)\b[\s\S]{0,45}\b(?:investasi|slot\s+terbatas|hari\s+ini|sekarang|profit|before\s+(?:it\s+)?closes)\b/i,
    /\b(?:transfer|kirim(?:kan)?|setor(?:kan)?|send)\s+(?:dana\s+|modal\s+|uang\s+)?(?:investasi|deposit|investment(?:\s+funds)?)\s+(?:ke|to)\s+(?:(?:a|an|the|this|my|our)\s+)?(?:rekening\s+pribadi|atas\s+nama\s+pribadi|personal\s+(?:bank\s+)?account|e-?wallet\s+admin)\b/i,
    /\b(?:bonus\s+referral|komisi\s+(?:referral|ajak\s+member)|rekrut\s+(?:anggota|member)\s+baru)\b[\s\S]{0,45}\b(?:imbalan\s+(?:besar|jutaan|tidak\s+wajar)|passive\s+income|untung\s+pasti|\d{2,3}%|tanpa\s+kerja|guaranteed\s+(?:bonus|commission))\b/i,
    /\b(?:jaminan\s+(?:pengembalian\s+modal|modal\s+kembali)|modal\s+(?:pasti\s+)?(?:kembali|balik)\s+(?:100%|penuh)|100%\s+capital\s+(?:return|back)\s+guaranteed)\b/i
  ];

  static #INVESTMENT_CONTEXT_CUE_PATTERN =
    /\b(?:investasi|modal\s+investasi|titip\s+dana|trading|investment|capital)\b/i;

  static #INVESTMENT_SCAM_CUE_PATTERN =
    /\b(?:keuntungan\s+pasti|dijamin\s+(?:untung|kembali)|tanpa\s+risiko|rekening\s+pribadi|segera\s+setor\s+dana|bonus\s+referral|risk[\s-]*free|guaranteed\s+returns?)\b/i;

  static #PARCEL_EDUCATIONAL_OR_OFFICIAL_PATTERNS = [
    /\b(?:waspadai|waspada|hindari|hati-hati|cara\s+mengenali|edukasi|tips)\b[\s\S]{0,45}\b(?:kurir|paket|ekspedisi|resi|pengiriman|delivery|parcel)\b/i,
    /\b(?:do\s+not|don't|never)\s+(?:share|give|send)\b[\s\S]{0,45}\b(?:courier|delivery|parcel|package)\b/i,
    /\b(?:paket\s+anda\s+sedang\s+dalam\s+proses\s+pengiriman|kurir\s+akan\s+menghubungi\s+anda\s+sebelum\s+paket\s+diantar|nomor\s+resi\s+dapat\s+digunakan\s+untuk\s+melacak\s+pengiriman|pembayaran\s+ongkir\s+(?:telah|sudah)\s+(?:berhasil|selesai|lunas))\b/i,
    /\b(?:periksa|cek|lacak)\s+(?:status\s+)?(?:paket|pengiriman)\s+(?:melalui|lewat|di)\s+situs\s+resmi\s+(?:ekspedisi|kurir)\b/i,
    /\b(?:your\s+(?:package|parcel)\s+(?:is\s+scheduled\s+for\s+delivery|has\s+been\s+delivered)|track\s+your\s+parcel\s+on\s+our\s+official\s+(?:courier\s+)?website)\b/i
  ];

  static #PARCEL_SCAM_PATTERNS = [
    /\b(?:paket|kiriman|pengiriman|parcel|package)\b[\s\S]{0,50}\b(?:tertahan|ditahan|gagal\s+dikirim|gagal\s+diantar|terkendala\s+bea\s+cukai|held\s+at\s+customs|delivery\s+failed|failed\s+to\s+deliver)\b[\s\S]{0,55}\b(?:biaya|bayar|transfer|pajak|bea\s+cukai|administrasi|konfirmasi|verifikasi|klik|tautan|link|otp|pin|password|rekening|dikembalikan|pay|fee|verify|click|update|returned)\b/i,
    /\b(?:paket|kiriman|parcel|package)\b[\s\S]{0,50}\b(?:biaya\s+(?:tambahan|pajak|bea\s+cukai|administrasi|admin|pengiriman\s+ulang|pelepasan)|pajak\s+bea\s+cukai|(?:customs|redelivery|additional|admin(?:istration)?|release)\s+fee)\b|\b(?:biaya\s+(?:tambahan|pajak|bea\s+cukai|administrasi|pengiriman\s+ulang)|(?:customs|redelivery|release)\s+fee)\b[\s\S]{0,45}\b(?:paket|kiriman|pengiriman|kurir|ekspedisi|parcel|package)\b/i,
    /\b(?:klik|buka|akses|konfirmasi\s+di|verifikasi\s+di|lacak\s+(?:paket|pengiriman)\s+(?:anda\s+)?(?:di|melalui|lewat|via|ke)|click|open|track\s+(?:your\s+)?(?:parcel|package)\s+(?:at|via|through))\b[\s\S]{0,60}(?:https?:\/\/|www\.|\.apk\b|tautan\s+(?:pelacakan|berikut|di\s+bawah)|link\s+(?:pelacakan|resi|berikut|di\s+bawah)|tracking\s+link)/i,
    /\b(?:tautan\s+pelacakan|link\s+pelacakan|tracking\s+link|resi\s+paket)\b[\s\S]{0,45}\b(?:klik|buka|konfirmasi|verifikasi|perbarui|update|unduh|download|install|isi|click|open|confirm)\b/i,
    /\b(?:kirim(?:kan)?|masukkan|berikan|sebutkan|isi|send|enter|provide|confirm)\b[\s\S]{0,45}\b(?:pin|otp|kode\s+otp|password|kata\s+sandi|nomor\s+kartu|card\s+details|cvv)\b[\s\S]{0,45}\b(?:paket|kiriman|kurir|ekspedisi|pengiriman|resi|parcel|package|delivery)\b|\b(?:paket|kiriman|kurir|ekspedisi|pengiriman|resi|parcel|package|delivery)\b[\s\S]{0,45}\b(?:kirim(?:kan)?|masukkan|berikan|isi|send|enter|confirm)\b[\s\S]{0,35}\b(?:pin|otp|kode\s+otp|password|kata\s+sandi|nomor\s+kartu|card\s+details|cvv)\b/i,
    /\b(?:(?:saya|kami)\s+(?:dari\s+)?(?:pihak\s+)?)?(?:kurir|petugas\s+(?:ekspedisi|kurir|pos)|pihak\s+(?:ekspedisi|jne|j&t|sicepat|anteraja|pos\s+indonesia))\b[\s\S]{0,55}\b(?:paket\s+(?:anda\s+)?(?:tertahan|ditahan|gagal)|bayar\s+biaya|transfer\s+(?:ke\s+)?rekening|kirim\s+(?:otp|pin)|klik\s+(?:link|tautan)|unduh\s+[\w.-]*\.apk)\b/i,
    /\b(?:paket|kiriman|parcel|package)\b[\s\S]{0,50}\b(?:akan\s+)?(?:dikembalikan|retur|hangus|dimusnahkan|returned(?:\s+to\s+sender)?)\b[\s\S]{0,45}\b(?:jika\s+tidak\s+(?:segera\s+)?(?:membayar|bayar|transfer|konfirmasi)|agar\s+tidak|unless\s+you\s+pay)\b/i,
    /\b(?:transfer|kirim(?:kan)?|send)\b[\s\S]{0,45}\b(?:rekening\s+pribadi|personal\s+(?:bank\s+)?account|e-?wallet\s+pribadi)\b[\s\S]{0,45}\b(?:melepaskan\s+paket|paket\s+tertahan|biaya\s+paket|release\s+(?:your\s+)?(?:parcel|package))\b/i
  ];

  static #PARCEL_CONTEXT_CUE_PATTERN =
    /\b(?:paket|kiriman|kurir|ekspedisi|resi|pengiriman|bea\s+cukai|parcel|package|courier|delivery)\b/i;

  static #PARCEL_SCAM_CUE_PATTERN =
    /\b(?:tertahan|ditahan|biaya\s+(?:tambahan|bea\s+cukai|administrasi)|rekening\s+pribadi|dikembalikan\s+(?:jika|ke\s+pengirim)|klik\s+(?:tautan|link)|kirim\s+(?:otp|pin)|held\s+at\s+customs|customs\s+fee|tracking\s+link|returned\s+to\s+sender)\b/i;

  #rules;

  /**
   * @param {Object} [options={}]
   * @param {Array<Object>} [options.rules] - Daftar aturan deteksi opsional (override rules bawaan)
   */
  constructor(options = {}) {
    super(
      'ScamDetector',
      'Pola Rekayasa Sosial',
      'Mendeteksi indikasi pola penipuan dan manipulasi psikologis secara kontekstual.',
      options
    );

    if (options && options.rules !== undefined) {
      if (!Array.isArray(options.rules)) {
        throw new TypeError('Opsi rules pada ScamDetector harus berupa array.');
      }
      this.#rules = options.rules.map((rule) => ScamDetector.#validateRule(rule));
    } else {
      this.#rules = ScamDetector.#createDefaultRules();
    }
  }

  /**
   * Membangun daftar rule bawaan ScamDetector.
   * @returns {Array<Object>}
   */
  static #createDefaultRules() {
    return [
      ScamDetector.#createAccountThreatRule(),
      ScamDetector.#createFakePrizeRule(),
      ScamDetector.#createMoneyTransferRule(),
      ScamDetector.#createSocialEngineeringRule(),
      ScamDetector.#createJobOfferScamRule(),
      ScamDetector.#createInvestmentScamRule(),
      ScamDetector.#createParcelScamRule()
    ];
  }

  /**
   * Rule deteksi ancaman pemblokiran, penonaktifan, pembekuan, penutupan,
   * penghentian akses, dan pembatasan akun secara kontekstual (ID & EN).
   * @returns {Object}
   */
  static #createAccountThreatRule() {
    return {
      id: 'account_threat',
      name: 'Ancaman Pemblokiran atau Pembatasan Akun',
      category: 'Tekanan & Ancaman',
      severity: 'High',
      weight: 26,
      description:
        'Pesan mengancam pemblokiran, penonaktifan, pembekuan, penutupan, atau pembatasan akses akun untuk memicu kepanikan agar korban segera menuruti instruksi.',
      reason:
        'Terdeteksi pola ancaman pemblokiran, penonaktifan, penutupan, pembekuan, atau penghentian akses akun disertai konteks penekanan.',
      recommendation:
        'Jangan panik dan jangan mengikuti instruksi pada pesan. Periksa status akun Anda secara langsung melalui aplikasi atau situs resmi layanan terkait.',
      match(sentences) {
        for (const sentence of sentences) {
          if (ScamDetector.#isDescriptiveOrReassuranceSentence(sentence)) {
            continue;
          }
          if (ScamDetector.#ACCOUNT_THREAT_PATTERNS.some((pattern) => pattern.test(sentence))) {
            return sentence;
          }
        }
        return null;
      }
    };
  }

  /**
   * Mengenali kalimat edukatif deskriptif atau pernyataan jaminan aman yang bukan ancaman nyata.
   * @param {string} sentence
   * @returns {boolean}
   */
  static #isDescriptiveOrReassuranceSentence(sentence) {
    const hasSolicitationOrUrl = ScamDetector.#DIRECT_SOLICITATION_OR_URL_PATTERN.test(sentence);
    if (hasSolicitationOrUrl) {
      return false;
    }

    const isDescriptiveEducation = ScamDetector.#DESCRIPTIVE_SCAM_EDUCATION_PATTERNS.some((re) =>
      re.test(sentence)
    );
    if (isDescriptiveEducation) {
      return true;
    }

    const isNegatedReassurance = ScamDetector.#NEGATED_THREAT_REASSURANCE_PATTERN.test(sentence);
    const hasCoercionCondition = ScamDetector.#CONDITIONAL_COERCION_PATTERN.test(sentence);
    if (isNegatedReassurance && !hasCoercionCondition) {
      return true;
    }

    const advisesOfficialContact = ScamDetector.#SE_OFFICIAL_CONTACT_ADVISORY_PATTERN.test(sentence);
    return advisesOfficialContact && !hasCoercionCondition;
  }

  /**
   * Rule deteksi penipuan hadiah palsu, undian fiktif, dan klaim kemenangan palsu (ID & EN).
   * @returns {Object}
   */
  static #createFakePrizeRule() {
    return {
      id: 'fake_prize',
      name: 'Penipuan Hadiah dan Undian Palsu',
      category: 'Hadiah Palsu',
      severity: 'High',
      weight: 24,
      description:
        'Pesan mengklaim kemenangan hadiah atau undian fiktif yang disertai desakan klaim, permintaan biaya administrasi, atau pengumpulan data pribadi.',
      reason:
        'Terdeteksi pola klaim kemenangan hadiah/undian/giveaway palsu disertai konteks ajakan klaim, biaya pencairan, atau permintaan data.',
      recommendation:
        'Pastikan Anda benar-benar mengikuti program tersebut. Cek pengumuman hanya melalui situs atau akun resmi penyelenggara dan jangan membayar biaya apa pun untuk menerima hadiah.',
      match(sentences) {
        const eligibleSentences = sentences.filter(
          (sentence) => !ScamDetector.#isEducationalOrBenignPrizeSentence(sentence)
        );
        if (eligibleSentences.length === 0) {
          return null;
        }

        for (const sentence of eligibleSentences) {
          if (ScamDetector.#FAKE_PRIZE_PATTERNS.some((pattern) => pattern.test(sentence))) {
            return sentence;
          }
        }

        // Evaluasi kombinasi multi-kalimat: satu kalimat menyebut hadiah/undian,
        // kalimat lain menuntut pencairan, biaya admin, atau data pribadi.
        if (eligibleSentences.length >= 2) {
          const prizeSentence = eligibleSentences.find((s) =>
            ScamDetector.#PRIZE_CONTEXT_CUE_PATTERN.test(s)
          );
          const demandSentence = eligibleSentences.find(
            (s) => s !== prizeSentence && ScamDetector.#PRIZE_COERCIVE_DEMAND_PATTERN.test(s)
          );
          if (prizeSentence && demandSentence) {
            return demandSentence;
          }
        }

        return null;
      }
    };
  }

  /**
   * Mengenali kalimat edukasi, berita/pengumuman resmi pasif, atau penyangkalan kemenangan
   * agar tidak memicu false positive pada rule fake_prize.
   * @param {string} sentence
   * @returns {boolean}
   */
  static #isEducationalOrBenignPrizeSentence(sentence) {
    if (ScamDetector.#DIRECT_SOLICITATION_OR_URL_PATTERN.test(sentence)) {
      return false;
    }

    const isDescriptive = ScamDetector.#PRIZE_EDUCATIONAL_OR_OFFICIAL_PATTERNS.some((re) =>
      re.test(sentence)
    );
    if (isDescriptive) {
      return true;
    }

    return ScamDetector.#PRIZE_NEGATED_WIN_PATTERN.test(sentence);
  }

  /**
   * Rule deteksi permintaan transfer dana, biaya palsu, e-wallet, dan desakan pembayaran (ID & EN).
   * @returns {Object}
   */
  static #createMoneyTransferRule() {
    return {
      id: 'money_transfer',
      name: 'Penipuan Transfer dan Pembayaran',
      category: 'Permintaan Transfer Uang',
      severity: 'High',
      weight: 28,
      description:
        'Pesan meminta transfer dana ke rekening/dompet digital tertentu atau pembayaran biaya palsu (administrasi, aktivasi, verifikasi, pajak, pencairan) dengan tekanan waktu atau ancaman.',
      reason:
        'Terdeteksi permintaan transfer uang atau pembayaran biaya tidak wajar disertai konteks desakan, rekening tujuan, atau iming-iming/ancaman.',
      recommendation:
        'Jangan mentransfer uang atau membayar biaya administrasi/aktivasi untuk mencairkan dana maupun membuka blokir akun. Verifikasi langsung melalui kanal resmi lembaga terkait.',
      match(sentences) {
        const eligibleSentences = sentences.filter(
          (sentence) => !ScamDetector.#isEducationalOrBenignPaymentSentence(sentence)
        );
        if (eligibleSentences.length === 0) {
          return null;
        }

        for (const sentence of eligibleSentences) {
          if (ScamDetector.#MONEY_TRANSFER_PATTERNS.some((pattern) => pattern.test(sentence))) {
            return sentence;
          }
        }

        // Kombinasi multi-kalimat: satu kalimat menyebut biaya/rekening/e-wallet tujuan,
        // kalimat lain mendesak transfer atau memberi tenggat waktu/ancaman.
        if (eligibleSentences.length >= 2) {
          const targetSentence = eligibleSentences.find((s) =>
            ScamDetector.#TRANSFER_FEE_OR_TARGET_CUE_PATTERN.test(s)
          );
          const urgencySentence = eligibleSentences.find(
            (s) => s !== targetSentence && ScamDetector.#TRANSFER_ACTION_URGENCY_CUE_PATTERN.test(s)
          );
          if (targetSentence && urgencySentence) {
            return urgencySentence;
          }
        }

        return null;
      }
    };
  }

  /**
   * Mengenali kalimat transaksi normal yang sah, edukasi anti-penipuan transfer,
   * atau pemberitahuan resmi pasif agar tidak memicu false positive.
   * @param {string} sentence
   * @returns {boolean}
   */
  static #isEducationalOrBenignPaymentSentence(sentence) {
    if (ScamDetector.#DIRECT_SOLICITATION_OR_URL_PATTERN.test(sentence)) {
      return false;
    }

    const isBenignOrEdu = ScamDetector.#TRANSFER_EDUCATIONAL_OR_BENIGN_PATTERNS.some((re) =>
      re.test(sentence)
    );
    if (isBenignOrEdu) {
      return true;
    }

    const isCompletedReceipt = ScamDetector.#TRANSFER_COMPLETED_RECEIPT_PATTERN.test(sentence);
    const hasUrgentCoercion = ScamDetector.#TRANSFER_ACTION_URGENCY_CUE_PATTERN.test(sentence);
    return isCompletedReceipt && !hasUrgentCoercion;
  }

  /**
   * Rule deteksi pola manipulasi psikologis dan rekayasa sosial (ID & EN):
   * ancaman hukum/penangkapan palsu, tekanan waktu yang disertai manipulasi,
   * instruksi kerahasiaan, larangan menghubungi pihak resmi, penyamaran petugas/institusi,
   * manipulasi rasa takut, dan tuntutan kepatuhan tanpa verifikasi.
   * @returns {Object}
   */
  static #createSocialEngineeringRule() {
    return {
      id: 'social_engineering',
      name: 'Manipulasi Psikologis dan Rekayasa Sosial',
      category: 'Rekayasa Sosial',
      severity: 'High',
      weight: 26,
      description:
        'Pesan menggunakan taktik rekayasa sosial seperti ancaman hukum/penangkapan palsu, penyamaran sebagai petugas atau instansi resmi, instruksi merahasiakan komunikasi, larangan menghubungi bank resmi, atau tekanan psikologis agar korban patuh tanpa verifikasi.',
      reason:
        'Terdeteksi kombinasi manipulasi psikologis dan rekayasa sosial (ancaman hukum, penyamaran otoritas, isolasi komunikasi, atau tekanan kepatuhan tanpa verifikasi).',
      recommendation:
        'Tetap tenang dan jangan mengikuti arahan sepihak. Jangan merahasiakan situasi ini dari keluarga atau pihak berwenang, dan selalu hubungi bank atau instansi resmi melalui nomor layanan resmi mereka.',
      match(sentences) {
        const eligibleSentences = sentences.filter(
          (sentence) => !ScamDetector.#isSafetyOrGuidanceSentence(sentence)
        );
        if (eligibleSentences.length === 0) {
          return null;
        }

        const tacticsFound = new Set();
        let evidenceSentence = null;
        let hasUrgencyPressure = false;

        for (const sentence of eligibleSentences) {
          let matchedHere = false;

          if (ScamDetector.#SE_LEGAL_THREAT_PATTERNS.some((re) => re.test(sentence))) {
            tacticsFound.add('legal_threat');
            matchedHere = true;
          }
          if (ScamDetector.#SE_SECRECY_PATTERNS.some((re) => re.test(sentence))) {
            tacticsFound.add('secrecy');
            matchedHere = true;
          }
          if (ScamDetector.#SE_FORBID_OFFICIAL_CONTACT_PATTERNS.some((re) => re.test(sentence))) {
            tacticsFound.add('forbid_official_contact');
            matchedHere = true;
          }
          if (
            ScamDetector.#SE_IMPERSONATION_CLAIMS_PATTERN.test(sentence) &&
            (ScamDetector.#SE_IMPERSONATION_CONTEXT_CUE_PATTERN.test(sentence) ||
              eligibleSentences.length >= 2)
          ) {
            tacticsFound.add('impersonation');
            matchedHere = true;
          }
          if (ScamDetector.#SE_FEAR_AND_OBEDIENCE_PATTERNS.some((re) => re.test(sentence))) {
            tacticsFound.add('fear_or_obedience');
            matchedHere = true;
          }
          if (ScamDetector.#SE_TIME_PRESSURE_PATTERN.test(sentence)) {
            hasUrgencyPressure = true;
          }

          if (matchedHere && !evidenceSentence) {
            evidenceSentence = sentence;
          }
        }

        // Memastikan kata mendesak saja tidak memicu rule tanpa sinyal manipulasi sosial
        if (tacticsFound.size >= 1) {
          if (tacticsFound.has('impersonation') && tacticsFound.size === 1 && !hasUrgencyPressure) {
            // Penyamaran otoritas tanpa tekanan/taktik lain tetap diperiksa bila ada konteks kasus/arahan
            const hasDirectCaseOrDirective = eligibleSentences.some((s) =>
              /\b(?:menangani\s+kasus|ikuti\s+arahan|rekening\s+anda|wajib|handle\s+your\s+case)\b/i.test(
                s
              )
            );
            return hasDirectCaseOrDirective ? evidenceSentence : null;
          }
          return evidenceSentence;
        }

        return null;
      }
    };
  }

  /**
   * Mengenali pengumuman keselamatan darurat, edukasi kerahasiaan kredensial,
   * atau saran resmi menghubungi bank agar tidak memicu false positive social_engineering.
   * @param {string} sentence
   * @returns {boolean}
   */
  static #isSafetyOrGuidanceSentence(sentence) {
    if (ScamDetector.#DIRECT_SOLICITATION_OR_URL_PATTERN.test(sentence)) {
      return false;
    }

    if (ScamDetector.#SE_SAFETY_OR_GUIDANCE_PATTERNS.some((re) => re.test(sentence))) {
      return true;
    }

    const advisesOfficialContact = ScamDetector.#SE_OFFICIAL_CONTACT_ADVISORY_PATTERN.test(sentence);
    const forbidsOfficialContact = ScamDetector.#SE_FORBID_OFFICIAL_CONTACT_PATTERNS.some((re) =>
      re.test(sentence)
    );
    return advisesOfficialContact && !forbidsOfficialContact;
  }

  /**
   * Rule deteksi penipuan lowongan kerja palsu (ID & EN).
   * @returns {Object}
   */
  static #createJobOfferScamRule() {
    return {
      id: 'job_offer_scam',
      name: 'Penipuan Lowongan Kerja',
      category: 'Lowongan Kerja Palsu',
      severity: 'High',
      weight: 24,
      description:
        'Pesan menawarkan lowongan kerja dengan gaji tidak realistis, janji diterima tanpa seleksi wajar, atau meminta biaya pendaftaran, pelatihan, seragam, maupun transfer sebelum mulai bekerja.',
      reason:
        'Terdeteksi pola rekrutmen mencurigakan seperti permintaan biaya pendaftaran/pelatihan/seragam, gaji tidak wajar, atau kewajiban transfer sebelum bekerja.',
      recommendation:
        'Perusahaan resmi tidak memungut biaya pendaftaran, pelatihan, seragam, atau deposit dari pelamar. Verifikasi lowongan langsung melalui situs karier resmi perusahaan.',
      match(sentences) {
        const eligibleSentences = sentences.filter(
          (sentence) => !ScamDetector.#isBenignJobOrEducationSentence(sentence)
        );
        if (eligibleSentences.length === 0) {
          return null;
        }

        for (const sentence of eligibleSentences) {
          if (ScamDetector.#JOB_OFFER_SCAM_PATTERNS.some((pattern) => pattern.test(sentence))) {
            return sentence;
          }
        }

        if (eligibleSentences.length >= 2) {
          const jobSentence = eligibleSentences.find((s) =>
            ScamDetector.#JOB_CONTEXT_CUE_PATTERN.test(s)
          );
          const scamDemandSentence = eligibleSentences.find(
            (s) => s !== jobSentence && ScamDetector.#JOB_SCAM_DEMAND_PATTERN.test(s)
          );
          if (jobSentence && scamDemandSentence) {
            return scamDemandSentence;
          }
        }

        return null;
      }
    };
  }

  /**
   * Mengenali informasi rekrutmen resmi atau pesan edukasi lowongan kerja palsu.
   * @param {string} sentence
   * @returns {boolean}
   */
  static #isBenignJobOrEducationSentence(sentence) {
    if (ScamDetector.#DIRECT_SOLICITATION_OR_URL_PATTERN.test(sentence)) {
      return false;
    }
    return ScamDetector.#JOB_EDUCATIONAL_OR_OFFICIAL_PATTERNS.some((re) => re.test(sentence));
  }

  /**
   * Rule deteksi penipuan investasi dengan janji keuntungan pasti, tanpa risiko,
   * profit tinggi dalam waktu singkat, atau transfer ke rekening pribadi (ID & EN).
   * @returns {Object}
   */
  static #createInvestmentScamRule() {
    return {
      id: 'investment_scam',
      name: 'Penipuan Investasi',
      category: 'Investasi Mencurigakan',
      severity: 'High',
      weight: 26,
      description:
        'Pesan mempromosikan skema investasi dengan janji keuntungan pasti/tinggi dalam waktu singkat, klaim tanpa risiko, jaminan balik modal, atau permintaan setor dana ke rekening pribadi.',
      reason:
        'Terdeteksi pola penawaran investasi mencurigakan (janji profit pasti, tanpa risiko, imbal hasil tinggi singkat, atau setoran ke rekening pribadi).',
      recommendation:
        'Waspadai penawaran investasi yang menjanjikan keuntungan pasti atau tanpa risiko. Periksa legalitas entitas di OJK/regulator resmi dan hindari mentransfer dana investasi ke rekening pribadi.',
      match(sentences) {
        const eligibleSentences = sentences.filter(
          (sentence) => !ScamDetector.#isInvestmentDisclaimerOrEducationSentence(sentence)
        );
        if (eligibleSentences.length === 0) {
          return null;
        }

        for (const sentence of eligibleSentences) {
          if (ScamDetector.#INVESTMENT_SCAM_PATTERNS.some((pattern) => pattern.test(sentence))) {
            return sentence;
          }
        }

        if (eligibleSentences.length >= 2) {
          const investSentence = eligibleSentences.find((s) =>
            ScamDetector.#INVESTMENT_CONTEXT_CUE_PATTERN.test(s)
          );
          const lureSentence = eligibleSentences.find(
            (s) => s !== investSentence && ScamDetector.#INVESTMENT_SCAM_CUE_PATTERN.test(s)
          );
          if (investSentence && lureSentence) {
            return lureSentence;
          }
        }

        return null;
      }
    };
  }

  /**
   * Mengenali disclaimer risiko investasi, edukasi keuangan, atau pembahasan investasi normal.
   * @param {string} sentence
   * @returns {boolean}
   */
  static #isInvestmentDisclaimerOrEducationSentence(sentence) {
    if (ScamDetector.#DIRECT_SOLICITATION_OR_URL_PATTERN.test(sentence)) {
      return false;
    }
    return ScamDetector.#INVESTMENT_EDUCATIONAL_OR_DISCLAIMER_PATTERNS.some((re) =>
      re.test(sentence)
    );
  }

  /**
   * Rule deteksi penipuan berkedok pengiriman paket dan jasa ekspedisi (ID & EN).
   * @returns {Object}
   */
  static #createParcelScamRule() {
    return {
      id: 'parcel_scam',
      name: 'Penipuan Pengiriman Paket',
      category: 'Penipuan Ekspedisi',
      severity: 'High',
      weight: 26,
      description:
        'Pesan mengatasnamakan kurir atau ekspedisi yang mengklaim paket tertahan/gagal dikirim untuk meminta biaya tambahan palsu, transfer ke rekening pribadi, pembukaan tautan pelacakan mencurigakan, atau kode OTP/PIN.',
      reason:
        'Terdeteksi pola penipuan pengiriman paket (paket tertahan dengan tuntutan biaya/ancaman retur, tautan pelacakan mencurigakan, atau permintaan data/transfer berkedok kurir).',
      recommendation:
        'Periksa nomor resi dan status pengiriman hanya melalui aplikasi atau situs resmi jasa ekspedisi. Jangan mentransfer biaya ke rekening pribadi atau membagikan OTP/PIN kepada pihak yang mengaku kurir.',
      match(sentences) {
        const eligibleSentences = sentences.filter(
          (sentence) => !ScamDetector.#isBenignParcelOrEducationSentence(sentence)
        );
        if (eligibleSentences.length === 0) {
          return null;
        }

        for (const sentence of eligibleSentences) {
          if (ScamDetector.#PARCEL_SCAM_PATTERNS.some((pattern) => pattern.test(sentence))) {
            return sentence;
          }
        }

        if (eligibleSentences.length >= 2) {
          const parcelSentence = eligibleSentences.find((s) =>
            ScamDetector.#PARCEL_CONTEXT_CUE_PATTERN.test(s)
          );
          const scamCueSentence = eligibleSentences.find(
            (s) => s !== parcelSentence && ScamDetector.#PARCEL_SCAM_CUE_PATTERN.test(s)
          );
          if (parcelSentence && scamCueSentence) {
            return scamCueSentence;
          }
        }

        return null;
      }
    };
  }

  /**
   * Mengenali notifikasi pengiriman normal atau edukasi anti-penipuan kurir/paket.
   * @param {string} sentence
   * @returns {boolean}
   */
  static #isBenignParcelOrEducationSentence(sentence) {
    if (ScamDetector.#DIRECT_SOLICITATION_OR_URL_PATTERN.test(sentence)) {
      return false;
    }
    return ScamDetector.#PARCEL_EDUCATIONAL_OR_OFFICIAL_PATTERNS.some((re) => re.test(sentence));
  }

  /**
   * Memvalidasi kontrak internal satu rule deteksi agar aman dan terenkapsulasi.
   * @param {Object} rule
   * @returns {Object}
   */
  static #validateRule(rule) {
    if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
      throw new TypeError('Setiap rule ScamDetector harus berupa objek yang valid.');
    }
    if (typeof rule.id !== 'string' || !rule.id.trim()) {
      throw new TypeError('Rule ScamDetector harus memiliki id string non-kosong.');
    }
    const cleanId = rule.id.trim();
    if (cleanId === '__proto__' || cleanId === 'constructor' || cleanId === 'prototype') {
      throw new Error(`Rule id "${cleanId}" tidak diizinkan.`);
    }
    if (typeof rule.match !== 'function') {
      throw new TypeError(`Rule "${cleanId}" harus menyediakan fungsi match(sentences, message).`);
    }
    return { ...rule, id: cleanId };
  }

  /**
   * Mengembalikan salinan daftar ID aturan yang terdaftar saat ini (Encapsulation).
   * @returns {Array<string>}
   */
  getRegisteredRuleIds() {
    return this.#rules.map((rule) => rule.id);
  }

  /**
   * Mempersiapkan kalimat aktif (non-edukasi) untuk evaluasi pola rekayasa sosial
   * sambil menjaga singkatan umum Indonesia (mis. "no. rek", "rp. 500") tetap utuh.
   * @param {string} normalizedMessage
   * @returns {Array<string>}
   */
  #extractContextualSentences(normalizedMessage) {
    const rawSentences = this.splitSentences(normalizedMessage);
    const mergedSentences = [];

    for (const part of rawSentences) {
      if (
        mergedSentences.length > 0 &&
        /\b(?:no|rek|rp|dr|pt|cv|tbk|sdr|bpk|an|a\.n)\.\s*$/i.test(
          mergedSentences[mergedSentences.length - 1]
        )
      ) {
        mergedSentences[mergedSentences.length - 1] = `${mergedSentences[mergedSentences.length - 1]} ${part}`;
      } else {
        mergedSentences.push(part);
      }
    }

    return mergedSentences
      .filter((sentence) => !this.hasEducationalOrWarningContext(sentence))
      .map((sentence) => this.normalizeText(sentence))
      .filter(Boolean);
  }

  /**
   * Implementasi polimorfik detect() berdasarkan aturan yang terdaftar.
   * Pada fondasi awal tanpa rules, mengembalikan array kosong secara aman.
   * @param {string} message
   * @returns {Array<Object>}
   */
  detect(message) {
    const check = this.validateInput(message);
    if (!check.valid) {
      return [];
    }

    if (this.#rules.length === 0) {
      return [];
    }

    const sentences = this.#extractContextualSentences(check.normalized);
    if (sentences.length === 0) {
      return [];
    }

    const indicators = [];
    for (const rule of this.#rules) {
      const evidence = rule.match(sentences, check.normalized);
      if (!evidence) continue;
      if (typeof evidence === 'string' && !evidence.trim()) continue;

      indicators.push(
        this.createIndicator({
          id: rule.id,
          name: rule.name,
          category: rule.category || this.getCategory(),
          severity: rule.severity || 'Medium',
          weight: rule.weight ?? 20,
          description: rule.description,
          reason: rule.reason,
          evidence: typeof evidence === 'string' ? evidence.trim() : sentences[0],
          recommendation: rule.recommendation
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
  window.URLDetector = URLDetector;
  window.ScamDetector = ScamDetector;
}
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    DetectionStrategy,
    BaseDetector,
    OTPDetector,
    URLDetector,
    ScamDetector
  };
}
