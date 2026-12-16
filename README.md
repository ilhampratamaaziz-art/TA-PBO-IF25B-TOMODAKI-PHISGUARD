# PhishGuard — Online Scam & Phishing Detector

> **Detect Suspicious Messages. Stay Safe Online.**  
> Aplikasi web berbasis OOP JavaScript (client-side) untuk mendeteksi indikasi penipuan digital dan tautan phishing dari pesan WhatsApp, SMS, maupun email secara lokal di browser.

---

## 1. Apa Itu PhishGuard?

PhishGuard adalah aplikasi web deteksi indikasi penipuan dan phishing yang memproses teks pesan langsung di sisi klien (*browser-side*) tanpa mengirim isi pesan pengguna ke server eksternal. Aplikasi ini dibangun sebagai proyek Pemrograman Berorientasi Objek (PBO) dengan arsitektur modular ES6+ dan pengujian otomatis berbasis Node.js built-in test runner (`node:test`).

> **Catatan Arsitektur Saat Ini:** Implementasi MVP saat ini menggunakan mesin deteksi berbasis aturan (*Rule-Based Detection*) OOP yang terkalibrasi dengan sistem penilaian risiko terukur, sebagai fondasi yang dirancang siap diperluas ke pendekatan *Hybrid Detection* (Rule-Based + AI) pada tahap pengembangan berikutnya.

## 2. Masalah yang Ingin Diselesaikan

- **Peningkatan penipuan berbasis rekayasa sosial**: Banyak pesan berbahaya meniru bank, kurir ekspedisi, institusi resmi, undian berhadiah, atau lowongan kerja untuk mencuri OTP, PIN, kredensial, dan dana pengguna.
- **Kesulitan verifikasi manual oleh pengguna awam**: Pengguna sering tidak menyadari manipulasi domain (*brand lookalike*, karakter homograph Unicode/Punycode, URL ber-IP, shortener, atau userinfo `@`) sebelum mengklik tautan.
- **Risiko privasi saat memeriksa pesan sensitif**: Mengunggah pesan yang masih berisi kode OTP, PIN, atau data pribadi ke layanan daring eksternal berisiko membocorkan informasi rahasia pengguna.

## 3. Fitur Utama

1. **Dashboard & Simulasi Deteksi Interaktif (`program/index.html`)**
   - Tab simulasi interaktif (`otp`, `prize`, `education`, serta dukungan API `threat` & `normal`) yang dianalisis langsung oleh `DetectionEngine`.
   - Hasil simulasi tidak disimpan otomatis ke riwayat dan tidak memengaruhi state halaman Scanner.
   - Navigasi antarmuka responsif dengan penghitung riwayat aktual (`[data-history-count]`).
2. **Message Scanner (`program/scanner.html`)**
   - Validasi input real-time (maksimum `5.000` karakter, penolakan karakter kontrol/tak terlihat kosong).
   - Contoh pesan uji cepat (`.sample-chip`) dan integrasi aman `Clipboard API` (`#paste-btn`).
   - Gauge skor risiko SVG `0–100`, badge tingkat risiko 4 level (`Low`, `Medium`, `High`, `Critical`), rincian indikator + alasan, inspeksi URL tanpa request jaringan, daftar rekomendasi, serta breakdown skor.
   - Simpan hasil secara eksplisit oleh pengguna melalui tombol **Simpan Hasil** (tanpa auto-save tersembunyi).
3. **Riwayat Lokal Berbasis Privasi (`program/history.html`)**
   - Penyimpanan lokal menggunakan `localStorage` tanpa menyimpan teks pesan asli, OTP, PIN, password, CVV, maupun kredensial URL (`user:pass@`).
   - Statistik riwayat nyata (total pemindaian, jumlah per level risiko, rata-rata skor, dan jumlah `High + Critical`).
   - Pencarian kata kunci dan filter tingkat risiko secara bersamaan, modal detail aman XSS, hapus per entri, serta hapus seluruh riwayat melalui dialog konfirmasi.

## 4. Arsitektur Sistem

PhishGuard disusun dengan pemisahan tanggung jawab berlapis (*layered OOP architecture*) serta kompatibilitas ganda browser (`window.*`) dan Node.js (`module.exports`):

```text
+-------------------------------------------------------------------+
|                   HTML UI & CSS Design System                     |
|   index.html (Dashboard) | scanner.html | history.html            |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|              Application Layer (program/js/app.js)                |
|                        class PhishGuardApp                        |
|   Bootstrap singleton, DOM binding aman XSS, demo cache, toast    |
+--------------------------+-----------------------+----------------+
                           |                       |
                           v                       v
+-------------------------------------+   +-------------------------+
| Orchestrator (detection-engine.js)  |   | Persistence (history.js)|
|        class DetectionEngine        |   |   class HistoryManager  |
| Isolasi error, deduplikasi, URLs    |   | Redaksi privasi & cache |
+------------------+------------------+   +-------------------------+
                   |
         +---------+---------+
         v                   v
+-------------------+  +--------------------------------------------+
|   detector.js     |  |           risk-calculator.js               |
| DetectionStrategy |  | class RiskCalculator & class ScanResult    |
| BaseDetector      |  | Bobot 0-100, overlap dampening,            |
| - OTPDetector     |  | synergy lintas dimensi, 4 tingkat risiko   |
| - URLDetector     |  +--------------------------------------------+
| - ScamDetector    |
+-------------------+
```

## 5. Struktur Folder

```text
PHISHGUARD/
├── README.md
├── program/
│   ├── index.html                  # Halaman Dashboard & simulasi deteksi langsung
│   ├── scanner.html                # Halaman Message Scanner
│   ├── history.html                # Halaman Riwayat & statistik lokal
│   ├── assets/
│   │   └── icons/
│   │       └── shield-logo.svg     # Ikon perisai PhishGuard (favicon & navbar)
│   ├── css/
│   │   ├── style.css               # Design tokens dark mode, header, tombol, hero, badge, footer
│   │   ├── scanner.css             # Layout workspace scanner, gauge SVG, kartu hasil
│   │   └── history.css             # Statistik riwayat, tabel responsif, dialog modal
│   └── js/
│       ├── risk-calculator.js      # ScanResult & RiskCalculator
│       ├── detector.js             # DetectionStrategy, BaseDetector, OTPDetector, URLDetector, ScamDetector
│       ├── detection-engine.js     # DetectionEngine orchestrator
│       ├── history.js              # HistoryManager persistence & redaksi privasi
│       └── app.js                  # PhishGuardApp application & DOM controller
└── tests/
    ├── detector.test.js            # Unit test DetectionStrategy & BaseDetector
    ├── otp-detector.test.js        # Unit test OTPDetector
    ├── url-detector.test.js        # Unit test URLDetector
    ├── scam-detector.test.js       # Unit test ScamDetector (TASK #7A–#7G)
    ├── risk-calculator.test.js     # Unit test ScanResult & RiskCalculator
    ├── detection-engine.test.js    # Unit test DetectionEngine
    ├── history.test.js             # Unit test HistoryManager
    ├── app.test.js                 # Unit & integrasi UI Scanner, History, Dashboard
    ├── e2e.test.js                 # End-to-end multi-halaman & skenario kegagalan
    ├── security.test.js            # Audit keamanan input, DOM XSS, privasi, prototype pollution
    ├── ui-responsive.test.js       # Verifikasi aset, CSS breakpoints 375–1920px, keyboard tab
    └── performance.test.js         # Verifikasi cache snapshot, DocumentFragment batching, benchmark
```

## 6. Alur Deteksi Phishing

1. Pengguna memasukkan pesan di halaman Scanner atau memilih skenario demo di Dashboard.
2. `PhishGuardApp` & `DetectionEngine` memvalidasi input (harus string, tidak kosong setelah menghapus karakter kontrol/Bidi/tak terlihat, panjang `<= 5000`).
3. `DetectionEngine` mengeksekusi `OTPDetector`, `URLDetector`, dan `ScamDetector` secara terisolasi (`try/catch` per detector) agar gangguan satu modul tidak menghentikan modul lain.
4. Khusus `URLDetector`, mesin turut mengekstrak metadata URL terstruktur melalui `analyzeMessage()` tanpa melakukan koneksi jaringan apa pun.
5. Seluruh indikator digabungkan, dideduplikasi berdasarkan `id` (mempertahankan bobot dan severity tertinggi), dan diurutkan deterministik.
6. `RiskCalculator.calculate()` menghitung skor akhir `0–100` dan menghasilkan penjelasan per poin (`breakdown`).
7. Hasil dibungkus dalam objek `ScanResult` yang terenkapsulasi, lalu `PhishGuardApp` merender hasil ke DOM hanya via `textContent` dan `createElement()`/`DocumentFragment`.
8. Pada Scanner UI, penyimpanan riwayat hanya terjadi jika pengguna menekan **Simpan Hasil**.

## 7. Penjelasan Setiap Detector

Semua detector mewarisi `BaseDetector` (yang mengimplementasikan kontrak `DetectionStrategy`) sehingga memiliki struktur keluaran 10 field konsisten serta pengurang false positive untuk pesan edukasi keamanan.

- **`OTPDetector`** (Fokus pencurian autentikasi & kredensial):
  - `otp_request` (bobot `45`): Permintaan kode OTP atau kode autentikasi.
  - `credential_request` (bobot `42`): Permintaan PIN, password, username, atau kredensial akun.
  - `personal_info_request` (bobot `26`): Permintaan data pribadi sensitif dalam konteks penyamaran/desakan.
- **`URLDetector`** (Fokus analisis struktur URL secara offline):
  - `url_brand_lookalike` (bobot `34`): Domain tiruan layanan populer (mis. pola *leetspeak* / kombinasi mencurigakan).
  - `url_ip_address` (bobot `28`): Penggunaan alamat IPv4 sebagai hostname.
  - `url_homograph` (bobot `28`): Karakter non-Latin campuran (mis. Cyrillic) atau Punycode (`xn--`) pada hostname.
  - `url_suspicious_pattern` (bobot `20`): Simbol `@` penyesat hostname, parameter redirect mencurigakan, encoding berlebih, TLD/path sensitif, atau tautan `.apk`.
  - `url_excessive_subdomains` (bobot `16`): Subdomain bertingkat berlebih (tidak menghitung public suffix/TLD).
  - `url_shortener` (bobot `15`): Layanan pemendek URL (menjelaskan secara netral bahwa tujuan akhir perlu diperiksa).
  - `url_http_only` (bobot `12`): HTTP tanpa enkripsi HTTPS (mengecualikan `localhost`, loopback, dan konteks edukasi).
- **`ScamDetector`** (Fokus modus penipuan & rekayasa sosial):
  - `money_transfer` (bobot `28`): Permintaan transfer dana, pajak palsu, biaya admin/aktivasi mencurigakan.
  - `account_threat` (bobot `26`): Ancaman akun diblokir, dinonaktifkan, dibekukan, atau ditutup.
  - `social_engineering` (bobot `26`): Penyamaran otoritas, manipulasi rasa takut, instruksi merahasiakan transaksi, larangan menghubungi pihak resmi.
  - `investment_scam` (bobot `26`): Janji keuntungan pasti/tinggi tanpa risiko atau ajakan transfer ke rekening pribadi.
  - `parcel_scam` (bobot `26`): Modus paket ekspedisi tertahan, bea cukai/biaya tambahan palsu, dan penyamaran kurir.
  - `fake_prize` (bobot `24`): Klaim undian/giveaway fiktif disertai desakan klaim atau permintaan biaya/data pribadi.
  - `job_offer_scam` (bobot `24`): Lowongan kerja palsu dengan biaya rekrutmen/administrasi atau permintaan transfer sebelum bekerja.

## 8. Sistem `RiskCalculator`

- **Bobot Konfigurabel & Tahan Input Buruk**: Mendukung `customWeights` dan `setWeight()`, memblokir kunci berbahaya (`__proto__`, `constructor`, `prototype`), serta memastikan skor selalu bilangan bulat finite `0–100` (bebas `NaN` dan `Infinity`).
- **Overlap Dampening**: Mencegah penghitungan ganda berlebihan melalui 4 grup overlap terpisah:
  - `credential_group` (plafon `60`)
  - `url_group` (plafon `52`)
  - `lure_group` (plafon `48`)
  - `social_pressure_group` (plafon `44`)
- **Synergy Lintas Dimensi**: Memberi penguat skor terukur (`+6`, `+8`, atau `+12`) hanya ketika indikator berasal dari *dimensi ancaman* yang benar-benar berbeda (`credential`, `url`, `social_scam`, `attachment`), bukan sekadar pengulangan sub-kategori scam.
- **Klasifikasi 4 Tingkat Risiko**:
  - `0 – 24`: **Low** (`Low Risk` / `low`)
  - `25 – 54`: **Medium** (`Medium Risk` / `medium`)
  - `55 – 79`: **High** (`High Risk` / `high`)
  - `80 – 100`: **Critical** (`Critical Risk` / `critical`)

## 9. Sistem `HistoryManager`

- **Privacy-First Persistence**: Menyimpan ringkasan aman, skor, level risiko, daftar indikator ter-sanitasi, metadata URL (hanya hostname, protocol, flags, catatan aman — tanpa path/query rahasia maupun `user:pass@`), rekomendasi, breakdown skor, dan timestamp ISO pada key `phishguard_scan_history_v1` (maksimum `100` entri terbaru).
- **Redaksi Otomatis**: Pesan asli pengguna **tidak disimpan** dan kode OTP, PIN, kata sandi, token, CVV, serta nomor panjang disensor sebelum ditulis maupun saat menormalisasi data lama.
- **Performa & Ketahanan Error**: Cache snapshot string JSON menghindari `JSON.parse()` berulang ketika backend `localStorage` tidak berubah, otomatis melakukan invalidasi saat storage berubah eksternal, serta menangani `localStorage` nonaktif, JSON rusak, skema non-array, maupun `QuotaExceededError` secara aman.

## 10. Teknologi yang Digunakan

- **Frontend UI**: HTML5 semantik, CSS3 (Dark Mode Cybersecurity tokens & responsive media queries `375px–1920px`), Google Fonts (`Plus Jakarta Sans` & `Inter` dengan fallback sistem).
- **Application & Engine**: Vanilla JavaScript ES6+ (`class`, `#private` fields, `Map`/`Set`/`WeakMap`), tanpa library atau framework runtime eksternal.
- **Penyimpanan**: Browser `localStorage`.
- **Pengujian**: Node.js built-in test runner (`node:test`, `node:assert/strict`, `node:vm`).

## 11. Cara Menjalankan Aplikasi

Karena fitur Clipboard API (`#paste-btn`) pada browser modern membutuhkan konteks aman (*secure context*) dan agar seluruh path relatif CSS/JS/ikon SVG termuat mulus, jalankan melalui server HTTP statis lokal dari root repository:

```powershell
# Opsi 1: Menggunakan Python (jika terpasang)
python -m http.server 8080 --directory program

# Opsi 2: Menggunakan Node.js npx serve
npx serve program -l 8080
```

Kemudian buka di browser:
- **Dashboard**: `http://localhost:8080/index.html`
- **Message Scanner**: `http://localhost:8080/scanner.html`
- **Riwayat**: `http://localhost:8080/history.html`

## 12. Cara Menjalankan Unit Test

```powershell
# Menjalankan seluruh unit & integration test sekaligus
node --test

# Menjalankan unit test modul spesifik
node --test tests/detector.test.js
node --test tests/otp-detector.test.js
node --test tests/url-detector.test.js
node --test tests/scam-detector.test.js
node --test tests/risk-calculator.test.js
node --test tests/detection-engine.test.js
node --test tests/history.test.js
```

## 13. Cara Menjalankan Integration, E2E, Security, UI & Performance Test

```powershell
# Integration test lapisan aplikasi & halaman (Dashboard, Scanner, History)
node --test tests/app.test.js

# End-to-End workflow lintas 3 halaman + 10 skenario kegagalan
node --test tests/e2e.test.js

# Audit keamanan input, DOM XSS, privasi, & anti prototype pollution
node --test tests/security.test.js

# Verifikasi aset, stylesheet, aksesibilitas HTML, & breakpoint 375px–1920px
node --test tests/ui-responsive.test.js

# Verifikasi optimasi cache HistoryManager, DocumentFragment batching, & benchmark
node --test tests/performance.test.js

# Pemeriksaan kualitas struktur proyek, urutan script HTML, CSS, aset, & keamanan statis
node scripts/qa-check.js
node --test tests/qa-check.test.js
```

## 14. Contoh Input untuk Demonstrasi

1. **Ancaman OTP + URL Palsu (`Critical Risk`)**:
   > `PERINGATAN: Akun Anda akan segera diblokir sementara. Segera kirimkan kode OTP 6 digit ke http://verifikasi-akun.xyz/login untuk pemulihan akses.`
2. **Hadiah Palsu + Transfer (`Medium/High Risk`)**:
   > `Selamat! Nomor Anda terpilih sebagai pemenang undian berhadiah uang tunai Rp25 juta. Segera transfer biaya administrasi ke rekening 1234567890 untuk pencairan.`
3. **Penipuan Pengiriman Paket + Kurir (`Medium/High Risk`)**:
   > `Paket Anda tertahan di bea cukai kurir. Bayar biaya tambahan admin Rp95rb atau klik http://bit.ly/cek-paket agar paket tidak dikembalikan.`
4. **Pesan Edukasi Keamanan (`Low Risk` — Anti False Positive)**:
   > `Edukasi Keamanan: Jangan pernah membagikan kode OTP, PIN, atau kata sandi kepada siapa pun termasuk pihak yang mengaku petugas resmi bank.`
5. **Pesan Percakapan Normal (`Low Risk`)**:
   > `Selamat pagi, rapat koordinasi kelompok kita hari ini dimulai pukul 10.00 WIB di ruang lab komputer.`

## 15. Batasan Sistem

- **Deteksi Berbasis Aturan Lokal**: Sistem memeriksa pola teks, kata kunci kontekstual, dan struktur sintaksis URL secara lokal. Sistem **belum** memanggil layanan reputasi domain daring (DNS/WHOIS/Threat Intelligence API) maupun model inferensi AI eksternal.
- **Skor Indikatif, Bukan Kepastian Mutlak**: Skor risiko (`0–100`) mencerminkan tingkat kesesuaian terhadap aturan yang terpasang dan dapat mengalami *false negative* terhadap taktik rekayasa sosial baru atau variasi bahasa di luar cakupan aturan saat ini.
- **Lingkungan Pengujian Visual**: Seluruh verifikasi otomatis dijalankan di lingkungan Node.js (`node:test`, `node:vm`, analisis stylesheet & DOM). Pengujian render visual interaktif langsung melalui Chrome DevTools belum dieksekusi di environment terminal ini karena port remote debugging Chrome belum tersedia.

## 16. Potensi Pengembangan Berikutnya

1. Integrasi komponen AI/NLP berbasis browser atau opsional terhubung layanan hibrid tanpa mengorbankan privasi kredensial pengguna.
2. Penambahan fitur ekspor laporan riwayat ter-sanitasi ke format JSON dan CSV dengan kontrol konfirmasi pengguna.
3. Dukungan pemeriksaan daftar domain lokal yang dapat dikustomisasi pengguna dan dukungan multi-bahasa yang lebih luas.
4. Penambahan suite Playwright/Puppeteer browser visual regression di pipeline CI untuk mengotomatisasi screenshot across 5 viewport.
