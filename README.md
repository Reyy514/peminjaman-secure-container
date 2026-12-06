# PinjamKampus — Secure Containerized Application

Aplikasi web **peminjaman ruangan dan alat kampus** berbasis Flask + SQLite yang dijalankan dalam Docker container,
lalu dinilai risikonya dan diperkuat keamanannya (authentication, RBAC, least privilege, secret management, container security).

Tugas Personal **Cloud Computing** — Reyfaldi Ilham Nugraha (NIM 241351075).
Alur pengerjaan: **Build → Containerize → Test → Secure → Document**.

## Fitur

| Fitur | User | Admin |
|---|---|---|
| Dashboard ringkasan | ✔ | ✔ |
| Lihat daftar ruangan dan alat (cari dan filter) | ✔ | ✔ |
| Ajukan peminjaman (validasi dan cek jadwal bentrok) | ✔ | ✔ |
| Peminjaman saya (hanya milik sendiri) | ✔ | ✔ |
| Setujui atau tolak pengajuan | ✘ | ✔ |
| Tambah dan hapus aset | ✘ | ✔ |
| Audit log | ✘ | ✔ |

## Teknologi

Python 3.12, Flask 3.0.3, gunicorn 23.0.0, SQLite, Docker (base image `python:3.12-slim`), Tailwind CSS dan ikon Lucide (via CDN).

## Struktur repository

```
.
├── app.py                 # aplikasi Flask (v2, hardened)
├── requirements.txt
├── Dockerfile
├── .dockerignore
├── .env.example           # contoh environment variable (salin menjadi .env)
├── security_tests.py      # pengujian keamanan otomatis
├── templates/             # tampilan HTML
├── docs/
│   ├── screenshots/       # bukti pengujian
│   └── security-audit-matrix.md
└── v1-baseline/           # versi awal yang SENGAJA rentan (bahan assessment)
```

## Cara menjalankan (Docker)

Prasyarat: Docker Desktop.

**1. Buat file `.env`** (jangan di-commit; sudah masuk `.gitignore` dan `.dockerignore`):

```powershell
Copy-Item .env.example .env
python -c "import secrets;print(secrets.token_hex(32))"   # hasilnya untuk SECRET_KEY
```
Isi `SECRET_KEY`, `ADMIN_PASSWORD`, dan `USER_PASSWORD` di `.env`.

**2. Build image:**

```
docker build -t peminjaman:v2 .
```

**3. Jalankan container:**

```
docker run -d -p 8080:5000 --env-file .env -v peminjaman-data:/data --name peminjaman-v2 peminjaman:v2
```

**4. Buka** http://localhost:8080 lalu login dengan `admin` atau `budi` (password sesuai `.env`).

Port host 8080 dipetakan ke port 5000 di dalam container (port 5000 di sebagian komputer Windows dicadangkan sistem; ganti bila perlu).
Database tersimpan di volume `peminjaman-data`. Hapus container dengan `docker rm -f peminjaman-v2`;
hapus juga volumenya (`docker volume rm peminjaman-data`) bila ingin password awal diganti.

## Pengujian

```
python security_tests.py                       # Test 1, 2, 3, 6, 7 (butuh .env dan container berjalan)
docker exec peminjaman-v2 whoami               # Test 5: harus appuser, bukan root
docker history --no-trunc peminjaman:v2        # Test 4: tidak ada secret di layer image
Select-String -Path app.py -Pattern "admin123|rahasia123|budi123"   # Test 4: tidak ada hasil (PowerShell)
```

| Test | Skenario | Hasil |
|---|---|---|
| 1 | Login dengan username dan password benar | Berhasil |
| 2 | Password salah | Ditolak |
| 3 | User biasa membuka `/admin` | 403 ACCESS DENIED |
| 4 | Mencari credential di source code dan image | Tidak ditemukan |
| 5 | User proses container | `appuser` (uid 10001), bukan root |
| 6 | SQL Injection `admin'--` | Ditolak |
| 7 | POST tanpa token CSRF | HTTP 400 |

## Alur container dan Zero Trust

```mermaid
flowchart LR
  A[Source Code] --> B[Dockerfile] --> C[Docker Image] --> D[Docker Container] --> E[Web Application]
```

```mermaid
flowchart LR
  U[User] --> AU[Authentication] --> AZ[Authorization RBAC] --> LP[Least Privilege] --> APP[Application] --> DB[(Database)]
```

## Kontrol keamanan: v1 dibandingkan v2

| Aspek | v1 (baseline) | v2 (hardened) |
|---|---|---|
| Base image | python:latest | python:3.12-slim |
| Ukuran image (disk / konten) | 1,68 GB / 432 MB | 187 MB / 45,5 MB |
| Konteks build | 112,81 kB (16,88 MB pada build pertama, .venv ikut) | 727 B (150 B + 577 B) |
| User proses | root | appuser (uid 10001) |
| Server | Flask dev server, debug aktif | gunicorn, debug mati |
| Secret dan password | Hard-code, plaintext | Environment variable, hash scrypt |

## Security Audit Matrix

| No | Asset | Threat | Vulnerability | Risk | Security Control | Status |
|---|---|---|---|---|---|---|
| 1 | Akun pengguna | Pencurian kredensial | Password plaintext (VULN-2) | High | Hash scrypt (Werkzeug); nilai awal dari environment variable | Fixed |
| 2 | Akun pengguna | Brute-force password | Tidak ada batas percobaan (VULN-9) | Medium | Blokir 5 gagal per 5 menit, pesan error generik, log LOGIN_BLOCKED | Fixed |
| 3 | Database | SQL Injection, bypass login | Query dirangkai dari input (VULN-3) | High | Query terparameter dan validasi input di server | Fixed |
| 4 | Fungsi admin | Eskalasi hak akses | Tidak ada cek role (VULN-4) | High | RBAC di server (`role_required`) dan verifikasi user tiap request | Fixed |
| 5 | Form dan sesi | CSRF | Tanpa token (VULN-5) | Medium | Token CSRF per sesi, cookie HttpOnly dan SameSite=Lax | Fixed |
| 6 | Source code dan secret | Kebocoran secret | Secret dan password hard-code (VULN-1, 2) | High | Environment variable; .env masuk .gitignore dan .dockerignore | Fixed |
| 7 | Aplikasi | Pembocoran informasi lewat debugger | debug=True (VULN-6) | Medium | Debug mati, gunicorn, halaman error kustom, header keamanan | Fixed |
| 8 | Container | Eskalasi hak akses | Berjalan sebagai root (VULN-7) | Medium | USER appuser (uid 10001); kode read-only bagi appuser | Fixed |
| 9 | Image | Kebocoran isi dan supply chain | :latest, .venv ikut tersalin (VULN-7) | Medium | python:3.12-slim, .dockerignore, dependency terkunci versinya, healthcheck | Fixed |
| 10 | File database | Akses langsung ke file | Di folder aplikasi, milik root (VULN-8) | Medium | Volume /data milik appuser, izin 600, tidak masuk image | Fixed |
| 11 | Antarmuka web | Supply chain lewat CDN | Script CDN tanpa SRI dan CSP | Low | Rencana: self-host aset atau SRI plus Content-Security-Policy | Open |
| 12 | Lalu lintas jaringan | Penyadapan | HTTP tanpa TLS | Medium | Rencana: reverse proxy HTTPS dan cookie Secure | Open |

## Screenshot

### Source code dan container

<img src="docs/screenshots/01-source-code-auth-rbac.png" alt="Source code: RBAC dan login" width="48%"> <img src="docs/screenshots/02-source-code-csrf-verify-headers.png" alt="Source code: CSRF, verifikasi user, header keamanan" width="48%">

<img src="docs/screenshots/03-dockerfile.png" alt="Dockerfile">

<img src="docs/screenshots/04-docker-build.png" alt="docker build">

<img src="docs/screenshots/05-docker-images.png" alt="docker images">

<img src="docs/screenshots/06-docker-ps.png" alt="docker ps">

### Aplikasi, autentikasi, dan otorisasi

<img src="docs/screenshots/07-aplikasi-di-browser.png" alt="Aplikasi berjalan di browser (admin)" width="48%"> <img src="docs/screenshots/08-halaman-login.png" alt="Halaman login" width="48%">

<img src="docs/screenshots/09-login-berhasil.png" alt="Login berhasil" width="48%"> <img src="docs/screenshots/10-login-gagal.png" alt="Login gagal" width="48%">

<img src="docs/screenshots/11-rbac-user-biasa.png" alt="RBAC: menu user biasa tanpa menu admin" width="48%"> <img src="docs/screenshots/12-akses-ditolak-403.png" alt="Akses ditolak 403 ACCESS DENIED" width="48%">

### Pengujian dan konfigurasi security container

<img src="docs/screenshots/14-hasil-security-testing.png" alt="Hasil security testing 7/7">

<img src="docs/screenshots/13-konfigurasi-security-container.png" alt="Konfigurasi security container">

### Bukti kerentanan pada v1 (sebelum hardening)

<img src="docs/screenshots/v1-01-sql-injection-input.png" alt="v1: input SQL Injection" width="48%"> <img src="docs/screenshots/v1-02-sql-injection-berhasil.png" alt="v1: SQL Injection berhasil" width="48%">

<img src="docs/screenshots/v1-03-user-biasa-login.png" alt="v1: login sebagai user biasa" width="48%"> <img src="docs/screenshots/v1-04-user-buka-halaman-admin.png" alt="v1: user biasa membuka halaman admin" width="48%">

<img src="docs/screenshots/v1-05-docker-build.png" alt="v1: docker build tanpa .dockerignore">

<img src="docs/screenshots/v1-06-root-dan-password-plaintext.png" alt="v1: container root dan password plaintext">

## Risiko yang masih tersisa

- Lalu lintas masih HTTP (belum TLS dan cookie `Secure`).
- Aset antarmuka dimuat dari CDN tanpa Subresource Integrity dan Content-Security-Policy.
- Pembatasan percobaan login disimpan di memori proses; vulnerability scanning image belum dilakukan.
- Akun hanya dibuat saat inisialisasi (belum ada registrasi, ubah password, atau MFA).
