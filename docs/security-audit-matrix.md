# Security Audit Matrix

Status **Fixed** berarti sudah diperbaiki pada v2; **Open** berarti risiko yang masih tersisa.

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
