# v1 (baseline) — SENGAJA RENTAN

Folder ini adalah versi awal aplikasi yang dibuat **sengaja tidak aman** sebagai bahan security assessment
(lihat BAB 4 laporan). **Jangan dijalankan di jaringan publik atau dipakai untuk data nyata.**

Kelemahan ditandai di `app.py` dengan komentar `[VULN-n]`:
secret key hard-code, password plaintext, SQL Injection pada login, tanpa cek role di halaman admin,
tanpa token CSRF, `debug=True`, dan Dockerfile memakai `python:latest` sebagai root tanpa `.dockerignore`.
Perbaikannya ada di folder induk (v2).

Menjalankan untuk keperluan pengujian lokal saja:

    docker build -t peminjaman:v1 .
    docker run -d -p 8081:5000 --name peminjaman-v1 peminjaman:v1

Akun awal v1: `admin` / `admin123` dan `budi` / `budi123`.
