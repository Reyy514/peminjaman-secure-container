"""Pengujian keamanan otomatis untuk Test 1, 2, 3 (+ SQLi, CSRF, RBAC aksi).
Jalankan setelah container hidup:  python security_tests.py
Password dibaca dari file .env di folder yang sama."""
import os, re, sys, urllib.parse, urllib.request, urllib.error, http.cookiejar

BASE = os.environ.get("BASE_URL", "http://localhost:8080")


def load_env():
    env = {}
    if os.path.exists(".env"):
        for line in open(".env", encoding="utf-8"):
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.strip().split("=", 1)
                env[k] = v
    return env


ENV = load_env()


class Client:
    def __init__(self):
        self.o = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def req(self, path, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        try:
            r = self.o.open(BASE + path, body, timeout=10)
            return r.status, r.geturl(), r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.url, e.read().decode()

    def token(self, path="/login"):
        return re.search(r'name="csrf" value="([^"]+)"', self.req(path)[2]).group(1)

    def login(self, u, p):
        return self.req("/login", {"username": u, "password": p, "csrf": self.token()})


results = []


def check(name, ok, note=""):
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({note})" if note else ""))


admin_pw, user_pw = ENV.get("ADMIN_PASSWORD", ""), ENV.get("USER_PASSWORD", "")
if not admin_pw or not user_pw:
    sys.exit("File .env tidak ditemukan / belum berisi ADMIN_PASSWORD dan USER_PASSWORD")

c = Client(); s, url, _ = c.login("admin", admin_pw)
check("Test 1 - Login benar (admin)", url.endswith("/dashboard"), f"HTTP {s}, halaman akhir {url.replace(BASE, '')}")

c = Client(); s, url, body = c.login("budi", "password-yang-salah")
check("Test 2 - Password salah ditolak", not url.endswith("/dashboard"), "tetap di halaman login")

u = Client(); u.login("budi", user_pw)
s, _, body = u.req("/admin")
check("Test 3 - USER membuka /admin -> ACCESS DENIED", s == 403 and "ACCESS DENIED" in body, f"HTTP {s}")
s, _, body = u.req("/admin/bookings")
check("Test 3b - USER membuka /admin/bookings -> ACCESS DENIED", s == 403, f"HTTP {s}")
s, _, _ = u.req("/admin/bookings/1/approve", {"csrf": u.token("/bookings/new")})
check("Test 3c - USER menyetujui pengajuan -> ditolak", s == 403, f"HTTP {s}")

c = Client(); s, url, _ = c.login("admin'--", "x")
check("Test 6 - SQL Injection (admin'--) gagal", not url.endswith("/dashboard"))

s, _, _ = Client().req("/login", {"username": "admin", "password": admin_pw})
check("Test 7 - POST tanpa token CSRF ditolak", s == 400, f"HTTP {s}")

print(f"\nHasil: {sum(results)}/{len(results)} lulus")
sys.exit(0 if all(results) else 1)
