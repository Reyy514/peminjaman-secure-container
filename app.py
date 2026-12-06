"""
Aplikasi Peminjaman Ruangan & Alat Kampus - VERSI 2 (HARDENED)
Perbaikan dari v1 ditandai [FIX-n] (merujuk ke Security Audit Matrix).
"""
import os
import secrets
import sqlite3
import time
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, session, g, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash


def need(name):
    """[FIX-1] Secret hanya dari environment variable, tidak ada di source code."""
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Environment variable {name} belum di-set. Lihat .env.example")
    return value


app = Flask(__name__)
app.config.update(
    SECRET_KEY=need("SECRET_KEY"),
    SESSION_COOKIE_HTTPONLY=True,       # [FIX-8] cookie tidak bisa dibaca JavaScript
    SESSION_COOKIE_SAMESITE="Lax",      # [FIX-8] mitigasi CSRF tambahan
    PERMANENT_SESSION_LIFETIME=1800,    # sesi kedaluwarsa 30 menit
    MAX_CONTENT_LENGTH=64 * 1024,
)
DB = os.environ.get("DB_PATH", "app.db")
DUMMY_HASH = generate_password_hash("dummy-untuk-menyamakan-waktu")
FAILS = {}  # percobaan login gagal per (ip, username)


# ---------- Database ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = sqlite3.connect(DB)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user');
    CREATE TABLE IF NOT EXISTS resources(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL, type TEXT NOT NULL,
        description TEXT, is_active INTEGER DEFAULT 1);
    CREATE TABLE IF NOT EXISTS bookings(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL, resource_id INTEGER NOT NULL,
        start_time TEXT NOT NULL, end_time TEXT NOT NULL,
        purpose TEXT, status TEXT DEFAULT 'pending', reviewed_by INTEGER);
    CREATE TABLE IF NOT EXISTS audit_logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, action TEXT, detail TEXT, ip TEXT, created_at TEXT);
    """)
    if not db.execute("SELECT 1 FROM users").fetchone():
        # [FIX-2] password di-hash, nilai awal diambil dari environment variable
        db.executemany("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)", [
            ("admin", generate_password_hash(need("ADMIN_PASSWORD")), "admin"),
            ("budi", generate_password_hash(need("USER_PASSWORD")), "user")])
        db.executemany("INSERT INTO resources(name,type,description) VALUES(?,?,?)",
                       [("Ruang Rapat A", "ruangan", "Kapasitas 20 orang"),
                        ("Lab Komputer 1", "ruangan", "30 PC"),
                        ("Proyektor Epson", "alat", "HDMI + VGA"),
                        ("Kamera Canon", "alat", "Untuk dokumentasi acara")])
    db.commit()
    db.close()
    try:
        os.chmod(DB, 0o600)  # file database hanya bisa dibaca pemiliknya
    except OSError:
        pass


def log(action, detail=""):
    get_db().execute(
        "INSERT INTO audit_logs(user_id,action,detail,ip,created_at) VALUES(?,?,?,?,?)",
        (session.get("user_id"), action, detail[:200], request.remote_addr,
         datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    get_db().commit()


# ---------- Keamanan: CSRF, verifikasi tiap request, header ----------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_protect():  # [FIX-5] semua POST wajib membawa token CSRF
    if request.method == "POST":
        sent = request.form.get("csrf", "").encode()
        if not sent or not secrets.compare_digest(sent, session.get("csrf", "").encode()):
            abort(400)


@app.before_request
def verify_user():  # Zero Trust: identitas dan role diverifikasi ulang ke database tiap request
    uid = session.get("user_id")
    g.user = None
    if uid:
        g.user = get_db().execute("SELECT id,username,role FROM users WHERE id=?", (uid,)).fetchone()
        if g.user:
            session["role"] = g.user["role"]
        else:
            session.clear()


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def role_required(role=None):
    """[FIX-4] Authentication + authorization (RBAC) di sisi server."""
    def deco(f):
        @wraps(f)
        def wrapper(*a, **kw):
            if not g.user:
                return redirect("/login")
            if role and g.user["role"] != role:
                log("ACCESS_DENIED", f"{g.user['username']} -> {request.path}")
                abort(403)
            return f(*a, **kw)
        return wrapper
    return deco


def error_page(code, title, msg):
    return render_template("error.html", code=code, title=title, msg=msg), code


@app.errorhandler(400)
def e400(e): return error_page(400, "Permintaan tidak valid", "Token keamanan tidak cocok atau sudah kedaluwarsa. Muat ulang halaman, lalu coba lagi.")
@app.errorhandler(403)
def e403(e): return error_page(403, "ACCESS DENIED", "Akunmu tidak memiliki izin untuk membuka halaman ini.")
@app.errorhandler(404)
def e404(e): return error_page(404, "Halaman tidak ditemukan", "Alamat yang kamu buka tidak ada.")


# ---------- Auth ----------
@app.route("/")
def index():
    return redirect("/dashboard")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "").strip()[:50]
        p = request.form.get("password", "")[:128]
        key = (request.remote_addr, u.lower())
        now = time.time()
        FAILS[key] = [t for t in FAILS.get(key, []) if now - t < 300]
        if len(FAILS[key]) >= 5:  # [FIX-6] batasi tebakan password
            log("LOGIN_BLOCKED", f"terlalu banyak percobaan: {u}")
            flash("Terlalu banyak percobaan gagal. Coba lagi dalam 5 menit.", "error")
            return render_template("login.html"), 429
        # [FIX-3] query terparameter, kebal SQL Injection
        user = get_db().execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        ok = check_password_hash(user["password_hash"] if user else DUMMY_HASH, p) and user is not None
        if ok:
            FAILS.pop(key, None)
            session.clear()
            session.permanent = True
            session["user_id"], session["username"], session["role"] = user["id"], user["username"], user["role"]
            log("LOGIN", f"user {u} berhasil login")
            return redirect("/dashboard")
        FAILS[key].append(now)
        log("LOGIN_FAILED", f"percobaan login: {u}")
        flash("Username atau password salah", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    if g.user:
        log("LOGOUT")
    session.clear()
    return redirect("/login")


@app.route("/dashboard")
@role_required()
def dashboard():
    db = get_db()
    stats = {
        "resources": db.execute("SELECT COUNT(*) FROM resources WHERE is_active=1").fetchone()[0],
        "pending": db.execute("SELECT COUNT(*) FROM bookings WHERE status='pending'").fetchone()[0],
        "mine": db.execute("SELECT COUNT(*) FROM bookings WHERE user_id=?", (g.user["id"],)).fetchone()[0],
    }
    return render_template("dashboard.html", stats=stats)


# ---------- Fitur 1: Lihat daftar ruangan/alat ----------
@app.route("/resources")
@role_required()
def resources():
    rows = get_db().execute("SELECT * FROM resources WHERE is_active=1").fetchall()
    return render_template("resources.html", rows=rows)


# ---------- Fitur 2: Ajukan peminjaman (user) ----------
def conflict(db, rid, start, end, skip_id=0):
    return db.execute(
        "SELECT 1 FROM bookings WHERE resource_id=? AND status='approved' "
        "AND start_time<? AND end_time>? AND id!=?", (rid, end, start, skip_id)).fetchone()


@app.route("/bookings/new", methods=["GET", "POST"])
@role_required()
def booking_new():
    db = get_db()
    if request.method == "POST":
        rid = request.form.get("resource_id", "")
        purpose = request.form.get("purpose", "").strip()
        try:  # validasi input di sisi server
            s = datetime.fromisoformat(request.form.get("start_time", ""))
            e = datetime.fromisoformat(request.form.get("end_time", ""))
        except ValueError:
            s = e = None
        start, end = (s.strftime("%Y-%m-%dT%H:%M"), e.strftime("%Y-%m-%dT%H:%M")) if s else ("", "")
        if not s or not db.execute("SELECT 1 FROM resources WHERE id=? AND is_active=1", (rid,)).fetchone():
            flash("Data pengajuan tidak valid", "error")
        elif not 0 < len(purpose) <= 200:
            flash("Keperluan wajib diisi (maksimal 200 karakter)", "error")
        elif end <= start:
            flash("Waktu selesai harus setelah waktu mulai", "error")
        elif conflict(db, rid, start, end):
            flash("Jadwal bentrok dengan peminjaman yang sudah disetujui", "error")
        else:
            db.execute("INSERT INTO bookings(user_id,resource_id,start_time,end_time,purpose) "
                       "VALUES(?,?,?,?,?)", (g.user["id"], rid, start, end, purpose))
            db.commit()
            log("BOOKING_CREATE", f"resource {rid}, {start} - {end}")
            flash("Pengajuan terkirim, menunggu persetujuan admin", "ok")
            return redirect("/my-bookings")
    rows = db.execute("SELECT * FROM resources WHERE is_active=1").fetchall()
    return render_template("booking_new.html", rows=rows)


@app.route("/my-bookings")
@role_required()
def my_bookings():
    rows = get_db().execute(
        "SELECT b.*, r.name FROM bookings b JOIN resources r ON r.id=b.resource_id "
        "WHERE b.user_id=? ORDER BY b.id DESC", (g.user["id"],)).fetchall()
    return render_template("my_bookings.html", rows=rows)


# ---------- Fitur 3: Setujui/tolak (khusus admin) ----------
@app.route("/admin")
@role_required("admin")
def admin_index():
    return redirect("/admin/bookings")


@app.route("/admin/bookings")
@role_required("admin")
def admin_bookings():
    rows = get_db().execute(
        "SELECT b.*, r.name, u.username FROM bookings b "
        "JOIN resources r ON r.id=b.resource_id JOIN users u ON u.id=b.user_id "
        "ORDER BY b.id DESC").fetchall()
    return render_template("admin_bookings.html", rows=rows)


@app.route("/admin/bookings/<int:bid>/<action>", methods=["POST"])
@role_required("admin")
def admin_review(bid, action):
    if action not in ("approve", "reject"):
        abort(404)
    db = get_db()
    b = db.execute("SELECT * FROM bookings WHERE id=?", (bid,)).fetchone()
    if not b or b["status"] != "pending":
        flash("Pengajuan tidak ditemukan atau sudah diproses", "error")
    elif action == "approve" and conflict(db, b["resource_id"], b["start_time"], b["end_time"], bid):
        flash("Tidak bisa disetujui: bentrok dengan peminjaman lain yang sudah disetujui", "error")
    else:
        status = "approved" if action == "approve" else "rejected"
        db.execute("UPDATE bookings SET status=?, reviewed_by=? WHERE id=?", (status, g.user["id"], bid))
        db.commit()
        log("BOOKING_" + status.upper(), f"booking {bid}")
        flash("Pengajuan " + ("disetujui" if status == "approved" else "ditolak"), "ok")
    return redirect("/admin/bookings")


@app.route("/admin/resources", methods=["GET", "POST"])
@role_required("admin")
def admin_resources():
    db = get_db()
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        rtype = request.form.get("type", "")
        desc = request.form.get("description", "").strip()[:200]
        if not 0 < len(name) <= 80 or rtype not in ("ruangan", "alat"):
            flash("Nama wajib diisi (maksimal 80 karakter) dan jenis harus valid", "error")
        else:
            db.execute("INSERT INTO resources(name,type,description) VALUES(?,?,?)", (name, rtype, desc))
            db.commit()
            log("RESOURCE_CREATE", name)
            flash("Aset ditambahkan", "ok")
        return redirect("/admin/resources")
    rows = db.execute("SELECT * FROM resources WHERE is_active=1").fetchall()
    return render_template("admin_resources.html", rows=rows)


@app.route("/admin/resources/<int:rid>/delete", methods=["POST"])
@role_required("admin")
def admin_resource_delete(rid):
    db = get_db()
    db.execute("UPDATE resources SET is_active=0 WHERE id=?", (rid,))  # soft delete, riwayat tetap utuh
    db.commit()
    log("RESOURCE_DELETE", f"resource {rid}")
    flash("Aset dihapus", "ok")
    return redirect("/admin/resources")


@app.route("/admin/logs")
@role_required("admin")
def admin_logs():
    rows = get_db().execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100").fetchall()
    return render_template("admin_logs.html", rows=rows)


init_db()

if __name__ == "__main__":
    # [FIX-7] debug mati secara default, hanya menyala jika FLASK_DEBUG=1
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
