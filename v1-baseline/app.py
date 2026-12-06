"""
Aplikasi Peminjaman Ruangan & Alat Kampus - VERSI 1 (BASELINE)
CATATAN: versi ini SENGAJA belum aman, untuk bahan security assessment.
Kelemahan ditandai dengan komentar [VULN-n].
"""
import sqlite3
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, session, g, flash

app = Flask(__name__)
app.secret_key = "rahasia123"  # [VULN-1] secret key hardcoded & lemah
DB = "app.db"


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
        password TEXT NOT NULL,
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
        # [VULN-2] password disimpan plaintext
        db.executemany("INSERT INTO users(username,password,role) VALUES(?,?,?)",
                       [("admin", "admin123", "admin"), ("budi", "budi123", "user")])
        db.executemany("INSERT INTO resources(name,type,description) VALUES(?,?,?)",
                       [("Ruang Rapat A", "ruangan", "Kapasitas 20 orang"),
                        ("Lab Komputer 1", "ruangan", "30 PC"),
                        ("Proyektor Epson", "alat", "HDMI + VGA"),
                        ("Kamera Canon", "alat", "Untuk dokumentasi acara")])
    db.commit()
    db.close()


def log(action, detail=""):
    get_db().execute(
        "INSERT INTO audit_logs(user_id,action,detail,ip,created_at) VALUES(?,?,?,?,?)",
        (session.get("user_id"), action, detail, request.remote_addr,
         datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    get_db().commit()


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if "user_id" not in session:
            return redirect("/login")
        return f(*a, **kw)
    return wrapper


# ---------- Auth ----------
@app.route("/")
def index():
    return redirect("/dashboard")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form["username"]
        p = request.form["password"]
        # [VULN-3] SQL Injection: query dirangkai dari input user
        q = f"SELECT * FROM users WHERE username='{u}' AND password='{p}'"
        user = get_db().execute(q).fetchone()
        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            log("LOGIN", f"user {u} berhasil login")
            return redirect("/dashboard")
        log("LOGIN_FAILED", f"percobaan login: {u}")
        flash("Username atau password salah", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    log("LOGOUT")
    session.clear()
    return redirect("/login")


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    stats = {
        "resources": db.execute("SELECT COUNT(*) FROM resources").fetchone()[0],
        "pending": db.execute("SELECT COUNT(*) FROM bookings WHERE status='pending'").fetchone()[0],
        "mine": db.execute("SELECT COUNT(*) FROM bookings WHERE user_id=?",
                           (session["user_id"],)).fetchone()[0],
    }
    return render_template("dashboard.html", stats=stats)


# ---------- Fitur 1: Lihat daftar ruangan/alat ----------
@app.route("/resources")
@login_required
def resources():
    rows = get_db().execute("SELECT * FROM resources WHERE is_active=1").fetchall()
    return render_template("resources.html", rows=rows)


# ---------- Fitur 2: Ajukan peminjaman (user) ----------
@app.route("/bookings/new", methods=["GET", "POST"])
@login_required
def booking_new():
    db = get_db()
    if request.method == "POST":
        rid = request.form["resource_id"]
        start, end = request.form["start_time"], request.form["end_time"]
        purpose = request.form["purpose"]
        if end <= start:
            flash("Waktu selesai harus setelah waktu mulai", "error")
        elif db.execute(
                "SELECT 1 FROM bookings WHERE resource_id=? AND status='approved' "
                "AND start_time<? AND end_time>?", (rid, end, start)).fetchone():
            flash("Jadwal bentrok dengan peminjaman yang sudah disetujui", "error")
        else:
            db.execute("INSERT INTO bookings(user_id,resource_id,start_time,end_time,purpose) "
                       "VALUES(?,?,?,?,?)", (session["user_id"], rid, start, end, purpose))
            db.commit()
            log("BOOKING_CREATE", f"resource {rid}, {start} - {end}")
            flash("Pengajuan terkirim, menunggu persetujuan admin", "ok")
            return redirect("/my-bookings")
    rows = db.execute("SELECT * FROM resources WHERE is_active=1").fetchall()
    return render_template("booking_new.html", rows=rows)


@app.route("/my-bookings")
@login_required
def my_bookings():
    rows = get_db().execute(
        "SELECT b.*, r.name FROM bookings b JOIN resources r ON r.id=b.resource_id "
        "WHERE b.user_id=? ORDER BY b.id DESC", (session["user_id"],)).fetchall()
    return render_template("my_bookings.html", rows=rows)


# ---------- Fitur 3: Setujui/tolak (admin) ----------
# [VULN-4] Halaman admin hanya cek login, TIDAK cek role (broken access control)
@app.route("/admin/bookings")
@login_required
def admin_bookings():
    rows = get_db().execute(
        "SELECT b.*, r.name, u.username FROM bookings b "
        "JOIN resources r ON r.id=b.resource_id JOIN users u ON u.id=b.user_id "
        "ORDER BY b.id DESC").fetchall()
    return render_template("admin_bookings.html", rows=rows)


# [VULN-5] Tidak ada CSRF token & tidak cek role
@app.route("/admin/bookings/<int:bid>/<action>", methods=["POST"])
@login_required
def admin_review(bid, action):
    status = "approved" if action == "approve" else "rejected"
    db = get_db()
    db.execute("UPDATE bookings SET status=?, reviewed_by=? WHERE id=?",
               (status, session["user_id"], bid))
    db.commit()
    log("BOOKING_" + status.upper(), f"booking {bid}")
    return redirect("/admin/bookings")


@app.route("/admin/resources", methods=["GET", "POST"])
@login_required
def admin_resources():
    db = get_db()
    if request.method == "POST":
        db.execute("INSERT INTO resources(name,type,description) VALUES(?,?,?)",
                   (request.form["name"], request.form["type"], request.form["description"]))
        db.commit()
        log("RESOURCE_CREATE", request.form["name"])
        return redirect("/admin/resources")
    rows = db.execute("SELECT * FROM resources").fetchall()
    return render_template("admin_resources.html", rows=rows)


@app.route("/admin/logs")
@login_required
def admin_logs():
    rows = get_db().execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100").fetchall()
    return render_template("admin_logs.html", rows=rows)


if __name__ == "__main__":
    init_db()
    # [VULN-6] debug=True di production (Werkzeug debugger bisa dieksploitasi)
    app.run(host="0.0.0.0", port=5000, debug=True)
