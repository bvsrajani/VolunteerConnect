"""VolunteerConnect – multi-NGO volunteer management (Flask + SQLite)."""
import csv, io, os, secrets, smtplib, sqlite3
from datetime import date, datetime
from email.message import EmailMessage
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for, Response)
from werkzeug.security import check_password_hash, generate_password_hash

try:
    import qrcode
except ImportError:          # app still runs; QR page explains what to install
    qrcode = None

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("VC_DB", os.path.join(BASE, "volunteerconnect.db"))
KEY_FILE = os.path.join(BASE, ".secret_key")

app = Flask(__name__)
if os.environ.get("SECRET_KEY"):
    app.secret_key = os.environ["SECRET_KEY"]
else:
    if not os.path.exists(KEY_FILE):
        with open(KEY_FILE, "w") as f:
            f.write(secrets.token_hex(32))
    app.secret_key = open(KEY_FILE).read().strip()

NEED_TYPES = ["Food / Grocery", "Funds", "Medical assistance"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS ngos(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, cause TEXT, city TEXT,
  description TEXT, contact_email TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL,
  phone TEXT NOT NULL, password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN('admin','volunteer')),
  ngo_id INTEGER REFERENCES ngos(id), skills TEXT DEFAULT '', city TEXT DEFAULT '',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS memberships(
  user_id INTEGER NOT NULL REFERENCES users(id), ngo_id INTEGER NOT NULL REFERENCES ngos(id),
  PRIMARY KEY(user_id, ngo_id));
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, ngo_id INTEGER NOT NULL REFERENCES ngos(id),
  name TEXT NOT NULL, event_date TEXT NOT NULL, start_time TEXT NOT NULL, end_time TEXT NOT NULL,
  location TEXT NOT NULL, description TEXT, skills_needed TEXT DEFAULT '',
  token TEXT UNIQUE NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS registrations(
  event_id INTEGER NOT NULL REFERENCES events(id), user_id INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(event_id, user_id));
CREATE TABLE IF NOT EXISTS attendance(
  event_id INTEGER NOT NULL REFERENCES events(id), user_id INTEGER NOT NULL REFERENCES users(id),
  method TEXT NOT NULL, marked_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(event_id, user_id));
CREATE TABLE IF NOT EXISTS needs(
  id INTEGER PRIMARY KEY, ngo_id INTEGER NOT NULL REFERENCES ngos(id),
  category TEXT NOT NULL, details TEXT NOT NULL, quantity TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
"""
# hours an event lasts (SQL expression, used wherever hours are totalled)
HOURS = "MAX(0,(julianday(e.event_date||' '||e.end_time)-julianday(e.event_date||' '||e.start_time))*24)"


# ---------- database ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()

def init_db():
    with sqlite3.connect(DB_PATH) as c:
        c.executescript(SCHEMA)

def q(sql, args=(), one=False):
    cur = db().execute(sql, args)
    rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows

def run(sql, args=()):
    cur = db().execute(sql, args)
    db().commit()
    return cur


# ---------- auth / security ----------
@app.before_request
def load_user():
    g.user = q("SELECT * FROM users WHERE id=?", (session["uid"],), one=True) if "uid" in session else None
    g.ngo = q("SELECT * FROM ngos WHERE id=?", (g.user["ngo_id"],), one=True) if g.user and g.user["ngo_id"] else None
    if request.method == "POST":
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "x")):
            abort(400, "Session expired. Go back, refresh the page and try again.")

@app.context_processor
def inject():
    session.setdefault("csrf", secrets.token_hex(16))
    return dict(csrf=session["csrf"], user=g.get("user"), my_ngo=g.get("ngo"), NEED_TYPES=NEED_TYPES,
                today=date.today().isoformat())

def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if not g.user:
            flash("Please log in first.", "warn")
            return redirect(url_for("login", next=request.path))
        return f(*a, **k)
    return w

def admin_required(f):
    @wraps(f)
    @login_required
    def w(*a, **k):
        if g.user["role"] != "admin" or not g.ngo:
            abort(403, "This page is only for NGO organizers.")
        return f(*a, **k)
    return w

def own_event(eid):
    ev = q("SELECT * FROM events WHERE id=? AND ngo_id=?", (eid, g.ngo["id"]), one=True)
    if not ev:
        abort(404)
    return ev


# ---------- helpers ----------
def stats(ngo_id=None, month=None):
    w, a = [], []
    if ngo_id: w.append("e.ngo_id=?"); a.append(ngo_id)
    if month:  w.append("strftime('%Y-%m',e.event_date)=?"); a.append(month)
    where = ("WHERE " + " AND ".join(w)) if w else ""
    if ngo_id:
        vols = q("SELECT COUNT(*) c FROM memberships WHERE ngo_id=?", (ngo_id,), one=True)["c"]
    else:
        vols = q("SELECT COUNT(*) c FROM users WHERE role='volunteer'", one=True)["c"]
    events = q(f"SELECT COUNT(*) c FROM events e {where}", a, one=True)["c"]
    r = q(f"SELECT COUNT(*) c, COALESCE(SUM({HOURS}),0) h FROM attendance t JOIN events e ON e.id=t.event_id {where}", a, one=True)
    return dict(volunteers=vols, events=events, attendance=r["c"], hours=round(r["h"], 1))

def skill_set(s):
    return {x.strip().lower() for x in (s or "").split(",") if x.strip()}

def send_mail(to, subject, body):
    host = os.environ.get("SMTP_HOST")
    if not host:
        return None
    msg = EmailMessage()
    msg["From"] = os.environ.get("MAIL_FROM", os.environ.get("SMTP_USER", ""))
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg.set_content(body)
    with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", 587))) as s:
        s.starttls()
        if os.environ.get("SMTP_USER"):
            s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASS", ""))
        s.send_message(msg)
    return len(to)

def valid_phone(p):
    d = "".join(ch for ch in p if ch.isdigit())
    return 7 <= len(d) <= 15


# ---------- public pages ----------
@app.route("/")
def home():
    ngos = q("""SELECT n.*, (SELECT COUNT(*) FROM memberships m WHERE m.ngo_id=n.id) vols,
                (SELECT COUNT(*) FROM events e WHERE e.ngo_id=n.id AND e.event_date>=date('now','localtime')) upcoming
                FROM ngos n ORDER BY n.created_at DESC LIMIT 6""")
    needs = q("SELECT d.*, n.name ngo FROM needs d JOIN ngos n ON n.id=d.ngo_id WHERE d.status='open' ORDER BY d.created_at DESC LIMIT 6")
    return render_template("home.html", s=stats(), ngos=ngos, needs=needs)

@app.route("/ngos")
def ngos():
    rows = q("""SELECT n.*, (SELECT COUNT(*) FROM memberships m WHERE m.ngo_id=n.id) vols,
                (SELECT COUNT(*) FROM events e WHERE e.ngo_id=n.id AND e.event_date>=date('now','localtime')) upcoming,
                (SELECT COUNT(*) FROM needs d WHERE d.ngo_id=n.id AND d.status='open') open_needs
                FROM ngos n ORDER BY n.name""")
    return render_template("ngos.html", ngos=rows)

@app.route("/ngos/<int:nid>")
def ngo_page(nid):
    n = q("SELECT * FROM ngos WHERE id=?", (nid,), one=True) or abort(404)
    events = q("SELECT * FROM events WHERE ngo_id=? AND event_date>=date('now','localtime') ORDER BY event_date,start_time", (nid,))
    needs = q("SELECT * FROM needs WHERE ngo_id=? AND status='open' ORDER BY created_at DESC", (nid,))
    joined = bool(g.user and q("SELECT 1 FROM memberships WHERE user_id=? AND ngo_id=?", (g.user["id"], nid), one=True))
    return render_template("ngo.html", n=n, events=events, needs=needs, joined=joined, s=stats(nid))

@app.route("/ngos/<int:nid>/join", methods=["POST"])
@login_required
def join_ngo(nid):
    if g.user["role"] != "volunteer":
        abort(403)
    q("SELECT 1 FROM ngos WHERE id=?", (nid,), one=True) or abort(404)
    run("INSERT OR IGNORE INTO memberships VALUES(?,?)", (g.user["id"], nid))
    flash("You joined this NGO.", "ok")
    return redirect(url_for("ngo_page", nid=nid))

@app.route("/needs")
def needs_board():
    cat = request.args.get("category", "")
    sql = "SELECT d.*, n.name ngo, n.city, n.contact_email FROM needs d JOIN ngos n ON n.id=d.ngo_id WHERE d.status='open'"
    a = []
    if cat in NEED_TYPES:
        sql += " AND d.category=?"; a.append(cat)
    return render_template("needs.html", needs=q(sql + " ORDER BY d.created_at DESC", a), cat=cat)

@app.route("/leaderboard")
def leaderboard():
    nid = request.args.get("ngo", type=int)
    sql = f"""SELECT u.username, COUNT(t.event_id) events, ROUND(SUM({HOURS}),1) hours
              FROM attendance t JOIN events e ON e.id=t.event_id JOIN users u ON u.id=t.user_id
              {'WHERE e.ngo_id=?' if nid else ''} GROUP BY u.id ORDER BY hours DESC, events DESC LIMIT 20"""
    return render_template("leaderboard.html", rows=q(sql, (nid,) if nid else ()), nid=nid,
                           all_ngos=q("SELECT id,name FROM ngos ORDER BY name"))


# ---------- accounts ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        username, email, phone = f["username"].strip(), f["email"].strip().lower(), f["phone"].strip()
        err = None
        if len(username) < 3: err = "Username needs at least 3 characters."
        elif "@" not in email: err = "Enter a valid email address."
        elif not valid_phone(phone): err = "Enter a valid phone number."
        elif len(f["password"]) < 6: err = "Password needs at least 6 characters."
        elif q("SELECT 1 FROM users WHERE username=? OR email=?", (username, email), one=True):
            err = "That username or email is already registered."
        if err:
            flash(err, "bad"); return render_template("register.html", f=f)
        cur = run("INSERT INTO users(username,email,phone,password_hash,role,skills) VALUES(?,?,?,?,'volunteer',?)",
                  (username, email, phone, generate_password_hash(f["password"]), f.get("skills", "").strip()))
        session["uid"] = cur.lastrowid
        flash("Welcome! Your volunteer account is ready.", "ok")
        return redirect(url_for("dashboard"))
    return render_template("register.html", f={})

@app.route("/register-ngo", methods=["GET", "POST"])
def register_ngo():
    if request.method == "POST":
        f = request.form
        name, username, email, phone = f["ngo_name"].strip(), f["username"].strip(), f["email"].strip().lower(), f["phone"].strip()
        err = None
        if len(name) < 3: err = "Enter your NGO's name."
        elif len(username) < 3: err = "Username needs at least 3 characters."
        elif "@" not in email: err = "Enter a valid email address."
        elif not valid_phone(phone): err = "Enter a valid phone number."
        elif len(f["password"]) < 6: err = "Password needs at least 6 characters."
        elif q("SELECT 1 FROM ngos WHERE lower(name)=lower(?)", (name,), one=True): err = "An NGO with this name is already registered."
        elif q("SELECT 1 FROM users WHERE username=? OR email=?", (username, email), one=True):
            err = "That username or email is already registered."
        if err:
            flash(err, "bad"); return render_template("register_ngo.html", f=f)
        nid = run("INSERT INTO ngos(name,cause,city,description,contact_email) VALUES(?,?,?,?,?)",
                  (name, f.get("cause", "").strip(), f.get("city", "").strip(), f.get("description", "").strip(), email)).lastrowid
        uid = run("INSERT INTO users(username,email,phone,password_hash,role,ngo_id) VALUES(?,?,?,?,'admin',?)",
                  (username, email, phone, generate_password_hash(f["password"]), nid)).lastrowid
        session["uid"] = uid
        flash(f"{name} is registered. You are its organizer.", "ok")
        return redirect(url_for("dashboard"))
    return render_template("register_ngo.html", f={})

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ident = request.form["identity"].strip()
        u = q("SELECT * FROM users WHERE username=? OR email=?", (ident, ident.lower()), one=True)
        if u and check_password_hash(u["password_hash"], request.form["password"]):
            session.clear(); session["uid"] = u["id"]
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
        flash("Wrong username/email or password.", "bad")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        f = request.form
        email, phone = f["email"].strip().lower(), f["phone"].strip()
        if "@" not in email or not valid_phone(phone):
            flash("Check your email and phone number.", "bad")
        elif q("SELECT 1 FROM users WHERE email=? AND id!=?", (email, g.user["id"]), one=True):
            flash("That email belongs to another account.", "bad")
        else:
            run("UPDATE users SET email=?, phone=?, skills=?, city=? WHERE id=?",
                (email, phone, f.get("skills", "").strip(), f.get("city", "").strip(), g.user["id"]))
            flash("Profile saved.", "ok")
        return redirect(url_for("profile"))
    return render_template("profile.html")


# ---------- dashboards ----------
@app.route("/dashboard")
@login_required
def dashboard():
    if g.user["role"] == "admin":
        return redirect(url_for("admin_dashboard"))
    uid = g.user["id"]
    upcoming = q("""SELECT e.*, n.name ngo, (SELECT 1 FROM registrations r WHERE r.event_id=e.id AND r.user_id=?) reg
                    FROM events e JOIN ngos n ON n.id=e.ngo_id WHERE e.event_date>=date('now','localtime')
                    ORDER BY e.event_date, e.start_time""", (uid,))
    mine = set(skill_set(g.user["skills"]))
    suggested = sorted([(len(mine & skill_set(e["skills_needed"])), e) for e in upcoming if not e["reg"]],
                       key=lambda x: -x[0])
    suggested = [(c, e) for c, e in suggested if c > 0][:3]
    history = q(f"""SELECT e.*, n.name ngo, t.method, ROUND({HOURS},1) hrs FROM attendance t
                    JOIN events e ON e.id=t.event_id JOIN ngos n ON n.id=e.ngo_id
                    WHERE t.user_id=? ORDER BY e.event_date DESC""", (uid,))
    return render_template("dashboard.html", upcoming=upcoming, suggested=suggested, history=history,
                           hours=round(sum(h["hrs"] for h in history), 1),
                           joined=q("SELECT n.* FROM memberships m JOIN ngos n ON n.id=m.ngo_id WHERE m.user_id=?", (uid,)))

@app.route("/admin")
@admin_required
def admin_dashboard():
    nid = g.ngo["id"]
    ev = q("""SELECT e.*, (SELECT COUNT(*) FROM registrations r WHERE r.event_id=e.id) regs,
              (SELECT COUNT(*) FROM attendance a WHERE a.event_id=e.id) att
              FROM events e WHERE e.ngo_id=? ORDER BY e.event_date DESC LIMIT 8""", (nid,))
    needs = q("SELECT COUNT(*) c FROM needs WHERE ngo_id=? AND status='open'", (nid,), one=True)["c"]
    vols = q("""SELECT u.username, u.email, u.phone, u.skills, u.city FROM memberships m JOIN users u ON u.id=m.user_id
                WHERE m.ngo_id=? ORDER BY u.username""", (nid,))
    return render_template("admin.html", s=stats(nid), events=ev, open_needs=needs, vols=vols)


# ---------- events ----------
@app.route("/events")
def events_list():
    nid = request.args.get("ngo", type=int)
    uid = g.user["id"] if g.user else 0
    sql = """SELECT e.*, n.name ngo, (SELECT 1 FROM registrations r WHERE r.event_id=e.id AND r.user_id=?) reg
             FROM events e JOIN ngos n ON n.id=e.ngo_id WHERE e.event_date>=date('now','localtime')"""
    a = [uid]
    if nid: sql += " AND e.ngo_id=?"; a.append(nid)
    return render_template("events.html", events=q(sql + " ORDER BY e.event_date,e.start_time", a), nid=nid,
                           all_ngos=q("SELECT id,name FROM ngos ORDER BY name"))

@app.route("/events/manage", methods=["GET", "POST"])
@admin_required
def events_manage():
    if request.method == "POST":
        f = request.form
        if f["end_time"] <= f["start_time"]:
            flash("End time must be after start time.", "bad")
        elif f["event_date"] < date.today().isoformat():
            flash("Pick today or a future date.", "bad")
        else:
            run("""INSERT INTO events(ngo_id,name,event_date,start_time,end_time,location,description,skills_needed,token)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (g.ngo["id"], f["name"].strip(), f["event_date"], f["start_time"], f["end_time"], f["location"].strip(),
                 f.get("description", "").strip(), f.get("skills_needed", "").strip(), secrets.token_urlsafe(16)))
            flash("Event created.", "ok")
        return redirect(url_for("events_manage"))
    rows = q("""SELECT e.*, (SELECT COUNT(*) FROM registrations r WHERE r.event_id=e.id) regs,
                (SELECT COUNT(*) FROM attendance a WHERE a.event_id=e.id) att
                FROM events e WHERE e.ngo_id=? ORDER BY e.event_date DESC""", (g.ngo["id"],))
    return render_template("events_manage.html", events=rows)

@app.route("/events/<int:eid>/delete", methods=["POST"])
@admin_required
def event_delete(eid):
    own_event(eid)
    for t in ("attendance", "registrations"):
        run(f"DELETE FROM {t} WHERE event_id=?", (eid,))
    run("DELETE FROM events WHERE id=?", (eid,))
    flash("Event deleted.", "ok")
    return redirect(url_for("events_manage"))

@app.route("/events/<int:eid>/notify", methods=["POST"])
@admin_required
def event_notify(eid):
    ev = own_event(eid)
    to = [r["email"] for r in q("SELECT u.email FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.ngo_id=?", (g.ngo["id"],))]
    if not to:
        flash("No volunteers have joined your NGO yet.", "warn")
    else:
        try:
            n = send_mail(to, f"{g.ngo['name']}: {ev['name']} on {ev['event_date']}",
                          f"{ev['name']}\n{ev['event_date']}, {ev['start_time']}-{ev['end_time']}\n{ev['location']}\n\n{ev['description'] or ''}\n\n"
                          f"Register: {request.host_url}events")
            flash(f"Notification sent to {n} volunteers." if n else
                  "Email is not configured. Set SMTP_HOST, SMTP_USER, SMTP_PASS and MAIL_FROM (see README).", "ok" if n else "warn")
        except Exception as ex:
            flash(f"Email could not be sent: {ex}", "bad")
    return redirect(url_for("events_manage"))

@app.route("/events/<int:eid>/register", methods=["POST"])
@login_required
def event_register(eid):
    if g.user["role"] != "volunteer":
        abort(403, "Only volunteer accounts can register for events.")
    ev = q("SELECT * FROM events WHERE id=?", (eid,), one=True) or abort(404)
    if request.form.get("undo"):
        run("DELETE FROM registrations WHERE event_id=? AND user_id=?", (eid, g.user["id"]))
        flash("Registration cancelled.", "ok")
    else:
        run("INSERT OR IGNORE INTO registrations(event_id,user_id) VALUES(?,?)", (eid, g.user["id"]))
        run("INSERT OR IGNORE INTO memberships VALUES(?,?)", (g.user["id"], ev["ngo_id"]))
        flash(f"You are registered for {ev['name']}.", "ok")
    return redirect(request.form.get("back") or url_for("events_list"))


# ---------- attendance ----------
@app.route("/attendance")
@admin_required
def attendance_home():
    rows = q("""SELECT e.*, (SELECT COUNT(*) FROM registrations r WHERE r.event_id=e.id) regs,
                (SELECT COUNT(*) FROM attendance a WHERE a.event_id=e.id) att
                FROM events e WHERE e.ngo_id=? ORDER BY e.event_date DESC""", (g.ngo["id"],))
    return render_template("attendance_home.html", events=rows)

@app.route("/attendance/<int:eid>")
@admin_required
def attendance_event(eid):
    ev = own_event(eid)
    people = q("""SELECT u.id, u.username, u.phone, t.method, t.marked_at FROM registrations r JOIN users u ON u.id=r.user_id
                  LEFT JOIN attendance t ON t.event_id=r.event_id AND t.user_id=u.id WHERE r.event_id=? ORDER BY u.username""", (eid,))
    return render_template("attendance_event.html", ev=ev, people=people, qr_ok=qrcode is not None)

@app.route("/attendance/<int:eid>/toggle/<int:uid>", methods=["POST"])
@admin_required
def attendance_toggle(eid, uid):
    own_event(eid)
    q("SELECT 1 FROM registrations WHERE event_id=? AND user_id=?", (eid, uid), one=True) or abort(404)
    if q("SELECT 1 FROM attendance WHERE event_id=? AND user_id=?", (eid, uid), one=True):
        run("DELETE FROM attendance WHERE event_id=? AND user_id=?", (eid, uid))
    else:
        run("INSERT INTO attendance(event_id,user_id,method) VALUES(?,?,'manual')", (eid, uid))
    return redirect(url_for("attendance_event", eid=eid))

def base_url():
    return os.environ.get("BASE_URL", request.host_url).rstrip("/")

@app.route("/events/<int:eid>/qr.png")
@admin_required
def event_qr(eid):
    ev = own_event(eid)
    if qrcode is None:
        abort(501, "Install the QR library:  pip install qrcode[pil]")
    img = qrcode.make(f"{base_url()}/checkin/{ev['token']}", box_size=10, border=2)
    buf = io.BytesIO(); img.save(buf, "PNG"); buf.seek(0)
    return send_file(buf, mimetype="image/png")

@app.route("/checkin/<token>", methods=["GET", "POST"])
@login_required
def checkin(token):
    ev = q("SELECT e.*, n.name ngo FROM events e JOIN ngos n ON n.id=e.ngo_id WHERE e.token=?", (token,), one=True) or abort(404)
    if g.user["role"] != "volunteer":
        return render_template("checkin.html", ev=ev, state="admin")
    if ev["event_date"] != date.today().isoformat():
        return render_template("checkin.html", ev=ev, state="wrong_day")
    if q("SELECT 1 FROM attendance WHERE event_id=? AND user_id=?", (ev["id"], g.user["id"]), one=True):
        return render_template("checkin.html", ev=ev, state="already")
    if request.method == "POST":
        run("INSERT OR IGNORE INTO registrations(event_id,user_id) VALUES(?,?)", (ev["id"], g.user["id"]))
        run("INSERT OR IGNORE INTO memberships VALUES(?,?)", (g.user["id"], ev["ngo_id"]))
        run("INSERT INTO attendance(event_id,user_id,method) VALUES(?,?,'qr')", (ev["id"], g.user["id"]))
        return render_template("checkin.html", ev=ev, state="done")
    return render_template("checkin.html", ev=ev, state="confirm")

@app.route("/certificate/<int:eid>")
@login_required
def certificate(eid):
    r = q(f"""SELECT e.*, n.name ngo, ROUND({HOURS},1) hrs FROM attendance t JOIN events e ON e.id=t.event_id
              JOIN ngos n ON n.id=e.ngo_id WHERE t.event_id=? AND t.user_id=?""", (eid, g.user["id"]), one=True)
    if not r:
        abort(404, "A certificate is available only for events you attended.")
    return render_template("certificate.html", r=r)


# ---------- needs ----------
@app.route("/needs/manage", methods=["GET", "POST"])
@admin_required
def needs_manage():
    if request.method == "POST":
        f = request.form
        if f["category"] not in NEED_TYPES or not f["details"].strip():
            flash("Choose a type and describe what is needed.", "bad")
        else:
            run("INSERT INTO needs(ngo_id,category,details,quantity) VALUES(?,?,?,?)",
                (g.ngo["id"], f["category"], f["details"].strip(), f.get("quantity", "").strip()))
            flash("Need published on the public board.", "ok")
        return redirect(url_for("needs_manage"))
    return render_template("needs_manage.html", needs=q("SELECT * FROM needs WHERE ngo_id=? ORDER BY status, created_at DESC", (g.ngo["id"],)))

@app.route("/needs/<int:nid>/<action>", methods=["POST"])
@admin_required
def need_action(nid, action):
    q("SELECT 1 FROM needs WHERE id=? AND ngo_id=?", (nid, g.ngo["id"]), one=True) or abort(404)
    if action == "delete": run("DELETE FROM needs WHERE id=?", (nid,))
    elif action in ("open", "fulfilled"): run("UPDATE needs SET status=? WHERE id=?", (action, nid))
    return redirect(url_for("needs_manage"))


# ---------- reports ----------
@app.route("/reports")
@admin_required
def reports():
    month = request.args.get("month") or date.today().strftime("%Y-%m")
    try: datetime.strptime(month, "%Y-%m")
    except ValueError: month = date.today().strftime("%Y-%m")
    nid = g.ngo["id"]
    evs = q(f"""SELECT e.name, e.event_date, ROUND({HOURS},1) hrs,
                (SELECT COUNT(*) FROM registrations r WHERE r.event_id=e.id) regs,
                (SELECT COUNT(*) FROM attendance a WHERE a.event_id=e.id) att
                FROM events e WHERE e.ngo_id=? AND strftime('%Y-%m',e.event_date)=? ORDER BY e.event_date""", (nid, month))
    vols = q(f"""SELECT u.username, u.email, COUNT(t.event_id) events, ROUND(SUM({HOURS}),1) hours
                 FROM attendance t JOIN events e ON e.id=t.event_id JOIN users u ON u.id=t.user_id
                 WHERE e.ngo_id=? AND strftime('%Y-%m',e.event_date)=? GROUP BY u.id ORDER BY hours DESC""", (nid, month))
    if request.args.get("csv"):
        out = io.StringIO(); w = csv.writer(out)
        w.writerow(["Volunteer", "Email", "Events attended", "Hours"])
        w.writerows([[v["username"], v["email"], v["events"], v["hours"]] for v in vols])
        return Response(out.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=activity-{month}.csv"})
    return render_template("reports.html", month=month, s=stats(nid, month), evs=evs, vols=vols)


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(501)
def err(e):
    return render_template("error.html", e=e), e.code

init_db()
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=bool(os.environ.get("VC_DEBUG")))
