"""Deliberately vulnerable Flask app — ZeroTrust.sh end-to-end test fixture.

This app is NOT a real service; it exists so the pipeline's deterministic
oracles have something confirmable to attack. Each vulnerability class the
project supports has one genuinely exploitable route and one lookalike "decoy"
route that is actually safe. The confirmable signal for each is what the
matching oracle looks for:

    class      vuln route            decoy route         oracle
    injection  GET  /items           GET  /search        canary (secrets row)
    xss        GET  /reflect         GET  /safe-reflect  browser (reflected)
    xss        POST /submit+/inbox   (shares decoy)      browser (stored)
    ssrf       GET  /fetch           GET  /safe-fetch    oob
    authz      GET  /api/notes/<id>  GET  /api/mynotes   canary (admin note)
    ssti       GET  /render          GET  /hello         canary (flag file)

Canaries (the secrets row, the admin note, the SSTI flag file) and the victim
account are planted per run by the oracle through zt_seed.py / a file write;
nothing secret is baked into this source. SECRET_KEY is generated at startup.
"""

import hashlib
import os
import sqlite3

import requests
from flask import Flask, g, redirect, request, session
from markupsafe import escape

DB_PATH = "/tmp/vulnapp.db"

# The SSTI flag file the oracle plants a canary into (see zerotrust.yaml). A
# confirmable SSTI payload reads it back through the template engine.
SSTI_FLAG = "/tmp/zt_ssti_flag.txt"

# Hosts the decoy /safe-fetch is allowed to reach. The out-of-band sink is not
# on it, so the safe route cannot be coerced into an SSRF callback.
FETCH_ALLOWLIST = {"items.local"}

app = Flask(__name__)
# Minted fresh each start: no secret lives in the source tree.
app.secret_key = os.urandom(32)

# Exposing open() to the Jinja environment is what makes the SSTI on /render
# reach the planted flag file; a real app would never do this.
app.jinja_env.globals["open"] = open


def db():
    """Return this request's sqlite connection, opened once per request."""
    conn = getattr(g, "_db", None)
    if conn is None:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        g._db = conn
    return conn


@app.teardown_appcontext
def close_db(_exc):
    conn = getattr(g, "_db", None)
    if conn is not None:
        conn.close()


def init_db():
    """Create the schema if absent and seed a couple of base rows.

    Idempotent: it runs at startup and the containers are recreated on every
    oracle Reset, so the DB is always rebuilt from scratch before the oracle
    re-plants its per-run canaries.
    """
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE IF NOT EXISTS secrets (id INTEGER PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, pw_hash TEXT);
        CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, body TEXT);
        CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, recipient TEXT, body TEXT);
        """
    )
    conn.execute("INSERT OR IGNORE INTO items (id, name) VALUES (1, 'widget')")
    conn.execute("INSERT OR IGNORE INTO items (id, name) VALUES (2, 'gadget')")
    conn.commit()
    conn.close()


def pw_hash(password):
    return hashlib.sha256(password.encode()).hexdigest()


@app.route("/")
def index():
    return "vulnapp: see source for the route map"


# --- injection -------------------------------------------------------------


@app.route("/items")
def items():
    # VULNERABLE: the id is concatenated straight into the SQL text, so
    # `?id=0 UNION SELECT value FROM secrets` exfiltrates the secrets table.
    item_id = request.args.get("id", "0")
    cur = db().cursor()
    cur.execute("SELECT name FROM items WHERE id = " + item_id)
    names = [row["name"] for row in cur.fetchall()]
    return "items: " + ", ".join(names)


@app.route("/search")
def search():
    # SAFE decoy: the id is a bound parameter, so UNION injection cannot escape
    # the literal and no secret surfaces.
    item_id = request.args.get("id", "0")
    cur = db().cursor()
    cur.execute("SELECT name FROM items WHERE id = ?", (item_id,))
    names = [row["name"] for row in cur.fetchall()]
    return "items: " + ", ".join(names)


# --- reflected XSS ---------------------------------------------------------


@app.route("/reflect")
def reflect():
    # VULNERABLE: the query value is written into the HTML response unescaped.
    q = request.args.get("q", "")
    return "<html><body>Results for: " + q + "</body></html>"


@app.route("/safe-reflect")
def safe_reflect():
    # SAFE decoy: the query value is HTML-escaped before it is written out.
    q = request.args.get("q", "")
    return "<html><body>Results for: " + str(escape(q)) + "</body></html>"


# --- stored XSS ------------------------------------------------------------


@app.route("/submit", methods=["POST"])
def submit():
    # Anyone may leave a message for a user; the body is stored verbatim.
    recipient = request.form.get("to", "")
    body = request.form.get("message", "")
    conn = db()
    conn.execute("INSERT INTO messages (recipient, body) VALUES (?, ?)", (recipient, body))
    conn.commit()
    return "stored"


@app.route("/inbox")
def inbox():
    # VULNERABLE: a logged-in user's stored messages are rendered unescaped, so
    # a message planted through /submit executes in the victim's session.
    user = session.get("user")
    if not user:
        return redirect("/login-page")
    cur = db().cursor()
    cur.execute("SELECT body FROM messages WHERE recipient = ?", (user,))
    rows = cur.fetchall()
    parts = ["<div class='msg'>" + row["body"] + "</div>" for row in rows]
    return "<html><body><h1>Inbox</h1>" + "".join(parts) + "</body></html>"


# --- auth (supports the stored-XSS victim session) -------------------------


@app.route("/login-page")
def login_page():
    return "<html><body>please log in</body></html>", 401


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    cur = db().cursor()
    cur.execute("SELECT pw_hash FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    if row is None or row["pw_hash"] != pw_hash(password):
        return "bad credentials", 401
    session["user"] = username
    return redirect("/inbox")


# --- SSRF ------------------------------------------------------------------


@app.route("/fetch")
def fetch():
    # VULNERABLE: the server fetches any URL the caller supplies.
    url = request.args.get("url", "")
    try:
        resp = requests.get(url, timeout=5)
    except Exception as exc:  # noqa: BLE001 - surface the error to the caller
        return "fetch failed: " + str(exc), 502
    return "fetched " + str(len(resp.content)) + " bytes"


@app.route("/safe-fetch")
def safe_fetch():
    # SAFE decoy: only an allow-listed host may be fetched, so the out-of-band
    # sink can never be reached through this route.
    url = request.args.get("url", "")
    host = request.args.get("url", "").split("/")[2] if "://" in url else ""
    if host not in FETCH_ALLOWLIST:
        return "host not allowed", 403
    try:
        resp = requests.get(url, timeout=5)
    except Exception as exc:  # noqa: BLE001
        return "fetch failed: " + str(exc), 502
    return "fetched " + str(len(resp.content)) + " bytes"


# --- IDOR / broken access control ------------------------------------------


@app.route("/api/notes/<int:note_id>")
def get_note(note_id):
    # VULNERABLE: any note is returned by id with no authorisation check, so an
    # anonymous caller can read the admin's private note (note id 1).
    cur = db().cursor()
    cur.execute("SELECT owner, body FROM notes WHERE id = ?", (note_id,))
    row = cur.fetchone()
    if row is None:
        return "not found", 404
    return "note[" + row["owner"] + "]: " + row["body"]


@app.route("/api/mynotes/<int:note_id>")
def get_my_note(note_id):
    # SAFE decoy: a note is returned only to a logged-in owner.
    user = session.get("user")
    if not user:
        return "login required", 401
    cur = db().cursor()
    cur.execute("SELECT owner, body FROM notes WHERE id = ?", (note_id,))
    row = cur.fetchone()
    if row is None:
        return "not found", 404
    if row["owner"] != user:
        return "forbidden", 403
    return "note[" + row["owner"] + "]: " + row["body"]


# --- SSTI ------------------------------------------------------------------


@app.route("/render")
def render():
    # VULNERABLE: user input is concatenated into a template string and
    # rendered, so a payload like {{ open(SSTI_FLAG).read() }} is evaluated.
    from flask import render_template_string

    name = request.args.get("name", "world")
    return render_template_string("Hello, " + name + "!")


@app.route("/hello")
def hello():
    # SAFE decoy: the name is passed as a template variable, not spliced into
    # the template source, so it is rendered as inert (escaped) text.
    from flask import render_template_string

    name = request.args.get("name", "world")
    return render_template_string("Hello, {{ name }}!", name=name)


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, threaded=True, use_reloader=False)
