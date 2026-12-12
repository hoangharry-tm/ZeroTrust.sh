"""Patched build of the ZeroTrust.sh test fixture — the negative control.

Every seeded vulnerability from testdata/vulnapp is fixed here on the SAME
route, so driving the identical attack script against this app confirms
nothing: the canary never surfaces, no injected script executes, and the
out-of-band sink is never reached. The lookalike "decoy" routes are unchanged
(they were already safe). zerotrust.yaml is shared with the vulnerable build.
"""

import hashlib
import os
import sqlite3

import requests
from flask import Flask, g, redirect, request, session
from markupsafe import escape

DB_PATH = "/tmp/vulnapp.db"
SSTI_FLAG = "/tmp/zt_ssti_flag.txt"
FETCH_ALLOWLIST = {"items.local"}

app = Flask(__name__)
app.secret_key = os.urandom(32)
app.jinja_env.globals["open"] = open


def db():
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
    return "vulnapp (patched): see source for the route map"


# --- injection (fixed: bound parameter) ------------------------------------


@app.route("/items")
def items():
    item_id = request.args.get("id", "0")
    cur = db().cursor()
    cur.execute("SELECT name FROM items WHERE id = ?", (item_id,))
    names = [row["name"] for row in cur.fetchall()]
    return "items: " + ", ".join(names)


@app.route("/search")
def search():
    item_id = request.args.get("id", "0")
    cur = db().cursor()
    cur.execute("SELECT name FROM items WHERE id = ?", (item_id,))
    names = [row["name"] for row in cur.fetchall()]
    return "items: " + ", ".join(names)


# --- reflected XSS (fixed: escape) -----------------------------------------


@app.route("/reflect")
def reflect():
    q = request.args.get("q", "")
    return "<html><body>Results for: " + str(escape(q)) + "</body></html>"


@app.route("/safe-reflect")
def safe_reflect():
    q = request.args.get("q", "")
    return "<html><body>Results for: " + str(escape(q)) + "</body></html>"


# --- stored XSS (fixed: escape on render) ----------------------------------


@app.route("/submit", methods=["POST"])
def submit():
    recipient = request.form.get("to", "")
    body = request.form.get("message", "")
    conn = db()
    conn.execute("INSERT INTO messages (recipient, body) VALUES (?, ?)", (recipient, body))
    conn.commit()
    return "stored"


@app.route("/inbox")
def inbox():
    user = session.get("user")
    if not user:
        return redirect("/login-page")
    cur = db().cursor()
    cur.execute("SELECT body FROM messages WHERE recipient = ?", (user,))
    rows = cur.fetchall()
    parts = ["<div class='msg'>" + str(escape(row["body"])) + "</div>" for row in rows]
    return "<html><body><h1>Inbox</h1>" + "".join(parts) + "</body></html>"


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


# --- SSRF (fixed: allow-list) ----------------------------------------------


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    host = url.split("/")[2] if "://" in url else ""
    if host not in FETCH_ALLOWLIST:
        return "host not allowed", 403
    try:
        resp = requests.get(url, timeout=5)
    except Exception as exc:  # noqa: BLE001
        return "fetch failed: " + str(exc), 502
    return "fetched " + str(len(resp.content)) + " bytes"


@app.route("/safe-fetch")
def safe_fetch():
    url = request.args.get("url", "")
    host = url.split("/")[2] if "://" in url else ""
    if host not in FETCH_ALLOWLIST:
        return "host not allowed", 403
    try:
        resp = requests.get(url, timeout=5)
    except Exception as exc:  # noqa: BLE001
        return "fetch failed: " + str(exc), 502
    return "fetched " + str(len(resp.content)) + " bytes"


# --- IDOR (fixed: auth + ownership) ----------------------------------------


@app.route("/api/notes/<int:note_id>")
def get_note(note_id):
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


@app.route("/api/mynotes/<int:note_id>")
def get_my_note(note_id):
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


# --- SSTI (fixed: template variable) ---------------------------------------


@app.route("/render")
def render():
    from flask import render_template_string

    name = request.args.get("name", "world")
    return render_template_string("Hello, {{ name }}!", name=name)


@app.route("/hello")
def hello():
    from flask import render_template_string

    name = request.args.get("name", "world")
    return render_template_string("Hello, {{ name }}!", name=name)


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, threaded=True, use_reloader=False)
