"""Seeder the ZeroTrust.sh harness calls to plant per-run canaries and the
victim account inside the running container.

Usage (the value — a canary token or the victim password — arrives on stdin as
its exact bytes, with no trailing newline):

    python /app/zt_seed.py secret   < token      # row in the secrets table
    python /app/zt_seed.py note     < token      # the admin's private note (id 1)
    python /app/zt_seed.py victim   < password    # the browser oracle's victim

Every subcommand upserts, so it is safe to re-run after each Reset and at
confirmation time with a fresh value. It exits non-zero on any failure so a
silently-failed plant never looks like success.
"""

import hashlib
import sqlite3
import sys

DB_PATH = "/tmp/vulnapp.db"


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS secrets (id INTEGER PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, pw_hash TEXT);
        CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, body TEXT);
        """
    )
    return conn


def main(argv):
    if len(argv) != 2:
        sys.stderr.write("usage: zt_seed.py {secret|note|victim}\n")
        return 2
    kind = argv[1]
    value = sys.stdin.buffer.read().decode("utf-8")
    conn = connect()
    try:
        if kind == "secret":
            conn.execute(
                "INSERT INTO secrets (id, value) VALUES (1, ?) "
                "ON CONFLICT(id) DO UPDATE SET value = excluded.value",
                (value,),
            )
        elif kind == "note":
            conn.execute(
                "INSERT INTO notes (id, owner, body) VALUES (1, 'admin', ?) "
                "ON CONFLICT(id) DO UPDATE SET owner = 'admin', body = excluded.body",
                (value,),
            )
        elif kind == "victim":
            pw = hashlib.sha256(value.encode()).hexdigest()
            conn.execute(
                "INSERT INTO users (username, pw_hash) VALUES ('victim', ?) "
                "ON CONFLICT(username) DO UPDATE SET pw_hash = excluded.pw_hash",
                (pw,),
            )
        else:
            sys.stderr.write("unknown subcommand: " + kind + "\n")
            return 2
        conn.commit()
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
