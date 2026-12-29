"""Store scan history in SQLite."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

DB = Path(__file__).with_name("netguard.db")


def _connect():
    con = sqlite3.connect(DB)
    con.execute("CREATE TABLE IF NOT EXISTS scans "
                "(id INTEGER PRIMARY KEY, time TEXT, target TEXT, data TEXT)")
    return con


def save(target, data):
    with closing(_connect()) as con, con:
        con.execute("INSERT INTO scans (time, target, data) VALUES (?, ?, ?)",
                    (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), target, json.dumps(data)))


def history():
    with closing(_connect()) as con:
        rows = con.execute("SELECT id, time, target, data FROM scans ORDER BY id DESC").fetchall()
    return [{"id": i, "time": t, "target": g, "data": json.loads(d)} for i, t, g, d in rows]
