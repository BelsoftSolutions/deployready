import sqlite3

TABLES = {"idea": "ideas", "note": "notes"}
OPEN_STATUSES = "('open', 'doing')"

conn = sqlite3.connect("hub.db")


def records(kind):
    return conn.execute(f"SELECT body FROM {TABLES[kind]} ORDER BY rowid DESC").fetchall()


def open_count(project_id):
    return conn.execute(f"SELECT COUNT(*) FROM items WHERE project_id = ? AND status IN {OPEN_STATUSES}", (project_id,)).fetchone()[0]
