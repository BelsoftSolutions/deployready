import sqlite3


def fetch_many(conn: sqlite3.Connection, ids):
    marks = ",".join("?" * len(ids))
    return conn.execute(f"SELECT * FROM docs WHERE id IN ({marks})", ids).fetchall()


def reset_all(conn: sqlite3.Connection):
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        conn.execute(f"DELETE FROM {name}")
