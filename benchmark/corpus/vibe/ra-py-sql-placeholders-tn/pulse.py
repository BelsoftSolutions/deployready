import sqlite3

PUSHED_TIERS = ("alert", "digest")


def pulse(conn: sqlite3.Connection, after: int, limit: int):
    return conn.execute(
        f"SELECT * FROM records WHERE seq > ? AND tier IN ({', '.join('?' * len(PUSHED_TIERS))}) ORDER BY seq LIMIT ?",
        (after, *PUSHED_TIERS, limit),
    ).fetchall()


def by_ids(conn: sqlite3.Connection, ids: list[int]):
    return conn.execute(f"SELECT * FROM items WHERE id IN ({','.join(['?'] * len(ids))})", ids).fetchall()
