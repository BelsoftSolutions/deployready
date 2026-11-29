import sqlite3

EDITABLE = {"title", "body", "status"}


def update_item(conn: sqlite3.Connection, item_id: int, values: dict):
    values = {k: v for k, v in values.items() if k in EDITABLE}
    conn.execute(f"UPDATE items SET {', '.join(f'{f} = ?' for f in values)} WHERE id = ?", (*values.values(), item_id))
