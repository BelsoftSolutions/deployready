def clean(conn):
    for table in ("sessions", "tokens"):
        conn.execute(f"DELETE FROM {table} WHERE expired = 1")
