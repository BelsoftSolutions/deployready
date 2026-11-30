def get(conn, uid):
    return conn.execute(f"SELECT * FROM users WHERE id = {uid}")
