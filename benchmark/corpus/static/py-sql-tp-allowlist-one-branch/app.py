from flask import request

ALLOWED = ["users", "orders"]

def f(cur, name, strict):
    if strict:
        if name not in ALLOWED:
            return None
    cur.execute(f"SELECT * FROM {name}")
