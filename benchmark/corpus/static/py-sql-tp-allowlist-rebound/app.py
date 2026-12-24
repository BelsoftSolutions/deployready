from flask import request

ALLOWED = ["users", "orders"]

def f(cur):
    for name in ALLOWED:
        print(name)
    name, x = request.args["n"], 1
    cur.execute(f"SELECT * FROM {name}")
