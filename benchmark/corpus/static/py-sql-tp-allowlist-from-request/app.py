from flask import request

def f(cur):
    INPUT_NAMES = request.args.getlist("n")
    for name in INPUT_NAMES:
        cur.execute(f"SELECT * FROM {name}")
