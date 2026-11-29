import sqlite3
from flask import Flask, request

app = Flask(__name__)
TABLE = "products"


@app.get("/search")
def search():
    q = request.args.get("q", "")
    conn = sqlite3.connect("shop.db")
    rows = conn.execute(f"SELECT id, name FROM {TABLE} WHERE name LIKE '%{q}%'").fetchall()
    return {"rows": rows}
