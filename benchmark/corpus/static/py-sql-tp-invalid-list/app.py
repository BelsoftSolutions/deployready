from flask import Flask, request
import db

app = Flask(__name__)
invalid_columns = ["password"]

@app.route("/sort")
def sort():
    col = request.args.get("col")
    if col not in invalid_columns:
        raise ValueError(col)
    return db.execute(f"SELECT * FROM users ORDER BY {col}")
