from flask import request


def run():
    code = request.json["code"]
    exec(code)
