import os
from flask import Flask, request, send_file

app = Flask(__name__)
BASE = os.path.realpath('/srv/docs')


def _within_docs(p):
    return os.path.realpath(p).startswith(BASE + os.sep)


@app.route('/download')
def download():
    name = request.args.get('name', '')
    path = os.path.join(BASE, name)
    if not _within_docs(path):
        return 'forbidden', 403
    return send_file(path)
