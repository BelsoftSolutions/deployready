import os
from flask import Flask, request

app = Flask(__name__)

@app.route('/read')
def read_doc():
    name = request.args.get('name')
    with open(os.path.join('docs', name)) as fh:
        return fh.read()
