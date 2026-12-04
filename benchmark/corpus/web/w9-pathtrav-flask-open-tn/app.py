import os
from flask import Flask, request
from werkzeug.utils import secure_filename

app = Flask(__name__)

@app.route('/read')
def read_doc():
    name = secure_filename(request.args.get('name', ''))
    with open(os.path.join('docs', name)) as fh:
        return fh.read()
