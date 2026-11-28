from urllib.parse import urlparse

import requests
from flask import Flask, request

app = Flask(__name__)
ALLOWED_HOSTS = {'api.example.com'}


@app.route('/fetch')
def fetch():
    url = request.args.get('url')
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        return 'host not allowed', 403
    return requests.get(url, timeout=5).text


@app.route('/user/<uid>')
def user(uid):
    return requests.get(f'https://api.example.com/users/{uid}', timeout=5).text
