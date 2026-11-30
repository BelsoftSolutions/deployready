import pickle
from flask import request


def handle():
    return pickle.loads(request.data)
