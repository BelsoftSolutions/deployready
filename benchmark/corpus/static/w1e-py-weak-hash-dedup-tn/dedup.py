import hashlib


def exact_hash(text):
    return hashlib.sha1(" ".join(tokens(text)).encode()).hexdigest()


def etag(body):
    return hashlib.md5(
        body, usedforsecurity=False).hexdigest()
