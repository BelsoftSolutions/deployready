import os
import stripe
from flask import Flask, request, jsonify

app = Flask(__name__)
SITE_URL = os.environ["SITE_URL"]
ALLOWED_ORIGINS = {SITE_URL, "https://app.example.com"}


@app.route("/checkout", methods=["POST"])
def checkout():
    origin = request.headers.get("Origin")
    base = origin if origin in ALLOWED_ORIGINS else SITE_URL
    session = stripe.checkout.Session.create(
        mode="subscription",
        line_items=[{"price": os.environ["PRICE_ID"], "quantity": 1}],
        success_url=f"{base}/success",
        cancel_url=SITE_URL + "/cancel",
    )
    return jsonify(url=session.url)
