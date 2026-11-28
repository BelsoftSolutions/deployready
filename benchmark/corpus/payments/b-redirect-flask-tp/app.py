import os
import stripe
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.route("/checkout", methods=["POST"])
def checkout():
    origin = request.headers.get("Origin")
    session = stripe.checkout.Session.create(
        mode="subscription",
        line_items=[{"price": os.environ["PRICE_ID"], "quantity": 1}],
        success_url=f"{origin}/success",
        cancel_url=request.host_url + "cancel",
    )
    return jsonify(url=session.url)
