import stripe
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.route("/create-payment-intent", methods=["POST"])
def create_payment():
    data = request.get_json()
    intent = stripe.PaymentIntent.create(amount=int(data["amount"]), currency="usd", idempotency_key=data["key"])
    return jsonify(clientSecret=intent.client_secret)
