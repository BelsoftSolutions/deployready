import json
import os
import stripe
from flask import Flask, request

app = Flask(__name__)


@app.route("/webhook", methods=["POST"])
def webhook():
    payload = json.loads(request.data)
    sig = request.headers.get("Stripe-Signature")
    event = stripe.Webhook.construct_event(payload, sig, os.environ["STRIPE_WEBHOOK_SECRET"])
    if event["type"] == "invoice.paid":
        mark_paid(event["data"]["object"]["customer"])
    return "", 200
