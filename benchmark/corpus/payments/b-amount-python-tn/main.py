import os
import stripe
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI()
PRICES = {"starter": 900, "team": 2900}
SITE_URL = os.environ["SITE_URL"]


class PayIn(BaseModel):
    product_id: str
    quantity: int = 1


@app.post("/pay")
def pay(body: PayIn):
    unit = PRICES.get(body.product_id)
    if unit is None:
        raise HTTPException(status_code=400)
    intent = stripe.PaymentIntent.create(amount=unit * body.quantity, currency="usd", idempotency_key=f"pi-{body.product_id}")
    return {"client_secret": intent.client_secret}


@app.post("/checkout")
def checkout(body: PayIn):
    session = stripe.checkout.Session.create(
        mode="payment",
        line_items=[{"price": PRICES_IDS[body.product_id], "quantity": body.quantity}],
        success_url=f"{SITE_URL}/success",
        cancel_url=SITE_URL + "/cancel",
    )
    return {"url": session.url}


PRICES_IDS = {"starter": "price_starter", "team": "price_team"}
