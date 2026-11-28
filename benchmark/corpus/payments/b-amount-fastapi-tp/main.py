import stripe
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI()


class PayIn(BaseModel):
    amount: int
    currency: str = "usd"


@app.post("/pay")
def pay(body: PayIn):
    intent = stripe.PaymentIntent.create(amount=body.amount, currency="usd")
    return {"client_secret": intent.client_secret}
