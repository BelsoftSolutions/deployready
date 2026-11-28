import stripe
from fastapi import FastAPI

app = FastAPI()


@app.post("/refund/{pi}")
def refund(pi: str):
    return stripe.Refund.create(payment_intent=pi)
