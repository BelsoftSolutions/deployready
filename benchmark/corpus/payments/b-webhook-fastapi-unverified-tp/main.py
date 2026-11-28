from fastapi import FastAPI, Request
import stripe

app = FastAPI()


@app.post("/webhook/stripe")
async def stripe_webhook(request: Request):
    event = await request.json()
    if event["type"] == "checkout.session.completed":
        activate_subscription(event["data"]["object"]["customer"])
    return {"ok": True}
