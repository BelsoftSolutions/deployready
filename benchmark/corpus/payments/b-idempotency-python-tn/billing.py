import stripe


def refund_order(order):
    return stripe.Refund.create(payment_intent=order.pi)


def charge_order(order):
    return stripe.PaymentIntent.create(amount=order.total, currency="usd", idempotency_key=f"order-{order.id}")
