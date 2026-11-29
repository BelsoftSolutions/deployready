from fastapi import Depends, FastAPI, Request
from slowapi import Limiter
from slowapi.util import get_remote_address
from anthropic import Anthropic

from .auth import get_current_user

limiter = Limiter(key_func=get_remote_address)
app = FastAPI()
client = Anthropic()


@app.post("/ask")
@limiter.limit("5/minute")
async def ask(request: Request, message: str, user=Depends(get_current_user)):
    msg = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=500,
        system="You are a support assistant.",
        messages=[{"role": "user", "content": message}],
    )
    return {"answer": msg.content[0].text}
