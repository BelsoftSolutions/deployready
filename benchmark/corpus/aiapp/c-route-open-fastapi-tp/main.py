from fastapi import FastAPI
from pydantic import BaseModel
from anthropic import Anthropic

app = FastAPI()
client = Anthropic()


class AskRequest(BaseModel):
    message: str


@app.post("/ask")
async def ask(body: AskRequest):
    msg = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=500,
        system="You are a support assistant.",
        messages=[{"role": "user", "content": body.message}],
    )
    return {"answer": msg.content[0].text}
