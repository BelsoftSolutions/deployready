from flask import Flask, request, jsonify
from flask_limiter import Limiter
from flask_login import login_required
from openai import OpenAI

app = Flask(__name__)
limiter = Limiter(app=app, key_func=lambda: request.remote_addr)
client = OpenAI()


@app.route("/chat", methods=["POST"])
@login_required
@limiter.limit("10/minute")
def chat():
    topic = request.json["topic"]
    resp = client.chat.completions.create(
        model="gpt-4o-mini",
        max_tokens=300,
        messages=[
            {"role": "system", "content": f"You are an expert on {topic}. Do not discuss anything else."},
            {"role": "user", "content": request.json["question"]},
        ],
    )
    return jsonify(answer=resp.choices[0].message.content)
