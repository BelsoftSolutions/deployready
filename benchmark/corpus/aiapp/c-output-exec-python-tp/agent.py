import subprocess
from openai import OpenAI

client = OpenAI()


def run_task(task: str) -> str:
    resp = client.chat.completions.create(
        model="gpt-4o",
        max_tokens=200,
        messages=[{"role": "user", "content": f"Give a shell command to: {task}"}],
    )
    command = resp.choices[0].message.content
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout
