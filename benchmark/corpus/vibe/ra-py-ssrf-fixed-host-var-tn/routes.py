import httpx
from fastapi import FastAPI

app = FastAPI()


@app.get("/marketplace/{owner}/{repo}")
async def marketplace(owner: str, repo: str, branch: str = "main"):
    manifest_url = f"https://api.github.com/repos/{owner}/{repo}/contents/.claude-plugin/marketplace.json?ref={branch}"
    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.get(manifest_url, headers={"Accept": "application/vnd.github.raw"})
    return response.json()
