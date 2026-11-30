from fastapi import FastAPI

app = FastAPI()


@app.delete("/api/notes/{nid}")
async def remove_note(nid: int):
    return {"deleted": nid}


@app.post("/api/admin/reset")
async def reset():
    return {"ok": True}
