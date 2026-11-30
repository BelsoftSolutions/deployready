from fastapi import FastAPI, Depends
from fastapi.security import OAuth2PasswordBearer

app = FastAPI()
oauth = OAuth2PasswordBearer(tokenUrl="login")


def get_current_user(token: str = Depends(oauth)):
    return token


@app.get("/api/notes")
async def notes(user=Depends(get_current_user)):
    return []


@app.delete("/api/notes/{nid}")
async def remove_note(nid: int):
    return {"deleted": nid}
