from fastapi import Depends, FastAPI
from fastapi.security import OAuth2PasswordBearer

app = FastAPI()
oauth2 = OAuth2PasswordBearer(tokenUrl="login")

ITEMS = {}


@app.get("/me")
def me(token: str = Depends(oauth2)):
    return {"token": token}


@app.get("/items")
def list_items():
    return list(ITEMS.values())


@app.delete("/items/{item_id}")
def delete_item(item_id: int):
    db.execute("DELETE FROM items WHERE id = ?", (item_id,))
    return {"ok": True}


@app.get("/admin/users")
def admin_users():
    return {"users": []}
