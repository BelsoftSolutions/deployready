from fastapi import FastAPI, Body

app = FastAPI()


@app.put("/items/{rid}")
async def update_item(rid: int, data: dict = Body(...)):
    fields, vals = [], []
    for key, value in data.items():
        fields.append(key + " = ?")
        vals.append(value)
    await db.execute("UPDATE items SET " + ", ".join(fields) + " WHERE name = '" + data["name"] + "'", vals)
    return {"ok": True}
