from fastapi import FastAPI, Body

app = FastAPI()


@app.put("/items/{rid}")
async def update_item(rid: int, data: dict = Body(...)):
    fields, vals = [], []
    for key, col in [("title", "title_col"), ("body", "body_col"),
                     ("tag", "tag_col")]:
        if key in data:
            fields.append(f"{col} = ?")
            vals.append(data[key])
    if "note" in data:
        fields.append("note = ?")
        vals.append(data["note"])
    if fields:
        vals.append(rid)
        await db.execute("UPDATE items SET " + ", ".join(fields) + " WHERE id = ?", vals)
        await db.execute(f"UPDATE items SET {', '.join(fields)} WHERE id = ?", vals)
    return {"ok": True}
