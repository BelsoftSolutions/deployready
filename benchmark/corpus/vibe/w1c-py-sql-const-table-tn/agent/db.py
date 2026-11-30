TABLES = {"a": "table_a", "b": "table_b"}
COLUMN_MAPS = {"table_a": {"x": "col_x"}}


def insert(conn, kind, row):
    table = TABLES[kind]
    col_map = COLUMN_MAPS.get(table, {})
    mapped = {}
    for k, v in row.items():
        c = col_map.get(k)
        if c:
            mapped[c] = v
    cols = list(mapped.keys())
    sql = f"INSERT INTO {table} ({', '.join(cols)}) VALUES (1)"
    conn.execute(sql)
