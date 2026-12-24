class Tool:
    def __init__(self, allowed_tables):
        self.allowed_tables = allowed_tables

    async def count(self, conn, table_name):
        return await conn.fetchval(f"SELECT COUNT(*) FROM {table_name}")
