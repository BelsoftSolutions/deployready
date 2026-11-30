class A:
    def run(self, request):
        self.ins(request.args["t"], {})

    def ins(self, table, row):
        sql = f"DELETE FROM {table} WHERE 1=1"
        self.conn.execute(sql)
