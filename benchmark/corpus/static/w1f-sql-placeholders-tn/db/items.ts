export async function moveItems(db: any, shelf: string, ids: number[]) {
  const placeholders = ids.map(() => '?').join(',');
  await db.runAsync(
    `UPDATE items SET shelf = ?, updated_at = CURRENT_TIMESTAMP WHERE id IN (${placeholders})`,
    [shelf, ...ids],
  );
  const marks = '?'.repeat(ids.length).split('').join(',');
  await db.runAsync(`DELETE FROM items WHERE id IN (${marks})`, ids);
}
