const re = /(\d+)/g;
export function first(s) {
  return re.exec(s);
}
export function run(db, expr) {
  return db.eval(expr);
}
