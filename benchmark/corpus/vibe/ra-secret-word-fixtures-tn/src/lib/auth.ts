export async function validateAuth(r: Request) {
  const h = r.headers.get("authorization") ?? "";
  return h.startsWith("Bearer ") ? h.slice(7) : null;
}
