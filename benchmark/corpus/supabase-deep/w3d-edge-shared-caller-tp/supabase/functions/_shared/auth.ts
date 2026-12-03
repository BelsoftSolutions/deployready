export async function isInternalCaller(req: Request): Promise<boolean> {
  return req.headers.get('x-internal-key') === Deno.env.get('INTERNAL_KEY');
}
