export function isAuthorizedCronCall(req: Request): boolean {
  return req.headers.get('x-cron-key') === Deno.env.get('CRON_SHARED_VALUE');
}
