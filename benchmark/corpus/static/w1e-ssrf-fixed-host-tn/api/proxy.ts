export default async function handler(req: any, res: any) {
  const rest = (req.url ?? '').replace(/^\/api\/proxy/, '');
  const target = `https://data.example.com/${rest}`;
  const upstream = await fetch(target, { headers: { Accept: 'application/json' } });
  res.status(upstream.status).send(await upstream.text());
}
