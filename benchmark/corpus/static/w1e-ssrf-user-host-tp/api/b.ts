export default async function handler(req: any, res: any) {
  const upstream = await fetch(req.body.url);
  res.send(await upstream.text());
}
