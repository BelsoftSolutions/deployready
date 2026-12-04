export default async function handler(req: any, res: any) {
  const upstream = await fetch(`https://${req.query.host}/v1/status`);
  res.send(await upstream.text());
}
