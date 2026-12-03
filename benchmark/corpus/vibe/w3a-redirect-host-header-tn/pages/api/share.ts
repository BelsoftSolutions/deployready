export default function handler(req, res) {
  const host = req.headers.host;
  const proto = req.headers['x-forwarded-proto'] || 'https';
  const id = encodeURIComponent(String(req.query.id));
  res.redirect(302, `${proto}://${host}/p/${id}`);
}
