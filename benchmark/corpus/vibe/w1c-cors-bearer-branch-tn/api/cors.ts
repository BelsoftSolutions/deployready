const ALLOWED = new Set(['https://app.example.com']);

export function cors(req, res) {
  const origin = req.headers.origin;
  if (origin && ALLOWED.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  } else {
    // anonymous bearer-token use, never with credentials
    res.setHeader('Access-Control-Allow-Origin', '*');
  }
}
