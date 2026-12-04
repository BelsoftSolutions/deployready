const ALLOWED = ['https://app.example.com'];
function corsHeaders(req) {
  const origin = req.headers.get('origin') ?? '';
  const ok = ALLOWED.includes(origin);
  return { 'Access-Control-Allow-Origin': ok ? origin : ALLOWED[0], 'Access-Control-Allow-Credentials': 'true' };
}
module.exports = { corsHeaders };
