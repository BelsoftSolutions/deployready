const BASE_URL = 'https://api.example-words.test/words';

Deno.serve(async (req: Request) => {
  let term = '';
  if (req.method === 'GET') {
    const url = new URL(req.url);
    term = (url.searchParams.get('term') ?? '').trim();
  } else {
    const body = await req.json();
    term = String(body.term ?? '');
  }
  const url = new URL(BASE_URL);
  url.searchParams.set('ml', term);
  const response = await fetch(url.toString(), { method: 'GET' });
  return new Response(await response.text());
});
