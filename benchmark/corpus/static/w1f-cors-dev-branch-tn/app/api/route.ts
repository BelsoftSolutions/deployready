export async function OPTIONS(request: Request) {
  const origin = request.headers.get('origin');
  const headers = new Headers();
  if (process.env.NODE_ENV === 'development') {
    if (origin) headers.set('Access-Control-Allow-Origin', origin);
  } else {
    const allowed = process.env.APP_URL;
    if (origin && allowed && origin === allowed) headers.set('Access-Control-Allow-Origin', origin);
  }
  headers.set('Access-Control-Allow-Credentials', 'true');
  return new Response(null, { headers });
}
