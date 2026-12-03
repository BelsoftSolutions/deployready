Deno.serve(async () => {
  const key = Deno.env.get('OPENAI_API_KEY');
  return new Response(JSON.stringify({ key }), { headers: { 'Content-Type': 'application/json' } });
});
