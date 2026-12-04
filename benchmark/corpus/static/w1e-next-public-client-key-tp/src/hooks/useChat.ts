export async function ask(prompt: string) {
  const key = import.meta.env.VITE_OPENAI_API_KEY;
  const other = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;
  return fetch('/v1/chat', { headers: { Authorization: 'Bearer ' + key + other }, method: 'POST', body: prompt });
}
