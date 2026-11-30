const key = import.meta.env.VITE_OPENAI_API_KEY;
export async function ask(q: string) {
  return fetch('https://api.example.com/v1/chat', { headers: { Authorization: `Bearer ${key}` }, method: 'POST', body: q });
}
