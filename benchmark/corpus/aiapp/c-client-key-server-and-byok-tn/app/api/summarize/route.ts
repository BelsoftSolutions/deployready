import { auth } from '@/auth';
import { openai } from '@/lib/openai';

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return new Response('Unauthorized', { status: 401 });
  const { text } = await req.json();
  const r = await openai.chat.completions.create({ model: 'gpt-4o-mini', max_tokens: 300, messages: [{ role: 'user', content: String(text).slice(0, 4000) }] });
  return Response.json({ summary: r.choices[0]?.message.content });
}
