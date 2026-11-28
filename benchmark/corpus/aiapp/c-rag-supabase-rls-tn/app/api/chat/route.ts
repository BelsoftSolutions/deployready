import OpenAI from 'openai';
import { createRouteHandlerClient } from '@supabase/auth-helpers-nextjs';
import { cookies } from 'next/headers';
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const ratelimit = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(10, '1 m') });

export async function POST(req: Request) {
  const supabase = createRouteHandlerClient({ cookies });
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response('Unauthorized', { status: 401 });
  await ratelimit.limit(user.id);
  const { question } = await req.json();
  const emb = await openai.embeddings.create({ model: 'text-embedding-3-small', input: question });
  const { data } = await supabase.rpc('match_documents', { query_embedding: emb.data[0].embedding, match_count: 5 });
  return Response.json(data);
}
