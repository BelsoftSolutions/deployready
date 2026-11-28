import { embed } from 'ai';
import { openai } from '@ai-sdk/openai';
import { auth } from '@/auth';
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';
import { sql } from '@/lib/db';

const ratelimit = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(10, '1 m') });

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user) return new Response('Unauthorized', { status: 401 });
  await ratelimit.limit(session.user.id);
  const { query } = await req.json();
  const { embedding } = await embed({ model: openai.embedding('text-embedding-3-small'), value: query });
  const rows = await sql.query('SELECT id, content FROM chunks ORDER BY embedding <=> $1 LIMIT 5', [JSON.stringify(embedding)]);
  return Response.json(rows);
}
