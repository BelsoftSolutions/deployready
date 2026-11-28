import OpenAI from 'openai';
import { Pinecone } from '@pinecone-database/pinecone';
import { auth } from '@/auth';
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const index = new Pinecone({ apiKey: process.env.PINECONE_API_KEY! }).index('docs');
const ratelimit = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(10, '1 m') });

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user) return new Response('Unauthorized', { status: 401 });
  await ratelimit.limit(session.user.id);
  const { question } = await req.json();
  const emb = await openai.embeddings.create({ model: 'text-embedding-3-small', input: question });
  const hits = await index.query({ vector: emb.data[0].embedding, topK: 5, includeMetadata: true });
  return Response.json(hits.matches);
}
