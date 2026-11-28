import { streamText } from 'ai';
import { openai } from '@ai-sdk/openai';
import { auth } from '@/auth';
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const ratelimit = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(10, '1 m') });

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user) return new Response('Unauthorized', { status: 401 });
  const { success } = await ratelimit.limit(session.user.id);
  if (!success) return new Response('Too many requests', { status: 429 });

  const { messages, persona } = await req.json();
  const result = streamText({
    model: openai('gpt-4o-mini'),
    system: `You are a helpful assistant. Adopt this persona: ${persona}`,
    messages,
    maxOutputTokens: 500,
  });
  return result.toDataStreamResponse();
}
