import { streamText } from 'ai';
import { openai } from '@ai-sdk/openai';
import { auth } from '@/auth';
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const ratelimit = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(10, '1 m') });

const PERSONAS: Record<string, string> = {
  friendly: 'You are a friendly assistant.',
  formal: 'You are a formal assistant.',
};

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user) return new Response('Unauthorized', { status: 401 });
  const { success } = await ratelimit.limit(session.user.id);
  if (!success) return new Response('Too many requests', { status: 429 });

  const { messages, persona } = await req.json();
  const system = PERSONAS[persona as string] ?? PERSONAS.friendly;
  const result = streamText({
    model: openai('gpt-4o-mini'),
    system,
    messages: [...messages, { role: 'user', content: `Note from the page: ${new URL(req.url).searchParams.get('q')}` }],
    maxOutputTokens: 500,
  });
  return result.toDataStreamResponse();
}
