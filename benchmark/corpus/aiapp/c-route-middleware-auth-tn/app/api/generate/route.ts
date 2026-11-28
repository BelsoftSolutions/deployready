import { generateText } from 'ai';
import { openai } from '@ai-sdk/openai';

export async function POST(req: Request) {
  const { prompt } = await req.json();
  const { text } = await generateText({ model: openai('gpt-4o-mini'), prompt: String(prompt).slice(0, 2000) });
  return Response.json({ text });
}
