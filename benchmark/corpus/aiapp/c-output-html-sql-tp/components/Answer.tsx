import { generateText } from 'ai';
import { openai } from '@ai-sdk/openai';

export default async function Answer({ question }: { question: string }) {
  const { text } = await generateText({ model: openai('gpt-4o-mini'), prompt: question, maxOutputTokens: 400 });
  return <div className="answer" dangerouslySetInnerHTML={{ __html: text }} />;
}
