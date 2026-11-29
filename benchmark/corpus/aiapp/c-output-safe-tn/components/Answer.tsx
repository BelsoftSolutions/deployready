import { generateText } from 'ai';
import { openai } from '@ai-sdk/openai';
import ReactMarkdown from 'react-markdown';

export default async function Answer({ question }: { question: string }) {
  const { text } = await generateText({ model: openai('gpt-4o-mini'), prompt: question, maxOutputTokens: 400 });
  return <ReactMarkdown>{text}</ReactMarkdown>;
}
