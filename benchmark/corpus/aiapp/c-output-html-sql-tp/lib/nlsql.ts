import { generateText } from 'ai';
import { openai } from '@ai-sdk/openai';
import { pool } from './db';

export async function askDatabase(question: string) {
  const { text } = await generateText({
    model: openai('gpt-4o'),
    prompt: `Write one Postgres query that answers: ${question}`,
    maxOutputTokens: 300,
  });
  const result = await pool.query(text);
  return result.rows;
}
