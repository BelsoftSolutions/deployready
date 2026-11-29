import OpenAI from 'openai';
import { runReadOnly } from './db';

const client = new OpenAI();

export async function answer(question: string) {
  const completion = await client.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: [{ role: 'user', content: `Write one SQL statement for: ${question}` }],
  });
  const sqlText = completion.choices[0].message.content ?? '';
  return runReadOnly(sqlText);
}
