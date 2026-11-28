import { generateObject } from 'ai';
import { openai } from '@ai-sdk/openai';
import { z } from 'zod';
import { pool } from './db';
import DOMPurify from 'isomorphic-dompurify';

export async function classify(ticketId: number, body: string) {
  const { object } = await generateObject({
    model: openai('gpt-4o-mini'),
    schema: z.object({ category: z.enum(['billing', 'bug', 'other']), summary: z.string() }),
    prompt: body,
    maxOutputTokens: 200,
  });
  await pool.query('UPDATE tickets SET category = $1, summary = $2 WHERE id = $3', [object.category, object.summary, ticketId]);
  return { html: DOMPurify.sanitize(object.summary) };
}
