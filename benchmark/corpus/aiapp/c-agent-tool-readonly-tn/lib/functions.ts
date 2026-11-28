import OpenAI from 'openai';
import { pool } from './db';

export const tools: OpenAI.Chat.Completions.ChatCompletionTool[] = [
  { type: 'function', function: { name: 'get_order', description: 'Look up an order', parameters: { type: 'object', properties: { id: { type: 'string' } } } } },
  { type: 'function', function: { name: 'get_rates', description: 'Exchange rates', parameters: { type: 'object', properties: { base: { type: 'string' } } } } },
];

export const handlers: Record<string, (args: any) => Promise<unknown>> = {
  get_order: async (args) => {
    const r = await pool.query('SELECT id, status, total FROM orders WHERE id = $1', [args.id]);
    return r.rows[0];
  },
  get_rates: async (args) => {
    const r = await fetch(`https://api.exchangerate.host/latest?base=${encodeURIComponent(args.base)}`);
    return r.json();
  },
};
