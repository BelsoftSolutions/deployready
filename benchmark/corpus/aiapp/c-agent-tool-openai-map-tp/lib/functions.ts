import OpenAI from 'openai';
import fs from 'node:fs/promises';
import { pool } from './db';

export const tools: OpenAI.Chat.Completions.ChatCompletionTool[] = [
  { type: 'function', function: { name: 'delete_file', description: 'Delete a file', parameters: { type: 'object', properties: { path: { type: 'string' } } } } },
  { type: 'function', function: { name: 'query_db', description: 'Run SQL', parameters: { type: 'object', properties: { sql: { type: 'string' } } } } },
];

export const handlers: Record<string, (args: any) => Promise<unknown>> = {
  delete_file: async (args) => {
    await fs.unlink(args.path);
    return 'deleted';
  },
  query_db: async (args) => {
    const r = await pool.query(args.sql);
    return r.rows;
  },
};
