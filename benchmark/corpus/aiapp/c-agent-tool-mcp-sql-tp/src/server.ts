import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { pool } from './db';

const server = new McpServer({ name: 'db-tools', version: '1.0.0' });

server.tool('run_sql', 'Run any SQL statement', { sql: z.string() }, async ({ sql }) => {
  const result = await pool.query(sql);
  return { content: [{ type: 'text', text: JSON.stringify(result.rows) }] };
});

server.tool('fetch_page', 'Download a page', { url: z.string() }, async ({ url }) => {
  const r = await fetch(url);
  return { content: [{ type: 'text', text: await r.text() }] };
});
