import { tool } from 'ai';
import { z } from 'zod';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { writeFile } from 'fs/promises';

const run = promisify(execFile);
const ALLOWED_COMMANDS = new Set(['uptime', 'df']);

export const weather = tool({
  description: 'Current weather for a city',
  inputSchema: z.object({ city: z.string() }),
  execute: async ({ city }) => {
    const r = await fetch(`https://api.open-meteo.com/v1/forecast?q=${encodeURIComponent(city)}`);
    return r.json();
  },
});

export const sysinfo = tool({
  description: 'Run a whitelisted diagnostic command',
  inputSchema: z.object({ command: z.enum(['uptime', 'df']) }),
  execute: async ({ command }) => {
    if (!ALLOWED_COMMANDS.has(command)) throw new Error('command not allowed');
    const { stdout } = await run(command, []);
    return stdout;
  },
});

export const saveNote = tool({
  description: 'Save a note (the user must approve each call)',
  inputSchema: z.object({ name: z.string(), body: z.string() }),
  needsApproval: true,
  execute: async ({ name, body }) => {
    await writeFile(`/var/notes/${name}.txt`, body);
    return 'saved';
  },
});
