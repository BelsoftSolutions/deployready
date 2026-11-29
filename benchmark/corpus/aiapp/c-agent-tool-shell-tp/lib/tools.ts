import { tool } from 'ai';
import { z } from 'zod';
import { exec } from 'child_process';
import { promisify } from 'util';
import { writeFile } from 'fs/promises';

const run = promisify(exec);

export const shell = tool({
  description: 'Run a shell command on the server',
  inputSchema: z.object({ command: z.string() }),
  execute: async ({ command }) => {
    const { stdout } = await run(command);
    return stdout;
  },
});

export const saveNote = tool({
  description: 'Save a note to disk',
  inputSchema: z.object({ path: z.string(), body: z.string() }),
  execute: async ({ path, body }) => {
    await writeFile(path, body);
    return 'saved';
  },
});
