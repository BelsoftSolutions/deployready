/**
 * How this user can start DeployReady again, so a printed next step works as typed. Run through
 * `npx` without an install, the bare `deployready` command does not exist on their PATH.
 */
export function selfCommand(dir: string = __dirname, env: NodeJS.ProcessEnv = process.env): string {
  if (/[\\/]_npx[\\/]/.test(dir)) return 'npx deployready@latest';
  if (env['npm_command'] === 'exec') return 'npx deployready'; // a project dependency started with npx
  return 'deployready';
}

/** Rewrite the `deployready <command>` hints inside one of our own messages (never scanned content). */
export function hint(message: string, self: string = selfCommand()): string {
  return message.replace(/(?<![\w@./#-]|npx |-y |-install )deployready (?=[a-z<-])/g, `${self} `);
}
