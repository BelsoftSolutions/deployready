/**
 * Which directory the MCP server works on.
 *
 * Coding agents start stdio servers in different places: Claude Code uses the project folder, but a
 * global config (Cursor's ~/.cursor/mcp.json, Claude Desktop, Windsurf) often starts the server in
 * the home folder or "/". Scanning that would read every file the user has and look like a hang, so
 * the server never scans a home folder, a filesystem root, or a folder that contains the home folder.
 *
 * When it was started in one of those, it asks the client for its workspace roots (MCP `roots/list`,
 * supported by Claude Code, Cursor, VS Code and others) and uses the first safe local folder. The
 * root is chosen once, by the client the user runs, never by a tool argument.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fileURLToPath } from 'url';

function real(p: string): string {
  try {
    return fs.realpathSync(path.resolve(p));
  } catch {
    return path.resolve(p);
  }
}

function sameOrAncestor(dir: string, of: string): boolean {
  const rel = path.relative(dir, of);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/** Why `dir` must not be scanned as a project, or undefined when it is fine. */
export function unsafeRootReason(dir: string, home: string = os.homedir()): string | undefined {
  const d = real(dir);
  if (d === path.parse(d).root) return 'a filesystem root';
  if (home) {
    const h = real(home);
    if (d === h) return 'your home folder';
    if (sameOrAncestor(d, h)) return 'a folder that contains your home folder';
  }
  return undefined;
}

/** Actionable error for a tool call when no project folder is known. */
export function rootHelp(dir: string, reason: string): string {
  return [
    `DeployReady will not scan ${dir}: it is ${reason}, not a project, and scanning it would read every file in it.`,
    'Start the MCP server with your project folder instead:',
    '- Claude Code: run `claude mcp add deployready -- npx -y deployready@latest mcp` from inside the project (or add the project path at the end).',
    '- Cursor: in .cursor/mcp.json use "args": ["-y", "deployready@latest", "mcp", "${workspaceFolder}"].',
    '- Any other client: put the absolute project path last, e.g. "args": ["-y", "deployready@latest", "mcp", "/path/to/project"].',
    'Then restart the MCP server and call scan again. Setup guide: https://github.com/BelsoftSolutions/deployready/blob/main/docs/MCP.md',
  ].join('\n');
}

/** Local folders from a `roots/list` answer, in order, skipping anything that is not a safe directory. */
export function pickRoot(roots: { uri: string }[], home: string = os.homedir()): string | undefined {
  for (const r of roots) {
    if (typeof r?.uri !== 'string' || !r.uri.startsWith('file:')) continue;
    let p: string;
    try {
      p = fileURLToPath(r.uri);
    } catch {
      continue;
    }
    try {
      if (!fs.statSync(p).isDirectory()) continue;
    } catch {
      continue;
    }
    if (unsafeRootReason(p, home)) continue;
    return fs.realpathSync(p);
  }
  return undefined;
}
