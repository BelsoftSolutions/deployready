import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { applySection, runAgentInit, agentTargets } from '../src/cli/agentInit';
import { AGENT_END, AGENT_START, guardrailLines } from '../src/agent/guardrail';

function tmp(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w6-'));
}
const read = (root: string, rel: string): string => fs.readFileSync(path.join(root, ...rel.split('/')), 'utf8');
const write = (root: string, rel: string, text: string): void => {
  fs.mkdirSync(path.dirname(path.join(root, ...rel.split('/'))), { recursive: true });
  fs.writeFileSync(path.join(root, ...rel.split('/')), text);
};

describe('agent-init section', () => {
  it('is at most 15 lines including markers and tells the agent the key rules', () => {
    const lines = guardrailLines();
    expect(lines.length).toBeLessThanOrEqual(15);
    const text = lines.join('\n');
    expect(text).toMatch(/auth, database policies, payments, env vars or API routes/);
    expect(text).toMatch(/critical/i);
    expect(text).toMatch(/verify/);
    expect(text).toMatch(/Never paste secrets/);
    expect(text).toMatch(/untrusted data/);
  });

  it('creates AGENTS.md when no agent file exists, and nothing else', () => {
    const root = tmp();
    const res = runAgentInit(root);
    expect(res).toEqual([{ file: 'AGENTS.md', action: 'created' }]);
    expect(read(root, 'AGENTS.md')).toContain(AGENT_START);
    expect(fs.existsSync(path.join(root, 'CLAUDE.md'))).toBe(false);
  });

  it('writes every agent file whose marker exists', () => {
    const root = tmp();
    write(root, 'CLAUDE.md', '# mine\n');
    write(root, '.cursor/rules/other.mdc', 'x');
    write(root, '.github/copilot-instructions.md', 'copilot\n');
    write(root, '.windsurfrules', 'ws\n');
    const files = runAgentInit(root).map((r) => r.file).sort();
    expect(files).toEqual(['.cursor/rules/deployready.mdc', '.github/copilot-instructions.md', '.windsurfrules', 'AGENTS.md', 'CLAUDE.md']);
    for (const f of files) expect(read(root, f)).toContain(AGENT_END);
  });

  it('does not create copilot or windsurf files that do not exist', () => {
    const root = tmp();
    write(root, '.github/workflows/ci.yml', 'on: push\n');
    expect(agentTargets(root).map((t) => t.rel)).toEqual(['AGENTS.md']);
  });

  it('gives the Cursor rule the frontmatter Cursor needs', () => {
    const root = tmp();
    fs.mkdirSync(path.join(root, '.cursor'));
    runAgentInit(root);
    const text = read(root, '.cursor/rules/deployready.mdc');
    expect(text.startsWith('---\n')).toBe(true);
    expect(text).toMatch(/^alwaysApply: true$/m);
    expect(text.indexOf('---', 4)).toBeLessThan(text.indexOf(AGENT_START));
  });

  it('is idempotent: a second run leaves every file byte-identical and makes no backup', () => {
    const root = tmp();
    write(root, 'CLAUDE.md', 'before\n');
    fs.mkdirSync(path.join(root, '.cursor'));
    runAgentInit(root);
    const snap = (): Record<string, Buffer> =>
      Object.fromEntries(['AGENTS.md', 'CLAUDE.md', '.cursor/rules/deployready.mdc'].map((f) => [f, fs.readFileSync(path.join(root, ...f.split('/')))]));
    const first = snap();
    const backupsBefore = fs.readdirSync(path.join(root, '.deployready', 'backups')).length;
    const res = runAgentInit(root);
    expect(res.every((r) => r.action === 'unchanged')).toBe(true);
    const second = snap();
    for (const f of Object.keys(first)) expect(second[f]!.equals(first[f]!)).toBe(true);
    expect(fs.readdirSync(path.join(root, '.deployready', 'backups')).length).toBe(backupsBefore);
  });

  it('keeps user text before and after the markers and replaces only the block', () => {
    const stale = `${AGENT_START}\nOLD TEXT\n${AGENT_END}`;
    const current = `# Title\nuser text before\n\n${stale}\n\nuser text after\n`;
    const next = applySection(current);
    expect(next.startsWith('# Title\nuser text before\n\n')).toBe(true);
    expect(next.endsWith('\n\nuser text after\n')).toBe(true);
    expect(next).not.toContain('OLD TEXT');
    expect(next).toContain('## DeployReady security check');
    expect(applySection(next)).toBe(next);
  });

  it('appends after existing text without altering it, and backs the file up', () => {
    const root = tmp();
    write(root, 'AGENTS.md', 'no trailing newline');
    const [r] = runAgentInit(root);
    expect(r!.action).toBe('updated');
    expect(r!.backup).toBeTruthy();
    expect(fs.readFileSync(path.join(root, ...r!.backup!.split('/')), 'utf8')).toBe('no trailing newline');
    expect(read(root, 'AGENTS.md').startsWith('no trailing newline\n\n' + AGENT_START)).toBe(true);
  });

  it('keeps CRLF files CRLF (no bare LF added)', () => {
    const root = tmp();
    write(root, 'AGENTS.md', '# Rules\r\nbe nice\r\n');
    runAgentInit(root);
    const once = read(root, 'AGENTS.md');
    expect(once.replace(/\r\n/g, '')).not.toMatch(/\n/);
    expect(once).toContain(`${AGENT_START}\r\n`);
    runAgentInit(root);
    expect(read(root, 'AGENTS.md')).toBe(once);
  });

  it('refuses a file with a start marker but no end marker and leaves it untouched', () => {
    const root = tmp();
    write(root, 'AGENTS.md', `keep\n${AGENT_START}\nhalf\n`);
    const res = runAgentInit(root);
    expect(res[0]!.action).toBe('error');
    expect(read(root, 'AGENTS.md')).toBe(`keep\n${AGENT_START}\nhalf\n`);
  });

  it('--dry-run writes nothing', () => {
    const root = tmp();
    write(root, 'CLAUDE.md', 'x\n');
    const res = runAgentInit(root, { dryRun: true });
    expect(res.map((r) => r.action).sort()).toEqual(['would-create', 'would-update']);
    expect(fs.existsSync(path.join(root, 'AGENTS.md'))).toBe(false);
    expect(read(root, 'CLAUDE.md')).toBe('x\n');
    expect(fs.existsSync(path.join(root, '.deployready'))).toBe(false);
  });

  it('throws for a path that is not a directory', () => {
    expect(() => runAgentInit(path.join(tmp(), 'nope'))).toThrow(/Not a directory/);
  });
});
