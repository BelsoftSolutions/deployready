import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';
import type { Finding } from '../src/types';

/** Write `files` (relative path -> content) into a fresh temp project with a .gitignore for .env and scan it. */
export async function scanFiles(files: Record<string, string>, gitignore = '.env\n'): Promise<Finding[]> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'w2-'));
  if (gitignore) fs.writeFileSync(path.join(dir, '.gitignore'), gitignore);
  for (const [name, content] of Object.entries(files)) {
    const abs = path.join(dir, ...name.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return VulnerabilityDetector.scan(dir);
}

/** Like scanFiles, but turns the folder into a git repo that tracks every file. */
export async function scanTrackedFiles(files: Record<string, string>): Promise<Finding[]> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'w2git-'));
  for (const [name, content] of Object.entries(files)) {
    const abs = path.join(dir, ...name.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], { cwd: dir, stdio: 'ignore' });
  git('init', '-q');
  git('add', '-f', '.');
  git('commit', '-q', '-m', 'init');
  return VulnerabilityDetector.scan(dir);
}

export function byRule(findings: Finding[], rule: string): Finding[] {
  return findings.filter((f) => f.rule === rule);
}
