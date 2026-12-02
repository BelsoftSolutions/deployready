/**
 * Handles the fix flow for a single finding:
 *  - autoFix: safe, deterministic fixes applied directly (with backup).
 *  - aiSuggest/applySuggestion: model proposes a snippet rewrite; the SHELL
 *    shows the diff and gets explicit approval before applySuggestion runs.
 *
 * Safety: only ONE file is touched per approved fix; FileEditor always backs up.
 */
import * as path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { parse } from '@babel/parser';
import { PARSER_PLUGINS } from './context';
import { FileEditor } from './FileEditor';
import type { Snippet } from './FileEditor';
import { LINE_FIXERS, fixLine } from './lineFixers';
import type { ModelRouter, FixSuggestion } from '../ai/ModelRouter';
import { hasDangerousControl } from '../utils/sanitize';
import { PLACEHOLDER } from '../utils/redact';
import type { Finding } from '../types';

export interface AutoFixResult {
  message: string;
  backup: string | null;
}

export interface AutoFixAllResult {
  finding: Finding;
  applied: boolean;
  message: string;
  backup: string | null;
}

export interface ApplyResult {
  applied: boolean;
  message: string;
  backup: string | null;
}

const JS_EXTENSIONS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);

const AUTO_FIXABLE = new Set(['env-not-ignored']);
const execFileP = promisify(execFile);

/** .gitignore lines that keep real env files and their backups out of git, while templates stay committable. */
export const ENV_IGNORE_LINES = ['.env', '.env.*', '.env.backup', '*.env.bak', '!.env.example', '!.env.template', '!.env.sample'];

/** Run git locally (arg array, no shell; fsmonitor off so a hostile repo config cannot run code). */
async function git(root: string, args: string[]): Promise<string> {
  const { stdout } = await execFileP('git', ['-c', 'core.fsmonitor=false', '-C', root, ...args], {
    timeout: 10000,
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0' },
  });
  return stdout;
}

/** Untrack `rel` (index only, the working copy stays). Returns a note, or null when git was not involved. */
async function untrackEnvFile(root: string, rel: string): Promise<string | null> {
  try {
    if ((await git(root, ['rev-parse', '--is-inside-work-tree'])).trim() !== 'true') return null;
    if (!(await git(root, ['ls-files', '--', rel])).trim()) return null;
  } catch {
    return null; // not a git work tree, or git is not installed
  }
  try {
    await git(root, ['rm', '--cached', '--quiet', '--', rel]);
    return `Ran \`git rm --cached -- ${rel}\` (the file on disk is untouched; commit the removal).`;
  } catch (err) {
    return `Could not untrack ${rel} (${(err as Error).message.split('\n')[0]}); run \`git rm --cached -- ${rel}\` yourself.`;
  }
}

export class FixManager {
  /**
   * True if this finding has a safe, deterministic auto-fix candidate.
   * Line-based fixers are optimistic: the exact line may still not match the
   * fixable shape (e.g. an env-var TLS variant), in which case `autoFix` throws
   * and the caller falls back to the AI diff path.
   */
  static autoFixable(finding: Finding): boolean {
    if (AUTO_FIXABLE.has(finding.rule)) return true;
    return finding.rule in LINE_FIXERS && Boolean(finding.file && finding.line);
  }

  /** Apply a safe deterministic fix. Throws if the rule isn't auto-fixable. */
  static async autoFix(finding: Finding, editor: FileEditor): Promise<AutoFixResult> {
    if (finding.rule === 'env-not-ignored') {
      const notes: string[] = [];
      let backup: string | null = null;
      const existing = editor.fileExists('.gitignore') ? await editor.read('.gitignore') : '';
      const have = new Set(existing.split(/\r?\n/).map((l) => l.trim()));
      if (ENV_IGNORE_LINES.filter((l) => !l.startsWith('!')).some((l) => !have.has(l))) {
        // Negations go last so they are not overridden by `.env.*`; repeating one that exists is harmless.
        backup = await editor.appendLine('.gitignore', ENV_IGNORE_LINES.join('\n'));
        notes.push('Added .env, .env.*, backup names and the !.env.example/.template negations to .gitignore.');
      }
      if (finding.file) {
        const untracked = await untrackEnvFile(editor.root, finding.file);
        if (untracked) notes.push(untracked);
      }
      notes.push('Secrets already committed stay in git history: purge it and rotate every secret the file held.');
      return { message: notes.join(' '), backup };
    }

    if (finding.rule in LINE_FIXERS) {
      if (!finding.file || !finding.line) {
        throw new Error(`Rule "${finding.rule}" needs a file+line to auto-fix.`);
      }
      const lines = (await editor.read(finding.file)).replace(/^\uFEFF/, '').split(/\r?\n/);
      const original = lines[finding.line - 1];
      if (original === undefined) throw new Error(`Line ${finding.line} not found in ${finding.file}.`);
      const fixed = fixLine(finding.rule, original);
      if (fixed === null) {
        throw new Error(`Could not safely auto-fix this occurrence of "${finding.rule}" — try \`fix\` for an AI diff.`);
      }
      const backup = await editor.replaceLines(finding.file, finding.line, finding.line, fixed);
      return { message: `Applied a safe fix to ${finding.file}:${finding.line}.`, backup };
    }

    throw new Error(`No automatic fix available for rule "${finding.rule}".`);
  }

  /**
   * Apply every deterministic fix in `findings` in one pass. Each edit is independent: a fixer
   * that can't safely rewrite its line is reported as skipped and never aborts the others.
   * Line fixers replace exactly one line with one line, so line numbers stay valid across edits.
   */
  static async autoFixAll(findings: Finding[], editor: FileEditor): Promise<AutoFixAllResult[]> {
    const results: AutoFixAllResult[] = [];
    for (const finding of findings) {
      if (!FixManager.autoFixable(finding)) continue;
      try {
        const res = await FixManager.autoFix(finding, editor);
        results.push({ finding, applied: true, message: res.message, backup: res.backup });
      } catch (err) {
        results.push({ finding, applied: false, message: (err as Error).message, backup: null });
      }
    }
    return results;
  }

  /** True if we can attempt an AI fix (finding points at a concrete file+line). */
  static aiFixable(finding: Finding): boolean {
    return Boolean(finding.file && finding.line);
  }

  /** Read the enclosing unit (plus read-only imports) around the finding for an AI rewrite. */
  static async snippetFor(finding: Finding, editor: FileEditor): Promise<Snippet> {
    if (!finding.file || !finding.line) throw new Error('This finding has no file/line to fix.');
    return editor.fixContext(finding.file, finding.line);
  }

  /** Ask the model for a corrected snippet (sends the redacted snippet). */
  static async aiSuggest(finding: Finding, snippet: Snippet, router: ModelRouter): Promise<FixSuggestion> {
    return router.suggestFix(finding, snippet.text, snippet.imports);
  }

  /**
   * Apply an approved suggestion to disk (backs up first). Nothing is written, and
   * no backup is left behind, if the range is invalid, the replacement is empty, or
   * a JS/TS result no longer parses.
   */
  static async applySuggestion(
    finding: Finding,
    snippet: Snippet,
    newCode: string,
    editor: FileEditor,
  ): Promise<ApplyResult> {
    if (!finding.file) throw new Error('This finding has no file to write.');
    const reject = (message: string): ApplyResult => ({ applied: false, message: `Fix not applied: ${message}`, backup: null });

    if (hasDangerousControl(newCode)) {
      return reject('the proposed code contains control or terminal escape characters.');
    }

    // The model only ever saw a redacted snippet. If it copied a redaction marker back,
    // applying it would overwrite the user's real value with the placeholder text.
    if (newCode.includes(PLACEHOLDER)) {
      return reject(`the proposed code contains the redaction marker ${PLACEHOLDER} (the model saw a redacted value). Apply this part by hand.`);
    }

    let preview;
    try {
      preview = await editor.previewReplaceLines(finding.file, snippet.startLine, snippet.endLine, newCode);
    } catch (err) {
      return reject((err as Error).message);
    }

    if (!newCode.trim() && preview.replaced.trim()) {
      return reject('the proposed replacement is empty, which would delete code.');
    }

    const ext = path.extname(finding.file).toLowerCase();
    let note: string;
    if (JS_EXTENSIONS.has(ext)) {
      if (!parses(preview.original)) {
        note = 'Not syntax-checked: the original file already has syntax errors.';
      } else {
        const error = parseError(preview.updated);
        if (error) {
          return reject(`the change would introduce a syntax error in ${finding.file} (${error}). The file is unchanged.`);
        }
        note = 'Syntax check passed.';
      }
    } else {
      note = `Not syntax-checked: no parser is available for ${ext || 'this'} files, review the change yourself.`;
    }

    const backup = await editor.replaceLines(finding.file, snippet.startLine, snippet.endLine, newCode);
    return { applied: true, message: `Applied. ${note}`, backup };
  }
}

function parseError(source: string): string | null {
  try {
    parse(source.replace(/^\uFEFF/, ''), { sourceType: 'unambiguous', plugins: PARSER_PLUGINS });
    return null;
  } catch (err) {
    return (err as Error).message;
  }
}

function parses(source: string): boolean {
  return parseError(source) === null;
}
