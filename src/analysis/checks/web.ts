/**
 * web checks (0.7): SSRF, open redirect, reflected CORS origin, NoSQL injection, JWT decode-as-auth,
 * server actions without auth, unscoped list queries. JS/TS via AST, Python via line logic (see src/analysis/web).
 */
import type { CheckModule, FileCheck, ProjectCheck } from './types';
import type { Finding } from '../../types';
import { isJsPath } from '../web/taint';
import { ssrfJs, ssrfPython } from '../web/ssrf';
import { projectPyRedirectSanitizers, redirectJs, redirectPython } from '../web/redirect';
import { corsJs } from '../web/cors';
import { jwtJs } from '../web/jwt';
import { serverActionJs } from '../web/serverAction';
import { nosqlJs, projectSanitizesMongo, projectUsesMongo } from '../web/nosql';
import { unscopedJs, unscopedPython } from '../web/unscoped';

const isPy = (p: string): boolean => /\.py$/i.test(p);
const isCode = (p: string): boolean => isJsPath(p) || isPy(p);

const fileChecks: FileCheck[] = [
  {
    id: 'web/ssrf',
    appliesTo: isCode,
    run: ({ relPath, source, lines }): Finding[] => (isPy(relPath) ? ssrfPython(relPath, source, lines) : ssrfJs(relPath, source)),
  },
  {
    id: 'web/open-redirect',
    // Python runs as a project check (below) so a sanitiser defined in another module is recognised.
    appliesTo: isJsPath,
    run: ({ relPath, source }): Finding[] => redirectJs(relPath, source),
  },
  { id: 'web/cors-reflected-origin', appliesTo: isJsPath, run: ({ relPath, source }) => corsJs(relPath, source) },
  { id: 'web/jwt-decode-as-auth', appliesTo: isJsPath, run: ({ relPath, source }) => jwtJs(relPath, source) },
  { id: 'web/server-action-no-auth', appliesTo: isJsPath, run: ({ relPath, source }) => serverActionJs(relPath, source) },
];

const projectChecks: ProjectCheck[] = [
  {
    id: 'web/open-redirect-python',
    run: ({ sources }): Finding[] => {
      const out: Finding[] = [];
      let sanitizers: Set<string> | null = null;
      for (const [relPath, source] of sources) {
        if (!isPy(relPath) || !/redirect|Redirect/.test(source)) continue;
        sanitizers ??= projectPyRedirectSanitizers(sources);
        out.push(...redirectPython(relPath, source, source.split(/\r?\n/), sanitizers));
      }
      return out;
    },
  },
  {
    id: 'web/nosql-injection',
    run: ({ sources }): Finding[] => {
      const ctx = { mongo: projectUsesMongo(sources), sanitized: projectSanitizesMongo(sources) };
      const out: Finding[] = [];
      for (const [relPath, source] of sources) if (isJsPath(relPath)) out.push(...nosqlJs(relPath, source, ctx));
      return out;
    },
  },
  {
    id: 'web/unscoped-list-query',
    run: ({ sources }): Finding[] => {
      const out: Finding[] = [];
      for (const [relPath, source] of sources) {
        if (isJsPath(relPath)) out.push(...unscopedJs(relPath, source, { sources }));
        else if (isPy(relPath)) out.push(...unscopedPython(relPath, source, source.split(/\r?\n/), { sources }));
      }
      return collapseUnscoped(out);
    },
  },
];

/** One finding per project: a data model with many list routes must not outweigh everything else in the report. */
function collapseUnscoped(hits: Finding[]): Finding[] {
  if (hits.length <= 1) return hits;
  const [first, ...rest] = hits;
  const where = hits.slice(0, 3).map((f) => `${f.file}:${f.line ?? 1}`).join(', ');
  return [
    {
      ...first!,
      description: `${first!.description} The same pattern appears on ${hits.length} endpoints in this project (first three: ${where}${rest.length > 3 ? `, and ${hits.length - 3} more` : ''}).`,
    },
  ];
}

export const webChecks: CheckModule = { fileChecks, projectChecks };
