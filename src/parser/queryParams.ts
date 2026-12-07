/**
 * Query-parameter discovery (0.8.2): record which `?name=` parameters a route
 * handler reads, so `policy init` can draft `GET /api/rate-limits?userId=:userId`
 * instead of a bare path that never exercises the object reference.
 *
 * Static and conservative: it looks only inside the handler's own region of the
 * file (the exported method function for a Next.js route file, the lines up to
 * the next route for a router file) for `searchParams.get('x')`, `req.query.x`,
 * `req.query['x']`, `const { x } = req.query` and `request.args.get('x')`.
 */
import * as path from 'path';
import type { Route } from '../types';
import { FileWalker, type WalkedFile } from '../utils/FileWalker';

const NAME = '[A-Za-z_][\\w-]{0,63}';
const PATTERNS: RegExp[] = [
  new RegExp(`searchParams\\??\\.get(?:All)?\\(\\s*['"\`](${NAME})['"\`]`, 'g'),
  new RegExp(`\\b(?:req|request|ctx|c)\\.query\\??\\.(${NAME})\\b`, 'g'),
  new RegExp(`\\b(?:req|request|ctx|c)\\.query\\[\\s*['"\`](${NAME})['"\`]\\s*\\]`, 'g'),
  new RegExp(`\\b(?:req|request|c)\\.(?:req\\.)?query\\(\\s*['"\`](${NAME})['"\`]`, 'g'),
  new RegExp(`\\brequest\\.args\\.get\\(\\s*['"\`](${NAME})['"\`]`, 'g'),
];
const DESTRUCTURE = /(?:const|let|var)\s*\{([^}]{1,400})\}\s*=\s*(?:await\s+)?(?:req|request|ctx)\.query\b/g;
const NOT_PARAMS = new Set(['get', 'getAll', 'has', 'entries', 'keys', 'values', 'toString', 'forEach', 'size']);
const MAX_PARAMS = 12;

export function queryParamsIn(text: string): string[] {
  const out = new Set<string>();
  for (const re of PATTERNS) for (const m of text.matchAll(re)) if (!NOT_PARAMS.has(m[1]!)) out.add(m[1]!);
  for (const m of text.matchAll(DESTRUCTURE)) {
    for (const part of m[1]!.split(',')) {
      const name = part.split(/[:=]/)[0]!.trim().replace(/^\.\.\./, '');
      if (/^[A-Za-z_][\w]*$/.test(name) && !part.trim().startsWith('...')) out.add(name);
    }
  }
  return [...out].slice(0, MAX_PARAMS);
}

/** The slice of a Next.js app route file that belongs to one HTTP method. */
function nextMethodRegion(text: string, method: string): string | null {
  const re = new RegExp(`export\\s+(?:async\\s+)?(?:function\\s+${method}\\b|const\\s+${method}\\s*=)`);
  const m = re.exec(text);
  if (!m) return null;
  const rest = text.slice(m.index + m[0].length);
  const next = /\nexport\s/.exec(rest);
  return next ? rest.slice(0, next.index) : rest;
}

/** Annotate routes (in place) with the query parameters their handler reads. */
export async function annotateQueryParams(routes: Route[], files: WalkedFile[]): Promise<void> {
  const byRel = new Map(files.map((f) => [f.relPath, f]));
  const byFile = new Map<string, Route[]>();
  for (const r of routes) {
    if (r.source === 'openapi' || r.source === 'trpc' || !/\.(?:[cm]?[jt]sx?|py)$/i.test(r.file)) continue;
    const list = byFile.get(r.file) ?? [];
    list.push(r);
    byFile.set(r.file, list);
  }
  for (const [file, list] of byFile) {
    const wf = byRel.get(file);
    if (!wf || wf.size > 512 * 1024) continue;
    let text: string;
    try {
      text = await FileWalker.read(wf);
    } catch {
      continue;
    }
    if (!/query|searchParams|request\.args/.test(text)) continue;
    const lines = text.split('\n');
    const isNextRoute = /^route\.[cm]?[jt]sx?$/.test(path.posix.basename(file));
    const sortedLines = [...new Set(list.map((r) => r.line ?? 0))].sort((a, b) => a - b);
    for (const r of list) {
      let region: string | null = null;
      if (isNextRoute) region = nextMethodRegion(text, r.method.toUpperCase()) ?? (list.length === 1 ? text : null);
      else if (r.line && sortedLines.length > 1) {
        const nextLine = sortedLines.find((l) => l > r.line!) ?? Math.min(lines.length + 1, r.line + 80);
        region = lines.slice(r.line - 1, nextLine - 1).join('\n');
      } else if (list.length === 1 || /(?:^|\/)pages\/api\//.test(file)) region = text;
      if (!region) continue;
      const params = queryParamsIn(region);
      if (params.length) r.queryParams = params;
    }
  }
}
