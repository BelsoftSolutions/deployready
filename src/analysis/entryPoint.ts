/**
 * Is a file reachable from a request, or is it a script somebody runs by hand? Used before a finding is lowered on the
 * strength of a file or folder name: a name alone never proves that nothing on the web reaches the code.
 */
import { isTestPath } from '../utils/pathContext';

/** Folders and file names that frameworks serve to the web. */
const HANDLER_PATH_RE =
  /(?:^|\/)(?:pages\/api|app\/(?:[^/]+\/)*api|server\/(?:api|routes|middleware)|supabase\/functions|netlify\/functions)\/|(?:^|\/)app\/(?:[^/]+\/)*route\.[cm]?[jt]s$|(?:^|\/)\+server\.[cm]?[jt]s$|^api\//i;

/** Route registrations and handler exports (Express, Fastify, Hono, Next.js, Deno, Lambda, Flask, FastAPI). */
const HANDLER_CODE_RE =
  /\b(?:app|router|server|fastify|api|route|routes|hono)\s*\.\s*(?:get|post|put|patch|delete|all|use|route)\s*\(\s*['"`/]|\bDeno\.serve\s*\(|\bexport\s+(?:async\s+)?(?:function|const)\s+(?:GET|POST|PUT|PATCH|DELETE|handler)\b|\bexports\.handler\s*=|\bexport\s+default\s+(?:async\s+)?(?:function\s*\w*\s*)?\(\s*_?(?:req|request)\b|^\s*@\w+\.(?:route|get|post|put|patch|delete|websocket)\s*\(/m;

/** A read of the incoming request. */
const REQUEST_INPUT_RE =
  /\b(?:req|request|ctx|ctx\.request|c\.req)\.(?:query|body|params|headers|cookies|param|json|text|formData|args|form|values|data|GET|POST|get_json|query_params|path_params|nextUrl|url)\b|\bevent\.(?:queryStringParameters|pathParameters|body)\b|\bsearchParams\b/;

export function isRequestHandler(relPath: string, source: string): boolean {
  return HANDLER_PATH_RE.test(relPath.replace(/\\/g, '/')) || HANDLER_CODE_RE.test(source) || REQUEST_INPUT_RE.test(source);
}

const CLI_ENTRY_RE = /^#!|\bprocess\.argv\[1\]|\brequire\.main\s*===?\s*module\b|\bimport\.meta\.main\b|__name__\s*==\s*['"]__main__['"]/;
const JS_EXPORT_RE = /^\s*export\s|\bmodule\.exports\b|\bexports\.\w+\s*=/m;

/**
 * A script run by hand: it has a command-line entry point (or exports nothing), and no shipped code imports it.
 * Imports from tests do not count.
 */
export function isStandaloneScript(relPath: string, sources: Map<string, string>): boolean {
  const source = sources.get(relPath);
  if (source === undefined) return false;
  const python = /\.py$/i.test(relPath);
  if (!CLI_ENTRY_RE.test(source) && (python ? /^\s*(?:async\s+)?def\s/m.test(source) : JS_EXPORT_RE.test(source))) return false;
  const name = relPath.replace(/\\/g, '/').split('/').pop()!.replace(/\.\w+$/, '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const imported = python
    ? new RegExp(`^\\s*(?:from\\s+[\\w.]*\\b${name}\\s+import\\b|(?:from\\s+[\\w.]+\\s+)?import\\s+[^\\n#]*\\b${name}\\b)`, 'm')
    : new RegExp(`(?:\\bfrom\\s*|\\bimport\\s*\\(?\\s*|\\brequire\\s*\\(\\s*)['"\`][^'"\`\\n]*(?<![\\w-])${name}(?:\\.[cm]?[jt]s)?['"\`]`);
  for (const [other, src] of sources) {
    if (other !== relPath && !isTestPath(other) && imported.test(src)) return false;
  }
  return true;
}
