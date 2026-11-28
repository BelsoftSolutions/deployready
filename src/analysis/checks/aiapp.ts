/**
 * AI-app checks (0.7): apps that call LLMs. Rules run only in files that use an LLM SDK (or a local `openai`-style client module).
 *   llm-key-in-client, prompt-injection-system-prompt, llm-output-to-sink, agent-tool-dangerous-capability,
 *   rag-no-tenant-filter (file checks) and llm-route-no-auth-or-limit (project check: needs middleware context).
 */
import type { Finding } from '../../types';
import { pyUsesLlm } from '../aiapp/sdk';
import { scanJsFile } from '../aiapp/jsRules';
import { pyProjectProtection, pyRouteFindings, scanPyFile } from '../aiapp/pyRules';
import { AUTH_RE, LIMIT_RE, routeFindingsJs, type ProjectProtection } from '../aiapp/routes';
import type { CheckModule, FileCheck, ProjectCheck } from './types';

const JS_RE = /\.(?:[cm]?[jt]sx?)$/i;
const PY_RE = /\.py$/i;
const QUICK_JS_RE = /openai|anthropic|@ai-sdk|from\s+['"]ai['"]|require\(\s*['"]ai['"]|langchain|generative-ai|genai|mistral|groq|ollama|modelcontextprotocol|llm/i;

const jsCheck: FileCheck = {
  id: 'aiapp/js',
  appliesTo: (p) => JS_RE.test(p) && !/\.d\.ts$/.test(p),
  run: ({ relPath, source }) => (QUICK_JS_RE.test(source) ? scanJsFile(relPath, source) : []),
};

const pyCheck: FileCheck = {
  id: 'aiapp/py',
  appliesTo: (p) => PY_RE.test(p),
  run: ({ relPath, source }) => (pyUsesLlm(source) ? scanPyFile(relPath, source) : []),
};

const MIDDLEWARE_RE = /(?:^|\/)(?:src\/)?(?:middleware|proxy)\.[cm]?[jt]s$/;
const GLOBAL_USE_RE = /\b(?:app|server|api)\.use\(([^;]{0,240})/g;

function projectProtection(sources: ReadonlyMap<string, string>): { js: ProjectProtection; py: ProjectProtection } {
  const js: ProjectProtection = { auth: false, limit: false };
  const py: ProjectProtection = { auth: false, limit: false };
  for (const [rel, src] of sources) {
    if (MIDDLEWARE_RE.test(rel)) {
      if (AUTH_RE.test(src)) js.auth = true;
      if (LIMIT_RE.test(src)) js.limit = true;
    } else if (JS_RE.test(rel)) {
      for (const m of src.matchAll(GLOBAL_USE_RE)) {
        if (AUTH_RE.test(m[1] ?? '')) js.auth = true;
        if (LIMIT_RE.test(m[1] ?? '')) js.limit = true;
      }
    } else if (PY_RE.test(rel)) {
      const p = pyProjectProtection(src);
      if (p.auth) py.auth = true;
      if (p.limit) py.limit = true;
    }
  }
  return { js, py };
}

const routeCheck: ProjectCheck = {
  id: 'aiapp/routes',
  run: ({ sources }) => {
    const prot = projectProtection(sources);
    const out: Finding[] = [];
    for (const [rel, src] of sources) {
      try {
        if (JS_RE.test(rel) && !/\.d\.ts$/.test(rel) && QUICK_JS_RE.test(src)) out.push(...routeFindingsJs(rel, src, prot.js));
        else if (PY_RE.test(rel) && pyUsesLlm(src)) out.push(...pyRouteFindings(rel, src, prot.py));
      } catch {
        // one unparsable file must not stop the rule elsewhere
      }
    }
    return out;
  },
};

export const aiappChecks: CheckModule = { fileChecks: [jsCheck, pyCheck], projectChecks: [routeCheck] };
