/**
 * Names of imported helpers that, called at the top of a handler or server action, are almost certainly the caller check
 * (`requireAdmin()`, `assertAdmin(req)`, `checkAuth()`, `verifyToken()`, `getUser()`, `withAdmin(handler)`, `viewerFor(...)`).
 * We cannot always read the helper's body (it lives in a package or an alias path), so the name is the evidence: a route that
 * calls one is reported at most as info ("could not verify the guard"), never as a missing check.
 */
const GATE_WORD_RE = /auth|admin|session|guard|permission|role|user|verify|require|assert|protect|viewer|access|owner|member|tenant|staff|manager|principal|caller|identity/i;
/** Imported calls that carry a gate-like word but are data operations or lookups of other people. */
const NOT_GATE_RE = /^(?:create|delete|update|remove|insert|add|list|fetch|find|send|set|save|upsert|register|invite|ban|count|render|format|build|make|parse|map|to|load|seed|import|export|sync|reset)|^(?:get|list|find|fetch)(?:All)?(?:Users|Admins|Roles|Members|Sessions)\b|^(?:getAll|getMany)/i;

export function isGateName(name: string): boolean {
  return GATE_WORD_RE.test(name) && !NOT_GATE_RE.test(name);
}

/** Local names bound by `import ... from '<module>'` / `const x = require('<module>')` in a JS/TS source (any module, relative or alias). */
export function importedNames(src: string): Set<string> {
  const out = new Set<string>();
  const addList = (list: string, sep: RegExp): void => {
    for (const part of list.split(sep)) {
      const t = part.trim().replace(/^type\s+/, '');
      if (!t) continue;
      const ns = /\*\s*as\s+([\w$]+)/.exec(t);
      const alias = /\bas\s+([\w$]+)$/.exec(t);
      const plain = /^([\w$]+)$/.exec(t);
      const nm = ns?.[1] ?? alias?.[1] ?? plain?.[1];
      if (nm) out.add(nm);
    }
  };
  for (const m of src.matchAll(/\bimport\s+(?!type\s*\{)([\w$\s{},*]+?)\s+from\s+['"][^'"]+['"]/g)) addList(m[1]!, /[{},]/);
  for (const m of src.matchAll(/\b(?:const|let|var)\s+(?:([\w$]+)|\{([^}]*)\})\s*=\s*(?:await\s+)?require\(\s*['"][^'"]+['"]\s*\)/g)) {
    if (m[1]) out.add(m[1]);
    else addList(m[2] ?? '', /,/);
  }
  return out;
}

const HANDLER_START_RE = /\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|\bexport\s+(?:const|let)\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=/;
const FIRST_WORK_RE = /\.(?:from|insert|update|delete|upsert|create|createMany|updateMany|deleteMany|destroy|remove|save|execute|query|rpc)\s*\(|\b(?:prisma|db|supabaseAdmin|sql)\s*[.`(]|\bfetch\s*\(/;

/**
 * An imported helper with a gate-like name is called before the handler's first data operation (or wraps the handler itself:
 * `export const POST = withAdmin(async (req) => ...)`). `text` should already have strings and comments blanked.
 */
export function callsImportedGate(text: string, fullSource: string = text): boolean {
  const imported = importedNames(fullSource);
  if (imported.size === 0) return false;
  const start = Math.max(0, text.search(HANDLER_START_RE));
  const tail = text.slice(start);
  const work = tail.search(FIRST_WORK_RE);
  // the gate may be the very wrapper of the handler (`= withAdmin(async ...)`), which sits before any data call in the tail
  const region = work < 0 ? tail : tail.slice(0, work);
  const wide = start > 0 ? text.slice(0, start) + region : region;
  for (const m of wide.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)(?:\s*\.\s*([A-Za-z_$][\w$]*))?\s*\(/g)) {
    const name = m[2] ?? m[1]!;
    if (imported.has(m[1]!) && isGateName(name)) return true;
  }
  return false;
}
