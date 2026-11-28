/** Python (FastAPI / Flask / Django) Stripe analyzers: careful line logic with comment, docstring and string awareness. */
import { AMOUNT, IDEMPOTENCY, PARSED_BODY, REDIRECT, UNVERIFIED, type RawHit } from './common';

interface PyFn {
  name: string;
  start: number; // 0-based index of the `def` line
  end: number; // last body line (inclusive)
  decorators: string;
  params: { name: string; rest: string }[];
  route: boolean;
  routePath: string;
}

const NOT_USER_PARAMS = new Set(['self', 'cls', 'request', 'response', 'db', 'session', 'background_tasks', 'current_user', 'user', 'settings', 'stripe', 'client']);
const CONVERSIONS = new Set(['int', 'float', 'round', 'abs', 'Decimal', 'str']);
const KEYWORDS = new Set(['if', 'else', 'and', 'or', 'not', 'in', 'is', 'None', 'True', 'False', 'await', 'for', 'lambda']);

/** Blank out comments, string-free docstrings and keep line numbers stable. */
function cleanLines(lines: string[]): string[] {
  const out: string[] = [];
  let doc: string | null = null;
  for (const raw of lines) {
    let line = raw;
    if (doc) {
      const idx = line.indexOf(doc);
      if (idx < 0) {
        out.push('');
        continue;
      }
      line = ' '.repeat(idx + 3) + line.slice(idx + 3);
      doc = null;
    }
    // strip a trailing # comment outside quotes, and open a docstring when one starts
    let res = '';
    let q: string | null = null;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (q) {
        res += ch;
        if (ch === '\\') {
          res += line[++i] ?? '';
        } else if (line.startsWith(q, i)) {
          if (q.length === 3) res += line.slice(i + 1, i + 3);
          i += q.length - 1;
          q = null;
        }
        continue;
      }
      if (ch === '#') break;
      if (ch === '"' || ch === "'") {
        const triple = line.startsWith(ch.repeat(3), i);
        q = triple ? ch.repeat(3) : ch;
        res += triple ? ch.repeat(3) : ch;
        if (triple) i += 2;
        continue;
      }
      res += ch;
    }
    if (q && q.length === 3) {
      doc = q;
      // keep text before the docstring only
      const pos = res.indexOf(q);
      res = res.slice(0, pos);
    }
    out.push(res);
  }
  return out;
}

const L = (a: string[], i: number): string => a[i] ?? '';

function indentOf(s: string): number {
  return s.length - s.trimStart().length;
}

function parseFns(clean: string[]): PyFn[] {
  const fns: PyFn[] = [];
  for (let i = 0; i < clean.length; i++) {
    const m = /^(\s*)(?:async\s+)?def\s+(\w+)\s*\(/.exec(L(clean, i));
    if (!m) continue;
    const indent = (m[1] ?? '').length;
    let sig = L(clean, i);
    let j = i;
    let depth = 0;
    for (;;) {
      for (const ch of L(clean, j)) depth += ch === '(' ? 1 : ch === ')' ? -1 : 0;
      if (depth <= 0 || j + 1 >= clean.length || j - i > 30) break;
      j++;
      sig += ' ' + L(clean, j).trim();
    }
    let end = j;
    for (let k = j + 1; k < clean.length; k++) {
      if (L(clean, k).trim() === '') continue;
      if (indentOf(L(clean, k)) <= indent) break;
      end = k;
    }
    const dec: string[] = [];
    for (let k = i - 1; k >= 0 && /^\s*@/.test(L(clean, k)); k--) dec.unshift(L(clean, k).trim());
    const inner = sig.slice(sig.indexOf('(') + 1);
    const closeIdx = lastTopLevelClose(inner);
    const paramText = inner.slice(0, closeIdx);
    const params = splitTop(paramText).map((p) => {
      const t = p.trim().replace(/^\*+/, '');
      const nm = /^(\w+)/.exec(t);
      return { name: nm ? (nm[1] ?? '') : '', rest: t.slice(nm ? (nm[1] ?? '').length : 0) };
    }).filter((p) => p.name);
    const decText = dec.join('\n');
    const route = /@\s*[\w.]+\.(?:get|post|put|patch|delete|route|api_route)\s*\(/.test(decText);
    const rp = /\(\s*[rbf]?["']([^"']*)["']/.exec(decText);
    fns.push({ name: m[2] ?? '', start: i, end, decorators: decText, params, route, routePath: rp ? (rp[1] ?? '') : '' });
  }
  return fns;
}

function lastTopLevelClose(s: string): number {
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    if ('([{'.includes(s[i] ?? '')) depth++;
    else if (')]}'.includes(s[i] ?? '')) {
      if (depth === 0) return i;
      depth--;
    }
  }
  return s.length;
}

function splitTop(s: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  let q: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (q) {
      cur += ch;
      if (ch === '\\') cur += s[++i] ?? '';
      else if (ch === q) q = null;
      continue;
    }
    if (ch === '"' || ch === "'") q = ch;
    if ('([{'.includes(ch ?? '')) depth++;
    if (')]}'.includes(ch ?? '')) depth--;
    if (ch === ',' && depth === 0) {
      out.push(cur);
      cur = '';
    } else cur += ch;
  }
  if (cur.trim()) out.push(cur);
  return out;
}

/** Text of a call's argument list starting at the `(` at `open` (in the joined text). */
function balanced(text: string, open: number): string {
  let depth = 0;
  let q: string | null = null;
  for (let i = open; i < text.length; i++) {
    const ch = text[i];
    if (q) {
      if (ch === '\\') i++;
      else if (ch === q) q = null;
      continue;
    }
    if (ch === '"' || ch === "'") q = ch;
    else if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') {
      depth--;
      if (depth === 0) return text.slice(open + 1, i);
    }
  }
  return text.slice(open + 1);
}


/** Text of an argument value: from `rest` up to the next top-level comma or the closing bracket of the call. */
function valueAfter(rest: string): string {
  let depth = 0;
  let end = rest.length;
  for (let i = 0; i < rest.length; i++) {
    const ch = rest[i] ?? '';
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) {
      if (depth === 0) {
        end = i;
        break;
      }
      depth--;
    } else if (ch === ',' && depth === 0) {
      end = i;
      break;
    }
  }
  return rest.slice(0, end).trim();
}

function stripStrings(s: string): string {
  return s.replace(/f?(["'])(?:\\.|(?!\1).)*\1/g, '""');
}

function isTaintedToken(tok: string, names: Set<string>): boolean {
  const root = tok.split('.')[0] ?? '';
  return names.has(root) || (root === 'request' && tok.includes('.'));
}

/** Expression is (built only from) request input: tainted tokens plus literals and operators, no server-side operand. */
function pyTainted(expr: string, names: Set<string>): boolean {
  const toks = stripStrings(expr).match(/[A-Za-z_][\w.]*/g) ?? [];
  let tainted = false;
  for (const t of toks) {
    if (KEYWORDS.has(t) || CONVERSIONS.has(t)) continue;
    if (t === 'max' || t === 'min') return false;
    if (isTaintedToken(t, names)) tainted = true;
    else return false;
  }
  return tainted;
}

function taintNames(fn: PyFn | undefined, clean: string[]): Set<string> {
  const names = new Set<string>();
  if (!fn) return names;
  if (fn.route) {
    for (const p of fn.params) {
      if (NOT_USER_PARAMS.has(p.name) || /Depends|Security|Request\b|Response\b|Session\b/.test(p.rest)) continue;
      names.add(p.name);
    }
  }
  const body = clean.slice(fn.start, fn.end + 1);
  for (let pass = 0; pass < 3; pass++) {
    for (const line of body) {
      const m = /^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*=(?!=)\s*(.+)$/.exec(line);
      if (!m) continue;
      let rhs = (m[2] ?? '').trim().replace(/^await\s+/, '');
      const conv = /^(?:int|float|str|round|abs|Decimal)\((.*)\)$/.exec(rhs);
      if (conv) rhs = (conv[1] ?? '').trim();
      const chain = /^([A-Za-z_]\w*)((?:\.\w+(?:\([^()]*\))?|\[[^\]]*\])*)$/.exec(rhs);
      if (chain && (chain[2] ? isTaintedToken(chain[1] + chain[2].replace(/\([^()]*\)|\[[^\]]*\]/g, ''), names) || (chain[1] === 'request') : false)) {
        for (const n of (m[1] ?? '').split(',')) names.add(n.trim());
      } else if (/^request\./.test(rhs) && /^[\w.()"'\[\], ]+$/.test(rhs) && !/[+*/]/.test(rhs)) {
        for (const n of (m[1] ?? '').split(',')) names.add(n.trim());
      }
    }
  }
  return names;
}

function fnAt(fns: PyFn[], idx: number): PyFn | undefined {
  let best: PyFn | undefined;
  for (const f of fns) if (idx >= f.start && idx <= f.end && (!best || f.start >= best.start)) best = f;
  return best;
}

export function analyzePy(relPath: string, lines: string[]): RawHit[] {
  if (!lines.some((l) => /stripe/i.test(l))) return [];
  const clean = cleanLines(lines);
  const text = clean.join('\n');
  if (!/stripe/i.test(text)) return [];
  const offsets: number[] = [];
  let acc = 0;
  for (const l of clean) {
    offsets.push(acc);
    acc += l.length + 1;
  }
  const lineOfOffset = (o: number): number => {
    let lo = 0;
    let hi = offsets.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if ((offsets[mid] ?? 0) <= o) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
  const fns = parseFns(clean);
  const hits: RawHit[] = [];
  const routeFile = fns.some((f) => f.route) || /(?:^|\/)(?:api|routes|views)\//.test(relPath);

  // 1. Webhook without signature verification ------------------------------------------------------
  const verified = /construct_event|compare_digest|\bhmac\b|verify_?\w*(?:signature|webhook|event)|(?:validate|check)_?\w*signature/i.test(text);
  const eventNames = /["'](?:checkout\.session|invoice|customer\.subscription|payment_intent|charge)\.[a-z_.]+["']/.test(text);
  if (!verified) {
    for (const f of fns) {
      if (!f.route) continue;
      const body = clean.slice(f.start, f.end + 1).join('\n');
      const isHook = /webhook/i.test(f.routePath) || /webhook/i.test(f.name) || /webhook/i.test(relPath) || (eventNames && /type/.test(body));
      if (!isHook) continue;
      const m = /\brequest\.(?:get_json|json)\b|\bjson\.loads\(|\bawait\s+request\.json\(\)/.exec(body);
      let line = 0;
      if (m) line = f.start + 1 + body.slice(0, m.index).split('\n').length - 1;
      else {
        const p = f.params.find((q) => /^\s*:\s*(?:dict|Dict|Any)\b/.test(q.rest) && !NOT_USER_PARAMS.has(q.name));
        if (p && (eventNames || /webhook/i.test(f.routePath))) line = f.start + 1;
      }
      if (line) hits.push({ rule: 'stripe-webhook-unverified', severity: 'critical', ...UNVERIFIED, line });
    }
  }

  // 1b. construct_event on a parsed body -------------------------------------------------------------
  const parsed = new Set<string>();
  for (const l of clean) {
    const m = /^\s*(\w+)\s*=\s*(?:await\s+)?(?:request\.(?:get_json|json)\b|json\.loads\()/.exec(l);
    if (m) parsed.add(m[1] ?? '');
  }
  for (const m of text.matchAll(/construct_event(?:_async)?\s*\(/g)) {
    const args = splitTop(balanced(text, m.index! + m[0].length - 1));
    const first = (args[0] ?? '').replace(/^\s*(?:payload|api_key|json_data)\s*=/, '').trim();
    if (/\bjson\.loads\(|\brequest\.(?:get_json|json)\b|json\.dumps\(/.test(first) || parsed.has(first)) {
      hits.push({ rule: 'stripe-webhook-parsed-body', severity: 'warning', ...PARSED_BODY, line: lineOfOffset(m.index!) });
    }
  }

  // 2 + 6. Payment sinks ----------------------------------------------------------------------------------
  const sinkRe = /\bstripe\.(?:(PaymentIntent|Charge|InvoiceItem|Refund)|checkout\.Session)\.create(?:_async)?\s*\(/g;
  for (const m of text.matchAll(sinkRe)) {
    const open = m.index! + m[0].length - 1;
    const args = balanced(text, open);
    const line = lineOfOffset(m.index!);
    const fn = fnAt(fns, line - 1);
    const names = taintNames(fn, clean);
    const bodyLines = fn ? clean.slice(fn.start, fn.end + 1) : [];
    const guardLines = bodyLines.filter((l) => /^\s*(?:if|elif|assert)\b/.test(l)).join('\n');
    const isGuarded = (expr: string): boolean => (stripStrings(expr).match(/[A-Za-z_][\w.]*/g) ?? []).some((t) => isTaintedToken(t, names) && new RegExp(`\\b${t.replace(/\./g, '\\.')}\\b`).test(guardLines));
    if (m[1] !== 'Refund') {
      for (const km of args.matchAll(/(?:^|[,\s{(])["']?(amount|unit_amount|unit_amount_decimal|currency|price|line_items)["']?\s*[:=](?![=])\s*/g)) {
        const start = km.index! + km[0].length;
        const value = valueAfter(args.slice(start));
        if (!value || !pyTainted(value, names)) continue;
        const key = km[1];
        const keyLine = lineOfOffset(open + 1 + km.index! + (km[0].length - km[0].trimStart().length));
        const guarded = isGuarded(value);
        if (key === 'price') {
          if (!guarded) hits.push({ rule: 'payment-amount-from-client', severity: 'info', ...AMOUNT, title: 'Stripe price id comes from the client request', description: 'A Stripe price id is read from the request, so a user can pick any price in your account.', recommendation: 'Validate the price id against an allowlist of the prices you sell before creating the session.', line: keyLine });
        } else if (key === 'currency') {
          if (!guarded) hits.push({ rule: 'payment-amount-from-client', severity: 'warning', ...AMOUNT, line: keyLine });
        } else {
          hits.push({ rule: 'payment-amount-from-client', severity: guarded ? 'warning' : 'critical', ...AMOUNT, line: keyLine });
        }
      }
      for (const sm of args.matchAll(/\*\*\s*([A-Za-z_][\w.]*(?:\[[^\]]*\]|\([^()]*\))*)/g)) {
        if (pyTainted((sm[1] ?? '').replace(/\([^()]*\)|\[[^\]]*\]/g, ''), names) || /^request\./.test(sm[1] ?? '')) {
          hits.push({ rule: 'payment-amount-from-client', severity: 'critical', ...AMOUNT, line });
        }
      }
    }
    if (m[1] && m[1] !== 'InvoiceItem' && routeFile && !/idempotency_key/.test(args)) {
      hits.push({ rule: 'stripe-missing-idempotency', severity: 'info', ...IDEMPOTENCY, line });
    }
  }

  // 4. Redirect URL from the request -------------------------------------------------------------------------
  for (let i = 0; i < clean.length; i++) {
    const line = L(clean, i);
    for (const m of line.matchAll(/(?:^|[,\s{(])["']?(?:success_url|cancel_url|return_url)["']?\s*[:=](?![=])\s*/g)) {
      const fn = fnAt(fns, i);
      const names = taintNames(fn, clean);
      const fnText = fn ? clean.slice(fn.start, fn.end + 1).join('\n') : '';
      if (/ALLOWED|allowlist|allowed_origins|whitelist|trusted_origins/i.test(fnText)) continue;
      let v = valueAfter(line.slice(m.index! + m[0].length));
      let expr: string | null = null;
      const fs = /^f(["'])(?:https?:\/\/)?\{([^}]+)\}/.exec(v);
      if (fs) expr = fs[2] ?? null;
      else {
        v = v.replace(/^["']https?:\/\/["']\s*\+\s*/, '');
        const op = /^((?:await\s+)?[A-Za-z_][\w.]*(?:\[[^\]]*\]|\([^()]*\))*(?:\.\w+(?:\([^()]*\))?)*)/.exec(v);
        if (op) expr = op[1] ?? null;
      }
      if (!expr) continue;
      const tokExpr = expr.replace(/\([^()]*\)|\[[^\]]*\]/g, '');
      if (pyTainted(tokExpr, names)) {
        hits.push({ rule: 'stripe-redirect-url-from-request', severity: 'warning', ...REDIRECT, line: i + 1 });
        break;
      }
    }
  }
  return hits;
}
