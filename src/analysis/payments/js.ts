/** JS/TS Stripe analyzers (AST based). Returns raw hits; the check wrapper turns them into findings. */
import { codeWords, isFunction, keyName, lineOf, parseJs, propName, unwrap, walk, type Node } from './ast';
import { AMOUNT, ENTITLEMENT, GATE_RE, IDEMPOTENCY, PARSED_BODY, REDIRECT, SECRET_CLIENT, STRIPE_EVENT_RE, UNVERIFIED, type RawHit } from './common';
import { buildTaint, isGuarded, isTainted, leadingTainted, type Taint } from './taint';
import { isServerOnlyModule } from '../rules';

const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const ROUTER_ROOTS = new Set(['app', 'router', 'server', 'api', 'route', 'routes', 'fastify', 'r', 'webhookRouter', 'webhooks']);
const AMOUNT_KEYS = new Set(['amount', 'unit_amount', 'unit_amount_decimal']);
/** What the buyer receives, set from the request on a payment call (metadata that a webhook later turns into credits): the client can ask for more than it pays for. */
const GRANT_KEYS = new Set(['credits', 'credit_amount', 'credits_amount', 'coins', 'tokens_granted', 'points', 'credit_count']);
const REDIRECT_KEYS = new Set(['success_url', 'cancel_url', 'return_url']);
const DB_WRITE = new Set(['update', 'upsert', 'insert', 'updateOne', 'updateMany', 'findOneAndUpdate', 'findByIdAndUpdate', 'updateDoc', 'setDoc']);
const ENTITLEMENT_WORD = /paid|subscri|premium|\bpro\b|isPro|plan|credit|entitle|access|tier|active|member|unlock/i;
const VERIFY_WORD = /constructEvent|construct_event|verifyHeader|createHmac|timingSafeEqual|svix|verify\w*(?:signature|webhook|stripe|event)|(?:signature|webhook|stripe)\w*verif|(?:validate|check|isValid)\w*signature/i;
/** Tables a payment handler writes logs, audit trails and analytics to: recording an event grants nothing. */
const LOG_TABLE_RE = /^(?:security_?events?|analytics\w*|\w*_logs?|logs?|audit\w*|\w*_audit|events?|tracking\w*|telemetry\w*|metrics?|page_?views?|activity\w*|\w*_events?)$/i;
const PENDING_STATUS_RE = /^(?:pending|created|initiated|init|open|awaiting[_-]?payment|unpaid|processing|requires[_-]payment[_-]method)$/i;
const RAW_WORDS = new Set(['raw', 'rawBody', 'bodyParser', 'buffer', 'getRawBody', 'buf', 'text', 'arrayBuffer']);

/** Property names along a callee (`stripe.checkout.sessions.create` -> [checkout, sessions, create]); root excluded. */
function memberTail(callee: Node): string[] {
  const segs: string[] = [];
  let cur = unwrap(callee);
  for (let i = 0; i < 20 && cur; i++) {
    if (cur.type === 'MemberExpression' || cur.type === 'OptionalMemberExpression') {
      segs.unshift(propName(cur) ?? '*');
      cur = unwrap(cur.object);
    } else if (cur.type === 'CallExpression' || cur.type === 'OptionalCallExpression') {
      cur = unwrap(cur.callee);
    } else break;
  }
  return segs;
}

function rootName(callee: Node): string | null {
  let cur = unwrap(callee);
  for (let i = 0; i < 20 && cur; i++) {
    if (cur.type === 'MemberExpression' || cur.type === 'OptionalMemberExpression') cur = unwrap(cur.object);
    else if (cur.type === 'CallExpression' || cur.type === 'OptionalCallExpression') cur = unwrap(cur.callee);
    else break;
  }
  return cur?.type === 'Identifier' ? cur.name : null;
}

function endsWith(tail: string[], want: string[]): boolean {
  if (tail.length < want.length) return false;
  return want.every((w, i) => tail[tail.length - want.length + i] === w);
}

type SinkKind = 'payment' | 'idem';

function sinkKinds(tail: string[]): SinkKind[] {
  const kinds: SinkKind[] = [];
  if (endsWith(tail, ['paymentIntents', 'create']) || endsWith(tail, ['charges', 'create']) || endsWith(tail, ['invoiceItems', 'create']) || endsWith(tail, ['checkout', 'sessions', 'create'])) kinds.push('payment');
  if (endsWith(tail, ['paymentIntents', 'create']) || endsWith(tail, ['charges', 'create']) || endsWith(tail, ['refunds', 'create'])) kinds.push('idem');
  return kinds;
}

interface Collected {
  calls: { node: Node; ancestors: Node[] }[];
  news: { node: Node; ancestors: Node[] }[];
  props: { node: Node; ancestors: Node[] }[];
  dbWrites: { node: Node }[];
  stripeNames: Set<string>;
  directives: Set<string>;
  hasJsx: boolean;
  hasEventNames: boolean;
  hasRoute: boolean;
  bodyUseLine: number | null;
  serverDataFns: boolean;
}

function collect(program: Node): Collected {
  const c: Collected = {
    calls: [],
    news: [],
    props: [],
    dbWrites: [],
    stripeNames: new Set(),
    directives: new Set((program.directives ?? []).map((d: Node) => d.value?.value as string)),
    hasJsx: false,
    hasEventNames: false,
    hasRoute: false,
    bodyUseLine: null,
    serverDataFns: false,
  };
  walk(program, (n, anc) => {
    switch (n.type) {
      case 'ImportDeclaration':
        if (n.source.value === 'stripe') for (const s of n.specifiers) if (s.type === 'ImportDefaultSpecifier' || s.type === 'ImportNamespaceSpecifier' || (s.type === 'ImportSpecifier' && s.imported?.name === 'Stripe')) c.stripeNames.add(s.local.name);
        break;
      case 'VariableDeclarator': {
        const init = unwrap(n.init);
        if (n.id.type === 'Identifier' && init?.type === 'CallExpression' && init.callee.type === 'Identifier' && init.callee.name === 'require' && init.arguments[0]?.value === 'stripe') c.stripeNames.add(n.id.name);
        break;
      }
      case 'JSXElement':
      case 'JSXFragment':
        c.hasJsx = true;
        break;
      case 'StringLiteral':
        if (STRIPE_EVENT_RE.test(n.value)) c.hasEventNames = true;
        break;
      case 'NewExpression':
        c.news.push({ node: n, ancestors: [...anc] });
        break;
      case 'ObjectProperty': {
        const k = keyName(n.key);
        if (k && REDIRECT_KEYS.has(k)) c.props.push({ node: n, ancestors: [...anc] });
        break;
      }
      case 'ExportNamedDeclaration': {
        const d = n.declaration;
        if (d?.type === 'FunctionDeclaration' && d.id) {
          if (HTTP_METHODS.has(d.id.name)) c.hasRoute = true;
          if (/^(?:getServerSideProps|getStaticProps|getStaticPaths)$/.test(d.id.name)) c.serverDataFns = true;
        } else if (d?.type === 'VariableDeclaration') {
          for (const dd of d.declarations) {
            if (dd.id.type === 'Identifier' && HTTP_METHODS.has(dd.id.name)) c.hasRoute = true;
            if (dd.id.type === 'Identifier' && /^(?:getServerSideProps|getStaticProps|getStaticPaths)$/.test(dd.id.name)) c.serverDataFns = true;
          }
        }
        break;
      }
      case 'CallExpression':
      case 'OptionalCallExpression': {
        c.calls.push({ node: n, ancestors: [...anc] });
        const callee = unwrap(n.callee);
        const name = propName(callee);
        if (name && /^(?:post|all|put|patch|delete)$/.test(name)) {
          const root = rootName(callee);
          if (root && ROUTER_ROOTS.has(root)) c.hasRoute = true;
        }
        if (name && DB_WRITE.has(name)) c.dbWrites.push({ node: n });
        // Parsed body used as an event: req.body, await req.json(), JSON.parse(...)
        if (c.bodyUseLine === null) {
          if (callee.type === 'MemberExpression' && propName(callee) === 'json' && /^(?:req|request|_req)$/.test(rootName(callee) ?? '') && callee.object.type === 'Identifier') c.bodyUseLine = lineOf(n);
          else if (callee.type === 'MemberExpression' && propName(callee) === 'parse' && callee.object.type === 'Identifier' && callee.object.name === 'JSON') c.bodyUseLine = lineOf(n);
        }
        break;
      }
      case 'MemberExpression': {
        if (c.bodyUseLine === null && propName(n) === 'body' && n.object.type === 'Identifier' && /^(?:req|request|_req)$/.test(n.object.name)) c.bodyUseLine = lineOf(n);
        break;
      }
      default:
    }
    return undefined;
  });
  return c;
}

function outermost(ancestors: Node[], program: Node): Node {
  for (const a of ancestors) if (isFunction(a)) return a;
  return program;
}

/** Objects bound to an identifier inside `scope` (`const params = {...}`, `params = {...params, mode}`), spreads included. */
function resolveObjects(id: string, scope: Node, seen: Set<string> = new Set()): Node[] {
  if (seen.has(id)) return [];
  seen.add(id);
  const out: Node[] = [];
  walk(scope, (n) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.id.name === id && n.init) out.push(unwrap(n.init));
    else if (n.type === 'AssignmentExpression' && n.operator === '=' && n.left.type === 'Identifier' && n.left.name === id) out.push(unwrap(n.right));
    return undefined;
  });
  return out.filter(Boolean);
}

interface AmountHit {
  severity: 'critical' | 'warning' | 'info';
  line: number;
  what: string;
}

function scanPaymentValue(value: Node, t: Taint, scope: Node, depth: number, seen: Set<string>, out: AmountHit[]): void {
  const v = unwrap(value);
  if (!v || depth > 6) return;
  if (v.type === 'ObjectExpression') {
    scanPaymentObject(v, t, scope, depth + 1, seen, out);
  } else if (v.type === 'ArrayExpression') {
    for (const e of v.elements) if (e) scanPaymentValue(e, t, scope, depth + 1, seen, out);
  } else if (v.type === 'Identifier') {
    for (const o of resolveObjects(v.name, scope, seen)) scanPaymentValue(o, t, scope, depth + 1, seen, out);
  } else if (v.type === 'CallExpression' && propName(unwrap(v.callee)) === 'map') {
    const cb = v.arguments[0];
    if (cb && isFunction(cb)) {
      if (cb.body.type === 'BlockStatement') walk(cb.body, (n) => { if (n.type === 'ReturnStatement' && n.argument) scanPaymentValue(n.argument, t, scope, depth + 1, seen, out); return undefined; });
      else scanPaymentValue(cb.body, t, scope, depth + 1, seen, out);
    }
  }
}

function scanPaymentObject(obj: Node, t: Taint, scope: Node, depth: number, seen: Set<string>, out: AmountHit[]): void {
  for (const p of obj.properties) {
    if (p.type === 'SpreadElement') {
      if (isTainted(p.argument, t)) out.push({ severity: 'critical', line: lineOf(p), what: 'the whole object is spread from the request' });
      else if (unwrap(p.argument)?.type === 'Identifier') for (const o of resolveObjects(unwrap(p.argument).name, scope, seen)) scanPaymentValue(o, t, scope, depth + 1, seen, out);
      continue;
    }
    if (p.type !== 'ObjectProperty' || p.computed) continue;
    const k = keyName(p.key);
    if (!k) continue;
    const v = unwrap(p.value);
    if (AMOUNT_KEYS.has(k)) {
      if (isTainted(v, t)) out.push({ severity: isGuarded(v, t) ? 'warning' : 'critical', line: lineOf(p), what: k });
    } else if (GRANT_KEYS.has(k)) {
      if (isTainted(v, t) && !isGuarded(v, t)) out.push({ severity: 'critical', line: lineOf(p), what: k });
    } else if (k === 'currency') {
      if (isTainted(v, t) && !isGuarded(v, t)) out.push({ severity: 'warning', line: lineOf(p), what: 'currency' });
    } else if (k === 'price') {
      if (isTainted(v, t) && !isGuarded(v, t)) out.push({ severity: 'info', line: lineOf(p), what: 'price' });
    } else if (k === 'line_items' && isTainted(v, t)) {
      out.push({ severity: isGuarded(v, t) ? 'warning' : 'critical', line: lineOf(p), what: 'line_items' });
    } else {
      scanPaymentValue(v, t, scope, depth, seen, out);
    }
  }
}

function stripeEvidence(source: string): boolean {
  return /stripe/i.test(source) || /\b(?:checkout\.session|payment_intent|customer\.subscription)\.[a-z]|\binvoice\.(?:paid|payment_)/.test(source);
}

function isRouteFile(relPath: string, c: Collected): boolean {
  return c.hasRoute || /(?:^|\/)(?:route\.[jt]sx?|pages\/api\/|app\/api\/)/.test(relPath);
}

export function analyzeJs(relPath: string, source: string): RawHit[] {
  if (!GATE_RE.test(source)) return [];
  const file = parseJs(source);
  if (!file) return [];
  const program = file.program;
  const c = collect(program);
  const words = codeWords(program);
  const hits: RawHit[] = [];
  const taintCache = new Map<Node, Taint>();
  const taintFor = (ancestors: Node[]): { t: Taint; scope: Node } => {
    const scope = outermost(ancestors, program);
    let t = taintCache.get(scope);
    if (!t) {
      t = buildTaint(scope);
      taintCache.set(scope, t);
    }
    return { t, scope };
  };
  const mentionsStripe = stripeEvidence(source);
  const routeFile = isRouteFile(relPath, c);
  const webhookFile = mentionsStripe && (/webhook/i.test(relPath) || c.hasEventNames);

  // 1. Webhook without signature verification (critical) -------------------------------------
  if (webhookFile && routeFile && c.bodyUseLine !== null && !VERIFY_WORD.test(words)) {
    hits.push({ rule: 'stripe-webhook-unverified', severity: 'critical', ...UNVERIFIED, line: c.bodyUseLine });
  }

  // 1b. constructEvent on a parsed body (warning) ---------------------------------------------
  // Declarations by name with their enclosing function, so `const body = await req.text()` in the webhook handler is
  // not confused with `const body = await req.json()` in another handler of the same file.
  const FN_TYPES = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod', 'ClassMethod']);
  const SCOPE_BLOCKS = new Set(['BlockStatement', 'SwitchStatement', 'ForStatement', 'ForOfStatement', 'ForInStatement', 'CatchClause']);
  const decls = new Map<string, { fn: Node | null; kind: 'json' | 'body' | null }[]>();
  walk(program, (n, anc) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init) {
      const init = unwrap(n.init);
      let kind: 'json' | 'body' | null = null;
      if (init.type === 'CallExpression' && init.callee.type === 'MemberExpression' && propName(init.callee) === 'json' && /^(?:req|request|_req)$/.test(rootName(init.callee) ?? '')) kind = 'json';
      else if (init.type === 'CallExpression' && init.callee.type === 'MemberExpression' && propName(init.callee) === 'stringify' && init.callee.object.name === 'JSON') kind = 'json';
      else if (init.type === 'CallExpression' && init.callee.type === 'MemberExpression' && propName(init.callee) === 'parse' && init.callee.object.name === 'JSON') kind = 'json';
      else if (init.type === 'MemberExpression' && propName(init) === 'body' && init.object.type === 'Identifier' && /^(?:req|request|_req)$/.test(init.object.name)) kind = 'body';
      // `const` / `let` are block-scoped: the same name can be json in one `if` branch and text in another.
      const declKind = anc?.[anc.length - 1]?.type === 'VariableDeclaration' ? anc[anc.length - 1].kind : 'var';
      const fn = [...(anc ?? [])].reverse().find((a: Node) => FN_TYPES.has(a.type) || (declKind !== 'var' && SCOPE_BLOCKS.has(a.type))) ?? null;
      const list = decls.get(n.id.name) ?? [];
      list.push({ fn, kind });
      decls.set(n.id.name, list);
    }
    return undefined;
  });
  const kindOf = (name: string, ancestors: Node[]): 'json' | 'body' | null => {
    const list = decls.get(name);
    if (!list) return null;
    // Innermost enclosing function that declares the name wins; then a module-level declaration.
    for (const a of [...ancestors].reverse()) {
      if (!FN_TYPES.has(a.type) && !SCOPE_BLOCKS.has(a.type)) continue;
      const d = list.find((x) => x.fn === a);
      if (d) return d.kind;
    }
    return list.find((x) => x.fn === null)?.kind ?? null;
  };
  const hasRawMarker = words.split('\n').some((w) => RAW_WORDS.has(w));
  // Where `req.body` is parsed is decided by the app setup. When this file shows none (a controller whose route is
  // mounted elsewhere, maybe with express.raw()), the finding is info: check the mount.
  const seesBodyParser = /\b(?:express|bodyParser)\s*\.\s*json\s*\(|\bonRequest\s*\(|\bhttps\s*\.\s*onRequest\b|\buse\s*\(\s*json\s*\(/.test(source);
  for (const { node, ancestors } of c.calls) {
    const name = propName(unwrap(node.callee));
    if (name !== 'constructEvent' && name !== 'constructEventAsync') continue;
    const a0 = unwrap(node.arguments[0]);
    if (!a0) continue;
    let kind: 'json' | 'body' | null = null;
    if (a0.type === 'CallExpression') {
      const cp = propName(unwrap(a0.callee));
      const root = rootName(a0.callee);
      if (cp === 'stringify' && root === 'JSON') kind = 'json';
      else if (cp === 'json' && /^(?:req|request|_req)$/.test(root ?? '')) kind = 'json';
    } else if (a0.type === 'Identifier') kind = kindOf(a0.name, ancestors);
    else if (a0.type === 'MemberExpression' && propName(a0) === 'body' && a0.object.type === 'Identifier' && /^(?:req|request|_req)$/.test(a0.object.name)) kind = 'body';
    if (kind === 'body' && hasRawMarker) kind = null;
    if (kind) hits.push({ rule: 'stripe-webhook-parsed-body', severity: kind === 'body' && !seesBodyParser ? 'info' : 'warning', ...PARSED_BODY, line: lineOf(node) });
  }

  // 2 + 6. Payment sinks ------------------------------------------------------------------------
  for (const { node, ancestors } of c.calls) {
    const callee = unwrap(node.callee);
    if (callee.type !== 'MemberExpression' && callee.type !== 'OptionalMemberExpression') continue;
    const kinds = sinkKinds(memberTail(callee));
    if (kinds.length === 0) continue;
    if (kinds.includes('payment')) {
      const { t, scope } = taintFor(ancestors);
      const arg = unwrap(node.arguments[0]);
      const found: AmountHit[] = [];
      if (arg) {
        if (isTainted(arg, t)) found.push({ severity: 'critical', line: lineOf(arg), what: 'the whole parameter object comes from the request' });
        else scanPaymentValue(arg, t, scope, 0, new Set(), found);
      }
      for (const h of found) {
        const extra = h.severity === 'info' ? ' A price id from the client is normal, but check it against an allowlist of your own prices.' : '';
        hits.push({
          rule: 'payment-amount-from-client',
          severity: h.severity,
          ...AMOUNT,
          title: h.severity === 'info' ? 'Stripe price id comes from the client request' : AMOUNT.title,
          description: (h.severity === 'info' ? 'A Stripe price id is read from the request, so a user can pick any price in your account (for example a 1 dollar test price).' + extra : AMOUNT.description) + (h.what ? ` (${h.what})` : ''),
          recommendation: h.severity === 'info' ? 'Validate the price id against an allowlist of the prices you sell before creating the session.' : AMOUNT.recommendation,
          line: h.line,
        });
      }
    }
    if (kinds.includes('idem') && routeFile && !c.directives.has('use server')) {
      const opts = unwrap(node.arguments[1]);
      let has = false;
      if (opts) {
        if (opts.type !== 'ObjectExpression') has = true;
        else has = opts.properties.some((p: Node) => p.type === 'SpreadElement' || keyName(p.key) === 'idempotencyKey');
      }
      if (!has && mentionsStripe) hits.push({ rule: 'stripe-missing-idempotency', severity: 'info', ...IDEMPOTENCY, line: lineOf(node) });
    }
  }

  // 3. Entitlement on the success redirect --------------------------------------------------------
  const redirectish = /(?:^|[\\/._-])(?:success|thank|thanks|thankyou|return)/i.test(relPath) || /session_id/.test(words);
  if (redirectish && !webhookFile && !/webhook/i.test(relPath) && /stripe|checkout/i.test(`${relPath}\n${source}`)) {
    const verified = /\bretrieve\b/.test(words) && /payment_status/.test(words);
    if (!verified) {
      for (const { node } of c.dbWrites) {
        const argWords: string[] = [];
        // Recording the checkout as `status: 'pending'` before redirecting grants nothing: the webhook completes it.
        let pendingRecord = false;
        for (const a of node.arguments) walk(a, (n) => {
          if (n.type === 'Identifier') argWords.push(n.name);
          else if (n.type === 'StringLiteral') argWords.push(n.value);
          else if (n.type === 'ObjectProperty' && /^(?:status|payment_status|paymentStatus|state)$/.test(keyName(n.key) ?? '') && unwrap(n.value).type === 'StringLiteral' && PENDING_STATUS_RE.test(unwrap(n.value).value)) pendingRecord = true;
          return undefined;
        });
        // A write to a logging / analytics table (`.from('security_events').insert(...)`) records what happened, it grants nothing.
        let logTable = false;
        walk(node.callee, (n) => {
          if (n.type === 'CallExpression' && propName(unwrap(n.callee)) === 'from') {
            const t = unwrap(n.arguments[0]);
            if (t?.type === 'StringLiteral' && LOG_TABLE_RE.test(t.value) && !ENTITLEMENT_WORD.test(t.value)) logTable = true;
          }
          return undefined;
        });
        if (!pendingRecord && !logTable && argWords.some((w) => ENTITLEMENT_WORD.test(w))) {
          hits.push({ rule: 'payment-entitlement-on-redirect', severity: 'warning', ...ENTITLEMENT, line: lineOf(node) });
          break;
        }
      }
    }
  }

  // 4. Redirect URL from the request ----------------------------------------------------------------
  if (mentionsStripe) {
    for (const { node, ancestors } of c.props) {
      const { t } = taintFor(ancestors);
      const v = unwrap(node.value);
      if (leadingTainted(v, t) && !isGuarded(v, t)) hits.push({ rule: 'stripe-redirect-url-from-request', severity: 'warning', ...REDIRECT, line: lineOf(node) });
    }
  }

  // 5. Stripe secret client in browser code ------------------------------------------------------------
  if (c.stripeNames.size > 0 || /require\(\s*['"]stripe['"]\s*\)\s*\(/.test(source)) {
    const useClient = c.directives.has('use client');
    const serverOnly = c.directives.has('use server') || (!useClient && isServerOnlyModule(relPath, source)) || /\bimport\s+['"]server-only['"]|require\(\s*['"]server-only['"]\s*\)/.test(source);
    const normalized = relPath.replace(/\\/g, '/');
    const inPages = /(?:^|\/)pages\//.test(normalized) && !/(?:^|\/)pages\/api\//.test(normalized) && !c.serverDataFns;
    const inComponents = /(?:^|\/)components\//.test(normalized);
    const viteLike = /(?:^|\/)src\//.test(normalized) && !/(?:^|\/)app\//.test(normalized) && c.hasJsx && !c.serverDataFns;
    for (const { node } of c.news) {
      const callee = unwrap(node.callee);
      const isStripe = callee.type === 'Identifier' && c.stripeNames.has(callee.name);
      if (!isStripe) continue;
      const arg0 = node.arguments[0];
      const argText = arg0 ? source.slice(arg0.start, arg0.end) : '';
      const publicSecret = /\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*(?:SECRET|_SK\b|PRIVATE)/.test(argText);
      if (publicSecret) {
        hits.push({ rule: 'stripe-secret-in-client', severity: 'critical', ...SECRET_CLIENT, line: lineOf(node) });
      } else if (!serverOnly && (useClient || inPages || viteLike)) {
        hits.push({ rule: 'stripe-secret-in-client', severity: 'critical', ...SECRET_CLIENT, line: lineOf(node) });
      } else if (!serverOnly && inComponents) {
        hits.push({ rule: 'stripe-secret-in-client', severity: 'warning', ...SECRET_CLIENT, line: lineOf(node) });
      }
    }
    // require('stripe')(key)
    for (const { node } of c.calls) {
      const callee = unwrap(node.callee);
      if (callee.type === 'CallExpression' && callee.callee.type === 'Identifier' && callee.callee.name === 'require' && callee.arguments[0]?.value === 'stripe') {
        const arg0 = node.arguments[0];
        const argText = arg0 ? source.slice(arg0.start, arg0.end) : '';
        const publicSecret = /\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*(?:SECRET|_SK\b|PRIVATE)/.test(argText);
        if (publicSecret || (!serverOnly && (useClient || inPages || viteLike))) hits.push({ rule: 'stripe-secret-in-client', severity: 'critical', ...SECRET_CLIENT, line: lineOf(node) });
        else if (!serverOnly && inComponents) hits.push({ rule: 'stripe-secret-in-client', severity: 'warning', ...SECRET_CLIENT, line: lineOf(node) });
      }
    }
  }
  return dedupe(hits);
}

function dedupe(hits: RawHit[]): RawHit[] {
  const seen = new Set<string>();
  return hits.filter((h) => {
    const k = `${h.rule}:${h.line}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
