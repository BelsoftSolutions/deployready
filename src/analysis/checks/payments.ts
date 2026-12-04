/** payments checks (0.7): Stripe misuse in Next.js route handlers, Express and FastAPI/Flask. Rules live in ../payments. */
import type { CheckModule, FileCheck } from './types';
import { analyzeJs } from '../payments/js';
import { analyzePy } from '../payments/py';
import { GATE_RE, toFinding } from '../payments/common';
import { detectGuards } from '../vuln/edgeAuth';

const JS_RE = /\.(?:[cm]?[jt]sx?)$/i;

const stripeCheck: FileCheck = {
  id: 'payments/stripe',
  appliesTo: (relPath) => (JS_RE.test(relPath) && !/\.d\.ts$/i.test(relPath)) || /\.py$/i.test(relPath),
  run: ({ relPath, source, lines }) => {
    if (!GATE_RE.test(source)) return [];
    const hits = /\.py$/i.test(relPath) ? analyzePy(relPath, lines) : analyzeJs(relPath, source);
    // A client-chosen amount is critical only with proof that nobody has to sign in: an Edge Function, or a self-contained server file, with no caller check at all. Elsewhere a guard may exist outside the file.
    const AUTH_SIGNAL_RE = /getUser|getSession|getServerSession|\bauth\s*\(|authenticat|requireAuth|isAuthenticated|verifyToken|\bjwt|passport|clerk|next-auth|currentUser|req\.user|req\.session|authorization|middleware|protect|withAuth|cookies?\b|\.use\s*\(\s*\w*auth/i;
    const ownServer = /\bexpress\s*\(\s*\)|\bfastify\s*\(|new\s+Hono\s*\(|http\.createServer\s*\(|new\s+Koa\s*\(/.test(source);
    const unauthenticated =
      (/(?:^|\/)supabase\/functions\//.test(relPath) && !detectGuards(source).any) || (ownServer && !AUTH_SIGNAL_RE.test(source));
    return hits.map((h) => {
      const f = toFinding(h, relPath, lines);
      if (f.rule !== 'payment-amount-from-client' || f.severity !== 'critical') return f;
      return unauthenticated ? { ...f, proven: true, description: `${f.description} Nothing in this file checks the caller, so anyone can choose the amount.` } : f;
    });
  },
};

export const paymentsChecks: CheckModule = { fileChecks: [stripeCheck], projectChecks: [] };
