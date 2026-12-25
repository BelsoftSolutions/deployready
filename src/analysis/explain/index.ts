/**
 * Plain-English layer (0.8.0): every finding gets `whatCanHappen`, `fix` and `verify`, templated per rule id,
 * deterministic, no AI. Attached at output time from the rule id so rule code never changes.
 */
import type { Finding } from '../../types';
import { CODE_RULES } from './code';
import { FIREBASE_RULES } from './firebase';
import { INFRA_RULES } from './infra';
import { PAYMENT_AI_RULES } from './payments_ai';
import { SUPABASE_RULES } from './supabase';
import { VULN_RULES } from './vuln';
import type { ExplainContext, Explanation, Flavor, RuleTemplate } from './types';
import { hint } from '../../utils/selfCommand';

export type { ExplainContext, Explanation, Flavor, RuleTemplate } from './types';

export const RULE_EXPLANATIONS: Readonly<Record<string, RuleTemplate>> = {
  ...SUPABASE_RULES,
  ...FIREBASE_RULES,
  ...CODE_RULES,
  ...PAYMENT_AI_RULES,
  ...INFRA_RULES,
  ...VULN_RULES,
};

const STATIC_VERIFY = hint('Run `deployready verify <id>`; it re-scans the code and confirms this finding is gone.');
const LIVE_VERIFY =
  hint('Run `deployready verify <id>`; it re-scans and, for this live finding, repeats the attack and a control request to confirm it is closed and the app still works for its owner.');

function stackFlavor(stack: string | undefined, evidence: string[]): Flavor | undefined {
  const ev = evidence.join(' ').toLowerCase();
  switch (stack) {
    case 'nextjs': return 'next';
    case 'fastapi': return 'fastapi';
    case 'flask': return 'flask';
    case 'express': case 'fastify': case 'koa': case 'nestjs': return 'express';
    case 'django': return 'python';
    default: break;
  }
  if (/\bvite\b/.test(ev)) return 'vite';
  if (/\bsupabase/.test(ev)) return 'supabase';
  return undefined;
}

/** Pick the framework variant from the rule, the finding's file and the detected stack. Generic when nothing matches. */
export function detectFlavor(f: Pick<Finding, 'rule' | 'file' | 'source'>, ctx: ExplainContext = {}): Flavor | undefined {
  const file = (f.file ?? '').replace(/\\/g, '/').toLowerCase();
  if (/^(supabase|rls|storage|realtime|drift|grant|security-definer|view-rls|trigger-priv)/.test(f.rule)) return 'supabase';
  if (f.rule.startsWith('firebase-')) return 'firebase';
  if (/(^|\/)supabase\/(functions|migrations)\//.test(file) || file.endsWith('.sql')) return 'supabase';
  if (/(^|\/)(firestore|storage|database)\.rules(\.json)?$/.test(file)) return 'firebase';
  const ev = ctx.evidence ?? [];
  if (/\.(py)$/.test(file) || f.rule.startsWith('py-')) {
    const s = stackFlavor(ctx.stack, ev);
    return s === 'fastapi' || s === 'flask' ? s : 'python';
  }
  if (/\.(tsx?|jsx?|mjs|cjs|vue|svelte)$/.test(file) || file === '') {
    const s = stackFlavor(ctx.stack, ev);
    if (s === 'fastapi' || s === 'flask' || s === 'python') return undefined;
    if (!s && /(^|\/)(src\/(pages|components)|index\.html)/.test(file)) return 'vite';
    return s;
  }
  return stackFlavor(ctx.stack, ev);
}

function pickFix(t: RuleTemplate, flavor: Flavor | undefined): string {
  if (flavor && t.fix[flavor]) return t.fix[flavor] as string;
  // A python app without a known framework gets the generic text; a supabase/vite app falls back to generic too.
  return t.fix.generic;
}

function isLive(f: Finding, t: RuleTemplate | undefined): boolean {
  return t?.live === true || f.proof !== undefined || f.source === 'dynamic';
}

/** Explain one finding. Unknown rule ids fall back to the finding's own description and recommendation, never empty. */
export function explainFinding(f: Finding, ctx: ExplainContext = {}): Explanation {
  const t = RULE_EXPLANATIONS[f.rule];
  const fill = (s: string): string => s.replace(/<id>/g, f.id);
  if (!t) {
    const what = (f.description || f.title || 'This is a potential problem in your app.').trim();
    return {
      whatCanHappen: what.length > 280 ? `${what.slice(0, 277)}...` : what,
      fix: (f.recommendation || 'Review this finding and fix the code it points to.').trim(),
      verify: fill(isLive(f, undefined) ? LIVE_VERIFY : STATIC_VERIFY),
    };
  }
  return {
    whatCanHappen: t.what,
    fix: pickFix(t, detectFlavor(f, ctx)),
    verify: fill(t.verify ?? (isLive(f, t) ? LIVE_VERIFY : STATIC_VERIFY)),
  };
}

/** Context from a whole report, so every renderer picks the same variant. */
export function contextFromReport(report: { stack?: { stack?: string; evidence?: string[] } }): ExplainContext {
  return { stack: report.stack?.stack, evidence: report.stack?.evidence ?? [] };
}

/** Terminal/plain-text form of a fix: code fences removed, code lines indented. */
export function fixToPlain(fix: string): string {
  const out: string[] = [];
  let inCode = false;
  for (const line of fix.split('\n')) {
    if (line.trimStart().startsWith('```')) { inCode = !inCode; continue; }
    out.push(inCode ? `    ${line}` : line);
  }
  return out.join('\n');
}

/** Fix text split into prose and code segments (for HTML rendering). */
export function fixSegments(fix: string): Array<{ code: boolean; text: string }> {
  const segs: Array<{ code: boolean; text: string }> = [];
  let inCode = false;
  let buf: string[] = [];
  const flush = (): void => {
    if (buf.length) segs.push({ code: inCode, text: buf.join('\n') });
    buf = [];
  };
  for (const line of fix.split('\n')) {
    if (line.trimStart().startsWith('```')) { flush(); inCode = !inCode; continue; }
    buf.push(line);
  }
  flush();
  return segs;
}
