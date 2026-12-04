/**
 * Opt-in snippet review (--ai-review-snippets, OFF by default).
 *
 * Off: the model sees metadata only (rule ids, titles, file paths, severities). On: for each flagged finding that has a file
 * and a line, the ONE flagged line is added after a second, stricter redaction than the general one: secrets, emails, JWTs,
 * URL credentials, long hex strings and long high-entropy strings become placeholders. Findings about secrets, `.env` files
 * and key files never send a line at all. Snippets can only inform a re-ranking or an unverified note; they never clear a
 * static finding (see PromptBuilder).
 */
import * as fs from 'fs';
import * as path from 'path';
import { redact } from '../utils/redact';
import type { Finding, ScanReport } from '../types';

export const MAX_SNIPPET_FINDINGS = 15;
const MAX_LINE_CHARS = 200;
const MAX_FILE_BYTES = 1_000_000;

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*/g;
const URL_CRED_RE = /\b([a-z][a-z0-9+.-]*:\/\/)[^\s/:@'"`]+:[^\s/@'"`]+@/gi;
const HEX_RE = /\b[0-9a-fA-F]{32,}\b/g;
const TOKENISH_RE = /[A-Za-z0-9_\-+/=]{24,}/g;
/** Findings about secrets or credentials: the line IS the secret, so no line leaves the machine. */
const SECRETISH_RULE = /secret|credential|password|token|api-?key|private-key|service-account|service-role|\benv\b|env-not-ignored|git-history/i;
const SENSITIVE_FILE = /(^|\/)(\.env[^/]*|[^/]*\.(pem|key|p12|pfx|jks|keystore)|id_(rsa|ed25519|ecdsa)|credentials[^/]*|[^/]*service-?account[^/]*\.json)$/i;

function entropy(s: string): number {
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** A long run that looks random (a key, a token, a hash), not a path or an identifier. */
function looksRandom(s: string): boolean {
  if (/^[A-Za-z]+$/.test(s) || /^[a-z0-9_]+$/.test(s) && /_/.test(s) && !/\d{3}/.test(s)) return false; // snake_case identifier
  if (/^[A-Z][a-z]+([A-Z][a-z]+)+$/.test(s)) return false; // CamelCaseIdentifier
  const hasDigit = /\d/.test(s);
  const hasLetter = /[A-Za-z]/.test(s);
  return (hasDigit && hasLetter && entropy(s) >= 3.2) || entropy(s) >= 4.0;
}

/** Redact one line of source for the model. Idempotent. */
export function redactSnippetLine(line: string): string {
  let out = line.replace(JWT_RE, '«JWT»').replace(URL_CRED_RE, '$1«CREDENTIALS»@').replace(EMAIL_RE, '«EMAIL»');
  out = redact(out).replace(HEX_RE, '«HEX»');
  out = out.replace(TOKENISH_RE, (m) => (looksRandom(m) ? '«HIGH-ENTROPY»' : m));
  out = redact(out);
  if (out.length > MAX_LINE_CHARS) out = `${out.slice(0, MAX_LINE_CHARS)} «truncated»`;
  return out.trim();
}

/** Whether a finding may contribute a line at all. */
export function snippetAllowed(f: Finding): boolean {
  if (!f.file || !f.line || f.line < 1) return false;
  if (f.source !== 'static' && f.source !== 'dynamic' && !String(f.source).startsWith('engine:')) return false;
  if (SECRETISH_RULE.test(f.rule) || SENSITIVE_FILE.test(f.file)) return false;
  return true;
}

/** Map of finding id to redacted flagged line, for at most MAX_SNIPPET_FINDINGS findings (most severe first). Never throws. */
export function collectSnippets(report: Pick<ScanReport, 'target' | 'findings'>, limit = MAX_SNIPPET_FINDINGS): Record<string, string> {
  const root = path.resolve(report.target);
  const order = { critical: 0, warning: 1, info: 2 } as const;
  const candidates = report.findings.filter((f) => !f.note && snippetAllowed(f)).sort((a, b) => order[a.severity] - order[b.severity]);
  const out: Record<string, string> = {};
  const cache = new Map<string, string[] | null>();
  for (const f of candidates) {
    if (Object.keys(out).length >= limit) break;
    const abs = path.resolve(root, f.file!);
    const rel = path.relative(root, abs);
    if (rel.startsWith('..') || path.isAbsolute(rel)) continue;
    if (!cache.has(abs)) {
      try {
        const st = fs.statSync(abs);
        cache.set(abs, st.isFile() && st.size <= MAX_FILE_BYTES ? fs.readFileSync(abs, 'utf8').split(/\r?\n/) : null);
      } catch {
        cache.set(abs, null);
      }
    }
    const raw = cache.get(abs)?.[f.line! - 1];
    if (!raw || !raw.trim()) continue;
    out[f.id] = redactSnippetLine(raw);
  }
  return out;
}
