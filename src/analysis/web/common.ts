/** Shared finding builder for the web checks (0.7). */
import type { Finding, Severity } from '../../types';
import { makeFinding } from '../../utils/finding';
import { redact } from '../../utils/redact';

export interface WebFindingInput {
  rule: string;
  title: string;
  severity: Severity;
  file: string;
  line: number;
  description: string;
  recommendation: string;
  cwe: string;
  owasp: string;
  evidence?: string;
}

export function webFinding(f: WebFindingInput): Finding {
  return makeFinding({
    rule: f.rule,
    title: f.title,
    severity: f.severity,
    category: 'security',
    source: 'static',
    description: f.description,
    recommendation: f.recommendation,
    file: f.file,
    line: f.line,
    cwe: f.cwe,
    owasp: f.owasp,
    evidence: f.evidence ? redact(f.evidence).slice(0, 160) : undefined,
  });
}

/** Strip `# comment` tails and blank out string contents' hash signs lightly: good enough for Python line logic. */
export function pyCode(line: string): string {
  let inS: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (inS) {
      if (ch === '\\') i++;
      else if (ch === inS) inS = null;
    } else if (ch === '"' || ch === "'") inS = ch;
    else if (ch === '#') return line.slice(0, i);
  }
  return line;
}
