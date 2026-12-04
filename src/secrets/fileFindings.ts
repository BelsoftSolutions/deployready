/**
 * Secret-only scanning for config / key files (JSON, YAML, TOML, PEM, SSH keys, .http, …)
 * that the source rules never see. Only HIGH-confidence hits are reported here: a
 * secret-named value in a config file is too often a local default to raise on its own
 * (it is still always redacted from every output).
 */
import { makeFinding } from '../utils/finding';
import { redact } from '../utils/redact';
import { isSecretScannerConfig, isTestishFileName } from '../utils/fixtureNames';
import { isTestPath } from '../utils/pathContext';
import { detectSecrets } from './detect';
import type { Finding } from '../types';

const LIMIT = 50;
const FAKE_VALUE_RE = /test|dummy|fake|mock|sample|example|changeme|placeholder|invalid|token[._-]here|your[-_]/i;
const FIREBASE_CONFIG_RE = /["']?(?:authDomain|projectId|messagingSenderId|appId|storageBucket)["']?\s*:/;

export function secretFileFindings(relPath: string, source: string, out: Finding[]): void {
  if (!source) return;
  // A secret scanner's own config lists key shapes (and sample tokens) on purpose.
  if (isSecretScannerConfig(relPath)) return;
  const inTests = isTestPath(relPath) || isTestishFileName(relPath);
  const lines = source.split('\n');
  const seen = new Set<number>();
  for (const h of detectSecrets(source)) {
    if (h.confidence !== 'high' || seen.has(h.line)) continue;
    // Firebase web config (`firebase-applet-config.json`, `google-services`-style JSON): the apiKey is a public identifier.
    if (h.id === 'google-api-key' && /["']?apiKey["']?\s*:/.test(lines[h.line - 1] ?? '') && FIREBASE_CONFIG_RE.test(source)) continue;
    // Test collections and fixtures: a dummy value (`Bearer invalid.token.here`) is not a leak.
    if (inTests && FAKE_VALUE_RE.test(lines[h.line - 1] ?? '')) continue;
    if (seen.size >= LIMIT) break;
    seen.add(h.line);
    out.push(
      makeFinding({
        rule: 'hardcoded-secret',
        title: 'Hardcoded secret / credential in source',
        severity: 'critical',
        category: 'security',
        source: 'static',
        file: relPath,
        line: h.line,
        owasp: 'A02:2025',
        cwe: 'CWE-798',
        description: `A value matching a known secret/credential pattern (${h.id}) was found in ${relPath}.`,
        recommendation:
          'Move the secret to an environment variable or secret manager, rotate the exposed value immediately, and ensure the file is gitignored (or removed from git history if it was committed).',
        evidence: redact((lines[h.line - 1] ?? '').trim()).slice(0, 160),
      }),
    );
  }
}
