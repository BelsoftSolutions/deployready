/**
 * Normalizes/escalates finding severity. Detectors set a default severity;
 * this is the single place to apply cross-cutting policy (e.g. a hardcoded
 * secret is always critical regardless of where it came from).
 */
import type { Finding, Severity } from '../types';
import { isNote, isUnverified } from './ScoreCalculator';
import { tierFinding } from './criticalTier';

// sql-injection / command-injection are critical by default in their rules; they are NOT forced here, because the
// detectors lower them on purpose (test code is not deployed, a build script is not a request handler).
const ALWAYS_CRITICAL = new Set(['hardcoded-secret']);

export class SeverityScorer {
  static apply(findings: Finding[]): Finding[] {
    return findings.map((f) => {
      if (isNote(f) && !isUnverified(f)) return f;
      if (isUnverified(f)) {
        return f.severity === 'info' && f.unverified === true
          ? f
          : { ...f, severity: 'info', unverified: true, suggestedSeverity: f.suggestedSeverity ?? f.severity };
      }
      // A detector or softenFindings that rated a hardcoded-secret match info or warning on purpose (a dummy value in test code, a value without a verified
      // live-credential shape) keeps that; only a finding with no such verdict (an engine hit at another severity) is raised.
      const severity: Severity = ALWAYS_CRITICAL.has(f.rule) && f.severity !== 'info' && f.severity !== 'warning' ? 'critical' : f.severity;
      return tierFinding(severity === f.severity ? f : { ...f, severity });
    });
  }

  static rank(s: Severity): number {
    return s === 'critical' ? 0 : s === 'warning' ? 1 : 2;
  }
}
