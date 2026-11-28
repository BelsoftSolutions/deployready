/**
 * Pluggable static checks (0.7). Each area (web, payments, AI-app, supply chain)
 * lives in its own module and registers FileChecks and ProjectChecks; the detector
 * runs them over every walked file. Checks are pure: no network, no writes, no child
 * processes. Findings use `makeFinding` with `source: 'static'`.
 */
import type { Finding } from '../../types';
import type { CodeContext } from '../codeContext';

export interface FileCheckContext {
  /** Repo-relative, forward slashes. */
  relPath: string;
  source: string;
  /** `source` split on \n (CR stripped). */
  lines: string[];
  /** Text-vs-code map for JS/TS files (cached; null for other files or a parse failure). */
  codeContext(): CodeContext | null;
}

export interface FileCheck {
  /** Stable id, e.g. `web/ssrf`. Not a rule id: one check may emit several rules. */
  id: string;
  /** Cheap path filter (extension / file name). */
  appliesTo(relPath: string): boolean;
  run(ctx: FileCheckContext): Finding[];
}

export interface ProjectCheckContext {
  root: string;
  /** Every file the static scan read (source files and config/secret files), by relPath. */
  sources: ReadonlyMap<string, string>;
}

/** Cross-file checks (e.g. "a Stripe webhook route exists but no file verifies signatures"). */
export interface ProjectCheck {
  id: string;
  run(ctx: ProjectCheckContext): Finding[] | Promise<Finding[]>;
}

export interface CheckModule {
  fileChecks: FileCheck[];
  projectChecks: ProjectCheck[];
}
