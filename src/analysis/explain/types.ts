/** Plain-English explanation templates (0.8.0). Deterministic, no AI, keyed by rule id. */

/** Stack flavour used to pick a code-level fix. `generic` is always present. */
export type Flavor = 'supabase' | 'next' | 'express' | 'fastapi' | 'flask' | 'python' | 'firebase' | 'vite';

export interface RuleTemplate {
  /** One sentence: the concrete consequence for the app or its users. At most 280 characters. */
  what: string;
  /** Concrete fix steps. May contain fenced code blocks. `generic` is used when no flavour matches. */
  fix: { generic: string } & Partial<Record<Flavor, string>>;
  /** Overrides the default "how DeployReady proves it" text. `<id>` becomes the finding id. */
  verify?: string;
  /** True when the finding comes from a live probe, so verify mentions the repeated attack and control request. */
  live?: boolean;
}

export interface Explanation {
  whatCanHappen: string;
  fix: string;
  verify: string;
}

export interface ExplainContext {
  /** `report.stack.stack`, e.g. 'nextjs', 'express', 'fastapi'. */
  stack?: string;
  /** `report.stack.evidence` (dependency names, files). */
  evidence?: string[];
}
