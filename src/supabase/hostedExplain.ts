/**
 * Plain-English templates for the hosted Supabase advisories. Ready to spread into SUPABASE_RULES in
 * src/analysis/explain/supabase.ts (`...HOSTED_EXPLAIN`); until then findings use the description and recommendation they carry.
 */
import type { RuleTemplate } from '../analysis/explain/types';


export const HOSTED_EXPLAIN: Readonly<Record<string, RuleTemplate>> = {
  'supabase-hosted-leaked-password-protection': {
    what: 'Users can sign up with passwords that are already in public breach lists, so attackers who replay leaked credentials get into accounts far more often.',
    fix: { generic: 'Dashboard > Authentication > Providers > Email: turn on "Prevent use of leaked passwords" (needs a plan that offers it).' },
  },
  'supabase-hosted-otp-expiry': {
    what: 'One-time codes and magic links stay valid for more than an hour, so a code found in an inbox, history or log can still be used by someone else.',
    fix: { generic: 'Set the OTP expiry to 3600 seconds or less (Dashboard > Authentication > Providers; `otp_expiry` in config.toml for local parity).' },
  },
  'supabase-hosted-password-policy': {
    what: 'The hosted password rules allow short or simple passwords, which fall quickly to online guessing and credential stuffing.',
    fix: { generic: 'Raise the minimum password length to 8 or more (10+ is better) and require mixed character classes: Dashboard > Authentication > Policies.' },
  },
  'supabase-hosted-email-confirm': {
    what: 'Anyone can create an account with an email address they do not own, so attackers can squat on addresses and slip past checks that trust a verified email.',
    fix: { generic: 'Turn on "Confirm email" (Dashboard > Authentication > Providers > Email, or `enable_confirmations = true` under `[auth.email]` in config.toml).' },
  },
  'supabase-hosted-postgres-upgrade': {
    what: 'Supabase reports a newer Postgres version your project can move to; older images stop getting security patches, so known database flaws stay open.',
    fix: { generic: 'Review the upgrade notes, take a backup, and upgrade from Dashboard > Settings > Infrastructure in a maintenance window.' },
  },
  'supabase-hosted-advisor': {
    what: 'The Supabase security advisor flagged something on the live project that the repo alone does not show, such as a table without row level security.',
    fix: { generic: 'Open Dashboard > Advisors > Security Advisor, follow the remediation link on each item, then re-run the check.' },
  },
};
