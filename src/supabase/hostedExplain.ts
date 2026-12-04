/**
 * Plain-English templates for the hosted Supabase advisories. Ready to spread into SUPABASE_RULES in
 * src/analysis/explain/supabase.ts (`...HOSTED_EXPLAIN`); until then findings use the description and recommendation they carry.
 */
import type { RuleTemplate } from '../analysis/explain/types';

const VERIFY = 'Change the setting on the hosted project, then re-run `deployready analyze . --supabase-hosted`; the advisory disappears once the Management API reports the new value.';

export const HOSTED_EXPLAIN: Readonly<Record<string, RuleTemplate>> = {
  'supabase-hosted-leaked-password-protection': {
    what: 'Users can sign up with passwords that are already in public breach lists, so attackers who replay leaked credentials get into accounts far more often.',
    fix: { generic: 'Dashboard > Authentication > Providers > Email: turn on "Prevent use of leaked passwords" (needs a plan that offers it).' },
    verify: VERIFY,
  },
  'supabase-hosted-otp-expiry': {
    what: 'One-time codes and magic links stay valid for more than an hour, so a code found in an inbox, history or log can still be used by someone else.',
    fix: { generic: 'Set the OTP expiry to 3600 seconds or less (Dashboard > Authentication > Providers; `otp_expiry` in config.toml for local parity).' },
    verify: VERIFY,
  },
  'supabase-hosted-password-policy': {
    what: 'The hosted password rules allow short or simple passwords, which fall quickly to online guessing and credential stuffing.',
    fix: { generic: 'Raise the minimum password length to 8 or more (10+ is better) and require mixed character classes: Dashboard > Authentication > Policies.' },
    verify: VERIFY,
  },
  'supabase-hosted-email-confirm': {
    what: 'Anyone can create an account with an email address they do not own, so attackers can squat on addresses and slip past checks that trust a verified email.',
    fix: { generic: 'Turn on "Confirm email" (Dashboard > Authentication > Providers > Email, or `enable_confirmations = true` under `[auth.email]` in config.toml).' },
    verify: VERIFY,
  },
  'supabase-hosted-postgres-upgrade': {
    what: 'Supabase reports a newer Postgres version your project can move to; older images stop getting security patches, so known database flaws stay open.',
    fix: { generic: 'Review the upgrade notes, take a backup, and upgrade from Dashboard > Settings > Infrastructure in a maintenance window.' },
    verify: VERIFY,
  },
  'supabase-hosted-advisor': {
    what: 'The Supabase security advisor flagged something on the live project that the repo alone does not show, such as a table without row level security.',
    fix: { generic: 'Open Dashboard > Advisors > Security Advisor, follow the remediation link on each item, then re-run the check.' },
    verify: VERIFY,
  },
};
