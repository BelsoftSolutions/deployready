import type { RuleTemplate } from './types';
import { HOSTED_EXPLAIN } from '../../supabase/hostedExplain';

const RLS_SNIPPET = [
  '```sql',
  'alter table public.<table> enable row level security;',
  'create policy "owner can read" on public.<table> for select to authenticated using (auth.uid() = user_id);',
  'create policy "owner can insert" on public.<table> for insert to authenticated with check (auth.uid() = user_id);',
  'create policy "owner can update" on public.<table> for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);',
  'create policy "owner can delete" on public.<table> for delete to authenticated using (auth.uid() = user_id);',
  '```',
].join('\n');

const DEFINER_SNIPPET = [
  '```sql',
  'create or replace function public.<name>() returns void',
  'language plpgsql security invoker set search_path = public, pg_temp as $$ ... $$;',
  'revoke execute on function public.<name>() from public, anon;',
  '```',
].join('\n');

export const SUPABASE_RULES: Record<string, RuleTemplate> = {
  ...HOSTED_EXPLAIN,
  'rls-not-enabled': {
    what: 'Anyone with your public anon key (it ships in every browser) can read, change and delete every row in this table.',
    fix: {
      generic: `Turn on row level security and add one policy per action that ties rows to their owner:\n${RLS_SNIPPET}\nPut it in a new migration so the database and your repo stay in step.`,
    },
  },
  'rls-disabled': {
    what: 'Row level security is switched off on this table, so the public anon key gives anyone full read and write access to every row.',
    fix: { generic: `Re-enable RLS and add owner-scoped policies in a new migration:\n${RLS_SNIPPET}` },
  },
  'rls-no-policy': {
    what: 'RLS is on but no policy exists, so the table is locked for every client and your app is probably broken or relying on the service role.',
    fix: { generic: `Add the policies your app really needs, scoped to the row owner:\n${RLS_SNIPPET}\nIf only server code touches this table, leave it without policies and use the service role on the server only.` },
  },
  'rls-permissive-policy': {
    what: 'A policy lets every visitor, or every signed-in user, read or change rows that belong to other people.',
    fix: {
      generic: `Replace the always-true condition with an ownership check (for example \`using (auth.uid() = user_id)\`). If the data is meant to be public, limit the policy to \`select\` and keep writes owner-only:\n${RLS_SNIPPET}`,
    },
  },
  'security-definer-rls-bypass': {
    what: 'This function runs with its owner\'s rights and skips row level security, so anyone who can call it can read or change data your policies protect.',
    fix: { generic: `Make it \`security invoker\` unless it truly needs elevated rights, pin the search_path, and remove execute access from anon:\n${DEFINER_SNIPPET}\nIf it must stay definer, check \`auth.uid()\` inside the function before touching rows.` },
  },
  'security-definer-exposed': {
    what: 'A SECURITY DEFINER function in an exposed schema can be called by any client through the API and runs with elevated rights.',
    fix: { generic: `Revoke execute from public and anon, grant it only to the roles that need it, or move the function to a private schema:\n${DEFINER_SNIPPET}` },
  },
  'security-definer-search-path': {
    what: 'A SECURITY DEFINER function without a fixed search_path can be tricked into running an attacker\'s look-alike function or table with elevated rights.',
    fix: { generic: 'Add `set search_path = public, pg_temp` to the function definition (or `set search_path = \'\'` and schema-qualify every name), then re-create it in a new migration.' },
  },
  'view-rls-bypass': {
    what: 'This view runs with its creator\'s rights, so it shows rows to anyone that the underlying table\'s RLS policies would hide.',
    fix: { generic: 'Recreate the view with `create view ... with (security_invoker = true) as select ...` (Postgres 15+), or stop exposing it to anon and authenticated.' },
  },
  'storage-bucket-public': {
    what: 'Every file in this storage bucket can be downloaded by anyone who has or guesses its URL, with no sign-in.',
    fix: {
      generic: 'If the files are not meant to be public, set the bucket to private and serve them with short-lived signed URLs (`supabase.storage.from(bucket).createSignedUrl(path, 60)`). Keep it public only for assets like logos that you are happy to show the world.',
    },
  },
  'storage-policy-permissive': {
    what: 'A storage policy lets anyone, or any signed-in user, read, overwrite or delete files that belong to other people.',
    fix: {
      generic: [
        'Scope storage policies to a per-user folder:',
        '```sql',
        'create policy "own files" on storage.objects for all to authenticated',
        'using (bucket_id = \'<bucket>\' and (storage.foldername(name))[1] = auth.uid()::text)',
        'with check (bucket_id = \'<bucket>\' and (storage.foldername(name))[1] = auth.uid()::text);',
        '```',
      ].join('\n'),
    },
  },
  'realtime-table-exposed': {
    what: 'Row changes on this table are broadcast through Realtime, so any client allowed to subscribe can watch other users\' data arrive live.',
    fix: { generic: 'Make sure RLS is on and owner-scoped for this table (Realtime respects it), or remove it from the publication: `alter publication supabase_realtime drop table public.<table>;`.' },
  },
  'payment-marking-rpc-open': {
    what: 'A database function that marks orders or payments as paid can be called by the public API without checking who calls it, so anyone can mark their own order paid without paying.',
    fix: { generic: 'Only the payment webhook (which verifies the provider signature) should mark payments paid. Revoke the function from the API roles: `revoke execute on function public.<fn>(...) from public, anon, authenticated; grant execute on function public.<fn>(...) to service_role;` and call it from the server.' },
  },
  'rls-self-update-privileged-column': {
    what: 'A row-level policy lets users update their own row, but the same row holds credits, a balance, a role or a plan. RLS picks rows, not columns, so a user can edit those values in the API.',
    fix: { generic: 'Keep money and privilege fields out of user-writable tables, or limit the columns: `revoke update on public.<table> from authenticated; grant update (display_name, avatar_url) on public.<table> to authenticated;`, or reject changes to them in a BEFORE UPDATE trigger unless the caller is the service role.' },
  },
  'trigger-privilege-escalation': {
    what: 'A sign-up trigger copies a role or admin flag from user-controlled data, so a visitor can register themselves as an admin.',
    fix: { generic: 'Never read the role from `raw_user_meta_data` (the client controls it). Set the default role in the trigger itself, and change roles only through an admin-only function or the service role on the server.' },
  },
  'grant-all-tables-anon': {
    what: 'The anon role is granted rights on every table in the schema, so one forgotten RLS policy exposes that table to the whole internet.',
    fix: { generic: 'Grant only what each role needs, table by table, and revoke the blanket grant: `revoke all on all tables in schema public from anon;` then `grant select on public.<table> to anon;` for genuinely public tables.' },
  },
  'grant-default-privileges-anon': {
    what: 'Default privileges give anon access to every table you create later, so new tables are exposed until you remember to lock them.',
    fix: { generic: 'Remove the default: `alter default privileges in schema public revoke all on tables from anon;`, then grant access explicitly per table.' },
  },
  'grant-sensitive-column': {
    what: 'The anon or authenticated role can read a sensitive column (such as a password hash, token or email) straight from the API.',
    fix: { generic: 'Revoke column access and expose a safe view or function instead: `revoke select (<column>) on public.<table> from anon, authenticated;`, or move the secret to a private schema.' },
  },
  'edge-function-no-auth': {
    what: 'This Supabase edge function does not check who is calling, so anyone on the internet can trigger it and use its secrets or service role.',
    fix: {
      generic: [
        'Verify the caller\'s JWT at the top of the function and return 401 otherwise:',
        '```ts',
        'const auth = req.headers.get(\'Authorization\');',
        'if (!auth) return new Response(\'Unauthorized\', { status: 401 });',
        'const supabase = createClient(Deno.env.get(\'SUPABASE_URL\')!, Deno.env.get(\'SUPABASE_ANON_KEY\')!, { global: { headers: { Authorization: auth } } });',
        'const { data: { user }, error } = await supabase.auth.getUser();',
        'if (error || !user) return new Response(\'Unauthorized\', { status: 401 });',
        '```',
        'Leave JWT verification on in the function settings. Webhooks should check the provider\'s signature instead.',
      ].join('\n'),
    },
  },
  'supabase-jwt-drift': {
    what: 'The hosted Edge Function accepts requests with no JWT at all, while your repo says JWT verification is on, so a review of the code looks safer than the live app.',
    fix: { generic: 'Redeploy with `supabase functions deploy <name>` (it reads verify_jwt from supabase/config.toml, and do not pass --no-verify-jwt), or set verify_jwt = false in config.toml if the function must be public and authenticate the caller in code.' },
  },
  'edge-function-token-vending': {
    what: 'This edge function returns an access token created with your app\'s own client secret to anyone who calls it, so every visitor gets credentials you meant to keep on the server.',
    fix: { generic: 'Require a signed-in user (`supabase.auth.getUser()`, return 401 otherwise), mint only a narrowly scoped, short-lived token for that user, rate limit the function, and never return an app-level token to the browser.' },
  },
  'secret-handout': {
    what: 'This edge function puts one of your server-side secrets (an API key) into its response, so every caller, including anyone who just signs up, can read it and use it as their own.',
    fix: { generic: 'Make the upstream call inside the function and return only the result, or mint a short-lived token scoped to that one user. Never return the app-level key, and rotate the key that was exposed.' },
  },
  'seed-account-password': {
    what: 'A seed or demo function creates accounts, an admin among them, with a password written in the code. Anyone who can read the repository knows the password, and it stays valid on every deployment where the seed ran.',
    fix: { generic: 'Generate the password at run time (a random value printed once) or read it from an environment variable, never commit it, remove the seed function from deployed projects, and change the password of any admin account created with the fixed one.' },
  },
  'auth-bypass-hardcoded-code': {
    what: 'A sign-in or OTP function compares the code (or phone number) the caller sends with a value written in the source and then creates the session. Anyone who reads the repository or the app bundle types that value and is signed in as whoever they name.',
    fix: { generic: 'Delete the literal. Check the code against a stored, single-use value with an expiry (or let your auth provider verify the OTP), limit attempts per phone number, and only then create the session. Keep demo logins out of the production handler.' },
  },
  'edge-function-token-gated': {
    what: 'This edge function is public on purpose but checks a looked-up token with expiry or revocation, which is a valid capability check. Review it for rate limiting and token strength.',
    fix: { generic: 'Use long random tokens (128+ bits), rate limit by IP and token, return the same error for unknown, expired and revoked tokens, and keep tokens out of logs.' },
  },
  'supabase-service-role': {
    what: 'The service role key bypasses all row level security; in browser code it hands every visitor full control of your database.',
    fix: {
      generic: 'Remove the service role key from client code and rotate it in the Supabase dashboard (Settings, API). Use the anon key in the browser plus RLS, and keep the service role in server-only environment variables.',
      vite: 'Vite exposes every `VITE_` variable to the browser. Delete `VITE_SUPABASE_SERVICE_ROLE_KEY`, rotate the key, and use only the anon key in the app; do privileged work in an edge function.',
      next: 'Never prefix it with `NEXT_PUBLIC_` and import it only in server code (route handlers, server actions). Rotate the key if it was ever shipped to the browser.',
    },
  },
  'unscoped-list-query': {
    what: 'A query lists records without filtering by the signed-in user, so each user may see everyone\'s rows if RLS does not stop it.',
    fix: {
      generic: 'Filter by the owner on every list query and keep RLS as the backstop: `supabase.from(\'items\').select(\'*\').eq(\'user_id\', user.id)`. Check the SQL equivalent has `where user_id = $1`.',
      supabase: 'Add `.eq(\'user_id\', user.id)` to the query and confirm the table has an owner-scoped RLS policy (`using (auth.uid() = user_id)`), so a missing filter cannot leak rows.',
    },
  },
  'supabase-anon-read': {
    what: 'Using only the public anon key, a stranger can read rows from this table right now.',
    fix: { generic: `Enable RLS and add owner-scoped policies:\n${RLS_SNIPPET}`, supabase: `Enable RLS and add owner-scoped policies:\n${RLS_SNIPPET}` },
    live: true,
  },
  'supabase-cross-user-read': {
    what: 'A signed-in user can read another user\'s rows in this table, so private data is not private.',
    fix: { generic: `Scope the select policy to the owner:\n${RLS_SNIPPET}` },
    live: true,
  },
  'supabase-rpc-anon-executable': {
    what: 'Anyone with the anon key can call this database function through the API and run what it does.',
    fix: { generic: 'Revoke it from anon and public, and grant it only to authenticated users who need it: `revoke execute on function public.<name>() from public, anon;`. Check `auth.uid()` inside the function.' },
    live: true,
  },
  'supabase-storage-public-bucket': {
    what: 'This storage bucket is public, so anyone can download its files without signing in.',
    fix: { generic: 'Set the bucket to private and serve files through signed URLs (`createSignedUrl`), unless every file in it is meant to be public.' },
    live: true,
  },
  'supabase-storage-anon-list': {
    what: 'A stranger can list every file name in this bucket, which makes private uploads easy to find and download.',
    fix: { generic: 'Remove the select policy on `storage.objects` that applies to anon, and scope remaining policies to the owner\'s folder (`(storage.foldername(name))[1] = auth.uid()::text`).' },
    live: true,
  },
  'supabase-open-signups': {
    what: 'Anyone can create an account on your project, so a bot can sign up in bulk and use whatever signed-in users can do.',
    fix: { generic: 'If sign-up should be invite-only, disable it in Supabase Auth settings. Otherwise add CAPTCHA, require email confirmation, and make sure signed-in users cannot reach other users\' data (RLS).' },
    live: true,
  },
  'supabase-email-confirm-off': {
    what: 'Accounts can be created with any email address without proving ownership, so people can sign up as someone else.',
    fix: { generic: 'Turn on "Confirm email" in Supabase Auth settings (Authentication, Providers, Email).' },
    live: true,
  },
  'drift-rls-disabled': {
    what: 'Your migrations say RLS is on, but the live database has it off, so the table is open even though your code looks safe.',
    fix: { generic: 'Run `alter table public.<table> enable row level security;` on the database and ship it as a migration, so the live state matches the repo.' },
  },
  'drift-table-unmanaged': {
    what: 'A table exists in the live database with no migration and no RLS, so nobody reviewed who can read it.',
    fix: { generic: 'Add it to a migration, enable RLS and write owner-scoped policies, or drop it if it is leftover.' },
  },
  'drift-policy-added': {
    what: 'A policy exists only in the live database (made by hand) and may open rows to people your migrations never intended.',
    fix: { generic: 'Review the policy. Keep it by adding it to a migration, or remove it with `drop policy "<name>" on public.<table>;`.' },
  },
  'drift-policy-changed': {
    what: 'A policy in the live database differs from your migrations, so the real access rules are not the ones you reviewed.',
    fix: { generic: 'Decide which version is right, then make the migration and the database agree (`alter policy` or a new migration).' },
  },
  'drift-policy-missing': {
    what: 'A policy from your migrations is missing in the live database, so access is stricter or looser than you think.',
    fix: { generic: 'Re-apply the migration (`supabase db push`) or recreate the policy, then rerun the check.' },
  },
  'drift-grant-added': {
    what: 'A role holds extra database rights in production that your migrations never granted, so it can do more than reviewed.',
    fix: { generic: 'Revoke the extra grant (`revoke <privilege> on public.<table> from <role>;`) or add it to a migration if it is intended.' },
  },
  'drift-function-definer': {
    what: 'A function is SECURITY DEFINER in production but INVOKER in your migrations, so it now skips row level security.',
    fix: { generic: 'Run `alter function public.<name>() security invoker;` on the database and keep the migration as the source of truth.' },
  },
  'drift-function-search-path': {
    what: 'A function lost its fixed search_path in production, so it can be tricked into calling an attacker\'s look-alike object.',
    fix: { generic: 'Re-add it: `alter function public.<name>() set search_path = public, pg_temp;`.' },
  },
  'drift-function-execute': {
    what: 'More roles can execute a function in production than your migrations allow, so unreviewed callers can run it.',
    fix: { generic: 'Run `revoke execute on function public.<name>() from public, anon;` on the database.' },
  },
  'drift-function-unmanaged': {
    what: 'A privileged function exists only in the live database and is callable by clients, with no migration or review behind it.',
    fix: { generic: 'Review it, then add it to a migration with a fixed search_path and tight execute rights, or drop it.' },
  },
  'drift-view-invoker': {
    what: 'A view lost `security_invoker` in production, so it now shows rows that RLS should hide.',
    fix: { generic: 'Run `alter view public.<view> set (security_invoker = true);` and keep it in a migration.' },
  },
  'drift-realtime-added': {
    what: 'A table is broadcast over Realtime in production but not in your migrations, so its row changes may reach unintended subscribers.',
    fix: { generic: 'Remove it (`alter publication supabase_realtime drop table public.<table>;`) or add it to a migration after checking RLS.' },
  },
  'drift-bucket-public': {
    what: 'A storage bucket is public in production but private in your migrations, so its files can be downloaded by anyone.',
    fix: { generic: 'Make the bucket private again in the dashboard or with a migration, and use signed URLs.' },
  },
};
