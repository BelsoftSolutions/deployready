# Saved login sessions (`deployready auth`)

Authenticated checks need a logged-in identity. Instead of copying JWTs and cookies by hand, DeployReady can save a browser session and turn it into request headers.

A saved session is a **secret**. It is stored at `.deployready/sessions/<name>.json` (file mode 0600, directory 0700). DeployReady adds `.deployready/` to your `.gitignore` if it is not ignored already. Values are never printed or logged; summaries show counts only.

## Record a session by hand

    deployready auth record alice --url http://localhost:3000/login

A visible Chromium window opens. Log in (SSO, MFA and CAPTCHA are fine here), return to the terminal and press Enter. This needs a desktop display, so run it on your own machine, not on a headless server or in CI. On a machine without a display it stops with the alternatives below (`auth login`, `auth magic-link`, `auth supabase`) instead of failing later. This covers OAuth and Google sign-in: you complete the provider's page yourself in the window.

## Playwright is optional and installed on demand

Playwright is never a dependency of DeployReady. The browser commands look for it in your project, then in DeployReady's own runtime folder (`~/.deployready/runtime`, or `$DEPLOYREADY_RUNTIME_DIR`). If it is missing:

- `--install-browser` (or `DEPLOYREADY_INSTALL_BROWSER=1`) installs `playwright` into that runtime folder (`npm install --save-exact playwright@^1.49.0`, run without a shell) and downloads Chromium on first use. Your project's `package.json` and `node_modules` are not touched.
- In an interactive terminal it asks first; in CI or a pipe it does not install and prints the command to run instead (`DEPLOYREADY_INSTALL_BROWSER=0` turns the question off).

## Magic-link login

    export ALICE_LINK='http://localhost:3000/auth/callback?token=...'
    deployready auth magic-link alice --url http://localhost:3000 --link-env ALICE_LINK [--install-browser]

For apps that sign in by emailed link (Supabase magic link, NextAuth email, ...): request the link for a test account, put it in an environment variable, and DeployReady opens it in a headless browser, waits until the app's origin holds a session cookie or token, and saves the session. The link must be http(s), must not carry a username or password, and the browser must end on the `--url` origin; anything else is refused. The link is a credential: it is read only from the environment and never printed.

## Supabase test users (no browser)

    export ALICE_EMAIL=alice@test.local ALICE_PASSWORD=...
    deployready auth supabase alice --url http://localhost:3000 --email-env ALICE_EMAIL --password-env ALICE_PASSWORD \
      [--supabase-url http://127.0.0.1:54321] [--anon-key-env SUPABASE_ANON_KEY] [--cookie-encoding auto|base64url|raw|auth-helpers] [--verify-in-browser]

Signs a Supabase test user in with the password grant (`POST /auth/v1/token?grant_type=password`) and saves the session in the same format a browser login would: the `sb-<ref>-auth-token` localStorage entry for supabase-js apps and the cookies for server-rendered apps, in the format the app's own library reads: `@supabase/ssr` ≥ 0.5 (`base64-` encoded, chunked), older `@supabase/ssr` (raw JSON) or `@supabase/auth-helpers-*` (a JSON array). `--cookie-encoding auto`, the default, picks it from the project's `package.json` and says which it chose; identities with `"provider": "supabase"` do the same (or set `"session": { "cookieEncoding": "auth-helpers" }`). The Supabase URL and anon key default to `SUPABASE_URL` / `NEXT_PUBLIC_SUPABASE_URL` / `VITE_SUPABASE_URL` and the matching anon or publishable key variables. `--verify-in-browser` loads the app with the session to confirm it is accepted (needs Playwright). The Supabase URL must be loopback or an owned host.

An identity in `.deployready.json` can also sign in at scan time without saving anything: `{ "name": "alice", "role": "user", "provider": "supabase", "emailEnv": "ALICE_EMAIL", "passwordEnv": "ALICE_PASSWORD" }`. Environment variable names are checked for their purpose (an email variable must look like `…EMAIL` or `…USER`, a password like `…PASSWORD` or `…PASS`), so a project file cannot point them at an unrelated secret.

## Scripted login for test accounts

    export ALICE_USER=test@example.com ALICE_PASS=...
    deployready auth login alice --url http://localhost:3000/login \
      --username-env ALICE_USER --password-env ALICE_PASS \
      [--username-selector 'css'] [--password-selector 'css'] [--submit-selector 'css']

Credentials come only from environment variables, never flags. `--install-browser` works here too. Without selectors it looks for a text/email field, a password field and a submit button, submits, and waits for navigation. If it meets a CAPTCHA or an MFA prompt it stops and tells you to use `auth record`. Use dedicated test accounts only.

## Scope

Login URLs and the provider's target must be loopback, or a host you own, confirmed with `--i-own-this-target <host>` (same rule as the active suite, no wildcards). Credentials are produced for the declared target origin only. A session recorded for another origin is refused.

## Headers produced

`PlaywrightSessionProvider` (`src/auth/provider.ts`) has the `IdentityProvider` shape (`name`, `role`, `tenant?`, `headers()`):

- `Cookie`: unexpired cookies that apply to the target (Secure cookies only over https or loopback).
- `Authorization: Bearer <jwt>` when a JWT is found in localStorage/sessionStorage of that origin: Supabase `sb-*-auth-token` JSON (`access_token`), or keys such as `token`, `accessToken`, `jwt`. NextAuth session cookies stay cookies.
- Expiry: an expired JWT `exp` or all-expired cookies raise `session expired - re-run auth record/login`.

## Notes

Sessions expire. Re-run `auth record` or `auth login` when the provider reports expiry. Delete a session by removing its file.
