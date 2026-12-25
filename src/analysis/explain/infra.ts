import type { RuleTemplate } from './types';
import { hint } from '../../utils/selfCommand';

const AUTHZ_LIVE = true;

export const INFRA_RULES: Record<string, RuleTemplate> = {
  'gha-unpinned-action': {
    what: 'A workflow uses an action by a movable tag, so if that action is hijacked, malicious code runs in your pipeline with access to your secrets.',
    fix: { generic: 'Pin the action to a full commit SHA with a version comment: `uses: actions/checkout@<40-char-sha> # v4`. Dependabot can keep it updated.' },
  },
  'gha-script-injection': {
    what: 'A workflow puts untrusted text (such as an issue title or branch name) straight into a shell script, so an attacker can run commands and steal your secrets.',
    fix: {
      generic: [
        'Pass the value through an environment variable and quote it:',
        '```yaml',
        'env:',
        '  TITLE: ${{ github.event.issue.title }}',
        'run: echo "$TITLE"',
        '```',
      ].join('\n'),
    },
  },
  'gha-excessive-permissions': {
    what: 'The workflow token has write access to everything, so a compromised step can modify your code, releases or packages.',
    fix: { generic: 'Add a top-level `permissions: contents: read` and grant extra permissions only to the jobs that need them.' },
  },
  'gha-pull-request-target-checkout': {
    what: 'A workflow run on pull_request_target checks out the pull request code, so a stranger\'s PR can run code with your repo secrets.',
    fix: { generic: 'Use the `pull_request` trigger for code from forks, or do not check out `github.event.pull_request.head` in a `pull_request_target` workflow.' },
  },
  'gha-secrets-in-pr-workflow': {
    what: 'Secrets are exposed to a workflow that runs on pull requests, so a malicious PR can print or send them out.',
    fix: { generic: 'Do not use secrets in workflows triggered by forks. Split trusted steps into a separate workflow that runs only after review on the main branch.' },
  },
  'docker-runs-as-root': {
    what: 'The container runs as root, so a bug in the app gives an attacker full control inside it and an easier path to the host.',
    fix: { generic: 'Add a non-root user near the end of the Dockerfile: `RUN useradd -m app` then `USER app`.' },
  },
  'docker-latest-tag': {
    what: 'The image uses the `latest` tag, so builds change without warning and can pull in a broken or compromised version.',
    fix: { generic: 'Pin a specific version, ideally with a digest: `FROM node:20.11-alpine`.' },
  },
  'docker-secret-in-env': {
    what: 'A secret is baked into the image environment, so anyone who can pull the image can read it.',
    fix: { generic: 'Remove the `ENV`/`ARG` secret, rotate it, and inject it at runtime (`docker run -e` or your host\'s secret store) or use BuildKit secrets (`RUN --mount=type=secret`).' },
  },
  'docker-add-remote': {
    what: 'The Dockerfile downloads a remote file with ADD without checking it, so a changed or hijacked file ends up in your image.',
    fix: { generic: 'Use `curl` with a pinned version and verify its checksum (`sha256sum -c`), or copy the file from your repo with `COPY`.' },
  },
  'docker-curl-pipe-sh': {
    what: 'The Dockerfile pipes a download into a shell, so whoever controls that URL runs code during your build.',
    fix: { generic: 'Download the script, verify its checksum or signature, then run it, or install the tool from your package manager at a pinned version.' },
  },
  'compose-privileged': {
    what: 'A container runs in privileged mode, so a bug inside it gives an attacker control of the host machine.',
    fix: { generic: 'Remove `privileged: true`. If it needs one capability, grant only that with `cap_add: [NET_ADMIN]`.' },
  },
  'dependency-vulnerability': {
    what: 'A package you depend on has a known security hole, so attackers can use a published exploit against your app.',
    fix: {
      generic: 'Update to the fixed version listed in the advisory (`npm install <pkg>@<fixed>` or `npm audit fix`), then rebuild and test.',
      python: 'Upgrade to the fixed version listed in the advisory (`pip install -U <pkg>`), pin it in `requirements.txt`, then rerun your tests.',
    },
    verify: hint('Run `deployready verify <id>`; it re-scans your lockfile and confirms the vulnerable version is no longer installed.'),
  },
  'iac-misconfiguration': {
    what: 'Your infrastructure files set up something insecure (such as an open port or public storage), which can expose servers or data once deployed.',
    fix: { generic: 'Follow the check\'s guidance for the named resource: restrict network access, turn on encryption, and make storage private.' },
  },
  'unauthenticated-mutation': {
    what: 'A request that changes data succeeded without any login, so anyone can create, edit or delete records.',
    fix: { generic: 'Require an authenticated user on this route server-side and return 401 before changing anything.' },
    live: true,
  },
  'authz-missing-auth': {
    what: 'The live test reached this route without logging in, so anonymous visitors can use it.',
    fix: { generic: 'Require an authenticated session on this route server-side (middleware or a guard) and return 401 before touching data.' },
    live: AUTHZ_LIVE,
  },
  'authz-bfla': {
    what: 'A normal user could use a route meant for admins, so anyone with an account can perform admin actions.',
    fix: { generic: 'Check the caller\'s role on the server for every privileged route (deny by default); hiding the button in the UI does not protect it.' },
    live: AUTHZ_LIVE,
  },
  'authz-bola': {
    what: 'One user could read another user\'s record by changing the id, so private data is exposed to every account.',
    fix: { generic: 'Scope every lookup by the authenticated user (`where id = $1 and owner_id = $2`), including list, export and nested routes.' },
    live: AUTHZ_LIVE,
  },
  'bola-idor': {
    what: 'One user could read another user\'s record by changing the id, so private data is exposed to every account.',
    fix: { generic: 'Scope every lookup by the authenticated user (`where id = $1 and owner_id = $2`), including list, export and nested routes.' },
    live: AUTHZ_LIVE,
  },
  'authz-cross-tenant': {
    what: 'A user from one customer could reach another customer\'s data, so tenants are not isolated.',
    fix: { generic: 'Take the tenant from the session, add it to every query, and reject ids that belong to another tenant even when the parent id in the path is the caller\'s own.' },
    live: AUTHZ_LIVE,
  },
  'tenant-isolation-broken': {
    what: 'A user from one customer could reach another customer\'s data, so tenants are not isolated.',
    fix: { generic: 'Take the tenant from the session, add it to every query, and reject ids that belong to another tenant.' },
    live: AUTHZ_LIVE,
  },
  'authz-unauthorized-write': {
    what: 'One user could change or delete another user\'s record, so anyone with an account can damage other people\'s data.',
    fix: { generic: 'Load the record scoped to the authenticated owner before updating or deleting it; return 403 or 404 otherwise.' },
    live: AUTHZ_LIVE,
  },
  'authz-mass-assignment': {
    what: 'The server stored fields the client should not control (owner, price or role), so a user can set them to anything.',
    fix: { generic: 'Copy only an allowlist of client-editable fields into the model (for example a zod schema with `.strict()`), and set owner, tenant and price on the server.' },
    live: AUTHZ_LIVE,
  },
  'authz-privilege-escalation': {
    what: 'A user could give themselves a higher role by sending a role field, so anyone can become an admin.',
    fix: { generic: 'Never accept `role`, `isAdmin` or `permissions` from the client on create or update; change roles only through an admin-only route.' },
    live: AUTHZ_LIVE,
  },
  'privilege-escalation': {
    what: 'A user could give themselves a higher role by sending a role field, so anyone can become an admin.',
    fix: { generic: 'Never accept `role`, `isAdmin` or `permissions` from the client; change roles only through an admin-only route.' },
    live: AUTHZ_LIVE,
  },
  'function-level-authz': {
    what: 'A normal user could use a route meant for another role, so anyone with an account can perform privileged actions.',
    fix: { generic: 'Check the caller\'s role on the server for every privileged route (deny by default).' },
    live: AUTHZ_LIVE,
  },
  'graphql-introspection': {
    what: 'GraphQL introspection is on, so anyone can download your full API schema and find every query and hidden field to attack.',
    fix: { generic: 'Turn it off in production: Apollo `new ApolloServer({ introspection: false })`, or restrict it to admins.' },
    live: AUTHZ_LIVE,
  },
  'dynamic-skipped': {
    what: 'The live checks did not run, so the running app was not tested and nothing is proven about it.',
    fix: { generic: 'Start the app locally and rerun with `--url http://localhost:3000` (or your port) to test the running app.' },
  },
  'dynamic-routes-skipped': {
    what: 'Some routes could not be tested live, so they are not covered by this scan.',
    fix: { generic: 'Provide sample ids or tokens for those routes (see the policy file docs) and rerun the live scan.' },
  },
  'active-skipped': {
    what: 'The active attack checks did not run, so who-can-access-what was not proven.',
    fix: { generic: 'Provide the test accounts and enable active scanning against a disposable environment, then rerun.' },
  },
  'ai-finding': {
    what: 'An AI reviewer suggested a possible problem. It is not proven, so treat it as a lead to check.',
    fix: { generic: 'Read the suggestion, confirm it in the code, and fix it if it is real. Unverified AI findings never affect the score.' },
  },
};
