import type { RuleTemplate } from './types';

const ROTATE = 'Treat it as leaked: rotate it at the provider now, then remove it from the code and from git history.';

export const CODE_RULES: Record<string, RuleTemplate> = {
  'hardcoded-secret': {
    what: 'A real secret is written in your code, so anyone who can read the repo or the shipped app can use your account and bill or breach you.',
    fix: {
      generic: `${ROTATE} Read it from an environment variable instead (\`process.env.MY_KEY\`) and keep the value only in your host's secret settings. Add \`.env\` to \`.gitignore\`.`,
      vite: `${ROTATE} Anything in client code, or in a \`VITE_\` variable, ships to every visitor. Move the call that needs the secret to a server or edge function and read the key there from its environment.`,
      next: `${ROTATE} Read it with \`process.env.MY_KEY\` in server code only (route handlers, server actions); a \`NEXT_PUBLIC_\` name is sent to the browser.`,
      python: `${ROTATE} Read it with \`os.environ["MY_KEY"]\` and set the value in your host's secret settings, never in the repo.`,
    },
  },
  'possible-hardcoded-secret': {
    what: 'A string that looks like a password or API key is written in the code; if it is real, anyone who can read the repo can use it.',
    fix: {
      generic: `Check whether it is a real credential. If so: ${ROTATE.toLowerCase()} Then load it from an environment variable. If it is a harmless public value or a placeholder, rename it so it is obviously not a secret.`,
    },
  },
  'env-not-ignored': {
    what: 'Your .env file is not ignored by git, so the next commit can publish your real keys to everyone who sees the repo.',
    fix: {
      generic: 'Add `.env` and `.env.*` to `.gitignore` (keep a `.env.example` with fake values). If a real `.env` was already committed, rotate every key in it and remove it from history.',
    },
  },
  'secret-in-git-history': {
    what: 'A real credential was committed once and later deleted, but it is still readable in the repository history by anyone who has cloned it.',
    fix: { generic: 'Rotate the credential now, then purge it from history with `git filter-repo` or BFG and force-push. Deleting the file in a new commit does not remove it.' },
  },
  'secret-history-partial': {
    what: 'Only part of the git history could be scanned (a shallow clone or a size cap), so older commits were not checked.',
    fix: { generic: 'Fetch the full history (in CI use `fetch-depth: 0`) and run the scan again.' },
  },
  'secret-prefix-leak': {
    what: 'An endpoint returns the first characters of a secret, which identifies the credential and helps an attacker guess or match it.',
    fix: { generic: 'Return only a boolean such as `configured: true`, never any part of the secret, and rotate it if it was exposed.' },
  },
  'env-committed': {
    what: 'A real .env file is committed, so every key in it is visible to anyone with access to the repo.',
    fix: { generic: 'Rotate every key in the file, run `git rm --cached .env`, add it to `.gitignore`, and purge it from history (`git filter-repo`).' },
  },
  'next-public-secret': {
    what: 'A secret is stored in a `NEXT_PUBLIC_` variable, which Next.js copies into the browser bundle for every visitor.',
    fix: {
      generic: `Rename it without the \`NEXT_PUBLIC_\` prefix, use it only in server code, and rotate it. ${ROTATE}`,
      next: 'Rename `NEXT_PUBLIC_MY_SECRET` to `MY_SECRET`, read it only in route handlers or server actions, and rotate the key because it already shipped to browsers.',
    },
  },
  'jwt-hardcoded-secret': {
    what: 'The key that signs your login tokens is written in the code, so anyone who reads it can forge a token and log in as any user, including admins.',
    fix: {
      generic: 'Generate a long random secret (`openssl rand -base64 48`), store it in an environment variable, read it with `process.env.JWT_SECRET`, and rotate it (this logs everyone out, which is the point).',
      python: 'Generate a long random secret (`openssl rand -base64 48`), set it as an environment variable, and read it with `os.environ["JWT_SECRET"]`. Rotate it; this logs everyone out.',
    },
  },
  'jwt-none-alg': {
    what: 'The token check accepts the "none" algorithm, so an attacker can send an unsigned token and be treated as any user.',
    fix: {
      generic: 'Pin the allowed algorithm when verifying: `jwt.verify(token, secret, { algorithms: [\'HS256\'] })`. Never accept `none`.',
      python: 'Pin the algorithm: `jwt.decode(token, secret, algorithms=["HS256"])`. Never pass `options={"verify_signature": False}`.',
    },
  },
  'py-jwt-none': {
    what: 'The token check accepts unsigned tokens, so an attacker can forge a login for any user.',
    fix: { generic: 'Pin the algorithm and keep signature checking on: `jwt.decode(token, secret, algorithms=["HS256"])`.' },
  },
  'jwt-not-verified': {
    what: 'The server accepted a token with a tampered signature, so anyone can invent a login for any user.',
    fix: { generic: 'Verify the signature with your secret or public key and a pinned algorithm before trusting any claim: `jwt.verify(token, secret, { algorithms: [\'HS256\'] })`, not `jwt.decode`.' },
    live: true,
  },
  'jwt-decode-as-auth': {
    what: 'The code reads a token\'s contents without checking its signature, so anyone can send a made-up token and be treated as any user.',
    fix: { generic: 'Replace `jwt.decode` (or `jwtDecode`) with a verified call: `jwt.verify(token, secret, { algorithms: [\'HS256\'] })`, or ask your auth provider to validate the session on the server.' },
  },
  'sql-injection': {
    what: 'User input is pasted into a SQL query, so an attacker can read, change or delete your whole database by crafting the input.',
    fix: {
      generic: [
        'Pass values as parameters, never by string concatenation:',
        '```ts',
        'const { rows } = await pool.query(\'select * from users where id = $1\', [req.params.id]);',
        '```',
        'Use an ORM or query builder\'s bound parameters the same way.',
      ].join('\n'),
      python: [
        'Pass values as parameters:',
        '```python',
        'cur.execute("select * from users where id = %s", (user_id,))',
        '```',
      ].join('\n'),
    },
  },
  'py-sql-fstring': {
    what: 'A SQL query is built with an f-string or % formatting, so an attacker can change the query through the input and read or destroy your data.',
    fix: {
      generic: [
        'Use bound parameters instead of formatting:',
        '```python',
        'cur.execute("select * from users where id = %s", (user_id,))',
        '```',
        'With SQLAlchemy use `text("... where id = :id")` and `.params(id=user_id)`.',
      ].join('\n'),
    },
  },
  'nosql-injection': {
    what: 'A request body is passed straight into a database filter, so an attacker can send operators like `{"$ne": null}` to skip checks or read other records.',
    fix: {
      generic: [
        'Validate the shape and force plain strings before querying:',
        '```ts',
        'const email = z.string().email().parse(req.body.email);',
        'const user = await User.findOne({ email });',
        '```',
      ].join('\n'),
    },
  },
  'command-injection': {
    what: 'User input reaches a shell command, so an attacker can run their own commands on your server and take it over.',
    fix: {
      generic: [
        'Avoid the shell and pass arguments as an array:',
        '```ts',
        'import { execFile } from \'node:child_process\';',
        'execFile(\'convert\', [inputPath, outputPath], callback);',
        '```',
        'Validate the input against an allowlist first.',
      ].join('\n'),
    },
  },
  'py-shell-injection': {
    what: 'User input is passed to a shell, so an attacker can run their own commands on your server.',
    fix: {
      generic: [
        'Pass a list and leave `shell` off:',
        '```python',
        'subprocess.run(["convert", input_path, output_path], check=True)',
        '```',
      ].join('\n'),
    },
  },
  'py-os-system': {
    what: 'os.system runs a string through the shell, so any user-controlled part of it lets an attacker run commands on your server.',
    fix: { generic: 'Use `subprocess.run([...], check=True)` with a list of arguments instead of `os.system`, and validate any value that comes from a request.' },
  },
  'eval-usage': {
    what: 'eval runs text as code, so if any part of it comes from a user, an attacker can run their own code in your app.',
    fix: { generic: 'Remove `eval` and `new Function`. Parse data with `JSON.parse`, and replace dynamic code with a lookup table or a safe expression library.' },
  },
  'py-eval-exec': {
    what: 'eval or exec runs text as Python, so if any part comes from a user, an attacker can run their own code on your server.',
    fix: { generic: 'Replace it with `ast.literal_eval` for data, `json.loads` for JSON, or an explicit lookup of allowed operations.' },
  },
  'py-pickle-loads': {
    what: 'Loading a pickle from untrusted data runs attacker code on your server the moment it is read.',
    fix: { generic: 'Use JSON (`json.loads`) or another data-only format for anything that comes from users, files you do not control or the network.' },
  },
  'py-yaml-load': {
    what: 'yaml.load can build arbitrary Python objects from untrusted text, which lets an attacker run code on your server.',
    fix: { generic: 'Use `yaml.safe_load(text)` instead of `yaml.load`.' },
  },
  'py-mktemp': {
    what: 'tempfile.mktemp returns a name that another process can claim first, which lets a local attacker swap in their own file.',
    fix: { generic: 'Use `tempfile.NamedTemporaryFile()` or `tempfile.mkstemp()`, which create the file safely in one step.' },
  },
  'xss-sink': {
    what: 'Content that may come from a user is written into the page as raw HTML, so an attacker can run scripts in other users\' browsers and steal their sessions.',
    fix: {
      generic: [
        'Render text instead of HTML, or clean it first:',
        '```ts',
        'import DOMPurify from \'dompurify\';',
        'const safe = DOMPurify.sanitize(userHtml);',
        '```',
        'Prefer plain `{value}` in JSX, which is escaped for you, over `dangerouslySetInnerHTML` or `innerHTML`.',
      ].join('\n'),
      next: [
        'Render the value as text (`{value}`), or sanitize it on the server before using `dangerouslySetInnerHTML`:',
        '```ts',
        'import DOMPurify from \'isomorphic-dompurify\';',
        '<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />',
        '```',
      ].join('\n'),
    },
  },
  'log-injection': {
    what: 'User input is written to logs unchanged, so an attacker can add fake log lines or hide their tracks.',
    fix: { generic: 'Strip line breaks from user input before logging (`value.replace(/[\\r\\n]+/g, \' \')`) or log it as a structured field (`logger.info({ user: value }, \'login\')`).' },
  },
  'ssrf': {
    what: 'The server fetches a URL chosen by the user, so an attacker can make it reach internal services or cloud metadata and read secrets from there.',
    fix: {
      generic: [
        'Allow only known hosts and block internal addresses:',
        '```ts',
        'const url = new URL(input);',
        'if (url.protocol !== \'https:\' || !ALLOWED_HOSTS.has(url.hostname)) throw new Error(\'blocked\');',
        '```',
        'Do not follow redirects blindly.',
      ].join('\n'),
      python: [
        'Allow only known hosts:',
        '```python',
        'u = urlparse(url)',
        'if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS: raise ValueError("blocked")',
        '```',
      ].join('\n'),
    },
  },
  'open-redirect': {
    what: 'The app redirects to a URL taken from the request, so attackers can send your users a link on your domain that lands on a phishing page.',
    fix: { generic: 'Only redirect to relative paths or an allowlist: `const next = target.startsWith(\'/\') && !target.startsWith(\'//\') ? target : \'/\'; res.redirect(next);`.' },
  },
  'cors-wildcard': {
    what: 'Any website can call this API from a visitor\'s browser, so a malicious page can read data or act on behalf of a logged-in user.',
    fix: {
      generic: 'Allow only your own origins instead of `*`.',
      express: [
        'Allow only your origins:',
        '```ts',
        'app.use(cors({ origin: [\'https://app.example.com\'], credentials: true }));',
        '```',
      ].join('\n'),
      next: [
        'Return your origin rather than `*` in route handlers or `next.config.js` headers:',
        '```ts',
        'headers: { \'Access-Control-Allow-Origin\': \'https://app.example.com\' }',
        '```',
      ].join('\n'),
      fastapi: [
        'Allow only your origins:',
        '```python',
        'app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)',
        '```',
      ].join('\n'),
      flask: [
        'Allow only your origins:',
        '```python',
        'CORS(app, origins=["https://app.example.com"])',
        '```',
      ].join('\n'),
      supabase: 'In the edge function, compare the request `Origin` to an allowlist and echo only matching origins in `Access-Control-Allow-Origin` instead of `*`. A public, read-only, no-cookie endpoint can keep `*`.',
    },
  },
  'cors-reflected-origin': {
    what: 'The server echoes back whatever origin asks, so any website can read responses for a logged-in visitor.',
    fix: { generic: 'Compare the origin to a fixed allowlist and only echo it when it matches: `origin: (o, cb) => cb(null, ALLOWED.includes(o))`. Never reflect the header blindly together with credentials.' },
  },
  'cors-wildcard-live': {
    what: 'The running app answers with `Access-Control-Allow-Origin: *`, so any website can read its responses in a visitor\'s browser.',
    fix: { generic: 'Replace `*` with an allowlist of your own origins in the CORS configuration (see the cors-wildcard fix for your framework).' },
    live: true,
  },
  'insecure-cookie': {
    what: 'The session cookie can be read by scripts or sent over plain HTTP, so an XSS bug or a coffee-shop network can steal the login.',
    fix: {
      generic: 'Set `httpOnly`, `secure` and `sameSite` on session cookies.',
      express: [
        'Set the flags on the cookie:',
        '```ts',
        'res.cookie(\'sid\', token, { httpOnly: true, secure: true, sameSite: \'lax\' });',
        '```',
      ].join('\n'),
      next: [
        'Set the flags when you create the cookie:',
        '```ts',
        'cookies().set(\'sid\', token, { httpOnly: true, secure: true, sameSite: \'lax\', path: \'/\' });',
        '```',
      ].join('\n'),
      flask: [
        'Set the flags in config:',
        '```python',
        'app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Lax")',
        '```',
      ].join('\n'),
      fastapi: [
        'Set the flags on the response:',
        '```python',
        'response.set_cookie("sid", token, httponly=True, secure=True, samesite="lax")',
        '```',
      ].join('\n'),
    },
  },
  'debug-enabled': {
    what: 'Debug mode is on, which can show stack traces, settings and secrets to visitors and sometimes lets them run code.',
    fix: {
      generic: 'Turn debug off outside local development and drive it from an environment variable.',
      flask: 'Remove `debug=True` from `app.run`, and never expose the Werkzeug debugger. Use `FLASK_DEBUG=0` and run with gunicorn in production.',
      fastapi: 'Create the app with `FastAPI(debug=False)` and drive any debug flag from an environment variable that is off in production.',
      express: 'Set `NODE_ENV=production`, remove verbose error handlers that print stack traces, and do not enable debug middleware in production.',
    },
  },
  'py-flask-debug': {
    what: 'Flask runs with debug=True, which exposes an interactive console that lets anyone who reaches the app run code on your server.',
    fix: { generic: 'Remove `debug=True` from `app.run(...)`, set `FLASK_DEBUG=0`, and serve with a production server such as gunicorn.' },
  },
  'flask-hardcoded-secret-key': {
    what: 'Flask\'s SECRET_KEY is written in the code, so anyone who reads it can forge session cookies and log in as any user.',
    fix: { generic: 'Generate a new random key (`python -c "import secrets; print(secrets.token_hex(32))"`), set it as an environment variable, and read it with `app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]`. Rotating it logs everyone out.' },
  },
  'insecure-random': {
    what: 'Math.random produces guessable numbers, so tokens, codes or ids built from it can be predicted by an attacker.',
    fix: {
      generic: 'Use a cryptographic source for anything secret: `crypto.randomBytes(32).toString(\'hex\')` or `crypto.randomUUID()` in Node, `crypto.getRandomValues` in the browser.',
    },
  },
  'py-insecure-random': {
    what: 'The random module is predictable, so tokens or codes made with it can be guessed by an attacker.',
    fix: { generic: 'Use the `secrets` module: `secrets.token_urlsafe(32)` or `secrets.token_hex(16)`.' },
  },
  'weak-hash': {
    what: 'MD5 and SHA-1 are broken for security use, so hashed passwords or signatures made with them can be cracked or forged quickly.',
    fix: {
      generic: 'For passwords use a slow password hash (`bcrypt` or `argon2`), for signatures use HMAC-SHA-256. MD5 or SHA-1 is only fine for cache keys and ids.',
      python: 'For passwords use `bcrypt` or `argon2-cffi`; for integrity use `hashlib.sha256`. MD5 or SHA-1 is only fine for cache keys and ids.',
    },
  },
  'py-weak-hash': {
    what: 'MD5 and SHA-1 are broken for security use, so passwords or signatures hashed this way can be cracked or forged quickly.',
    fix: { generic: 'Use `bcrypt` or `argon2-cffi` for passwords and `hashlib.sha256` or `hmac` for integrity. MD5 or SHA-1 is only fine for cache keys, with `usedforsecurity=False`.' },
  },
  'insecure-http-url': {
    what: 'The app talks to a service over plain http, so anyone on the network path can read or change the traffic, including tokens.',
    fix: { generic: 'Switch the URL to `https://`. Plain http is only fine for `localhost` during development.' },
  },
  'tls-verification-disabled': {
    what: 'Certificate checking is turned off, so anyone on the network can impersonate the other server and read or change the traffic.',
    fix: { generic: 'Remove `rejectUnauthorized: false` or `NODE_TLS_REJECT_UNAUTHORIZED=0`, and fix the real certificate problem (install the CA bundle or use a valid certificate).' },
  },
  'py-requests-noverify': {
    what: 'requests is told not to check TLS certificates, so anyone on the network can impersonate the server and read or alter the traffic.',
    fix: { generic: 'Remove `verify=False`. If you use a private CA, pass `verify="/path/to/ca.pem"` instead.' },
  },
  'missing-auth-route': {
    what: 'No sign-in check was found in this route\'s handler. If nothing else (a wrapper, decorator, middleware or layout) guards it, anyone who can reach the server can use it; if something does, ignore this.',
    fix: {
      generic: 'Check the session on the server before touching data and return 401 when there is none.',
      express: [
        'Add an auth middleware to the route:',
        '```ts',
        'function requireAuth(req, res, next) { if (!req.user) return res.status(401).json({ error: \'unauthorized\' }); next(); }',
        'app.post(\'/api/orders\', requireAuth, handler);',
        '```',
      ].join('\n'),
      next: [
        'Check the session at the top of the handler:',
        '```ts',
        'const session = await auth();',
        'if (!session?.user) return NextResponse.json({ error: \'unauthorized\' }, { status: 401 });',
        '```',
      ].join('\n'),
      fastapi: [
        'Require an authenticated user as a dependency:',
        '```python',
        '@router.post("/orders")',
        'async def create(order: Order, user: User = Depends(get_current_user)): ...',
        '```',
      ].join('\n'),
      flask: [
        'Require login on the view:',
        '```python',
        '@app.post("/orders")',
        '@login_required',
        'def create_order(): ...',
        '```',
      ].join('\n'),
    },
  },
  'server-action-no-auth': {
    what: 'This Next.js server action can be called by anyone with the right request, because it never checks who the user is.',
    fix: {
      generic: [
        'Check the session inside every server action, not only in the page:',
        '```ts',
        '\'use server\';',
        'const session = await auth();',
        'if (!session?.user) throw new Error(\'Unauthorized\');',
        '```',
      ].join('\n'),
    },
  },
  'idor-missing-ownership-check': {
    what: 'Any logged-in user can read or change another user\'s record by changing the id in the request.',
    fix: {
      generic: 'Look the record up by id and the signed-in user together, and return 404 when it does not match: `where id = $1 and user_id = $2`.',
      supabase: 'Add `.eq(\'user_id\', user.id)` to the query and an RLS policy `using (auth.uid() = user_id)` so the database enforces it too.',
      express: [
        'Scope the lookup to the caller:',
        '```ts',
        'const item = await Item.findOne({ _id: req.params.id, owner: req.user.id });',
        'if (!item) return res.status(404).end();',
        '```',
      ].join('\n'),
      next: [
        'Scope the lookup to the caller:',
        '```ts',
        'const item = await db.item.findFirst({ where: { id: params.id, userId: session.user.id } });',
        'if (!item) return NextResponse.json({ error: \'not found\' }, { status: 404 });',
        '```',
      ].join('\n'),
      fastapi: [
        'Scope the lookup to the caller:',
        '```python',
        'item = db.query(Item).filter(Item.id == item_id, Item.owner_id == user.id).first()',
        'if not item: raise HTTPException(status_code=404)',
        '```',
      ].join('\n'),
    },
  },
  'auth-bypass': {
    what: 'A protected endpoint answered a request that had no valid login, so anyone can use it without an account.',
    fix: { generic: 'Enforce authentication on the server for this route (middleware or a dependency), return 401 before running any logic, and do not rely on the front end hiding the page.' },
    live: true,
  },
  'exposed-admin-route': {
    what: 'An admin page or API answered without a login, so a stranger can reach your admin tools.',
    fix: { generic: 'Require an authenticated admin role on the server for every admin route (deny by default), and consider not exposing admin tools on the public host at all.' },
    live: true,
  },
  'missing-rate-limit': {
    what: 'Nothing slows repeated requests, so attackers can guess passwords, spam sign-ups or run up your bills.',
    fix: {
      generic: 'Add a rate limit to login, sign-up, password reset and any costly endpoint.',
      express: [
        'Limit requests per IP:',
        '```ts',
        'import rateLimit from \'express-rate-limit\';',
        'app.use(\'/api/auth\', rateLimit({ windowMs: 15 * 60 * 1000, max: 20 }));',
        '```',
      ].join('\n'),
      next: 'Use a shared store such as Upstash: `const { success } = await new Ratelimit({ redis, limiter: Ratelimit.slidingWindow(10, \'10 s\') }).limit(ip);` and return 429 when it is false.',
      fastapi: 'Use slowapi: `limiter = Limiter(key_func=get_remote_address)` and decorate the route with `@limiter.limit("10/minute")`.',
      flask: 'Use Flask-Limiter: `limiter = Limiter(get_remote_address, app=app)` and decorate the view with `@limiter.limit("10/minute")`.',
    },
    live: true,
  },
  'missing-security-headers': {
    what: 'The app does not send standard browser protections, which makes clickjacking, script injection and downgrade attacks easier.',
    fix: {
      generic: 'Send `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security` and `X-Frame-Options` (or `frame-ancestors`).',
      express: 'Add helmet: `import helmet from \'helmet\'; app.use(helmet());`.',
      next: 'Add them in `next.config.js`: `async headers() { return [{ source: \'/(.*)\', headers: [{ key: \'X-Content-Type-Options\', value: \'nosniff\' }, { key: \'X-Frame-Options\', value: \'DENY\' }] }]; }`.',
      fastapi: 'Add a middleware that sets the headers on every response, for example `response.headers["X-Content-Type-Options"] = "nosniff"`.',
      flask: 'Use Flask-Talisman: `Talisman(app)`.',
    },
    live: true,
  },
  'secret-in-response': {
    what: 'The app returned something that looks like a secret or credential in a response, so any visitor who gets that response can steal it.',
    fix: { generic: 'Stop returning the value: select only the fields the client needs, never serialize whole user or config objects, and rotate the secret that was exposed.' },
    live: true,
  },
  'stack-trace-leak': {
    what: 'An error response includes a stack trace, which tells attackers your file paths, libraries and sometimes secrets.',
    fix: {
      generic: 'Return a generic error message to clients and log the details on the server only.',
      express: 'Add an error handler that sends `{ error: \'internal error\' }` and logs `err` server-side; run with `NODE_ENV=production`.',
      fastapi: 'Add an exception handler that returns a generic 500 body, and keep `debug=False`.',
      flask: 'Register an error handler that returns a generic message, and turn debug off.',
    },
    live: true,
  },
  'version-banner': {
    what: 'The server announces its exact software and version, which helps attackers pick a known exploit.',
    fix: {
      generic: 'Remove the version header (for example `X-Powered-By`).',
      express: 'Run `app.disable(\'x-powered-by\')` or use helmet.',
      next: 'Set `poweredByHeader: false` in `next.config.js`.',
    },
    live: true,
  },
  'common-path-exposure': {
    what: 'A sensitive file or admin page that people commonly guess (like .env, .git or a database dump) is reachable from the internet.',
    fix: { generic: 'Remove the file from the web root or deny the path in your server or host config, and rotate any secret it contained.' },
    live: true,
  },
  'slow-endpoint': {
    what: 'This endpoint responded slowly, so users wait and a handful of requests can tie up the server.',
    fix: { generic: 'Find the slow query or external call, add an index or cache, and move heavy work to a background job.' },
    live: true,
  },
  'missing-cache-headers': {
    what: 'Responses carry no caching headers, so every visit downloads everything again and your server does more work than needed.',
    fix: { generic: 'Add `Cache-Control` headers: long-lived and immutable for hashed assets, `no-store` for private data.' },
    live: true,
  },
  'unscoped-list': {
    what: 'A list endpoint returned records that belong to another user, so people can see each other\'s data.',
    fix: { generic: 'Filter every list query by the signed-in user (or tenant) on the server, e.g. `where user_id = $1`, and add database-level protection such as RLS.' },
    live: true,
  },
};
