/**
 * 0.8.1: false-positive classes from the 19-app polyglot benchmark (Laravel, Rails, Go, Django, Flask, Firebase apps).
 * Each fix has a negative (the false positive is gone) and a positive (the real finding next to it still fires).
 */
import { scanFiles } from './w2-helpers';
import { isValidationRuleString, realLowSecretSpans } from '../src/secrets/precision';
import { isNamespaceIri } from '../src/analysis/rules';
import { projectPyRedirectSanitizers } from '../src/analysis/web/pyTaint';
import { redirectPython } from '../src/analysis/web/redirect';

// Built at run time so this file holds no credential-shaped literal.
const pw = ['Fm', 'TKs5vX52uf', 'KR1rd8tn4MoS'].join('');
const dbUrl = (host: string) => ['postgresql://postgres:', pw, '@', host, '/postgres'].join('');

describe('0.8.1 CI service-container passwords do not block release', () => {
  it('a DB URL for a compose service in .ci/compose.ci.yaml is info, not critical', async () => {
    const out = await scanFiles({ '.ci/compose.ci.yaml': `services:\n  app:\n    environment:\n      DATABASE_URL: "${dbUrl('postgres')}"\n` });
    const f = out.find((x) => x.file === '.ci/compose.ci.yaml' && /secret/.test(x.rule));
    expect(f?.severity).toBe('info');
    expect(f?.description).toMatch(/CI service container/);
  });

  it('the same URL in a workflow with a localhost host is info', async () => {
    const out = await scanFiles({ '.github/workflows/test.yml': `env:\n  TEST_DATABASE_URL: "${dbUrl('localhost:5432')}"\n` });
    expect(out.filter((x) => x.severity === 'critical')).toEqual([]);
  });

  it('a DB URL with a real remote host in a CI file stays critical', async () => {
    const out = await scanFiles({ '.ci/compose.ci.yaml': `environment:\n  DATABASE_URL: "${dbUrl('db.prod.example-corp.com')}"\n` });
    expect(out.some((x) => x.rule === 'hardcoded-secret' && x.severity === 'critical')).toBe(true);
  });

  it('a service-host DB URL in app code (not a CI file) stays critical', async () => {
    const out = await scanFiles({ 'docker-compose.yml': `environment:\n  DATABASE_URL: "${dbUrl('postgres')}"\n` });
    expect(out.some((x) => x.rule === 'hardcoded-secret' && x.severity === 'critical')).toBe(true);
  });

  it('a provider key shape in a CI file stays critical', async () => {
    const key = ['sk', 'live', '51Hq8aB3dE5gH7jK9mN1pQ3sT5vW7xY'].join('_');
    const out = await scanFiles({ '.ci/compose.ci.yaml': `environment:\n  STRIPE_SECRET_KEY: "${key}"\n` });
    expect(out.some((x) => x.rule === 'hardcoded-secret' && x.severity === 'critical')).toBe(true);
  });
});

describe('0.8.1 Laravel validation rules and code are not secrets', () => {
  it('recognises rule strings, including ones cut by PHP concatenation', () => {
    for (const v of ['required|string|confirmed', 'required|uuid|string|max:255', 'string|check', 'confirmed|', 'required|notIn:["', 'required|same:password', 'required|string|min:8|confirmed']) {
      expect(isValidationRuleString(v)).toBe(true);
    }
    for (const v of ['hunter2|Xk9#pL', 'a8F|k2LmQ9vR7tZ1', 'Tr0ub4dor&3', 'required']) expect(isValidationRuleString(v)).toBe(false);
  });

  it('does not report validation arrays, translated labels, interpolated DSNs or a PHP Cookie call', async () => {
    const php = [
      '<?php',
      'return [',
      "  'password' => 'required|string|min:8|confirmed',",
      "  'token' => 'required|uuid|string|max:255',",
      "  'password_confirmation' => 'required|same:password',",
      "  'password' => 'confirmed|'.Setting::passwordComplexityRulesSaving('store'),",
      '];',
      '$dsn = "{$driver}:dbname={$name};host={$host}";',
      "$cookie = Cookie::forget('dark-mode');",
    ].join('\n');
    const blade = `<x-form.group.password name="password" :label="trans('auth.password.new')" v-show="show_password" />\n`;
    const out = await scanFiles({ 'app/Http/Requests/Register.php': php, 'resources/views/auth/user.blade.php': blade });
    expect(out.filter((x) => /secret/.test(x.rule))).toEqual([]);
  });

  it('still reports a real-looking hardcoded password in PHP', async () => {
    const out = await scanFiles({ 'config/mail.php': `<?php\nreturn ['password' => '${['q8Z', 'vLm2', 'Rt9wXk4p'].join('')}'];\n` });
    expect(out.some((x) => /secret/.test(x.rule) && x.severity !== 'info')).toBe(true);
    expect(realLowSecretSpans('config/mail.php', `'password' => 'required|string'`).spans).toEqual([]);
    // an interpolated string with a random literal tail is still a value
    expect(realLowSecretSpans('app/X.php', `$password = "{$user}-${['Xk9vQ2', 'mLp8rT5wYz'].join('')}";`).spans.length).toBe(1);
  });

  it('does not report Blade bindings, credential lookups or generated names', () => {
    for (const l of [
      "            apiKey: $this->credential('api_key'),",
      '                :allow-password-manager="! $field->is_sensitive"',
      '    data-cookie-id-table="{{ $object_type }}-FileUploadsTable"',
      '    document.cookie = "firefox-icon-notification-confirm=true;" + expires;',
      "$this->updateConfig('DB_PASSWORD=pixelfed', 'DB_PASSWORD='.$request->input('db_password'));",
    ]) expect(realLowSecretSpans('app/Http/Controllers/X.php', l).spans).toEqual([]);
  });
});

describe('0.8.1 http:// URLs that are never fetched', () => {
  it('skips tests, translation files and namespace IRIs', async () => {
    const out = await scanFiles({
      'tests/test_api.py': 'req = {"ids": ["http://x.example"]}\n',
      'resources/lang/de-DE/general.php': `<?php return ['gravatar_url' => '<a href="http://gravatar.com">Gravatar</a>'];\n`,
      'app/Transformer/Profile.php': `<?php\n$ctx = ['toot' => 'http://joinmastodon.org/ns#', 'ostatus' => 'http://ostatus.org#', 'rel' => 'http://webfinger.net/rel/profile-page'];\n$xml = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">';\n`,
    });
    expect(out.filter((x) => x.rule === 'insecure-http-url')).toEqual([]);
  });

  it('still reports an http:// API endpoint in app code', async () => {
    const out = await scanFiles({ 'src/api.js': "fetch('http://api.payments-provider.com/v1/charge', { method: 'POST' });\n" });
    expect(out.some((x) => x.rule === 'insecure-http-url')).toBe(true);
    expect(isNamespaceIri(`const u = "http://api.example.com/v1";`, 10)).toBe(false);
  });
});

describe('0.8.1 debug: true in bundler and i18n config', () => {
  it('skips i18next and Vite plugin debug flags, keeps a server debug flag', async () => {
    const out = await scanFiles({
      'web/src/app/i18n.js': 'i18n.init({\n  debug: true,\n});\n',
      'frontend/vite.config.ts': 'export default { plugins: [sentry({ debug: true })] };\n',
      'server/settings.py': 'DEBUG = True\n',
    });
    const hits = out.filter((x) => x.rule === 'debug-enabled').map((x) => x.file);
    expect(hits).toEqual(['server/settings.py']);
  });
});

describe('0.8.1 project redirect sanitisers (open redirect)', () => {
  const helpers = [
    'from urllib.parse import urlsplit',
    'def get_next_path(unsafe_next_path):',
    '    parts = urlsplit(unsafe_next_path)',
    '    if parts.netloc:',
    '        return "./"',
    '    return unsafe_next_path',
    '',
    'def safe_for_redirect(url):',
    '    return url_has_allowed_host_and_scheme(url, allowed_hosts=None)',
  ].join('\n');
  const view = (body: string) => ['from flask import request, redirect', '@app.route("/login")', 'def login():', ...body.split('\n').map((l) => `    ${l}`)].join('\n');

  it('finds sanitisers defined in another module', () => {
    const s = projectPyRedirectSanitizers(new Map([['app/auth/__init__.py', helpers]]));
    expect([...s].sort()).toEqual(['get_next_path', 'safe_for_redirect']);
  });

  it('clears a redirect whose target went through a project sanitiser or guard', () => {
    const s = projectPyRedirectSanitizers(new Map([['app/auth/__init__.py', helpers]]));
    for (const body of [
      'next_path = get_next_path(request.args.get("next"))\nreturn redirect(next_path)',
      'url = request.args.get("next")\nif not safe_for_redirect(url):\n    url = "/"\nreturn redirect(url)',
    ]) {
      const src = view(body);
      expect(redirectPython('app/views.py', src, src.split('\n'), s)).toEqual([]);
    }
  });

  it('still reports an unsanitised redirect, and a sanitiser name that some definition passes through', () => {
    const src = view('return redirect(request.args.get("next"))');
    expect(redirectPython('app/views.py', src, src.split('\n'), new Set()).length).toBe(1);
    const both = new Map([
      ['a.py', helpers],
      ['b.py', 'def get_next_path(x):\n    return request.args.get("next")\n'],
    ]);
    expect(projectPyRedirectSanitizers(both).has('get_next_path')).toBe(false);
    const src2 = view('next_path = get_next_path(request.args.get("next"))\nreturn redirect(next_path)');
    expect(redirectPython('app/views.py', src2, src2.split('\n'), projectPyRedirectSanitizers(both)).length).toBe(1);
  });

  it('end to end: a cross-module sanitiser clears the finding in a full scan', async () => {
    const out = await scanFiles({ 'app/auth/__init__.py': helpers, 'app/views.py': view('next_path = get_next_path(request.args.get("next"))\nreturn redirect(next_path)') });
    expect(out.filter((x) => x.rule === 'open-redirect')).toEqual([]);
    const bad = await scanFiles({ 'app/views.py': view('return redirect(request.args.get("next"))') });
    expect(bad.some((x) => x.rule === 'open-redirect')).toBe(true);
  });
});
