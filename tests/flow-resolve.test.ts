import { createResolver, parseResolverConfig, stripJsonc } from '../src/analysis/flow/resolve';

const known = (...paths: string[]) => new Set(paths);

describe('flow resolve: relative specifiers', () => {
  const r = createResolver(known('app/routes/a.js', 'app/lib/h.ts', 'app/lib/util/index.js', 'app/lib/comp.tsx', 'app/x.mjs', 'app/y.cts', 'app/ui/index.jsx', 'app/data.json'));
  it.each([
    ['app/routes/a.js', '../lib/h', 'app/lib/h.ts'],
    ['app/routes/a.js', '../lib/h.ts', 'app/lib/h.ts'],
    ['app/routes/a.js', '../lib/util', 'app/lib/util/index.js'],
    ['app/routes/a.js', '../lib/comp', 'app/lib/comp.tsx'],
    ['app/routes/a.js', '../x', 'app/x.mjs'],
    ['app/routes/a.js', '../y', 'app/y.cts'],
    ['app/routes/a.js', '../ui', 'app/ui/index.jsx'],
    ['app/routes/a.js', '../lib/h.js', 'app/lib/h.ts'], // TS-style .js specifier for a .ts file
    ['app/routes/a.js', './a', 'app/routes/a.js'],
  ])('%s imports %s -> %s', (from, spec, want) => {
    expect(r.resolve(from, spec)).toBe(want);
  });
  it('does not resolve bare packages, node: builtins, urls, missing files or escapes from the root', () => {
    expect(r.resolve('app/routes/a.js', 'express')).toBeNull();
    expect(r.resolve('app/routes/a.js', 'node:fs')).toBeNull();
    expect(r.resolve('app/routes/a.js', 'https://x.test/a.js')).toBeNull();
    expect(r.resolve('app/routes/a.js', '../nope')).toBeNull();
    expect(r.resolve('app/routes/a.js', '../../../../etc/passwd')).toBeNull();
    expect(r.resolve('app/routes/a.js', '../data.json')).toBeNull();
  });
});

describe('flow resolve: tsconfig paths and baseUrl', () => {
  const files = known('src/app/page.ts', 'src/lib/db.ts', 'lib/other.ts', 'src/actions/index.ts', 'shared/util.ts');
  it('resolves the common "@/*": ["./*"] alias', () => {
    const cfg = parseResolverConfig('{ "compilerOptions": { "paths": { "@/*": ["./*"] } } }');
    const r = createResolver(files, cfg);
    expect(r.resolve('src/app/page.ts', '@/lib/other')).toBe('lib/other.ts');
  });
  it('resolves "@/*": ["./src/*"] with comments and trailing commas', () => {
    const cfg = parseResolverConfig(`{
      // comment
      "compilerOptions": {
        /* block */ "target": "es2020",
        "paths": { "@/*": ["./src/*"], },
      },
    }`);
    const r = createResolver(files, cfg);
    expect(r.resolve('src/app/page.ts', '@/lib/db')).toBe('src/lib/db.ts');
    expect(r.resolve('src/app/page.ts', '@/actions')).toBe('src/actions/index.ts');
    expect(r.resolve('src/app/page.ts', '@/missing')).toBeNull();
  });
  it('resolves bare specifiers through baseUrl, and exact aliases', () => {
    const cfg = parseResolverConfig('{ "compilerOptions": { "baseUrl": "src", "paths": { "db": ["lib/db"] } } }');
    const r = createResolver(files, cfg);
    expect(r.resolve('src/app/page.ts', 'lib/db')).toBe('src/lib/db.ts');
    expect(r.resolve('src/app/page.ts', 'db')).toBe('src/lib/db.ts');
    expect(r.resolve('src/app/page.ts', 'react')).toBeNull();
  });
  it('ignores an unparsable config and a config without paths/baseUrl', () => {
    expect(parseResolverConfig('{ not json')).toBeNull();
    expect(parseResolverConfig('{ "compilerOptions": { "strict": true } }')).toBeNull();
    expect(parseResolverConfig(undefined)).toBeNull();
    const r = createResolver(files, parseResolverConfig('{ nope'));
    expect(r.resolve('src/app/page.ts', '@/lib/db')).toBeNull();
    expect(r.resolve('src/app/page.ts', '../lib/db')).toBe('src/lib/db.ts');
  });
  it('stripJsonc keeps comment-like text inside strings', () => {
    expect(JSON.parse(stripJsonc('{ "a": "http://x // not a comment", /* c */ "b": [1,2,], }'))).toEqual({ a: 'http://x // not a comment', b: [1, 2] });
  });
});
