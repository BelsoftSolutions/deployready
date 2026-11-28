import { getCodeContext } from '../src/analysis/codeContext';

/** 1-based line, 0-based column of the first occurrence of `needle`. */
function at(source: string, needle: string): [number, number] {
  const idx = source.indexOf(needle);
  if (idx < 0) throw new Error('needle not found');
  const before = source.slice(0, idx).split('\n');
  return [before.length, before[before.length - 1]!.length];
}

describe('w2: code context (text vs code in JS-family files)', () => {
  const src = [
    'const a = "plain eval(x) text";', //1
    'const b = `tpl eval(y) ${real(1)} more eval(z)`;', //2
    'const c = `no expr eval(w)`;', //3
    'const d = escaped(`doc \\${notReal} eval(q)`);', //4
    'const e = <p>jsx eval(t) {call()} tail</p>;', //5
    'eval(code);', //6
  ].join('\n');
  const ctx = getCodeContext('x.tsx', src)!;

  it('parses a JS-family file', () => expect(ctx).not.toBeNull());

  it('is text inside string literals, template quasis and JSX text', () => {
    expect(ctx.inText(...at(src, 'eval(x)'))).toBe(true);
    expect(ctx.inText(...at(src, 'eval(y)'))).toBe(true);
    expect(ctx.inText(...at(src, 'eval(z)'))).toBe(true);
    expect(ctx.inText(...at(src, 'eval(w)'))).toBe(true);
    expect(ctx.inText(...at(src, 'eval(t)'))).toBe(true);
    expect(ctx.inText(...at(src, 'eval(q)'))).toBe(true);
  });

  it('is code inside ${} expressions, JSX expression containers and plain code', () => {
    expect(ctx.inText(...at(src, 'real(1)'))).toBe(false);
    expect(ctx.inText(...at(src, 'call()'))).toBe(false);
    expect(ctx.inText(...at(src, 'eval(code)'))).toBe(false);
  });

  it('reports whether the enclosing template has real expressions', () => {
    expect(ctx.templateHasExpressions(...at(src, 'eval(y)'))).toBe(true);
    expect(ctx.templateHasExpressions(...at(src, 'eval(w)'))).toBe(false);
    // `\${notReal}` is escaped text, not an interpolation
    expect(ctx.templateHasExpressions(...at(src, 'eval(q)'))).toBe(false);
    expect(ctx.templateHasExpressions(...at(src, 'eval(x)'))).toBe(false);
  });

  it('returns null for non-JS files and for unparseable input', () => {
    expect(getCodeContext('a.py', 'x = "eval(1)"')).toBeNull();
    expect(getCodeContext('a.js', '}{ <<< not js ;;; `')).toBeNull();
  });

  it('caches per file and source', () => {
    expect(getCodeContext('x.tsx', src)).toBe(ctx);
  });
});
