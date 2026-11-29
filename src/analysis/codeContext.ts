/**
 * Code context for JS-family files: is a source position inside text (a string literal, a template
 * literal's text, JSX text) or inside real code? Line rules use it so documentation samples and prose
 * ("DISABLE ROW LEVEL SECURITY" in a JSX paragraph, SQL in a blog-post template) are not reported as
 * code. A file is parsed once, lazily (only when a rule hit needs it), and cached.
 *
 * On any parse failure `getCodeContext` returns null and callers keep their old behaviour.
 */
import * as path from 'path';
import { parse } from '@babel/parser';

const JS_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);

export type TextKind = 'string' | 'template' | 'jsx';

/** A run of text in the source: the innermost string / template quasi / JSX text around a position. */
export interface TextSpan {
  kind: TextKind;
  /** Offsets of this run of text (for a template, one quasi between interpolations). */
  start: number;
  end: number;
  /** The text itself (for a string literal, without the quotes). */
  text: string;
  /** 1-based first and last line of the whole literal (for a template, the whole template literal). */
  firstLine: number;
  lastLine: number;
  /** Offset of the whole literal and where it ends (a template's backticks included). */
  literalStart: number;
  literalEnd: number;
  /** Template literal: start offsets of its real `${}` expressions (escaped `\${` is just text). */
  expressionStarts: number[];
  /** String or template literal that is an operand of a `+` chain that also has a non-literal operand. */
  concatenatedWithNonLiteral: boolean;
  /** Template literal used as a tagged template (`sql\`...\``): the tag's source text, e.g. `sql`, `Prisma.sql`. */
  tag?: string;
}

export interface CodeContext {
  /** Innermost text run at a position (1-based line, 0-based column), or null when it is code. */
  textAt(line: number, column: number): TextSpan | null;
  /** True when the position is inside JSX text, a string literal or a template literal's text. */
  inText(line: number, column: number): boolean;
  /** True when the template literal around the position has at least one real `${}` expression. */
  templateHasExpressions(line: number, column: number): boolean;
  /** Absolute offset of a 1-based line / 0-based column. */
  offsetOf(line: number, column: number): number;
  /** True when the position is inside a `//` or `/* *\/` comment. */
  inComment(line: number, column: number): boolean;
  /** Source text before the literal that holds the position, for "is this an argument of query(...)" checks. */
  readonly source: string;
}

type Ast = { type: string; start?: number | null; end?: number | null; [key: string]: unknown };

const cache = new Map<string, { source: string; ctx: CodeContext | null }>();
const CACHE_MAX = 64;

/** Context for a file, or null when it is not a JS-family file or cannot be parsed. Cached per path + source. */
export function getCodeContext(relPath: string, source: string): CodeContext | null {
  if (!JS_EXTS.has(path.extname(relPath).toLowerCase())) return null;
  const hit = cache.get(relPath);
  if (hit && hit.source === source) return hit.ctx;
  const ctx = build(source);
  if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value as string);
  cache.set(relPath, { source, ctx });
  return ctx;
}

function build(source: string): CodeContext | null {
  let ast: unknown;
  let comments: Array<{ start: number; end: number }> = [];
  try {
    const file = parse(source, {
      sourceType: 'unambiguous',
      errorRecovery: true,
      plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'topLevelAwait', 'importAssertions'],
    });
    ast = file.program;
    comments = (file.comments ?? []).map((c) => ({ start: c.start ?? 0, end: c.end ?? 0 })).sort((a, b) => a.start - b.start);
  } catch {
    return null;
  }
  const inComment = (offset: number): boolean => {
    let lo = 0;
    let hi = comments.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const c = comments[mid]!;
      if (offset < c.start) hi = mid - 1;
      else if (offset >= c.end) lo = mid + 1;
      else return true;
    }
    return false;
  };

  const lineStarts = [0];
  for (let i = source.indexOf('\n'); i >= 0; i = source.indexOf('\n', i + 1)) lineStarts.push(i + 1);
  const lineOf = (offset: number): number => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStarts[mid]! <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };

  const spans: TextSpan[] = [];
  const concatenated = new Set<Ast>();
  const tags = new Map<Ast, string>();

  const isLiteralOperand = (n: Ast): boolean =>
    n.type === 'StringLiteral' ||
    n.type === 'NumericLiteral' ||
    (n.type === 'TemplateLiteral' && (n.expressions as Ast[]).length === 0);

  const operands = (n: Ast, out: Ast[]): void => {
    if (n.type === 'BinaryExpression' && n.operator === '+') {
      operands(n.left as Ast, out);
      operands(n.right as Ast, out);
    } else out.push(n);
  };

  const push = (s: Omit<TextSpan, 'firstLine' | 'lastLine' | 'text'> & { text?: string }, litStart: number, litEnd: number): void => {
    if (s.end <= s.start) return;
    spans.push({
      ...s,
      text: s.text ?? source.slice(s.start, s.end),
      firstLine: lineOf(litStart),
      lastLine: lineOf(Math.max(litStart, litEnd - 1)),
    });
  };

  // Iterative walk: deeply nested generated code must not overflow the stack.
  const stack: Ast[] = [ast as Ast];
  while (stack.length > 0) {
    const n = stack.pop()!;
    const start = n.start ?? 0;
    const end = n.end ?? 0;
    switch (n.type) {
      case 'BinaryExpression':
        if (n.operator === '+' && !concatenated.has(n)) {
          const ops: Ast[] = [];
          operands(n, ops);
          if (ops.some((o) => !isLiteralOperand(o))) for (const o of ops) concatenated.add(o);
        }
        break;
      case 'StringLiteral':
        push(
          {
            kind: 'string',
            start,
            end,
            text: source.slice(start + 1, end - 1),
            literalStart: start,
            literalEnd: end,
            expressionStarts: [],
            concatenatedWithNonLiteral: concatenated.has(n),
          },
          start,
          end,
        );
        break;
      case 'JSXText':
        push({ kind: 'jsx', start, end, literalStart: start, literalEnd: end, expressionStarts: [], concatenatedWithNonLiteral: false }, start, end);
        break;
      case 'TaggedTemplateExpression': {
        const tag = n.tag as Ast;
        tags.set(n.quasi as Ast, source.slice(tag.start ?? 0, tag.end ?? 0));
        break;
      }
      case 'TemplateLiteral': {
        const exprs = n.expressions as Ast[];
        const expressionStarts = exprs.map((e) => e.start ?? 0);
        const quasis = n.quasis as Ast[];
        // Text runs: from the opening backtick to the first `${`, between `}` and the next `${`, to the closing backtick.
        // The `${`/`}` delimiters count as text; expression offsets are carved out of the runs.
        let from = start;
        for (let i = 0; i < quasis.length; i++) {
          const to = i < exprs.length ? Math.max(from, quasiEnd(source, exprs[i]!.start ?? 0)) : end;
          push(
            {
              kind: 'template',
              start: from,
              end: to,
              literalStart: start,
              literalEnd: end,
              expressionStarts,
              concatenatedWithNonLiteral: concatenated.has(n),
              ...(tags.has(n) ? { tag: tags.get(n) } : {}),
            },
            start,
            end,
          );
          from = i < exprs.length ? Math.min(end, exprEnd(source, exprs[i]!.end ?? to)) : end;
        }
        break;
      }
      default:
    }
    for (const key of Object.keys(n)) {
      if (key === 'loc' || key === 'extra' || key === 'leadingComments' || key === 'trailingComments' || key === 'innerComments') continue;
      const v = n[key];
      if (Array.isArray(v)) {
        for (let i = v.length - 1; i >= 0; i--) {
          const c = v[i] as Ast | null;
          if (c && typeof c.type === 'string') stack.push(c);
        }
      } else if (v && typeof v === 'object' && typeof (v as Ast).type === 'string') stack.push(v as Ast);
    }
  }

  // Template runs may be nested inside expressions of other templates; spans were carved so they never overlap
  // a nested literal, but a StringLiteral inside `${}` is its own span. Sort for binary search.
  spans.sort((a, b) => a.start - b.start || b.end - a.end);

  const find = (offset: number): TextSpan | null => {
    // spans are non-overlapping except where a string/jsx/template sits inside a carved-out expression, which is
    // outside every enclosing run, so the first run containing the offset is the innermost.
    let lo = 0;
    let hi = spans.length - 1;
    let best = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (spans[mid]!.start <= offset) {
        best = mid;
        lo = mid + 1;
      } else hi = mid - 1;
    }
    for (let i = best; i >= 0 && i > best - 4; i--) {
      const s = spans[i]!;
      if (offset >= s.start && offset < s.end) return s;
    }
    return null;
  };

  const offsetOf = (line: number, column: number): number => (lineStarts[line - 1] ?? source.length) + column;
  return {
    source,
    offsetOf,
    textAt: (line, column) => find(offsetOf(line, column)),
    inText: (line, column) => find(offsetOf(line, column)) !== null,
    inComment: (line, column) => inComment(offsetOf(line, column)),
    templateHasExpressions: (line, column) => {
      const s = find(offsetOf(line, column));
      return Boolean(s && s.kind === 'template' && s.expressionStarts.length > 0);
    },
  };
}

/** A template run stops where its `${` begins: the expression starts after `${` (and any whitespace). */
function quasiEnd(source: string, exprStart: number): number {
  const i = source.lastIndexOf('${', exprStart);
  return i >= 0 ? i : exprStart;
}

/** The run after an expression starts after its closing `}`. */
function exprEnd(source: string, exprEnd: number): number {
  const i = source.indexOf('}', exprEnd);
  return i >= 0 ? i + 1 : exprEnd;
}
