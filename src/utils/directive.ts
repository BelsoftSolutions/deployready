/**
 * Does the source start with a directive prologue entry like 'use client' / 'use server', after any BOM, whitespace and
 * comments? Linear scan: the regex this replaces (`^\s*(?:(?:\/\/[^\n]*|\/\*[\s\S]*?\*\/)\s*)*['"]use client['"]`)
 * backtracked exponentially on long runs of `//` comment lines that contain `//` themselves (0.7.0 hang).
 */
export function hasLeadingDirective(source: string, directive: string): boolean {
  let i = source.charCodeAt(0) === 0xfeff ? 1 : 0;
  const n = source.length;
  for (;;) {
    while (i < n && /\s/.test(source[i]!)) i++;
    if (source.startsWith('//', i)) {
      const nl = source.indexOf('\n', i);
      if (nl < 0) return false;
      i = nl + 1;
    } else if (source.startsWith('/*', i)) {
      const end = source.indexOf('*/', i + 2);
      if (end < 0) return false;
      i = end + 2;
    } else break;
  }
  const q = source[i];
  if (q !== '"' && q !== "'") return false;
  return source.startsWith(directive + q, i + 1);
}
