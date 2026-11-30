const code = `
  exports.add = function (a, b) { return a + b; };
`;

export function load(): { add(a: number, b: number): number } {
  const exports: Record<string, unknown> = {};
  new Function('exports', code)(exports);
  return exports as never;
}
