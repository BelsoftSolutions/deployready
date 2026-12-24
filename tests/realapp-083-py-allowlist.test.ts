import { scanFiles } from './w2-helpers';

/** A `{name}` in SQL is lowered to a note only when the allowlist check really protects the query. */
const severity = async (body: string) =>
  (await scanFiles({ 'app.py': `from flask import request\n\nALLOWED = ["users"]\n\n${body}` })).find((f) => f.rule === 'py-sql-fstring')?.severity;
const query = 'cur.execute(f"SELECT * FROM {name}")';

describe('py-sql-fstring allowlist', () => {
  it.each([
    ['guard in the same block', `def f(cur, name):\n    if name not in ALLOWED:\n        return None\n    ${query}\n`],
    ['guard in an outer block', `def f(cur, name):\n    if name not in ALLOWED:\n        raise ValueError(name)\n    with cur:\n        ${query}\n`],
    ['query inside the loop', `def f(cur):\n    for name in ALLOWED:\n        try:\n            ${query}\n        except Exception:\n            pass\n`],
  ])('lowers: %s', async (_, body) => {
    expect(await severity(body)).toBe('info');
  });
  it.each([
    ['guard in one branch', `def f(cur, name, strict):\n    if strict:\n        if name not in ALLOWED:\n            return None\n    ${query}\n`],
    ['guard that only logs', `def f(cur, name):\n    if name not in ALLOWED:\n        log(name)\n    ${query}\n`],
    ['after the loop', `def f(cur):\n    for name in ALLOWED:\n        pass\n    ${query}\n`],
    ['rebound by a tuple', `def f(cur):\n    for name in ALLOWED:\n        name, x = request.args["n"], 1\n        ${query}\n`],
    ['list from the request', `def f(cur):\n    INPUT_NAMES = request.args.getlist("n")\n    for name in INPUT_NAMES:\n        ${query}\n`],
    ['list from the request through another name', `def f(cur):\n    raw = request.args["n"]\n    VALID_NAMES = raw.split(",")\n    for name in VALID_NAMES:\n        ${query}\n`],
    ['list passed by the caller', `def f(cur, name, allowed):\n    if name not in allowed:\n        return None\n    ${query}\n`],
  ])('does not lower: %s', async (_, body) => {
    expect(['warning', 'critical']).toContain(await severity(body));
  });
});
