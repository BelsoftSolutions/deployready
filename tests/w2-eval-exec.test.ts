import { scanFiles, byRule } from './w2-helpers';

describe('w2: eval/exec method calls are not code injection', () => {
  it.each([
    'session.exec(statement)',
    'result = session.exec(select(User)).all()',
    'cursor.execute(q)',
    'x = db.eval(expr)',
    'm = regex.exec(s)',
    'def exec(self, sql):',
    'async def eval(self, x):',
  ])('python: %s is not flagged', async (line) => {
    const f = await scanFiles({ 'a.py': line + '\n' });
    expect(byRule(f, 'py-eval-exec')).toHaveLength(0);
  });

  it.each(['eval(user)', 'x = exec(code)', 'exec (code, {})', 'builtins.exec(code)', 'y = eval(request.args["q"])'])(
    'python: %s is flagged',
    async (line) => {
      const f = await scanFiles({ 'a.py': line + '\n' });
      expect(byRule(f, 'py-eval-exec')).toHaveLength(1);
    },
  );

  it.each(['db.eval(x)', 'regex.exec(s)', 'const m = /a/.exec(s)', 'this.eval(code)', 'obj.$eval(x)', 'my_eval(x)'])(
    'js: %s is not flagged',
    async (line) => {
      const f = await scanFiles({ 'a.js': line + ';\n' });
      expect(byRule(f, 'eval-usage')).toHaveLength(0);
    },
  );

  it.each(['eval(user)', 'const r = eval(req.body.x)', 'new Function(body)', 'new Function ("a", body)', 'window.eval(code)', 'globalThis.eval(code)'])(
    'js: %s is flagged',
    async (line) => {
      const f = await scanFiles({ 'a.js': line + ';\n' });
      expect(byRule(f, 'eval-usage')).toHaveLength(1);
    },
  );
});
