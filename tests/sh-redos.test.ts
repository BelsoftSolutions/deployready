import { LINE_RULES } from '../src/analysis/rules';

const unit = (s: string, n: number) => s.repeat(Math.ceil(n / s.length)).slice(0, n);
const make = (n: number): Record<string, string> => ({
  a: unit('a', n),
  eq: unit('=', n),
  quotes: unit('"', n),
  sq: unit("'", n),
  backtick: unit('`', n),
  tpl: unit('${', n),
  comment: unit('/*', n),
  spaces: unit(' ', n),
  backslash: unit('\\', n),
  mixed: unit('a = "${x}" + \'b\' /* \\ ', n),
  call: 'db.query(' + unit('`select ${a} ` + ', n),
  env: 'const k = process.env.' + unit('A_', n),
  assign: 'password' + unit(' ', n) + '=' + unit(' ', n),
  req: unit('req.query.', n),
  generic: unit('(', n),
  tagged: unit('<a ', n),
});

describe('line rule regexes: ReDoS guard', () => {
  const rules = LINE_RULES.filter((r) => r.re);
  it('has rules to test', () => expect(rules.length).toBeGreaterThan(20));

  for (const n of [4000, 10000]) {
    const lines = make(n);
    it(`every rule finishes under 200 ms per ${n}-char adversarial line`, () => {
      const slow: string[] = [];
      for (const r of rules) {
        const re = new RegExp(r.re!.source, r.re!.flags.replace(/[gy]/g, ''));
        for (const [name, line] of Object.entries(lines)) {
          const time = (): number => {
            const t = process.hrtime.bigint();
            re.test(line);
            return Number(process.hrtime.bigint() - t) / 1e6;
          };
          let ms = time();
          if (ms > 200) ms = Math.min(ms, time()); // a real ReDoS stays slow; a GC pause or a busy CI core does not
          if (ms > 200) slow.push(`${r.rule} on ${name}/${n}: ${ms.toFixed(0)}ms`);
        }
      }
      expect(slow).toEqual([]);
    }, 120000);
  }
});
