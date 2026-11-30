import { commandInjectionJs } from '../src/analysis/vuln/cmdInjection';

const js = (src: string, p = 'server.js') => commandInjectionJs(p, src).map((f) => `${f.rule}:${f.severity}`);

describe('command-injection (taint)', () => {
  it.each([
    ['promisify(exec) concat', `const { promisify } = require('util');\nconst execAsync = promisify(require('child_process').exec);\napp.get('/p', async (req, res) => { await execAsync('ping ' + req.query.host); });`],
    ['util.promisify(child_process.exec) template via variable', `const util = require('util'); const cp = require('child_process');\nconst run = util.promisify(cp.exec);\napp.post('/c', async (req, res) => { const cmd = \`convert \${req.body.f} o.png\`; await run(cmd); });`],
    ['ES import exec with concatenation', `import { exec } from 'child_process';\napp.get('/p', (req, res) => { exec('ls ' + req.query.dir, () => {}); });`],
    ['spawn with shell true', `const { spawn } = require('child_process');\napp.get('/p', (req, res) => { spawn('ls ' + req.query.d, { shell: true }); });`],
    ['execFile sh -c', `const { execFile } = require('child_process');\napp.get('/p', (req, res) => { execFile('sh', ['-c', req.query.cmd], () => {}); });`],
    ['same-file helper', `const { exec } = require('child_process');\nfunction sh(c) { return new Promise((ok) => exec(c, ok)); }\napp.get('/p', async (req, res) => { await sh('git log ' + req.query.ref); });`],
    ['server action formData', `'use server';\nimport { exec } from 'node:child_process';\nexport async function run(formData: FormData) { exec(formData.get('cmd') as string); }`],
  ])('flags %s', (_n, src) => {
    expect(js(src)).toEqual(['command-injection:critical']);
  });

  it.each([
    ['execFile with args array', `const { promisify } = require('util');\nconst efa = promisify(require('child_process').execFile);\napp.get('/p', async (req, res) => { await efa('ping', ['-c', '1', req.query.host]); });`],
    ['constant command', `const { promisify } = require('util');\nconst execAsync = promisify(require('child_process').exec);\napp.get('/p', async () => { await execAsync('uptime'); });`],
    ['allowlisted value', `const { exec } = require('child_process');\nconst OK = ['a', 'b'];\napp.get('/p', (req, res) => { const h = req.query.h; if (!OK.includes(h)) return res.end(); exec('ping ' + h); });`],
    ['numeric cast', `const { exec } = require('child_process');\napp.get('/p', (req, res) => { exec('kill ' + parseInt(req.query.pid, 10)); });`],
    ['argv in a CLI script', `const { exec } = require('child_process');\nexec('git checkout ' + process.argv[2]);`],
    ['regexp exec is not a shell', `app.get('/p', (req, res) => { const m = /a(b)/.exec(req.query.s); res.send(m); });`],
  ])('stays quiet for %s', (_n, src) => {
    expect(js(src)).toEqual([]);
  });
});
