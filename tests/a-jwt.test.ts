import { jwtJs } from '../src/analysis/web/jwt';

const run = (src: string, p = 'auth.js') => jwtJs(p, src).map((f) => `${f.rule}:${f.severity}`);

describe('jwt-decode-as-auth', () => {
  it.each([
    ['decoded token assigned to req.user', `const jwt = require('jsonwebtoken');\nfunction auth(req, res, next) { const token = req.headers.authorization.split(' ')[1]; req.user = jwt.decode(token); next(); }`],
    ['decoded role compared for admin', `const jwt = require('jsonwebtoken');\nfunction isAdmin(req) { const d = jwt.decode(req.cookies.token); return d.role === 'admin'; }`],
    ['decoded sub used in a query', `import { jwtDecode } from 'jwt-decode';\nexport async function getNotes(req) { const { sub } = jwtDecode(req.headers.authorization); return Note.find({ owner: sub }); }`],
    ['returned from a getUser function (jose)', `import { decodeJwt } from 'jose';\nexport function getUser(token) { return decodeJwt(token); }`],
    ['payload used as user id lookup', `const jwt = require('jsonwebtoken');\nasync function me(req, res) { const p = jwt.decode(req.cookies.t); const u = await User.findById(p.id); res.json(u); }`],
  ])('critical: %s', (_n, src) => {
    expect(run(src)).toEqual(['jwt-decode-as-auth:critical']);
  });

  it.each([
    ['verify in the same function', `const jwt = require('jsonwebtoken');\nfunction auth(req, res, next) { const t = req.cookies.t; const ok = jwt.verify(t, KEY); req.user = jwt.decode(t); next(); }`],
    ['decode only to read the header before verifying', `const jwt = require('jsonwebtoken');\nfunction check(token) { const decoded = jwt.decode(token, { complete: true }); const key = keys[decoded.header.kid]; return jwt.verify(token, key); }`],
    ['display only: expiry in the browser', `import { jwtDecode } from 'jwt-decode';\nexport function isExpired(token) { const d = jwtDecode(token); return d.exp * 1000 < Date.now(); }`],
    ['client component', `'use client';\nimport { jwtDecode } from 'jwt-decode';\nexport function Me({ token }) { const d = jwtDecode(token); if (d.role === 'admin') return null; }`],
    ['react app showing the email', `import React from 'react';\nimport jwtDecode from 'jwt-decode';\nexport const Badge = ({ t }) => { const u = jwtDecode(t); return u.email; };`],
    ['decode result only logged', `const jwt = require('jsonwebtoken');\nfunction debug(t) { console.log(jwt.decode(t)); }`],
    ['jws.decode is not jwt', `const jws = require('jws');\nfunction a(req) { return jws.decode(req.token); }`],
    ['verify via middleware helper in same function', `const jwt = require('jsonwebtoken');\nfunction auth(req) { const p = verifyToken(req.token); req.user = jwt.decode(req.token); }`],
  ])('no finding: %s', (_n, src) => {
    expect(run(src)).toEqual([]);
  });

  it('juice-shop style: decode guarded by a later verify in the same function', () => {
    const src = `import jwt from 'jsonwebtoken'\nimport jws from 'jws'\nfunction jwtChallenge (challenge, req) {\n  const token = utils.jwtFrom(req)\n  if (token) {\n    const decoded = jws.decode(token) ? jwt.decode(token) : null\n    if (decoded === null || typeof decoded === 'string') { return }\n    jwt.verify(token, security.publicKey, (err) => { if (err === null) { challengeUtils.solveIf(challenge, () => hasEmail(decoded, email)) } })\n  }\n}`;
    expect(run(src, 'verify.ts')).toEqual([]);
  });
});
