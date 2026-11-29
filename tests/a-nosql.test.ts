import { nosqlJs } from '../src/analysis/web/nosql';

const mongo = { mongo: true, sanitized: false };
const run = (src: string, ctx = mongo, p = 'dao.js') => nosqlJs(p, src, ctx).map((f) => `${f.rule}:${f.severity}`);

describe('nosql-injection $where', () => {
  it.each([
    ['template with an untyped parameter (NodeGoat)', 'function q(userId, threshold) { return col.find({ $where: `this.userId == ${userId} && this.stocks > \'${threshold}\'` }); }'],
    ['string concatenation with a request value', `app.get('/r/:id', (req, res) => { db.reviews.find({ $where: 'this.product == ' + req.params.id }); });`],
    ['conditional that can leave a raw string (juice-shop)', `const id = flag ? Number(req.params.id) : trunc(req.params.id, 40); db.reviews.find({ $where: 'this.product == ' + id });`],
  ])('critical: %s', (_n, src) => {
    expect(run(src)).toEqual(['nosql-injection:critical']);
  });

  it('warning only when every interpolated value is a numeric cast', () => {
    expect(run(`const productId = Number(id); db.reviews.find({ $where: 'this.product == ' + productId });`)).toEqual(['nosql-injection:warning']);
  });

  it.each([
    ['constant $where string', `col.find({ $where: 'this.a > this.b' });`],
    ['$where with a constant template', 'col.find({ $where: `this.a > ${LIMIT}` }); const LIMIT = 5;'],
    ['$where only in a comment', `// col.find({ $where: 'x' + y })\ncol.find({ a: 1 });`],
    ['$expr instead of $where', 'col.find({ $expr: { $gt: ["$a", userValue] } });'],
  ])('no finding: %s', (_n, src) => {
    expect(run(src)).toEqual([]);
  });
});

describe('nosql-injection operator injection', () => {
  it.each([
    ['whole filter is req.body', `app.post('/f', async (req, res) => { res.json(await User.find(req.body)); });`],
    ['whole filter is req.query', `app.get('/f', async (req, res) => { res.json(await Item.find(req.query)); });`],
    ['field from req.body.username', `app.post('/login', async (req, res) => { const u = await User.findOne({ username: req.body.username, password: req.body.password }); });`],
    ['destructured body field', `app.post('/login', async (req, res) => { const { email } = req.body; await User.findOne({ email }); });`],
    ['id from req.body into a collection update (juice-shop)', `app.patch('/x', (req, res) => { const id = req.body.id; db.reviewsCollection.update({ _id: id }, { $set: { m: 1 } }); });`],
  ])('warning: %s', (_n, src) => {
    expect(run(src, mongo, 'routes.js')).toEqual(['nosql-injection:warning']);
  });

  it.each([
    ['String() cast', `app.post('/l', async (req, res) => { await User.findOne({ email: String(req.body.email) }); });`],
    ['template literal makes it a string', 'app.post("/l", async (req, res) => { await User.findOne({ email: `${req.body.email}` }); });'],
    ['route param is always a string', `app.get('/u/:id', async (req, res) => { await User.findOne({ slug: req.params.id }); });`],
    ['schema-parsed body', `app.post('/l', async (req, res) => { const { email } = schema.parse(req.body); await User.findOne({ email }); });`],
    ['typeof check in the handler', `app.post('/l', async (req, res) => { const e = req.body.email; if (typeof e !== 'string') return res.sendStatus(400); await User.findOne({ email: e }); });`],
    ['sanitizer in the project', `app.post('/l', async (req, res) => { await User.findOne({ email: req.body.email }); });`],
    ['another condition pins the query to the signed-in user', `app.patch('/r', (req, res) => { const user = getUser(req); db.reviewsCollection.update({ _id: req.body.id, author: user.data.email }, { $set: { m: 1 } }); });`],
    ['instance update of an ORM row, not a collection filter', `app.put('/u', async (req, res) => { const row = await Account.findByPk(1); await row.update({ username: req.body.username }); });`],
    ['Array.find with a callback', `const x = list.find((i) => i.id === req.body.id);`],
    ['non-mongo project (sequelize where)', `app.post('/l', async (req, res) => { await User.findOne({ where: { email: req.body.email } }); });`],
  ])('no finding: %s', (name, src) => {
    const ctx = name === 'sanitizer in the project' ? { mongo: true, sanitized: true } : name.startsWith('non-mongo') ? { mongo: false, sanitized: false } : mongo;
    expect(run(src, ctx, 'routes.js')).toEqual([]);
  });
});
