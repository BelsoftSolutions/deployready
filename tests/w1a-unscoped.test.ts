import { unscopedJs, unscopedPython } from '../src/analysis/web/unscoped';
import { webChecks } from '../src/analysis/checks/web';

const jsRun = (src: string, extra: Record<string, string> = {}, p = 'routes.js') =>
  unscopedJs(p, src, { sources: new Map([[p, src], ...Object.entries(extra)]) }).map((f) => f.rule);
const pyRun = (src: string, extra: Record<string, string> = {}, p = 'app/routes.py') =>
  unscopedPython(p, src, src.split('\n'), { sources: new Map([[p, src], ...Object.entries(extra)]) }).map((f) => f.rule);

const PY_AUTHED = (model: string) => `@bp.get('/list')\n@login_required\ndef listing():\n    rows = ${model}.query.all()\n    return render_template('x.html', rows=rows)\n`;

describe('w1a unscoped-list-query: reference data is not a finding', () => {
  const ERP_MODELS = {
    'app/database.py': `class AuditMixin:\n    created_by = Column(String)\n    updated_by = Column(String)\n\nclass Country(db.Model, AuditMixin):\n    code = Column(String)\n    name = Column(String)\n\nclass Invoice(db.Model):\n    id = Column(Integer)\n    user_id = Column(String)\n`,
  };
  it('python: catalogue table whose bases only carry an audit trail', () => {
    // the routes file itself mentions user_id (old behaviour treated any mention in the same file as an owner column)
    const src = `# filter invoices by user_id elsewhere\n${PY_AUTHED('Country')}`;
    expect(pyRun(src, ERP_MODELS)).toEqual([]);
  });
  it('python: a different model in the same file has an owner column', () => {
    const src = `class Currency(db.Model):\n    code = Column(String)\n\nclass Note(db.Model):\n    owner_id = Column(Integer)\n\n${PY_AUTHED('Currency')}`;
    expect(pyRun(src)).toEqual([]);
  });
  it('js: settings catalogue in a file that also mentions userId elsewhere', () => {
    const src = `const settingSchema = new Schema({ key: String, value: String });\nconst noteSchema = new Schema({ text: String, userId: String });\napp.get('/settings', requireAuth, async (req, res) => { res.json(await Setting.find({})); });`;
    expect(jsRun(src)).toEqual([]);
  });
  it('js: created_by with updated_by is an audit trail, not ownership', () => {
    const src = `const countrySchema = new Schema({ name: String, createdBy: String, updatedBy: String });\napp.get('/countries', requireAuth, async (req, res) => { res.json(await Country.find({})); });`;
    expect(jsRun(src)).toEqual([]);
  });
  it('python: a local variable named like the model is not an owner filter', () => {
    const other = { 'app/ledger.py': `def alloc(item):\n    return item.account_id\n`, 'app/models.py': `class Item(db.Model):\n    code = Column(String)\n` };
    expect(pyRun(PY_AUTHED('Item'), other)).toEqual([]);
  });
  it('python: select(Model) with the filter on the next line is not a bare list', () => {
    const src = `@router.get('/x')\ndef get_x(session: SessionDep, current_user: CurrentUser):\n    row = session.execute(\n        select(Order)\n        .filter_by(order_id=rid)\n    ).scalars().all()\n    return row\n`;
    expect(pyRun(src, { 'app/models.py': 'class Order(SQLModel, table=True):\n    user_id: int\n' })).toEqual([]);
  });
  it('sql: a lookup table next to an owned table', () => {
    const src = `app.get('/enums', requireAuth, async (req, res) => { res.json(await db.query('SELECT * FROM statuses')); });`;
    const sql = { 'db/schema.sql': `CREATE TABLE statuses (id int, label text);\nCREATE TABLE orders (id int, user_id int);\n` };
    expect(jsRun(src, sql)).toEqual([]);
  });
});

describe('w1a unscoped-list-query: must still detect', () => {
  it('python: owned model returned unfiltered to any signed-in user', () => {
    expect(pyRun(PY_AUTHED('Order'), { 'app/models.py': `class Order(db.Model):\n    id = Column(Integer)\n    user_id = Column(Integer)\n` })).toEqual(['unscoped-list-query']);
  });
  it('python: owner column inherited from a mixin', () => {
    const models = { 'app/models.py': `class OwnedMixin:\n    owner_id = Column(Integer)\n\nclass Document(db.Model, OwnedMixin):\n    title = Column(String)\n` };
    expect(pyRun(PY_AUTHED('Document'), models)).toEqual(['unscoped-list-query']);
  });
  it('js: sql table with a user_id column', () => {
    const src = `app.get('/invoices', requireAuth, async (req, res) => { res.json(await db.query('SELECT * FROM invoices')); });`;
    expect(jsRun(src, { 'db/schema.sql': `CREATE TABLE invoices (id int, user_id int, total int);` })).toEqual(['unscoped-list-query']);
  });
  it('js: the model has no declared owner but the project filters it by one elsewhere', () => {
    const src = `app.get('/messages', requireAuth, async (req, res) => { res.json(await Message.find({})); });\napp.get('/mine', requireAuth, async (req, res) => { res.json(await Message.find({ userId: req.user.id })); });`;
    expect(jsRun(src)).toEqual(['unscoped-list-query']);
  });
});

describe('w1a unscoped-list-query: one finding per project', () => {
  const route = (n: number) => `app.get('/r${n}', requireAuth, async (req, res) => { res.json(await Note${n}.find({})); });`;
  const models = (n: number) => `const note${n}Schema = new Schema({ text: String, owner: String });`;
  const files = (count: number): Map<string, string> => {
    const m = new Map<string, string>();
    for (let i = 0; i < count; i++) m.set(`routes/r${i}.js`, `${models(i)}\n${route(i)}\n`);
    return m;
  };
  const run = async (count: number) => {
    const check = webChecks.projectChecks.find((c) => c.id === 'web/unscoped-list-query')!;
    return (await check.run({ root: '.', sources: files(count) })).filter((f) => f.rule === 'unscoped-list-query');
  };
  it('collapses many hits into one with a count and the first three locations', async () => {
    const out = await run(7);
    expect(out).toHaveLength(1);
    expect(out[0]!.description).toMatch(/7 endpoints/);
    expect(out[0]!.description).toMatch(/routes\/r0\.js:2.*routes\/r1\.js:2.*routes\/r2\.js:2/);
    expect(out[0]!.description).not.toMatch(/routes\/r3\.js/);
  });
  it('keeps a single hit as it is', async () => {
    const out = await run(1);
    expect(out).toHaveLength(1);
    expect(out[0]!.description).not.toMatch(/endpoints in this project/);
  });
});
