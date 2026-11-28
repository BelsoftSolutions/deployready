import { unscopedJs, unscopedPython } from '../src/analysis/web/unscoped';

const jsRun = (src: string, extra: Record<string, string> = {}, p = 'server.js') =>
  unscopedJs(p, src, { sources: new Map([[p, src], ...Object.entries(extra)]) }).map((f) => `${f.rule}:${f.severity}`);
const pyRun = (src: string, extra: Record<string, string> = {}, p = 'app/routes.py') =>
  unscopedPython(p, src, src.split('\n'), { sources: new Map([[p, src], ...Object.entries(extra)]) }).map((f) => `${f.rule}:${f.severity}`);

const NOTE_MODEL = { 'models/note.js': `const noteSchema = new Schema({ text: String, owner: { type: ObjectId, ref: 'User' } });\nmodule.exports = mongoose.model('Note', noteSchema);` };

describe('unscoped-list-query (JS)', () => {
  it('flags an authenticated route returning a whole in-memory collection (vibe)', () => {
    const src = `const notes = [{ id: 1, owner: 1, text: 'a' }, { id: 2, owner: 2, text: 'b' }];\nfunction auth(req, res, next) { next(); }\napp.get('/api/notes', auth, (req, res) => res.json(notes));`;
    expect(jsRun(src)).toEqual(['unscoped-list-query:warning']);
  });

  it('flags Model.find({}) behind auth when the model has an owner field', () => {
    const src = `app.get('/notes', requireAuth, async (req, res) => { const all = await Note.find({}); res.json(all); });`;
    expect(jsRun(src, NOTE_MODEL, 'routes.js')).toEqual(['unscoped-list-query:warning']);
  });

  it('flags prisma findMany() without where when the handler reads the session', () => {
    const src = `export async function GET() { const session = await auth(); if (!session) return new Response(null, { status: 401 }); const items = await prisma.note.findMany(); return Response.json(items); }`;
    expect(jsRun(src, { 'prisma/schema.prisma.ts': 'model Note { id String userId String }' }, 'app/api/notes/route.ts')).toEqual(['unscoped-list-query:warning']);
  });

  it('flags drizzle select().from() with no where', () => {
    const src = `app.get('/notes', authenticate, async (req, res) => { res.json(await db.select().from(notes)); });`;
    expect(jsRun(src, { 'schema.ts': `export const notes = pgTable('notes', { id: serial('id'), userId: text('user_id') });` }, 'routes.js')).toEqual(['unscoped-list-query:warning']);
  });

  it.each([
    ['query filtered by the caller', `app.get('/notes', requireAuth, async (req, res) => { res.json(await Note.find({ owner: req.user.id })); });`, NOTE_MODEL],
    ['handler filters in memory by owner afterwards', `app.get('/notes', requireAuth, async (req, res) => { const all = await Note.find({}); res.json(all.filter((n) => n.owner === req.user.id)); });`, NOTE_MODEL],
    ['admin route', `app.get('/api/admin/notes', requireAuth, async (req, res) => { res.json(await Note.find({})); });`, NOTE_MODEL],
    ['handler checks an admin role', `app.get('/notes', requireAuth, async (req, res) => { if (req.user.role !== 'admin') return res.sendStatus(403); res.json(await Note.find({})); });`, NOTE_MODEL],
    ['public catalog: model has no owner field', `app.get('/products', requireAuth, async (req, res) => { res.json(await Product.find({})); });`, { 'models/product.js': `const productSchema = new Schema({ name: String, price: Number }); module.exports = mongoose.model('Product', productSchema);` }],
    ['route with no auth at all', `app.get('/notes', async (req, res) => { res.json(await Note.find({})); });`, NOTE_MODEL],
    ['Array.find is not a query', `app.get('/n', requireAuth, (req, res) => { res.json(list.find((x) => x.id === req.query.id)); });`, NOTE_MODEL],
    ['in-memory list returned after filtering', `const notes = [{ id: 1, owner: 1 }];\napp.get('/api/notes', requireAuth, (req, res) => res.json(notes.filter((n) => n.owner === req.user.id)));`, {}],
  ])('no finding: %s', (_n, src, extra) => {
    expect(jsRun(src, extra as Record<string, string>, 'routes.js')).toEqual([]);
  });
});

describe('unscoped-list-query (Python)', () => {
  const MODEL = { 'app/models.py': `class Item(SQLModel, table=True):\n    id: int\n    owner_id: int\n` };

  it('flags a FastAPI list that selects every row for any signed-in user', () => {
    const src = `@router.get('/items')\ndef read_items(session: SessionDep, current_user: CurrentUser):\n    items = session.exec(select(Item)).all()\n    return items\n`;
    expect(pyRun(src, MODEL)).toEqual(['unscoped-list-query:warning']);
  });

  it('flags Flask-SQLAlchemy Model.query.all() behind login_required', () => {
    const src = `@app.route('/notes')\n@login_required\ndef notes():\n    return jsonify([n.to_dict() for n in Note.query.all()])\n`;
    expect(pyRun(src, { 'app/models.py': `class Note(db.Model):\n    user_id = db.Column(db.Integer)\n` })).toEqual(['unscoped-list-query:warning']);
  });

  it.each([
    ['filtered by owner', `@router.get('/items')\ndef read_items(session: SessionDep, current_user: CurrentUser):\n    return session.exec(select(Item).where(Item.owner_id == current_user.id)).all()\n`],
    ['superuser branch plus owner filter (fastapi template)', `@router.get('/items')\ndef read_items(session: SessionDep, current_user: CurrentUser):\n    if current_user.is_superuser:\n        statement = select(Item)\n    else:\n        statement = select(Item).where(Item.owner_id == current_user.id)\n    return session.exec(statement).all()\n`],
    ['admin route', `@router.get('/admin/items')\ndef all_items(session: SessionDep, current_user: CurrentUser):\n    return session.exec(select(Item)).all()\n`],
    ['no auth', `@router.get('/items')\ndef read_items(session: SessionDep):\n    return session.exec(select(Item)).all()\n`],
    ['POST handler', `@router.post('/items')\ndef f(session: SessionDep, current_user: CurrentUser):\n    return session.exec(select(Item)).all()\n`],
  ])('no finding: %s', (_n, src) => {
    expect(pyRun(src, MODEL)).toEqual([]);
  });
});
