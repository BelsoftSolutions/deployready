import { scanFiles, byRule } from './w2-helpers';

async function sev(src: string, file = 'src/app.js'): Promise<string | undefined> {
  const f = await scanFiles({ [file]: src + '\n' });
  return byRule(f, 'xss-sink')[0]?.severity;
}

const ESC = "const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;');\n";

describe('w3i xss-sink: escaped / static / numeric values are not critical', () => {
  it('a row builder that escapes every value, passed to .map by name', async () => {
    const src = `${ESC}
export function render(el, d) {
  const li = (t) => '<div class="pl"><b>' + esc(t.name) + '</b><span>' + esc(t.sector) + '</span></div>';
  el.innerHTML = '<div class="lt">Businesses</div>' + (d.tenants.length ? d.tenants.slice(0, 30).map(li).join('') + (d.tenants.length > 30 ? '<div>' + (d.tenants.length - 30) + ' more</div>' : '') : '<div>' + esc(d.note || 'None') + '</div>') + (d.query ? ' (' + esc(d.query) + ')' : '');
}`;
    expect(await sev(src)).toBeUndefined();
  });

  it('a local helper that escapes its parameter makes a dynamic argument safe', async () => {
    const src = `${ESC}
export function paint(card, label, d) {
  const head = (l) => '<h2>' + esc(l) + '</h2>';
  card.innerHTML = head(label) + head(d.title);
}`;
    expect(await sev(src)).toBeUndefined();
  });

  it('a helper that does NOT escape stays reported', async () => {
    const src = `export function paint(card, label) {
  const head = (l) => '<h2>' + l + '</h2>';
  card.innerHTML = head(label);
}`;
    expect(await sev(src)).toBe('warning');
  });

  it('functions handed the escaper by the caller (dependency injection) are escapers', async () => {
    const src = `import { makeReport } from './report.js';
${ESC}
const { body } = makeReport({ esc, fmt: (n) => n });
export function paint(card, d) { card.innerHTML = body(d); }`;
    expect(await sev(src)).toBeUndefined();
  });

  it('only numbers and ids from rows: not critical', async () => {
    const src = `export function paint(el, rows) {
  el.innerHTML = rows.map((r) => '<tr><td>' + r.id + '</td><td>' + Number(r.count) + '</td><td>' + r.price.toFixed(2) + '</td></tr>').join('');
}`;
    expect(['info', undefined]).toContain(await sev(src));
  });

  it('a template with an escape helper on each value, and JSON.stringify', async () => {
    expect(await sev(`${ESC}export const a = (el, u) => { el.innerHTML = \`<p>\${esc(u.name)} <i>\${esc(u.bio)}</i></p>\`; };`)).toBeUndefined();
    expect(['info', undefined]).toContain(await sev('export const b = (el, data) => { el.innerHTML = JSON.stringify(data); };'));
  });

  it('a static string and a constant are not findings', async () => {
    expect(await sev("export const c = (el) => { el.innerHTML = '<b>Loading</b>'; };")).toBeUndefined();
    expect(await sev("const LOADING = '<b>Loading</b>';\nexport const d = (el) => { el.innerHTML = LOADING; };")).toBeUndefined();
  });

  it('a variable named query, body or message that is not request data is a warning at most', async () => {
    expect(await sev('export const e = (el, d) => { el.innerHTML = render(d.query); };')).not.toBe('critical');
    expect(await sev('export const f = (el, d) => { el.innerHTML = body(d); };')).not.toBe('critical');
  });
});

describe('w3i xss-sink: must still detect request-controlled data', () => {
  it('URL data reaching innerHTML is critical', async () => {
    expect(await sev("export const a = (el) => { el.innerHTML = '<p>' + new URLSearchParams(location.search).get('q') + '</p>'; };")).toBe('critical');
    expect(await sev('export const b = (el) => { el.innerHTML = location.hash.slice(1); };')).toBe('critical');
  });
  it('request body concatenated with an escaped value is still critical', async () => {
    expect(await sev(`${ESC}export const c = (el, req) => { el.innerHTML = '<p>' + esc(req.query.a) + req.query.b + '</p>'; };`)).toBe('critical');
  });
  it('an unescaped value inside a helper called with request data is critical', async () => {
    expect(await sev("export const d = (el, req) => { const row = (x) => '<li>' + x + '</li>'; el.innerHTML = row(req.query.q); };")).toBe('critical');
  });
});

describe('w3i xss-sink: recursion', () => {
  it('a recursive renderer passed by name to .map does not overflow the stack', async () => {
    const src = `export function paint(el, tree) {
  const node = (n) => '<li>' + (n.children ? '<ul>' + n.children.map(node).join('') + '</ul>' : '') + '</li>';
  el.innerHTML = tree.map(node).join('');
}`;
    const f = await scanFiles({ 'src/app.js': src + '\n' });
    expect(Array.isArray(f)).toBe(true);
  });
});
