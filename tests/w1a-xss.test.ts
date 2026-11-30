import { scanFiles, byRule } from './w2-helpers';

async function sev(src: string, file = 'src/Page.tsx'): Promise<string | undefined> {
  const f = await scanFiles({ [file]: src + '\n' });
  return byRule(f, 'xss-sink')[0]?.severity;
}

describe('w1a xss-sink: false-positive classes', () => {
  it('JSON-LD built from a constant object is not a finding', async () => {
    expect(await sev(`const jsonLd = { '@context': 'https://schema.org', '@type': 'Organization', name: 'Acme', url: 'https://acme.test' };
export default function P() { return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }} />; }`)).toBeUndefined();
  });

  it('JSON-LD built from imported site config and constants is not a finding', async () => {
    expect(await sev(`import { siteConfig } from '@/config/site';
const BASE = 'https://acme.test';
const jsonLd = { '@type': 'WebSite', name: siteConfig.name, url: BASE + '/' };
export default function P() { return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }} />; }`)).toBeUndefined();
  });

  it('JSON-LD from a prop stays an info hardening note', async () => {
    expect(await sev(`export default function P({ post }) { const ld = { name: post.title }; return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(ld) }} />; }`)).toBe('info');
  });

  it('a JSON-LD helper that says it is safe is not a finding', async () => {
    expect(await sev(`export function JsonLd({ graph }) { return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: safeJsonLdStringify(graph) }} />; }`)).toBeUndefined();
  });

  it('shadcn-style chart <style> built from theme config is not a finding', async () => {
    expect(
      await sev(`const THEMES = { light: '', dark: '.dark' };
const ChartStyle = ({ id, config }) => {
  const colorConfig = Object.entries(config).filter(([, c]) => c.theme || c.color);
  if (!colorConfig.length) return null;
  return (
    <style
      dangerouslySetInnerHTML={{
        __html: Object.entries(THEMES).map(([theme, prefix]) => \`\${prefix} [data-chart=\${id}] {\\n\${colorConfig.map(([key, c]) => c.color && \`  --color-\${key}: \${c.color};\`).join('\\n')}\\n}\`).join('\\n'),
      }}
    />
  );
};`),
    ).toBeUndefined();
  });

  it.each([
    ['he.encode', 'el.innerHTML = he.encode(name);'],
    ['DOMPurify with options', "el.innerHTML = DOMPurify.sanitize(html, { USE_PROFILES: { html: true } });"],
    ['sanitizeHtml', 'el.innerHTML = sanitizeHtml(userHtml);'],
    ['safe helper', 'el.innerHTML = safeHtml(userHtml);'],
    ['escape then literal HTML', "el.innerHTML = '<b>' + escapeHtml(name) + '</b>';"],
    ['template with escaped values', 'el.innerHTML = `<li>${escapeHtml(a)}</li><li>${he.encode(b)}</li>`;'],
    ['a function of constants', 'el.innerHTML = getBadgeSvg("dark");'],
    ['imported icon svg', 'import { siGithub } from "simple-icons"; const X = () => <svg dangerouslySetInnerHTML={{ __html: siGithub.svg }} />;'],
  ])('sanitized or constant: %s', async (_n, line) => {
    expect(await sev(line)).toBeUndefined();
  });

  it('self-XSS: a local state value typed by the same visitor is info', async () => {
    expect(
      await sev(`import { useState } from 'react';
export function Preview() {
  const [title, setTitle] = useState('');
  return (<div><input value={title} onChange={(e) => setTitle(e.target.value)} />
    <div dangerouslySetInnerHTML={{ __html: \`<h1>\${title}</h1>\` }} /></div>);
}`),
    ).toBe('info');
  });
});

describe('w1a xss-sink: must still detect', () => {
  it('innerHTML fed from req', async () => {
    expect(await sev('res.send(1); el.innerHTML = req.query.q;', 'server/app.js')).toBe('critical');
  });
  it('innerHTML fed from fetched data', async () => {
    expect(await sev(`async function load() { const res = await fetch('/api/x'); const data = await res.json(); el.innerHTML = data.html; }`, 'src/load.ts')).toBe('warning');
  });
  it('innerHTML fed from LLM output', async () => {
    expect(await sev(`export function Chat({ messages }) { return messages.map((m) => <div dangerouslySetInnerHTML={{ __html: formatMessage(m.content) }} />); }`)).toBe('critical');
  });
  it('state filled from a fetch is not self-XSS', async () => {
    expect(
      await sev(`import { useState, useEffect } from 'react';
export function Doc() {
  const [html, setHtml] = useState('');
  useEffect(() => { fetch('/api/doc').then((r) => r.text()).then(setHtml); }, []);
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}`),
    ).toBe('warning');
  });
  it('state set from a response body is not self-XSS', async () => {
    expect(
      await sev(`import { useState } from 'react';
export function Reply() {
  const [reply, setReply] = useState('');
  async function ask(q) { const r = await fetch('/api/ai', { method: 'POST', body: q }); const j = await r.json(); setReply(j.answer); }
  return <div dangerouslySetInnerHTML={{ __html: reply }} />;
}`),
    ).toBe('warning');
  });
  it('stored content passed in a prop is still reported', async () => {
    expect(await sev('export const Post = ({ post }) => <article dangerouslySetInnerHTML={{ __html: post.html }} />;')).toBe('warning');
  });
  it('a <style> tag fed from the request stays visible', async () => {
    expect(await sev('export const S = ({ searchParams }) => <style dangerouslySetInnerHTML={{ __html: searchParams.css }} />;')).toBe('info');
  });
});

describe('w1a xss-sink: every interpolation is escaped or numeric (real-app review)', () => {
  it('a card built from escapeHtml() calls, numbers and ids is not a finding', async () => {
    expect(
      await sev(
        `function card(trip) {
  const el = document.createElement('div');
  el.innerHTML =
    '<h2>' + escapeHtml(trip.origin + ' -> ' + trip.destination) + '</h2>' +
    '<span class="price">' + (trip.price != null ? Number(trip.price).toFixed(2) : '-') + '</span>' +
    '<button data-id="' + trip.id + '">Track</button>';
}`,
        'app/static/js/app.js',
      ),
    ).toBeUndefined();
  });
  it('a list rendered with map() and escapeHtml() is not a finding', async () => {
    expect(await sev(`function show(el, matches) { el.innerHTML = matches.map((name) => '<button>' + escapeHtml(name) + '</button>').join(''); }`, 'app/static/js/app.js')).toBeUndefined();
  });
  it('a map() callback that does not escape is still reported', async () => {
    expect(await sev(`async function show(el) { const r = await fetch('/api/x'); const items = await r.json(); el.innerHTML = items.map((i) => '<li>' + i.title + '</li>').join(''); }`, 'app/static/js/app.js')).toBe('warning');
  });
});
