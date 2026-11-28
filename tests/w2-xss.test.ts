import { scanFiles, byRule } from './w2-helpers';

async function sev(line: string, file = 'a.tsx'): Promise<string | undefined> {
  const f = await scanFiles({ [file]: line + '\n' });
  return byRule(f, 'xss-sink')[0]?.severity;
}

describe('w2: xss-sink severity by what reaches the sink', () => {
  it.each([
    '<div dangerouslySetInnerHTML={{ __html: "<b>hi</b>" }} />',
    '<script dangerouslySetInnerHTML={{ __html: THEME_COLOR_SCRIPT }} />',
    '<div dangerouslySetInnerHTML={{ __html: \'\' }} />',
    '<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />',
    '<div dangerouslySetInnerHTML={{ __html: sanitizeHtml(html) }} />',
    '<div dangerouslySetInnerHTML={{ __html: escapeHtml(req.query.q) }} />',
    'el.innerHTML = "";',
    'el.innerHTML = TEMPLATE;',
    'el.innerHTML = DOMPurify.sanitize(x);',
    'el.outerHTML = xss(x);',
    'document.write("<p>hi</p>");',
    'const html = el.innerHTML;',
  ])('skips %s', async (line) => {
    expect(await sev(line)).toBeUndefined();
  });

  it('JSON.stringify (JSON-LD) is info with escaping advice', async () => {
    const f = await scanFiles({ 'a.tsx': '<script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }} />\n' });
    const x = byRule(f, 'xss-sink')[0]!;
    expect(x.severity).toBe('info');
    expect(x.recommendation).toContain('u003c');
  });

  it('JSON.stringify with < escaped is skipped', async () => {
    expect(await sev("<script dangerouslySetInnerHTML={{ __html: JSON.stringify(d).replace(/</g, '\\\\u003c') }} />")).toBeUndefined();
  });

  it.each([
    'el.innerHTML = req.query.q;',
    'el.innerHTML = location.hash;',
    'el.innerHTML = `<p>${searchParams.get("q")}</p>`;',
    '<div dangerouslySetInnerHTML={{ __html: message.content }} />',
    'document.write(document.URL);',
    'el.innerHTML = userInput;',
  ])('is critical for request-ish input: %s', async (line) => {
    expect(await sev(line)).toBe('critical');
  });

  it.each([
    '<div dangerouslySetInnerHTML={{ __html: post.html }} />',
    'el.innerHTML = renderMarkdown(doc);',
    'el.innerHTML += buildRow(item);',
  ])('is a warning (review) otherwise: %s', async (line) => {
    const f = await scanFiles({ 'a.tsx': line + '\n' });
    const x = byRule(f, 'xss-sink')[0]!;
    expect(x.severity).toBe('warning');
    expect(x.recommendation).toContain('review');
  });

  it('reads the __html value from the next line', async () => {
    const f = await scanFiles({ 'a.tsx': '<div\n  dangerouslySetInnerHTML={{\n    __html: THEME_SCRIPT,\n  }}\n/>\n' });
    expect(byRule(f, 'xss-sink')).toHaveLength(0);
  });
});
