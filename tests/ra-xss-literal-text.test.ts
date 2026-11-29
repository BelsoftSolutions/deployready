import { scanFiles, byRule } from './w2-helpers';

async function sev(src: string, file = 'a.tsx'): Promise<string | undefined> {
  const f = await scanFiles({ [file]: src + '\n' });
  return byRule(f, 'xss-sink')[0]?.severity;
}

describe('xss-sink: words in the HTML text are not input (real-app review, 0.7.1)', () => {
  it('a long static template (a privacy policy page) is skipped', async () => {
    const body = Array.from({ length: 1500 }, (_, i) => `<p>Section ${i}: we process the message body and input you send us.</p>`).join('\n');
    expect(await sev(`export const P = () => <div dangerouslySetInnerHTML={{ __html: \`\n${body.replace(/\$\{/g, '')}\n\` }} />;`)).toBeUndefined();
  });

  it('literal HTML around an escaped value, or a date, is skipped', async () => {
    expect(await sev(`el.innerHTML = '<p class="error-message">Error. ' + escapeHtml(String(e.message)) + '</p>';`)).toBeUndefined();
    expect(await sev('el.innerHTML = `<div><p>Something went wrong</p><small>${new Date().toISOString()}</small></div>`;')).toBeUndefined();
  });

  it('a dynamic value is still reported, critical when it is input', async () => {
    expect(await sev('el.innerHTML = `<p class="message">${title}</p>`;')).toBe('warning');
    expect(await sev("el.innerHTML = '<p class=\"note\">' + req.body.text + '</p>';")).toBe('critical');
    expect(await sev('el.innerHTML = `<p>${escapeHtml(a)}</p>${message.content}`;')).toBe('critical');
  });
});
