import { ssrfPython } from '../src/analysis/web/ssrf';

const run = (src: string) => ssrfPython('app.py', src, src.split('\n')).map((f) => f.line);

describe('python ssrf: a URL variable built on a fixed host is path-only (real-app review, 0.7.1)', () => {
  const head = 'import httpx\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.get("/m")\ndef m():\n    owner = request.args["owner"]\n';
  it('does not report an f-string URL with a fixed https host, assigned first', () => {
    expect(run(head + '    url = f"https://api.github.com/repos/{owner}/contents/x.json"\n    return httpx.get(url).text\n')).toEqual([]);
  });
  it('still reports a variable that holds the user URL or a user-chosen origin', () => {
    expect(run(head + '    url = request.args["u"]\n    return httpx.get(url).text\n')).toEqual([9]);
    expect(run(head + '    url = f"{owner}/contents/x.json"\n    return httpx.get(url).text\n')).toEqual([9]);
    expect(run(head + '    url = f"https://api.github.com/{owner}"\n    url = request.args["u"]\n    return httpx.get(url).text\n')).toEqual([10]);
  });
});
