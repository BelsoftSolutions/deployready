import { redirectJs, redirectPython } from '../src/analysis/web/redirect';

const js = (src: string) => redirectJs('app/api/x/route.ts', src).map((f) => [f.line, f.severity]);
const py = (src: string) => redirectPython('app.py', src, src.split('\n')).map((f) => [f.line, f.severity]);

describe('open-redirect: targets that stay on this site (real-app review, 0.7.1)', () => {
  it('Host / X-Forwarded-Host as the origin is the victim browser\'s own host', () => {
    expect(js("export async function GET(request: Request) {\n  const next = new URL(request.url).searchParams.get('next') ?? '/';\n  const forwardedHost = request.headers.get('x-forwarded-host');\n  return NextResponse.redirect(`https://${forwardedHost}${next}`);\n}\n")).toEqual([]);
    expect(js("app.use((req, res) => {\n  const host = req.headers.host?.split(':')[0] ?? 'localhost';\n  res.setHeader('Location', `https://${host}${req.url}`);\n  res.end();\n});\n")).toEqual([]);
  });

  it('new URL(constant, req.url) and new URL(req.url) keep this origin', () => {
    expect(js("export function middleware(req) {\n  if (x) {\n    const url = new URL(process.env.SIGN_IN ?? '/sign-in', req.url);\n    return NextResponse.redirect(url);\n  }\n  const url = new URL(req.url);\n  return NextResponse.next();\n}\n")).toEqual([]);
  });

  it('a user-chosen origin is still critical', () => {
    expect(js("export async function GET(request: Request) {\n  const to = new URL(request.url).searchParams.get('to');\n  return NextResponse.redirect(`https://${to}/welcome`);\n}\n")).toEqual([[3, 'critical']]);
  });

  it('python: url_for(...) + "#tab" and a value passed through a safe_* helper', () => {
    const head = 'from flask import Flask, request, redirect, url_for\napp = Flask(__name__)\n\n@app.post("/s/<supplier_id>")\ndef save(supplier_id):\n';
    expect(py(head + '    return redirect(url_for("supplier", supplier_id=supplier_id) + "#settings")\n')).toEqual([]);
    expect(py(head + '    next_url = _safe_next_url(request.args.get("next"))\n    if next_url:\n        return redirect(next_url)\n    return redirect("/")\n')).toEqual([]);
    expect(py(head + '    next_url = request.args.get("next")\n    return redirect(next_url)\n')).toEqual([[7, 'critical']]);
  });
});
