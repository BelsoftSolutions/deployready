/**
 * Live reflected-XSS probe (0.8). For each GET route whose source reads a query parameter, send ONE harmless request
 * with a unique marker that contains markup characters (`<drXXXX>`), and flag the route when the HTML response echoes
 * the marker back unescaped. The marker is inert (an unknown tag name); nothing is stored or executed.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import type { AxiosInstance } from 'axios';
import { makeFinding } from '../utils/finding';
import type { Finding } from '../types';
import type { ProbeTarget } from './EndpointMapper';
import { absoluteUrl, buildProof } from './proof';

const MAX_ROUTES = 25;
const MAX_PARAMS = 4;

/** Query parameter names a route file reads (req.query.x, req.query['x'], searchParams.get('x'), request.args.get('x'), destructuring). */
export function queryParamNames(source: string): string[] {
  const names = new Set<string>();
  for (const m of source.matchAll(/\b(?:req|request|ctx\.request)\.query\.([A-Za-z_]\w*)/g)) names.add(m[1]!);
  for (const m of source.matchAll(/\b(?:req|request)\.query\[\s*['"]([\w-]+)['"]\s*\]/g)) names.add(m[1]!);
  for (const m of source.matchAll(/searchParams\.get\(\s*['"]([\w-]+)['"]\s*\)/g)) names.add(m[1]!);
  for (const m of source.matchAll(/request\.(?:args|GET)(?:\.get\(|\[)\s*['"]([\w-]+)['"]/g)) names.add(m[1]!);
  for (const m of source.matchAll(/const\s*\{([^}]{1,200})\}\s*=\s*(?:req|request)\.query\b/g)) {
    for (const part of m[1]!.split(',')) {
      const nm = /^\s*([A-Za-z_]\w*)/.exec(part)?.[1];
      if (nm) names.add(nm);
    }
  }
  return [...names].slice(0, MAX_PARAMS);
}

export async function probeReflection(client: AxiosInstance, targets: ProbeTarget[], projectPath: string | undefined): Promise<Finding[]> {
  if (!projectPath) return [];
  const findings: Finding[] = [];
  const baseUrl = client.defaults?.baseURL;
  let sent = 0;
  const done = new Set<string>();
  for (const t of targets) {
    if (sent >= MAX_ROUTES) break;
    if (t.method !== 'GET' || !t.file || t.sensitive || done.has(t.path)) continue;
    let source: string;
    try {
      const abs = path.resolve(projectPath, t.file);
      if (!abs.startsWith(path.resolve(projectPath))) continue;
      source = fs.readFileSync(abs, 'utf8');
    } catch {
      continue;
    }
    const names = queryParamNames(source);
    if (names.length === 0) continue;
    done.add(t.path);
    const id = crypto.randomBytes(4).toString('hex');
    const tag = `dr${id}`;
    const marker = `<${tag}>"'`;
    const params: Record<string, string> = {};
    for (const n of names) params[n] = marker;
    sent++;
    let res;
    try {
      res = await client.get(t.path, { params });
    } catch {
      continue;
    }
    const ct = String(res.headers['content-type'] ?? '');
    const body = typeof res.data === 'string' ? res.data : '';
    if (!body || /json|plain|xml|javascript|octet/i.test(ct) || !body.includes(`<${tag}>`)) continue;
    const q = Object.keys(params).map((k) => `${k}=%3C${tag}%3E`).join('&');
    findings.push(
      makeFinding({
        rule: 'xss-sink',
        title: 'Reflected XSS: a query parameter is echoed back as unescaped HTML',
        severity: 'critical',
        category: 'security',
        source: 'dynamic',
        endpoint: t.path,
        owasp: 'A05:2025',
        cwe: 'CWE-79',
        description: `A harmless marker containing markup characters sent in the query string of ${t.path} came back in the HTML response unescaped. An attacker can put a <script> tag there instead and run it in a victim's browser on your origin.`,
        recommendation: 'Escape request data before it enters HTML (escape-html, a template engine with auto-escaping) or return JSON / text/plain.',
        proof: buildProof({
          request: { method: 'GET', url: `${absoluteUrl(baseUrl, t.path)}?${q}` },
          status: res.status,
          response: body.slice(Math.max(0, body.indexOf(`<${tag}>`) - 60), body.indexOf(`<${tag}>`) + 80),
          control: `The marker <${tag}> is an unknown, inert tag; if it comes back with its angle brackets intact, the response is not escaping markup.`,
        }),
      }),
    );
  }
  return findings;
}
