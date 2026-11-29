import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { scanJsFile } from '../src/analysis/aiapp/jsRules';
import { scanPyFile, pyRouteFindings } from '../src/analysis/aiapp/pyRules';
import { routeFindingsJs } from '../src/analysis/aiapp/routes';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

const open = { auth: false, limit: false };
const rules = (src: string, rel = 'lib/x.ts'): string[] => scanJsFile(rel, src).map((f) => f.rule);
const routes = (src: string, rel = 'app/api/chat/route.ts', prot = open): string[] => routeFindingsJs(rel, src, prot).map((f) => f.rule);
const py = (src: string): string[] => scanPyFile('app.py', src).map((f) => f.rule);

describe('llm-key-in-client', () => {
  it('flags a client built with dangerouslyAllowBrowser and an env key', () => {
    const src = `import OpenAI from 'openai';\nconst c = new OpenAI({ apiKey: process.env.OPENAI_API_KEY, dangerouslyAllowBrowser: true });`;
    expect(rules(src)).toContain('llm-key-in-client');
  });
  it("flags a client in a 'use client' file and a literal key", () => {
    const src = `'use client';\nimport Anthropic from '@anthropic-ai/sdk';\nconst c = new Anthropic({ apiKey: 'sk-ant-demo-not-real' });`;
    expect(rules(src, 'components/a.tsx')).toContain('llm-key-in-client');
  });
  it('flags AI SDK provider factories in Vite front-end code', () => {
    const src = `import { createOpenAI } from '@ai-sdk/openai';\nexport const openai = createOpenAI({ apiKey: import.meta.env.VITE_OPENAI_KEY });`;
    expect(rules(src, 'src/ai.ts')).toContain('llm-key-in-client');
  });
  it('flags a React component file with JSX that builds a client', () => {
    const src = `import OpenAI from 'openai';\nimport { useState } from 'react';\nconst c = new OpenAI({ apiKey: process.env.REACT_APP_KEY });\nexport const A = () => { const [x] = useState(0); return <p>{x}</p>; };`;
    expect(rules(src, 'src/components/A.tsx')).toContain('llm-key-in-client');
  });
  it('does not flag server code, server-only modules or a user-supplied (BYOK) key', () => {
    expect(rules(`import OpenAI from 'openai';\nexport const c = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });`, 'lib/openai.ts')).not.toContain('llm-key-in-client');
    expect(rules(`import OpenAI from 'openai';\nconst c = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });`, 'app/api/x/route.ts')).not.toContain('llm-key-in-client');
    expect(rules(`'use client';\nimport OpenAI from 'openai';\nconst k = localStorage.getItem('k');\nconst c = new OpenAI({ apiKey: k, dangerouslyAllowBrowser: true });`, 'components/b.tsx')).not.toContain('llm-key-in-client');
  });
  it('does not flag a Next.js server component (no use client) or a page that has getServerSideProps', () => {
    expect(rules(`import OpenAI from 'openai';\nconst c = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\nexport default function Page() { return <p>hi</p>; }`, 'app/page.tsx')).not.toContain('llm-key-in-client');
    expect(rules(`import OpenAI from 'openai';\nconst c = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\nexport async function getServerSideProps() { return { props: {} }; }\nexport default function P() { return <p/>; }`, 'src/pages-x/P.tsx')).not.toContain('llm-key-in-client');
  });
  it('ignores files that do not use an LLM SDK, and unparsable files', () => {
    expect(rules(`const c = new OpenAI({ apiKey: process.env.K, dangerouslyAllowBrowser: true });`)).toEqual([]);
    expect(scanJsFile('x.ts', `import OpenAI from 'openai'; const = = (`)).toBeDefined();
  });
});

describe('prompt-injection-system-prompt', () => {
  const head = `import { streamText } from 'ai';\nimport { openai } from '@ai-sdk/openai';\n`;
  it('flags request data in the system option', () => {
    const src = `${head}export async function POST(req: Request) {\n const { messages, persona } = await req.json();\n return streamText({ model: openai('x'), system: \`Persona: \${persona}\`, messages });\n}`;
    expect(rules(src, 'app/api/chat/route.ts')).toContain('prompt-injection-system-prompt');
  });
  it('flags a client-supplied system value, a role:system message and a SystemMessage', () => {
    expect(rules(`${head}export async function POST(req: Request) {\n const { system, messages } = await req.json();\n return streamText({ model: openai('x'), system, messages });\n}`, 'app/api/c/route.ts')).toContain('prompt-injection-system-prompt');
    const express = `const OpenAI = require('openai');\nconst o = new OpenAI();\napp.post('/a', async (req, res) => {\n await o.chat.completions.create({ model: 'm', messages: [{ role: 'system', content: 'About ' + req.body.topic }] });\n});`;
    expect(rules(express, 'server.js')).toContain('prompt-injection-system-prompt');
    const lc = `import { SystemMessage } from '@langchain/core/messages';\napp.get('/a', async (req, res) => { const m = new SystemMessage(\`You help \${req.query.who}\`); });`;
    expect(rules(lc, 'server.js')).toContain('prompt-injection-system-prompt');
  });
  it('flags a LangChain ["system", ...] tuple fed from searchParams', () => {
    const src = `import { ChatPromptTemplate } from '@langchain/core/prompts';\nexport async function GET(req: Request) {\n const topic = new URL(req.url).searchParams.get('topic');\n return ChatPromptTemplate.fromMessages([['system', \`Talk about \${topic}\`], ['human', '{q}']]);\n}`;
    expect(rules(src, 'app/api/t/route.ts')).toContain('prompt-injection-system-prompt');
  });
  it('does not flag user input in the user message, static prompts, allowlist lookups or validated values', () => {
    const userMsg = `${head}export async function POST(req: Request) {\n const { q } = await req.json();\n return streamText({ model: openai('x'), system: 'Be brief.', messages: [{ role: 'user', content: \`Question: \${q}\` }] });\n}`;
    expect(rules(userMsg, 'app/api/c/route.ts')).not.toContain('prompt-injection-system-prompt');
    const allow = `${head}const P = { a: 'Be A', b: 'Be B' };\nexport async function POST(req: Request) {\n const { persona } = await req.json();\n return streamText({ model: openai('x'), system: P[persona] ?? P.a, prompt: 'hi' });\n}`;
    expect(rules(allow, 'app/api/c/route.ts')).not.toContain('prompt-injection-system-prompt');
    const validated = `${head}export async function POST(req: Request) {\n const body = schema.parse(await req.json());\n return streamText({ model: openai('x'), system: \`Persona: \${body.persona}\`, prompt: 'hi' });\n}`;
    expect(rules(validated, 'app/api/c/route.ts')).not.toContain('prompt-injection-system-prompt');
  });
  it('flags Python f-strings in the system message and system= kwargs, but not static ones', () => {
    const flask = `from flask import request\nfrom openai import OpenAI\nc = OpenAI()\n@app.route('/x')\ndef x():\n    t = request.args['t']\n    return c.chat.completions.create(model='m', messages=[{"role": "system", "content": f"About {t}"}])\n`;
    expect(py(flask)).toContain('prompt-injection-system-prompt');
    const anth = `from anthropic import Anthropic\nc = Anthropic()\n@app.post('/x')\nasync def x(body: Body):\n    return c.messages.create(model='m', max_tokens=5, system=f"Style: {body.style}", messages=[])\n`;
    expect(py(anth)).toContain('prompt-injection-system-prompt');
    const safe = `from flask import request\nfrom openai import OpenAI\nc = OpenAI()\n@app.route('/x')\ndef x():\n    return c.chat.completions.create(model='m', messages=[{"role": "system", "content": "Be nice"}, {"role": "user", "content": request.args['q']}])\n`;
    expect(py(safe)).not.toContain('prompt-injection-system-prompt');
  });
});

describe('llm-output-to-sink', () => {
  const oai = `import OpenAI from 'openai';\nimport { exec } from 'child_process';\nimport vm from 'vm';\nimport fs from 'fs';\nconst openai = new OpenAI();\n`;
  const ask = ` const completion = await openai.chat.completions.create({ model: 'm', messages: [] });\n const out = completion.choices[0].message.content;\n`;
  it('flags eval, Function, shell, vm, SQL, HTML, URL and file sinks', () => {
    expect(rules(`${oai}export async function f() {\n${ask} eval(out);\n}`)).toContain('llm-output-to-sink');
    expect(rules(`${oai}export async function f() {\n${ask} return new Function(out)();\n}`)).toContain('llm-output-to-sink');
    expect(rules(`${oai}export async function f() {\n${ask} exec(out);\n}`)).toContain('llm-output-to-sink');
    expect(rules(`${oai}export async function f() {\n${ask} vm.runInNewContext(out);\n}`)).toContain('llm-output-to-sink');
    expect(rules(`${oai}export async function f(db) {\n${ask} await db.query(\`SELECT * FROM t WHERE x = '\${out}'\`);\n}`)).toContain('llm-output-to-sink');
    expect(rules(`${oai}export async function f(db) {\n${ask} document.body.innerHTML = out;\n}`)).toContain('llm-output-to-sink');
    expect(rules(`${oai}export async function f() {\n${ask} return fetch(out);\n}`)).toContain('llm-output-to-sink');
    expect(rules(`${oai}export async function f() {\n${ask} fs.writeFileSync(out, 'x');\n}`)).toContain('llm-output-to-sink');
  });
  it('follows generateText / generateObject / streamed text and Anthropic content', () => {
    expect(rules(`import { generateText } from 'ai';\nexport const C = async () => { const { text } = await generateText({ model: m, prompt: 'x' }); return <div dangerouslySetInnerHTML={{ __html: text }} />; };`, 'components/C.tsx')).toContain('llm-output-to-sink');
    expect(rules(`import { generateObject } from 'ai';\nimport { exec } from 'child_process';\nexport async function f() { const result = await generateObject({ model: m, schema: s, prompt: 'x' }); exec(result.object.cmd); }`)).toContain('llm-output-to-sink');
    expect(rules(`import Anthropic from '@anthropic-ai/sdk';\nconst a = new Anthropic();\nexport async function f(db) { const msg = await a.messages.create({ model: 'm', max_tokens: 9, messages: [] }); await db.query(msg.content[0].text); }`)).toContain('llm-output-to-sink');
    expect(rules(`import OpenAI from 'openai';\nconst o = new OpenAI();\nexport async function f() { const stream = await o.chat.completions.create({ model: 'm', messages: [], stream: true }); let code = ''; for await (const chunk of stream) { code += chunk.choices[0]?.delta?.content ?? ''; } eval(code); }`)).toContain('llm-output-to-sink');
  });
  it('follows the model output through a same-file helper that forwards it to a sink', () => {
    const src = `${oai}function run(cmd) { exec(cmd); }\nexport async function f() {\n${ask} run(out);\n}`;
    const f = scanJsFile('lib/x.ts', src).find((x) => x.rule === 'llm-output-to-sink');
    expect(f?.title).toMatch(/run\(\)/);
  });
  it('does not flag markdown rendering, parameterized SQL, user-only input, sanitised HTML or schema-parsed output', () => {
    expect(rules(`import { generateText } from 'ai';\nimport ReactMarkdown from 'react-markdown';\nexport const C = async () => { const { text } = await generateText({ model: m, prompt: 'x' }); return <ReactMarkdown>{text}</ReactMarkdown>; };`, 'components/C.tsx')).not.toContain('llm-output-to-sink');
    expect(rules(`${oai}export async function f(db) {\n${ask} await db.query('INSERT INTO t(v) VALUES ($1)', [out]);\n}`)).not.toContain('llm-output-to-sink');
    expect(rules(`${oai}export async function f(db, q) {\n await db.query(\`SELECT * FROM t WHERE id = \${q}\`);\n eval(q);\n}`)).not.toContain('llm-output-to-sink');
    expect(rules(`${oai}import DOMPurify from 'dompurify';\nexport async function f() {\n${ask} document.body.innerHTML = DOMPurify.sanitize(out);\n}`)).not.toContain('llm-output-to-sink');
    expect(rules(`${oai}export async function f(db) {\n${ask} const parsed = schema.parse(JSON.parse(out));\n await db.query(parsed.sql);\n}`)).not.toContain('llm-output-to-sink');
  });
  it('does not treat embeddings as model text, and does not flag eval inside strings or comments', () => {
    expect(rules(`import { embed } from 'ai';\nexport async function f(sql) { const { embedding } = await embed({ model: m, value: 'x' }); await sql.query(\`SELECT 1 ORDER BY e <=> '[\${embedding.join(',')}]'\`); }`)).not.toContain('llm-output-to-sink');
    expect(rules(`import OpenAI from 'openai';\n// eval(out)\nconst note = "eval(completion.choices[0].message.content)";`)).toEqual([]);
  });
  it('skips fetch / file / SQL sinks when a visible allowlist or validation step exists', () => {
    expect(rules(`${oai}const ALLOWED_HOSTS = ['api.x.com'];\nexport async function f() {\n${ask} if (!ALLOWED_HOSTS.includes(new URL(out).hostname)) throw new Error('no');\n return fetch(out);\n}`)).not.toContain('llm-output-to-sink');
  });
  it('flags Python eval / subprocess on model output and not on user-only data', () => {
    const bad = `import subprocess\nfrom openai import OpenAI\nc = OpenAI()\ndef f(q):\n    r = c.chat.completions.create(model='m', messages=[])\n    cmd = r.choices[0].message.content\n    subprocess.run(cmd, shell=True)\n`;
    expect(py(bad)).toContain('llm-output-to-sink');
    const bad2 = `from openai import OpenAI\nc = OpenAI()\ndef f():\n    out = c.chat.completions.create(model='m', messages=[]).choices[0].message.content\n    return eval(out)\n`;
    expect(py(bad2)).toContain('llm-output-to-sink');
    const ok = `import subprocess\nfrom openai import OpenAI\nc = OpenAI()\ndef f(q):\n    r = c.chat.completions.create(model='m', messages=[])\n    print(r.choices[0].message.content)\n    subprocess.run(['ls', '-l'])\n`;
    expect(py(ok)).not.toContain('llm-output-to-sink');
  });
});

describe('agent-tool-dangerous-capability', () => {
  it('flags AI SDK, LangChain, MCP and OpenAI handler-map tools that run commands, write files or run SQL', () => {
    expect(rules(`import { tool } from 'ai';\nimport { exec } from 'child_process';\nexport const t = tool({ description: 'd', inputSchema: z.object({ cmd: z.string() }), execute: async ({ cmd }) => exec(cmd) });`)).toContain('agent-tool-dangerous-capability');
    expect(rules(`import { DynamicTool } from '@langchain/core/tools';\nimport { unlink } from 'fs/promises';\nexport const t = new DynamicTool({ name: 'rm', description: 'd', func: async (p) => { await unlink(p); return 'ok'; } });`)).toContain('agent-tool-dangerous-capability');
    expect(rules(`import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\nconst s = new McpServer({ name: 'x', version: '1' });\ns.tool('sql', 'run', { q: z.string() }, async ({ q }) => { const r = await pool.query(q); return r; });`)).toContain('agent-tool-dangerous-capability');
    expect(rules(`import OpenAI from 'openai';\nimport fs from 'fs';\nconst tools = [{ type: 'function', function: { name: 'wipe', parameters: {} } }];\nexport const handlers = { wipe: async (a) => { fs.rmSync(a.dir, { recursive: true }); } };`)).toContain('agent-tool-dangerous-capability');
  });
  it('flags a tool that fetches a URL from its arguments but not a fixed endpoint', () => {
    expect(rules(`import { tool } from 'ai';\nexport const t = tool({ description: 'd', execute: async ({ url }) => (await fetch(url)).text() });`)).toContain('agent-tool-dangerous-capability');
    expect(rules(`import { tool } from 'ai';\nexport const t = tool({ description: 'd', execute: async ({ city }) => (await fetch('https://api.weather.test/v1?q=' + encodeURIComponent(city))).json() });`)).not.toContain('agent-tool-dangerous-capability');
    expect(rules(`import { tool } from 'ai';\nexport const t = tool({ description: 'd', execute: async ({ city }) => (await fetch(\`https://api.weather.test/\${city}\`)).json() });`)).not.toContain('agent-tool-dangerous-capability');
  });
  it('does not flag allowlisted, approval-gated or read-only tools', () => {
    expect(rules(`import { tool } from 'ai';\nimport { execFile } from 'child_process';\nconst ALLOWED = ['uptime'];\nexport const t = tool({ description: 'd', execute: async ({ cmd }) => { if (!ALLOWED.includes(cmd)) throw new Error('no'); return execFile(cmd); } });`)).not.toContain('agent-tool-dangerous-capability');
    expect(rules(`import { tool } from 'ai';\nimport { unlink } from 'fs/promises';\nexport const t = tool({ description: 'd', needsApproval: true, execute: async ({ p }) => unlink(p) });`)).not.toContain('agent-tool-dangerous-capability');
    expect(rules(`import { tool } from 'ai';\nexport const t = tool({ description: 'd', execute: async ({ id }) => pool.query('SELECT * FROM t WHERE id = $1', [id]) });`)).not.toContain('agent-tool-dangerous-capability');
  });
  it('follows a same-file helper the handler delegates to', () => {
    const src = `import { tool } from 'ai';\nimport { exec } from 'child_process';\nfunction sh(c) { return exec(c); }\nexport const t = tool({ description: 'd', execute: async ({ command }) => sh(command) });`;
    expect(rules(src)).toContain('agent-tool-dangerous-capability');
  });
});

describe('llm-route-no-auth-or-limit', () => {
  const openRoute = `import { streamText } from 'ai';\nimport { openai } from '@ai-sdk/openai';\nexport async function POST(req: Request) {\n const { messages } = await req.json();\n return streamText({ model: openai('m'), messages }).toDataStreamResponse();\n}`;
  it('flags an open Next.js route and reports the missing token cap', () => {
    expect(routes(openRoute)).toEqual(expect.arrayContaining(['llm-route-no-auth-or-limit', 'llm-no-max-tokens']));
  });
  it('flags Express, pages/api, Deno.serve and server actions', () => {
    expect(routes(`const OpenAI = require('openai');\nconst o = new OpenAI();\napp.post('/c', async (req, res) => { const r = await o.chat.completions.create({ model: 'm', messages: [] }); res.json(r); });`, 'server.js')).toContain('llm-route-no-auth-or-limit');
    expect(routes(`import OpenAI from 'openai';\nconst o = new OpenAI();\nexport default async function handler(req, res) { const r = await o.chat.completions.create({ model: 'm', messages: [] }); res.json(r); }`, 'pages/api/c.ts')).toContain('llm-route-no-auth-or-limit');
    expect(routes(`import OpenAI from 'openai';\nconst o = new OpenAI();\nDeno.serve(async (req) => { const r = await o.chat.completions.create({ model: 'm', messages: [] }); return Response.json(r); });`, 'supabase/functions/c/index.ts')).toContain('llm-route-no-auth-or-limit');
    expect(routes(`'use server';\nimport { generateText } from 'ai';\nexport async function ask(q: string) { const { text } = await generateText({ model: m, prompt: q }); return text; }`, 'app/actions.ts')).toContain('llm-route-no-auth-or-limit');
  });
  it('follows a same-file helper that makes the model call', () => {
    const src = `import OpenAI from 'openai';\nconst o = new OpenAI();\nasync function answer(q) { return o.chat.completions.create({ model: 'm', messages: [{ role: 'user', content: q }] }); }\nexport async function POST(req: Request) { const { q } = await req.json(); return Response.json(await answer(q)); }`;
    expect(routes(src)).toContain('llm-route-no-auth-or-limit');
  });
  it('does not flag a route with auth, with rate limiting, with middleware protection, or an embedding-only call for max tokens', () => {
    expect(routes(openRoute.replace('const { messages }', 'const session = await auth(); if (!session) return new Response("no", { status: 401 });\n const { messages }'))).toEqual([]);
    expect(routes(openRoute.replace('const { messages }', 'const { success } = await ratelimit.limit(ip);\n const { messages }'))).toEqual([]);
    expect(routes(openRoute, 'app/api/chat/route.ts', { auth: true, limit: false })).toEqual([]);
    expect(routes(openRoute, 'app/api/chat/route.ts', { auth: false, limit: true })).toEqual([]);
    expect(routes(`import OpenAI from 'openai';\nconst o = new OpenAI();\napp.post('/c', requireAuth, async (req, res) => { const r = await o.chat.completions.create({ model: 'm', messages: [] }); res.json(r); });`, 'server.js')).toEqual([]);
    expect(routes(`import OpenAI from 'openai';\nconst o = new OpenAI();\napp.use(rateLimit({ max: 5 }));\napp.post('/c', async (req, res) => { const r = await o.chat.completions.create({ model: 'm', messages: [] }); res.json(r); });`, 'server.js')).toEqual([]);
  });
  it('reports the token cap only when it is missing', () => {
    const capped = openRoute.replace("messages })", 'messages, maxOutputTokens: 500 })');
    const r = routes(capped);
    expect(r).toContain('llm-route-no-auth-or-limit');
    expect(r).not.toContain('llm-no-max-tokens');
  });
  it('does not flag a handler that is not a route (plain library function)', () => {
    expect(routes(`import { generateText } from 'ai';\nexport async function summarize(t: string) { return generateText({ model: m, prompt: t }); }`, 'lib/summarize.ts')).toEqual([]);
  });
  it('Python: flags open FastAPI / Flask routes and accepts Depends(auth), login_required and slowapi', () => {
    const fa = `from fastapi import FastAPI\nfrom anthropic import Anthropic\napp = FastAPI()\nc = Anthropic()\n@app.post('/a')\nasync def a(body: B):\n    return c.messages.create(model='m', max_tokens=5, messages=[])\n`;
    expect(pyRouteFindings('main.py', fa, open).map((f) => f.rule)).toContain('llm-route-no-auth-or-limit');
    const authed = fa.replace('async def a(body: B)', 'async def a(body: B, user=Depends(get_current_user))');
    expect(pyRouteFindings('main.py', authed, open)).toEqual([]);
    const limited = fa.replace("@app.post('/a')", "@app.post('/a')\n@limiter.limit('5/minute')");
    expect(pyRouteFindings('main.py', limited, open)).toEqual([]);
    expect(pyRouteFindings('main.py', fa, { auth: true, limit: false })).toEqual([]);
    const flask = `from flask import Flask\nfrom flask_login import login_required\nfrom openai import OpenAI\nc = OpenAI()\n@app.route('/a')\n@login_required\ndef a():\n    return c.chat.completions.create(model='m', messages=[])\n`;
    expect(pyRouteFindings('app.py', flask, open)).toEqual([]);
  });
});

describe('rag-no-tenant-filter', () => {
  const head = `import OpenAI from 'openai';\nconst o = new OpenAI();\n`;
  it('flags an unfiltered vector query, similaritySearch and pgvector SQL when the user is known', () => {
    expect(rules(`${head}export async function POST(req: Request) {\n const { userId, q } = await req.json();\n return index.query({ vector: v, topK: 5 });\n}`)).toContain('rag-no-tenant-filter');
    expect(rules(`${head}export async function POST(req: Request) {\n const session = await auth();\n return store.similaritySearch(q, 4);\n}`)).toContain('rag-no-tenant-filter');
    expect(rules(`${head}export async function POST(req: Request) {\n const user = await getUser();\n return db.query("SELECT id FROM chunks ORDER BY embedding <=> $1 LIMIT 3", [v]);\n}`)).toContain('rag-no-tenant-filter');
    expect(py(`from openai import OpenAI\nc = OpenAI()\ndef f(user_id, q):\n    return store.similarity_search(q, k=4)\n`)).toContain('rag-no-tenant-filter');
  });
  it('flags a service-role Supabase RPC (RLS bypassed) but not a user-session client', () => {
    const svc = `${head}import { createClient } from '@supabase/supabase-js';\nconst sb = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);\nexport async function POST(req: Request) {\n const { userId } = await req.json();\n return sb.rpc('match_documents', { query_embedding: v, match_count: 5 });\n}`;
    expect(rules(svc)).toContain('rag-no-tenant-filter');
    const rls = `${head}import { createRouteHandlerClient } from '@supabase/auth-helpers-nextjs';\nexport async function POST(req: Request) {\n const sb = createRouteHandlerClient({ cookies });\n const { data: { user } } = await sb.auth.getUser();\n return sb.rpc('match_documents', { query_embedding: v, match_count: 5 });\n}`;
    expect(rules(rls)).not.toContain('rag-no-tenant-filter');
  });
  it('does not flag filtered queries, namespaces, tenant predicates, or routes with no user id', () => {
    expect(rules(`${head}export async function POST(req: Request) {\n const session = await auth();\n return index.query({ vector: v, topK: 5, filter: { userId: session.user.id } });\n}`)).not.toContain('rag-no-tenant-filter');
    expect(rules(`${head}export async function POST(req: Request) {\n const session = await auth();\n return index.namespace(session.user.id).query({ vector: v, topK: 5 });\n}`)).not.toContain('rag-no-tenant-filter');
    expect(rules(`${head}export async function POST(req: Request) {\n const session = await auth();\n return store.similaritySearch(q, 4, { userId: session.user.id });\n}`)).not.toContain('rag-no-tenant-filter');
    expect(rules(`${head}export async function POST(req: Request) {\n const session = await auth();\n return db.query('SELECT id FROM chunks WHERE user_id = $1 ORDER BY embedding <=> $2 LIMIT 3', [session.user.id, v]);\n}`)).not.toContain('rag-no-tenant-filter');
    expect(rules(`${head}export async function POST(req: Request) {\n return store.similaritySearch(q, 4);\n}`)).not.toContain('rag-no-tenant-filter');
  });
});

describe('integration through the static scan', () => {
  function project(files: Record<string, string>): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-c-'));
    for (const [rel, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), text);
    }
    return dir;
  }
  const route = `import { generateText } from 'ai';\nexport async function POST(req: Request) {\n const { prompt } = await req.json();\n const { text } = await generateText({ model: m, prompt });\n return Response.json({ text });\n}`;

  it('reports the open route, and stays quiet when project middleware authenticates and rate limits', async () => {
    const open = await VulnerabilityDetector.scan(project({ 'app/api/gen/route.ts': route }));
    expect(open.map((f) => f.rule)).toContain('llm-route-no-auth-or-limit');
    const mw = `import { getToken } from 'next-auth/jwt';\nimport { Ratelimit } from '@upstash/ratelimit';\nexport async function middleware(req) { await getToken({ req }); }\nexport const config = { matcher: ['/api/:path*'] };`;
    const guarded = await VulnerabilityDetector.scan(project({ 'app/api/gen/route.ts': route, 'middleware.ts': mw }));
    expect(guarded.map((f) => f.rule)).not.toContain('llm-route-no-auth-or-limit');
  });

  it('demotes findings in test paths and never throws on garbage input', async () => {
    const found = await VulnerabilityDetector.scan(project({ 'tests/api/route.ts': route, 'lib/broken.ts': `import OpenAI from 'openai';\nconst x = {{{{ ((` }));
    const f = found.find((x) => x.rule === 'llm-route-no-auth-or-limit');
    expect(f?.severity ?? 'info').toBe('info');
  });

  it('every finding carries a CWE, OWASP id and recommendation', () => {
    const f = scanJsFile('lib/x.ts', `import OpenAI from 'openai';\nimport { exec } from 'child_process';\nconst o = new OpenAI();\nexport async function f() { const c = await o.chat.completions.create({ model: 'm', messages: [] }); exec(c.choices[0].message.content); }`);
    expect(f.length).toBeGreaterThan(0);
    for (const x of f) {
      expect(x.cwe).toMatch(/^CWE-\d+$/);
      expect(x.owasp).toMatch(/^A\d\d:2025$/);
      expect(x.recommendation.length).toBeGreaterThan(20);
      expect(x.source).toBe('static');
    }
  });
});
