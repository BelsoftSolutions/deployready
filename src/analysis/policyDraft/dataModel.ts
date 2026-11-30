/**
 * Reads the project's data model to find ownership columns (user_id, owner_id, tenant_id, org_id, ...)
 * and how each table can be referenced from code. Sources: Prisma schemas, Drizzle table definitions,
 * SQL migrations (replayed with the same engine the RLS checks use) and SQLAlchemy models.
 * Static text only; nothing is executed. Cheap and best effort: a source that cannot be parsed is skipped.
 */
import * as fsp from 'fs/promises';
import * as path from 'path';
import { replayMigrations } from '../postgres/model';

export type OwnerKind = 'user' | 'tenant';
export type ModelSource = 'prisma' | 'drizzle' | 'sql' | 'sqlalchemy';

export interface OwnerColumn {
  column: string;
  kind: OwnerKind;
}

export interface ModelTable {
  /** Table name as the database sees it (Prisma: @@map or the model name). */
  name: string;
  ownerColumns: OwnerColumn[];
  source: ModelSource;
  /** Project-relative file and 1-based line that defines it. */
  file: string;
  line: number;
  /** Identifiers code uses to reach this table (Prisma accessor, Drizzle variable, ORM class). */
  identifiers: string[];
}

export interface DataModel {
  tables: ModelTable[];
}

const OWNER_KEYS: Record<string, OwnerKind> = {
  userid: 'user',
  ownerid: 'user',
  createdby: 'user',
  authorid: 'user',
  tenantid: 'tenant',
  orgid: 'tenant',
  organizationid: 'tenant',
};

/** Classify a column name as an ownership column (user_id, userId, tenant_id, org_id, ...). */
export function ownerKind(column: string): OwnerKind | null {
  return OWNER_KEYS[column.replace(/[_\-\s]/g, '').toLowerCase()] ?? null;
}

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', '.venv', 'venv', '__pycache__', 'coverage', '.deployready', 'vendor', '.turbo']);
const MAX_FILES = 6000;
const MAX_BYTES = 1_000_000;

async function walk(root: string): Promise<string[]> {
  const out: string[] = [];
  const stack = [''];
  while (stack.length && out.length < MAX_FILES) {
    const rel = stack.pop()!;
    let entries;
    try {
      entries = await fsp.readdir(path.join(root, rel), { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (e.isSymbolicLink()) continue;
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(child);
      } else if (e.isFile()) out.push(child);
    }
  }
  return out.sort();
}

async function read(root: string, rel: string): Promise<string | null> {
  try {
    const st = await fsp.stat(path.join(root, rel));
    if (st.size > MAX_BYTES) return null;
    return await fsp.readFile(path.join(root, rel), 'utf8');
  } catch {
    return null;
  }
}

const lineOf = (text: string, index: number): number => text.slice(0, index).split('\n').length;

function owners(columns: Iterable<string>): OwnerColumn[] {
  const out: OwnerColumn[] = [];
  const seen = new Set<string>();
  for (const column of columns) {
    const kind = ownerKind(column);
    if (kind && !seen.has(column)) {
      seen.add(column);
      out.push({ column, kind });
    }
  }
  return out;
}

/** Index of the `}` closing the `{` at `open` (naive but string-aware enough for schema files). */
function matchBrace(text: string, open: number): number {
  let depth = 0;
  let quote = '';
  for (let i = open; i < text.length; i++) {
    const c = text[i]!;
    if (quote) {
      if (c === '\\') i++;
      else if (c === quote) quote = '';
      continue;
    }
    if (c === '"' || c === "'" || c === '`') quote = c;
    else if (c === '{') depth++;
    else if (c === '}' && --depth === 0) return i;
  }
  return text.length;
}

function parsePrisma(file: string, text: string): ModelTable[] {
  const out: ModelTable[] = [];
  for (const m of text.matchAll(/^\s*model\s+(\w+)\s*\{/gm)) {
    const open = m.index! + m[0].length - 1;
    const body = text.slice(open + 1, matchBrace(text, open));
    const cols: string[] = [];
    let table = m[1]!;
    for (const raw of body.split('\n')) {
      const line = raw.replace(/\/\/.*$/, '').trim();
      const tbl = /^@@map\(\s*(?:name:\s*)?["']([^"']+)["']/.exec(line);
      if (tbl) {
        table = tbl[1]!;
        continue;
      }
      const f = /^(\w+)\s+\w+/.exec(line);
      if (!f || line.startsWith('@@')) continue;
      const map = /@map\(\s*["']([^"']+)["']/.exec(line);
      // Report the name the developer sees in the schema; fall back to the mapped column name.
      cols.push(ownerKind(f[1]!) ? f[1]! : (map?.[1] ?? f[1]!));
    }
    out.push({
      name: table,
      ownerColumns: owners(cols),
      source: 'prisma',
      file,
      line: lineOf(text, m.index!),
      identifiers: [m[1]!.charAt(0).toLowerCase() + m[1]!.slice(1)],
    });
  }
  return out;
}

function parseDrizzle(file: string, text: string): ModelTable[] {
  if (!/drizzle-orm/.test(text)) return [];
  const out: ModelTable[] = [];
  for (const m of text.matchAll(/(?:export\s+)?const\s+(\w+)\s*=\s*(?:pg|mysql|sqlite)Table\(\s*['"]([^'"]+)['"]\s*,\s*\{/g)) {
    const open = m.index! + m[0].length - 1;
    const body = text.slice(open + 1, matchBrace(text, open));
    const cols: string[] = [];
    for (const c of body.matchAll(/(\w+)\s*:\s*\w+\(\s*(?:['"]([^'"]+)['"])?/g)) {
      cols.push(ownerKind(c[2] ?? '') ? c[2]! : c[1]!);
    }
    out.push({ name: m[2]!, ownerColumns: owners(cols), source: 'drizzle', file, line: lineOf(text, m.index!), identifiers: [m[1]!] });
  }
  return out;
}

function parseSqlAlchemy(file: string, text: string): ModelTable[] {
  if (!/__tablename__/.test(text)) return [];
  const out: ModelTable[] = [];
  const classes = [...text.matchAll(/^class\s+(\w+)\s*\([^)]*\)\s*:/gm)];
  classes.forEach((c, i) => {
    const body = text.slice(c.index! + c[0].length, classes[i + 1]?.index ?? text.length);
    const tn = /__tablename__\s*=\s*['"]([^'"]+)['"]/.exec(body);
    if (!tn) return;
    const cols = [...body.matchAll(/^\s+(\w+)\s*(?::\s*Mapped\[[^\]]*\]\s*=|=)\s*(?:mapped_column|Column)\(/gm)].map((x) => x[1]!);
    out.push({ name: tn[1]!, ownerColumns: owners(cols), source: 'sqlalchemy', file, line: lineOf(text, c.index!), identifiers: [c[1]!] });
  });
  return out;
}

function parseSql(files: { relPath: string; source: string }[]): ModelTable[] {
  if (!files.length) return [];
  let model;
  try {
    model = replayMigrations(files);
  } catch {
    return [];
  }
  const out: ModelTable[] = [];
  for (const t of model.tables.values()) {
    if (t.stub || t.schema !== 'public' || !t.columns) continue;
    out.push({ name: t.name, ownerColumns: owners(t.columns), source: 'sql', file: t.loc.file, line: t.loc.line, identifiers: [] });
  }
  return out;
}

/** Merge tables that appear in several sources (e.g. a Prisma model and its SQL migration). */
function merge(tables: ModelTable[]): ModelTable[] {
  const map = new Map<string, ModelTable>();
  for (const t of tables) {
    const key = t.name.toLowerCase();
    const prev = map.get(key);
    if (!prev) {
      map.set(key, { ...t });
      continue;
    }
    for (const o of t.ownerColumns) {
      if (!prev.ownerColumns.some((p) => ownerKind(p.column) && p.column.replace(/[_\-]/g, '').toLowerCase() === o.column.replace(/[_\-]/g, '').toLowerCase())) prev.ownerColumns.push(o);
    }
    prev.identifiers = [...new Set([...prev.identifiers, ...t.identifiers])];
  }
  return [...map.values()].sort((a, b) => a.name.localeCompare(b.name));
}

export async function readDataModel(root: string): Promise<DataModel> {
  const files = await walk(root);
  const tables: ModelTable[] = [];
  const sql: { relPath: string; source: string }[] = [];
  for (const f of files) {
    const base = path.posix.basename(f).toLowerCase();
    const ext = path.posix.extname(base);
    const isPrisma = ext === '.prisma';
    const isJs = ['.ts', '.js', '.mjs', '.cjs', '.tsx'].includes(ext);
    const isSql = ext === '.sql' && /(^|\/)(?:migrations?|supabase|db|database|sql|prisma|drizzle)\//i.test(f);
    const isPy = ext === '.py';
    if (!isPrisma && !isJs && !isSql && !isPy) continue;
    const text = await read(root, f);
    if (text === null) continue;
    if (isPrisma) tables.push(...parsePrisma(f, text));
    else if (isJs) tables.push(...parseDrizzle(f, text));
    else if (isPy) tables.push(...parseSqlAlchemy(f, text));
    else sql.push({ relPath: f, source: text });
  }
  tables.push(...parseSql(sql));
  return { tables: merge(tables) };
}
