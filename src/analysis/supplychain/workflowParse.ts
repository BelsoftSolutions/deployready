/**
 * Small, tolerant reader for GitHub Actions workflow files. It understands the shapes workflows
 * really use (block maps, block lists, inline `[a, b]` triggers, `run: |` scripts) and nothing
 * else: no anchors, no multi-document files. Anything it cannot place is skipped, never guessed.
 */

export interface WfValue {
  value: string;
  /** 1-based line of the key. */
  line: number;
}

export interface WfStep {
  /** 1-based line of the step's first line. */
  line: number;
  uses?: WfValue;
  run?: { startLine: number; lines: string[] };
  with: Record<string, WfValue>;
  /** Raw text of the step (for `secrets.` scans). */
  startIdx: number;
  endIdx: number;
}

export interface WfJob {
  id: string;
  line: number;
  permissions?: WfValue;
  uses?: WfValue;
  steps: WfStep[];
  startIdx: number;
  endIdx: number;
}

export interface Workflow {
  triggers: Set<string>;
  permissions?: WfValue;
  jobs: WfJob[];
  rawLines: string[];
}

interface L {
  idx: number;
  indent: number;
  text: string; // trimmed
  skip: boolean; // blank or comment
}

const KEY_RE = /^(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_.-]+))\s*:(?:\s+(.*))?$/;

function unquote(v: string): string {
  const t = v.trim();
  if ((t.startsWith('"') && t.endsWith('"') && t.length >= 2) || (t.startsWith("'") && t.endsWith("'") && t.length >= 2)) return t.slice(1, -1);
  return t;
}

function stripInlineComment(v: string): string {
  let q = '';
  for (let i = 0; i < v.length; i++) {
    const c = v[i]!;
    if (q) { if (c === q) q = ''; continue; }
    if (c === '"' || c === "'") { q = c; continue; }
    if (c === '#' && (i === 0 || /\s/.test(v[i - 1]!))) return v.slice(0, i).trim();
  }
  return v.trim();
}

function toLines(raw: string[]): L[] {
  return raw.map((r, idx) => {
    const text = r.trim();
    return { idx, indent: r.length - r.trimStart().length, text, skip: text === '' || text.startsWith('#') };
  });
}

interface Key {
  name: string;
  value: string;
  idx: number;
  /** Exclusive end of the key's block. */
  end: number;
}

/** Keys that sit exactly at `indent` between [start, end). */
function keysAt(lines: L[], start: number, end: number, indent: number): Key[] {
  const out: Key[] = [];
  for (let i = start; i < end; i++) {
    const l = lines[i]!;
    if (l.skip || l.indent !== indent) continue;
    const m = KEY_RE.exec(l.text);
    if (!m) continue;
    let j = i + 1;
    while (j < end && (lines[j]!.skip || lines[j]!.indent > indent)) j++;
    out.push({ name: m[1] ?? m[2] ?? m[3]!, value: stripInlineComment(m[4] ?? ''), idx: i, end: j });
  }
  return out;
}

function firstIndent(lines: L[], start: number, end: number): number {
  for (let i = start; i < end; i++) if (!lines[i]!.skip) return lines[i]!.indent;
  return -1;
}

function parseTriggers(lines: L[], k: Key): Set<string> {
  const out = new Set<string>();
  const inline = k.value;
  if (inline) {
    for (const w of inline.replace(/[[\]{}]/g, ' ').split(/[\s,]+/)) {
      const name = unquote(w).replace(/:$/, '');
      if (/^[a-z_]+$/.test(name)) out.add(name);
    }
    return out;
  }
  const ind = firstIndent(lines, k.idx + 1, k.end);
  if (ind < 0) return out;
  for (let i = k.idx + 1; i < k.end; i++) {
    const l = lines[i]!;
    if (l.skip || l.indent !== ind) continue;
    const item = l.text.startsWith('- ') ? unquote(stripInlineComment(l.text.slice(2))) : null;
    if (item !== null) { if (/^[a-z_]+$/.test(item)) out.add(item); continue; }
    const m = KEY_RE.exec(l.text);
    if (m) out.add(m[1] ?? m[2] ?? m[3]!);
  }
  return out;
}

/** Script text of a `run:` key: its inline value or the block-scalar lines below it, with 1-based line numbers. */
function blockScalar(lines: L[], k: Key): { startLine: number; lines: string[] } {
  const keyLine = lines[k.idx]!;
  if (k.value && !/^[|>][+-]?\d?$/.test(k.value)) return { startLine: keyLine.idx + 1, lines: [k.value] };
  const out: string[] = [];
  for (let i = k.idx + 1; i < k.end; i++) {
    const l = lines[i]!;
    if (!l.skip && l.indent <= keyLine.indent) break;
    out.push(l.text);
  }
  return { startLine: keyLine.idx + 2, lines: out };
}

function parseStep(lines: L[], start: number, end: number, dashIndent: number): WfStep {
  const first = lines[start]!;
  const afterDash = first.text.replace(/^-\s*/, '');
  const contentIndent = dashIndent + (first.text.length - afterDash.length);
  // View of the step with the dash replaced by spaces so its first key lines up with the rest.
  const view: L[] = lines.slice(start, end).map((l, n) => (n === 0 ? { ...l, indent: contentIndent, text: afterDash, skip: afterDash === '' || afterDash.startsWith('#') } : l));
  const step: WfStep = { line: first.idx + 1, with: {}, startIdx: first.idx, endIdx: end };
  for (const k of keysAt(view, 0, view.length, contentIndent)) {
    const lineNo = view[k.idx]!.idx + 1;
    if (k.name === 'uses' && k.value) step.uses = { value: unquote(k.value), line: lineNo };
    else if (k.name === 'run') {
      step.run = blockScalar(view, k);
    } else if (k.name === 'with') {
      const wi = firstIndent(view, k.idx + 1, k.end);
      if (wi > contentIndent) for (const w of keysAt(view, k.idx + 1, k.end, wi)) step.with[w.name] = { value: unquote(w.value), line: view[w.idx]!.idx + 1 };
    }
  }
  return step;
}

function parseJob(lines: L[], k: Key, jobIndent: number): WfJob {
  const job: WfJob = { id: k.name, line: k.idx + 1, steps: [], startIdx: k.idx, endIdx: k.end };
  const ind = firstIndent(lines, k.idx + 1, k.end);
  if (ind <= jobIndent) return job;
  for (const jk of keysAt(lines, k.idx + 1, k.end, ind)) {
    if (jk.name === 'permissions') job.permissions = { value: jk.value, line: jk.idx + 1 };
    else if (jk.name === 'uses' && jk.value) job.uses = { value: unquote(jk.value), line: jk.idx + 1 };
    else if (jk.name === 'steps') {
      // Items are list entries at one indent (the dash may sit level with the `steps:` key).
      let dash = -1;
      for (let i = jk.idx + 1; i < jk.end; i++) {
        const l = lines[i]!;
        if (l.skip) continue;
        if (l.text.startsWith('-')) { dash = l.indent; }
        break;
      }
      if (dash < 0) continue;
      const starts: number[] = [];
      for (let i = jk.idx + 1; i < jk.end; i++) {
        const l = lines[i]!;
        if (!l.skip && l.indent === dash && l.text.startsWith('-')) starts.push(i);
      }
      starts.forEach((s, n) => job.steps.push(parseStep(lines, s, starts[n + 1] ?? jk.end, dash)));
    }
  }
  return job;
}

export function parseWorkflow(source: string): Workflow | null {
  const rawLines = source.replace(/^﻿/, '').split('\n').map((l) => l.replace(/\r$/, ''));
  if (rawLines.length > 50000) return null;
  const lines = toLines(rawLines);
  const top = keysAt(lines, 0, lines.length, 0);
  const jobsKey = top.find((k) => k.name === 'jobs');
  if (!jobsKey) return null;
  const wf: Workflow = { triggers: new Set(), jobs: [], rawLines };
  for (const k of top) {
    if (k.name === 'on' || k.name === 'true') wf.triggers = parseTriggers(lines, k);
    else if (k.name === 'permissions') wf.permissions = { value: k.value, line: k.idx + 1 };
  }
  const ji = firstIndent(lines, jobsKey.idx + 1, jobsKey.end);
  if (ji > 0) for (const jk of keysAt(lines, jobsKey.idx + 1, jobsKey.end, ji)) wf.jobs.push(parseJob(lines, jk, ji));
  return wf;
}
