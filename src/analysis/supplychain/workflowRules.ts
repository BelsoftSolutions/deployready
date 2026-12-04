/**
 * GitHub Actions workflow rules (supply chain / CI). Pure functions over one workflow file.
 * Precision first: each rule needs the exact dangerous shape, not just a keyword.
 */
import type { Finding } from '../../types';
import { makeFinding } from '../../utils/finding';
import { parseWorkflow, type WfJob, type WfStep, type Workflow } from './workflowParse';

export const WORKFLOW_PATH = /^\.github\/workflows\/[^/]+\.ya?ml$/i;

const PRIVILEGED_TRIGGERS = ['pull_request_target', 'workflow_run'];
const RISKY_PERMISSION_TRIGGERS = ['pull_request_target', 'issue_comment', 'workflow_run'];

/** `ref:` / `repository:` values that point a checkout at code an outside contributor controls. */
const PR_HEAD_REF = /github\.event\.pull_request\.head\.(?:sha|ref|repo)|github\.head_ref|github\.event\.pull_request\.merge_commit_sha|github\.event\.workflow_run\.(?:head_sha|head_branch|head_repository|pull_requests)|refs\/pull\//;

/** Attacker-controlled contexts: event text a contributor writes. */
const INJECTABLE = [
  /github\.event\.issue\.(?:title|body)\b/,
  /github\.event\.pull_request\.(?:title|body)\b/,
  /github\.event\.pull_request\.head\.(?:ref|label)\b/,
  /github\.event\.pull_request\.head\.repo\.(?:default_branch|description)\b/,
  /github\.event\.comment\.body\b/,
  /github\.event\.review\.body\b/,
  /github\.event\.review_comment\.body\b/,
  /github\.event\.discussion\.(?:title|body)\b/,
  /github\.event\.pages\.[\w\[\]*.]*\.page_name\b/,
  /github\.event\.commits\b[\w\[\]*.]*\.(?:message|author\.(?:email|name))\b/,
  /github\.event\.head_commit\.(?:message|author\.(?:email|name))\b/,
  /github\.head_ref\b/,
  /github\.event\.workflow_run\.(?:head_branch|head_commit\.message|head_commit\.author\.(?:email|name)|pull_requests[\w\[\]*.]*\.head\.ref)\b/,
];
/** Contexts that only exist for pull request / issue / comment events. */
const PR_ONLY_CTX = /github\.head_ref\b|github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion)\b/;
/** Triggers that deliver a pull request / issue / comment payload (workflow_call and workflow_run may carry one from the caller). */
const PR_EVENT_TRIGGERS = ['pull_request', 'pull_request_target', 'pull_request_review', 'pull_request_review_comment', 'issues', 'issue_comment', 'discussion', 'discussion_comment', 'workflow_call', 'workflow_run'];
/** `workflow_run.head_repository.full_name == github.repository`: the run only continues for branches of this repository, not forks. */
const SAME_REPO_GUARD = /github\.event\.workflow_run\.head_repository\.full_name\s*==\s*github\.repository|github\.event\.workflow_run\.head_repository\.fork\s*==\s*false/;
const INPUT_CTX = /\b(?:github\.event\.inputs|inputs)\.[A-Za-z_][\w-]*/;
const EXPR = /\$\{\{([\s\S]*?)\}\}/g;

/**
 * Inputs whose value GitHub constrains: `type: choice` (only the listed options are accepted), `boolean` and `number`.
 * Read from the `inputs:` blocks under `workflow_dispatch:` / `workflow_call:` (workflow_call has no choice type, so a
 * choice name counts only when the workflow cannot be called with a free string under the same name).
 */
export function constrainedInputs(rawLines: string[]): Set<string> {
  const types = new Map<string, Set<string>>();
  let trigIndent = -1, inputsIndent = -1, nameIndent = -1, current = '';
  for (const raw of rawLines) {
    const t = raw.replace(/\s+#.*$/, '');
    if (!t.trim()) continue;
    const ind = t.search(/\S/);
    if (trigIndent >= 0 && ind <= trigIndent) { trigIndent = inputsIndent = nameIndent = -1; current = ''; }
    const m = /^\s*(workflow_dispatch|workflow_call)\s*:\s*$/.exec(t);
    if (m) { trigIndent = ind; continue; }
    if (trigIndent < 0) continue;
    if (inputsIndent < 0) { if (/^\s*inputs\s*:\s*$/.test(t)) inputsIndent = ind; continue; }
    if (ind <= inputsIndent) { inputsIndent = nameIndent = -1; current = ''; continue; }
    const key = /^\s*([A-Za-z_][\w-]*)\s*:\s*$/.exec(t);
    if (key && (nameIndent < 0 || ind === nameIndent)) { nameIndent = ind; current = key[1]!; if (!types.has(current)) types.set(current, new Set()); continue; }
    const ty = /^\s*type\s*:\s*['"]?(\w+)/.exec(t);
    if (ty && current && ind > nameIndent) types.get(current)!.add(ty[1]!.toLowerCase());
  }
  const out = new Set<string>();
  for (const [name, ts] of types) if (ts.size > 0 && [...ts].every((x) => x === 'choice' || x === 'boolean' || x === 'number')) out.add(name);
  return out;
}

/** True when every input the expression reads is constrained (choice / boolean / number) and nothing else is read. */
function onlyConstrainedInputs(expr: string, constrained: Set<string>): boolean {
  const names = [...expr.matchAll(/\b(?:github\.event\.inputs|inputs)\.([A-Za-z_][\w-]*)/g)].map((m) => m[1]!);
  if (names.length === 0 || !names.every((n) => constrained.has(n))) return false;
  // Anything besides the inputs must be literals and operators: `inputs.target || 'all'`.
  const rest = expr.replace(/\b(?:github\.event\.inputs|inputs)\.[A-Za-z_][\w-]*/g, '').replace(/'[^']*'/g, '');
  return /^[\s|&!=()]*$/.test(rest);
}

const SHA40 = /^[0-9a-f]{40}$/i;

function base(rule: string, relPath: string) {
  return { rule, category: 'security' as const, source: 'static' as const, file: relPath };
}

function stepChecksOutPrHead(step: WfStep): { ref: string; line: number } | null {
  const uses = step.uses?.value ?? '';
  if (!/^actions\/checkout(?:@|$)/i.test(uses)) return null;
  for (const key of ['ref', 'repository']) {
    const w = step.with[key];
    if (w && PR_HEAD_REF.test(w.value)) return { ref: w.value, line: w.line };
  }
  return null;
}

function secretsUsed(wf: Workflow, job: WfJob): { name: string; line: number } | null {
  for (let i = job.startIdx; i < job.endIdx; i++) {
    const t = wf.rawLines[i]!.trim();
    if (t.startsWith('#')) continue;
    const m = /\bsecrets\.([A-Za-z_][\w]*)/.exec(t);
    if (m && m[1] !== 'GITHUB_TOKEN') return { name: m[1]!, line: i + 1 };
  }
  return null;
}

export function workflowFindings(relPath: string, source: string): Finding[] {
  if (!/\bjobs\s*:/.test(source)) return [];
  const wf = parseWorkflow(source);
  if (!wf) return [];
  const out: Finding[] = [];
  const privileged = PRIVILEGED_TRIGGERS.some((t) => wf.triggers.has(t));
  const prt = wf.triggers.has('pull_request_target');

  // 1 + 5: pwn request, and secrets reachable from it.
  if (privileged) {
    for (const job of wf.jobs) {
      let hit: { ref: string; line: number } | null = null;
      for (const step of job.steps) {
        hit = stepChecksOutPrHead(step);
        if (hit) break;
      }
      if (!hit) continue;
      // A workflow_run (never pull_request_target) that only continues for branches of this repository: not fork code.
      const sameRepoOnly = !prt && SAME_REPO_GUARD.test(wf.rawLines.filter((l) => !/^\s*#/.test(l)).join('\n'));
      out.push(
        makeFinding({
          ...base('gha-pull-request-target-checkout', relPath),
          title: `Workflow checks out untrusted PR code with write access (job "${job.id}")`,
          severity: sameRepoOnly ? 'warning' : 'critical',
          line: hit.line,
          owasp: 'A03:2025',
          cwe: 'CWE-829',
          description:
            `This workflow runs on ${[...PRIVILEGED_TRIGGERS.filter((t) => wf.triggers.has(t))].join('/')}, which runs with the repository's secrets and a write-capable token, and then checks out code from the pull request (ref: ${hit.ref}). ` +
            'Anyone who can open a pull request can put a script, test or package hook in their branch and have it run with those secrets (a "pwn request"), stealing tokens or pushing code.',
          recommendation:
            'Use the `pull_request` trigger for anything that builds or tests PR code. If you need `pull_request_target`, never check out the PR head there: check out the base, or split into an unprivileged `pull_request` workflow that uploads artifacts and a `workflow_run` workflow that only reads them as data.',
          evidence: `ref: ${hit.ref}`.slice(0, 160),
        }),
      );
      if (prt) {
        const s = secretsUsed(wf, job);
        if (s) {
          out.push(
            makeFinding({
              ...base('gha-secrets-in-pr-workflow', relPath),
              title: `Secret "${s.name}" is available to code from a pull request (job "${job.id}")`,
              severity: 'warning',
              line: s.line,
              owasp: 'A03:2025',
              cwe: 'CWE-522',
              description: `Job "${job.id}" uses secrets.${s.name} in a pull_request_target workflow that also checks out pull request code, so the PR author's code can read or exfiltrate it.`,
              recommendation: 'Do not expose secrets in a job that runs PR code. Run untrusted code in a `pull_request` workflow (which gets no secrets) and keep secret use in a separate trusted job.',
            }),
          );
        }
      }
    }
  }

  // 2: script injection in run: blocks.
  const dispatch = wf.triggers.has('workflow_dispatch');
  const constrained = dispatch ? constrainedInputs(wf.rawLines) : new Set<string>();
  const hasPrEvents = PR_EVENT_TRIGGERS.some((t) => wf.triggers.has(t));
  for (const job of wf.jobs) {
    for (const step of job.steps) {
      if (!step.run) continue;
      step.run.lines.forEach((text, n) => {
        EXPR.lastIndex = 0;
        for (let m = EXPR.exec(text); m; m = EXPR.exec(text)) {
          const expr = m[1]!;
          const bad = INJECTABLE.find((re) => re.test(expr));
          const line = step.run!.startLine + n;
          if (bad) {
            out.push(
              makeFinding({
                ...base('gha-script-injection', relPath),
                title: `Untrusted \`${expr.trim()}\` is pasted into a shell script (job "${job.id}")`,
                // `github.head_ref` and pull request / issue payloads are empty unless the workflow can run on such an event.
                severity: !hasPrEvents && PR_ONLY_CTX.test(expr) ? 'info' : 'critical',
                line,
                owasp: 'A05:2025',
                cwe: 'CWE-94',
                description:
                  'GitHub substitutes this expression into the script text before the shell runs it. An attacker who controls the issue, pull request, branch name or comment can close the quote and run their own commands on the runner, with its token and secrets.',
                recommendation: 'Pass the value through an environment variable and use it quoted: `env:\\n  TITLE: ${{ ' + expr.trim() + ' }}` then `echo "$TITLE"`. Never interpolate event text into `run:`.',
                evidence: text.trim().slice(0, 160),
              }),
            );
          } else if (dispatch && INPUT_CTX.test(expr) && !onlyConstrainedInputs(expr, constrained)) {
            out.push(
              makeFinding({
                ...base('gha-script-injection', relPath),
                title: `Workflow input \`${expr.trim()}\` is pasted into a shell script (job "${job.id}")`,
                // `inputs.x || 'default'`: a maintainer-typed value with a fixed fallback; only people who can start the run set it.
                severity: /\|\|\s*(?:'[^']*'|"[^"]*")/.test(expr) ? 'info' : 'warning',
                line,
                owasp: 'A05:2025',
                cwe: 'CWE-94',
                description:
                  'A workflow_dispatch input is substituted into the script text before the shell runs it. Only people with write access can start the run, but a value with shell metacharacters (or a trigger from another workflow) still runs as commands.',
                recommendation: 'Pass the input through `env:` and reference it as a quoted shell variable instead of interpolating it into the script.',
                evidence: text.trim().slice(0, 160),
              }),
            );
          }
        }
      });
    }
  }

  // 3: unpinned actions.
  const uses: Array<{ v: string; line: number }> = [];
  for (const job of wf.jobs) {
    if (job.uses) uses.push({ v: job.uses.value, line: job.uses.line });
    for (const s of job.steps) if (s.uses) uses.push({ v: s.uses.value, line: s.uses.line });
  }
  // A moved tag matters most where the workflow holds something worth stealing: repository
  // secrets, write permissions, or a privileged trigger. Elsewhere it is hardening advice (info).
  const holdsSecrets =
    RISKY_PERMISSION_TRIGGERS.some((t) => wf.triggers.has(t)) ||
    wf.rawLines.some((l) => /\bsecrets\.(?!GITHUB_TOKEN\b)[A-Za-z_]/.test(l) || /^\s*(?:permissions:\s*write-all|[\w-]+:\s*write)\s*(?:#.*)?$/.test(l));
  const seenUses = new Set<string>();
  for (const u of uses) {
    if (seenUses.has(u.v)) continue; // the same action@ref twice in one file is one fix
    seenUses.add(u.v);
    if (u.v.startsWith('./') || u.v.startsWith('docker://')) continue;
    const at = u.v.lastIndexOf('@');
    if (at < 0) continue;
    const name = u.v.slice(0, at);
    const ref = u.v.slice(at + 1);
    if (SHA40.test(ref) || !/^[\w.-]+\/[\w./-]+$/.test(name)) continue;
    const official = /^(?:actions|github)\//i.test(name);
    out.push(
      makeFinding({
        ...base('gha-unpinned-action', relPath),
        title: `${name} is pinned to "${ref}", not a commit SHA`,
        severity: official || !holdsSecrets ? 'info' : 'warning',
        line: u.line,
        owasp: 'A03:2025',
        cwe: 'CWE-829',
        description: `A tag or branch can be moved by whoever controls ${name.split('/').slice(0, 2).join('/')}. If that account or repository is compromised, the new code runs in your workflow with its secrets on the next run.`,
        recommendation: `Pin to the full 40-character commit SHA of a release you reviewed (keep the version in a comment, e.g. \`${name}@<sha> # ${ref}\`), and let Dependabot or Renovate update it.`,
        evidence: u.v.slice(0, 160),
      }),
    );
  }

  // 4: permissions.
  const writeAll = (v: string | undefined) => v !== undefined && /^["']?write-all["']?$/i.test(v.trim());
  if (wf.permissions && writeAll(wf.permissions.value)) out.push(permFinding(relPath, wf.permissions.line, 'warning', 'Workflow grants `permissions: write-all`'));
  for (const job of wf.jobs) if (job.permissions && writeAll(job.permissions.value)) out.push(permFinding(relPath, job.permissions.line, 'warning', `Job "${job.id}" grants \`permissions: write-all\``));
  if (!wf.permissions && wf.triggers.size > 0 && wf.jobs.length > 0 && wf.jobs.some((j) => !j.permissions)) {
    const risky = RISKY_PERMISSION_TRIGGERS.some((t) => wf.triggers.has(t));
    const first = wf.jobs.find((j) => !j.permissions)!;
    out.push(
      permFinding(
        relPath,
        first.line,
        risky ? 'warning' : 'info',
        risky ? 'Privileged workflow has no `permissions:` block' : 'Workflow has no `permissions:` block',
      ),
    );
  }
  return out;
}

function permFinding(relPath: string, line: number, severity: 'warning' | 'info', title: string): Finding {
  return makeFinding({
    ...base('gha-excessive-permissions', relPath),
    title,
    severity,
    line,
    owasp: 'A02:2025',
    cwe: 'CWE-250',
    description:
      'Without an explicit least-privilege `permissions:` block the GITHUB_TOKEN gets the repository default, which is often read-write for contents, pull requests and packages. A compromised step or action can then push code or change releases.',
    recommendation: 'Add `permissions: contents: read` at the top of the workflow and grant extra scopes (e.g. `pull-requests: write`) only on the job that needs them.',
  });
}
