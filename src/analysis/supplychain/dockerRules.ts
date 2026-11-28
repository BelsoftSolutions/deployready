/** Dockerfile and docker-compose rules (supply chain / container hardening). Pure line logic with comment and heredoc awareness. */
import type { Finding } from '../../types';
import { makeFinding } from '../../utils/finding';
import { isPlaceholder, isSecretKey } from '../../secrets/placeholder';
import { detectSecret, redact } from '../../utils/redact';

export const DOCKERFILE_NAME = /^(?:dockerfile(?:\.(?!(?:md|txt|rst)$)[\w.-]+)?|[\w.-]+\.dockerfile|containerfile(?:\.[\w.-]+)?)$/i;
export const COMPOSE_NAME = /^(?:docker-)?compose(?:\.[\w.-]+)?\.ya?ml$/i;

export function isDockerfilePath(relPath: string): boolean {
  return DOCKERFILE_NAME.test(relPath.slice(relPath.lastIndexOf('/') + 1));
}
export function isComposePath(relPath: string): boolean {
  return COMPOSE_NAME.test(relPath.slice(relPath.lastIndexOf('/') + 1));
}

interface Instruction {
  /** 1-based line where it starts. */
  line: number;
  kw: string;
  args: string;
}

export function parseDockerfile(source: string): Instruction[] {
  const lines = source.replace(/^﻿/, '').split('\n').map((l) => l.replace(/\r$/, ''));
  const out: Instruction[] = [];
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i]!.trim();
    if (t === '' || t.startsWith('#')) continue;
    const start = i;
    let text = t;
    while (text.endsWith('\\') && i + 1 < lines.length) {
      i++;
      const next = lines[i]!.trim();
      if (next.startsWith('#')) { text = text.slice(0, -1); continue; }
      text = text.slice(0, -1) + ' ' + next;
    }
    text = text.replace(/\\$/, '');
    const m = /^([A-Za-z]+)(?:\s+([\s\S]*))?$/.exec(text.trim());
    if (!m) continue;
    const ins: Instruction = { line: start + 1, kw: m[1]!.toUpperCase(), args: (m[2] ?? '').trim() };
    out.push(ins);
    // Skip heredoc bodies so script text is never read as instructions.
    const h = /<<-?\s*["']?([A-Za-z_][\w]*)["']?/.exec(ins.args);
    if (h && (ins.kw === 'RUN' || ins.kw === 'COPY' || ins.kw === 'ADD')) {
      while (i + 1 < lines.length) {
        i++;
        if (lines[i]!.trim() === h[1]) break;
      }
    }
  }
  return out;
}

interface Stage {
  line: number;
  image: string;
  name?: string;
  parent?: string; // earlier stage this one builds on
  user?: string;
  userLine?: number;
}

/** Split a shell-ish token list (quotes kept together). */
function tokens(s: string): string[] {
  const out: string[] = [];
  const re = /"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+)/g;
  for (let m = re.exec(s); m; m = re.exec(s)) out.push(m[1] ?? m[2] ?? m[3]!);
  return out;
}

/** Images that run as a non-root user unless told otherwise. */
const NONROOT_IMAGE = /(?:^|\/)(?:[\w.-]*unprivileged[\w.-]*)(?::|$)|distroless\/[^:@]*:(?:[^@]*-)?nonroot|^cgr\.dev\/chainguard\/|^(?:docker\.io\/)?(?:bitnami\/|chainguard\/)/i;

function parseStages(ins: Instruction[]): Stage[] {
  const stages: Stage[] = [];
  for (const i of ins) {
    if (i.kw === 'FROM') {
      const t = tokens(i.args).filter((x) => !x.startsWith('--'));
      const image = t[0] ?? '';
      const as = t.findIndex((x) => x.toUpperCase() === 'AS');
      const parent = stages.find((s) => s.name && s.name.toLowerCase() === image.toLowerCase());
      stages.push({ line: i.line, image, name: as >= 0 ? t[as + 1] : undefined, parent: parent?.name, user: parent?.user, userLine: parent?.userLine });
    } else if (i.kw === 'USER' && stages.length) {
      const s = stages[stages.length - 1]!;
      s.user = i.args.split(/\s+/)[0];
      s.userLine = i.line;
    }
  }
  return stages;
}

const isRootUser = (u: string): boolean => /^(?:root|0)(?::.*)?$/i.test(u.replace(/^["']|["']$/g, ''));

function base(rule: string, relPath: string, line: number) {
  return { rule, category: 'security' as const, source: 'static' as const, file: relPath, line };
}

export function dockerfileFindings(relPath: string, source: string): Finding[] {
  const ins = parseDockerfile(source);
  if (!ins.some((i) => i.kw === 'FROM')) return [];
  const stages = parseStages(ins);
  const out: Finding[] = [];

  // 6: final stage runs as root.
  const last = stages[stages.length - 1];
  if (last && last.image.toLowerCase() !== 'scratch' && !NONROOT_IMAGE.test(last.image)) {
    if (last.user === undefined) {
      out.push(
        makeFinding({
          ...base('docker-runs-as-root', relPath, last.line),
          title: 'Container runs as root (no USER instruction in the final stage)',
          severity: 'warning',
          owasp: 'A02:2025',
          cwe: 'CWE-250',
          description: 'With no USER, the app runs as root inside the container. A bug in the app (or a dependency) then gives an attacker root there, which makes a container escape or a write to mounted volumes far easier.',
          recommendation: 'Create an unprivileged user and switch to it before the entrypoint, e.g. `RUN addgroup -S app && adduser -S app -G app` then `USER app` (or use the image\'s built-in `node` / `nonroot` user).',
          evidence: `FROM ${last.image}`.slice(0, 160),
        }),
      );
    } else if (isRootUser(last.user)) {
      out.push(
        makeFinding({
          ...base('docker-runs-as-root', relPath, last.userLine ?? last.line),
          title: `Container is explicitly set to run as root (USER ${last.user})`,
          severity: 'warning',
          owasp: 'A02:2025',
          cwe: 'CWE-250',
          description: 'The final stage ends with USER root, so the app runs with full privileges inside the container.',
          recommendation: 'Finish the Dockerfile with a non-root USER. Use root only for install steps earlier in the build.',
          evidence: `USER ${last.user}`,
        }),
      );
    }
  }

  const stageNames = new Set(stages.map((s) => s.name?.toLowerCase()).filter(Boolean) as string[]);
  for (const i of ins) {
    // 7: floating base image.
    if (i.kw === 'FROM') {
      const image = tokens(i.args).filter((x) => !x.startsWith('--'))[0] ?? '';
      const lower = image.toLowerCase();
      if (!image || lower === 'scratch' || stageNames.has(lower) || /\$\{?\w/.test(image) || image.includes('@sha256:')) continue;
      const tag = /:([^/:]+)$/.exec(image)?.[1];
      if (tag === undefined || tag.toLowerCase() === 'latest') {
        out.push(
          makeFinding({
            ...base('docker-latest-tag', relPath, i.line),
            title: `Base image "${image}" is not pinned to a version`,
            severity: 'info',
            owasp: 'A03:2025',
            cwe: 'CWE-1104',
            description: 'An untagged or `:latest` base image changes whenever its publisher pushes, so builds are not reproducible and a compromised or breaking upstream release reaches production unnoticed.',
            recommendation: 'Pin a specific version tag (e.g. `node:20.11-alpine`), ideally with its digest (`@sha256:...`), and update it deliberately.',
            evidence: `FROM ${image}`.slice(0, 160),
          }),
        );
      }
    }
    // 8: literal secret in ENV / ARG.
    if (i.kw === 'ENV' || i.kw === 'ARG') {
      for (const [k, v] of envPairs(i)) {
        if (!isSecretKey(k) || v === '' || /\$/.test(v) || isPlaceholder(v) || !detectSecret(`${k}=${v}`)) continue;
        out.push(
          makeFinding({
            ...base('docker-secret-in-env', relPath, i.line),
            title: `Secret baked into the image via ${i.kw} ${k}`,
            severity: 'critical',
            owasp: 'A02:2025',
            cwe: 'CWE-798',
            description: `${i.kw} ${k} stores a literal credential in the Dockerfile. It is visible to anyone who can read the repository or run \`docker history\` / \`docker inspect\` on the image, even if a later layer unsets it.`,
            recommendation: 'Remove the value, rotate the credential, and supply it at run time (orchestrator secret, `--env-file`, or a BuildKit `--mount=type=secret` for build-only needs).',
            evidence: redact(`${i.kw} ${k}=${v}`).slice(0, 160),
          }),
        );
      }
    }
    // 9: remote ADD, curl | sh.
    if (i.kw === 'ADD' && /^(?:--\S+\s+)*["']?https?:\/\//i.test(i.args)) {
      out.push(
        makeFinding({
          ...base('docker-add-remote', relPath, i.line),
          title: 'ADD downloads a remote URL during the build',
          severity: 'info',
          owasp: 'A03:2025',
          cwe: 'CWE-494',
          description: 'ADD with an http(s) URL fetches content with no checksum, so whatever the server returns at build time ends up in the image.',
          recommendation: 'Download with `curl`/`wget` in a RUN step and verify a pinned checksum (or use `ADD --checksum=sha256:...`).',
          evidence: `ADD ${i.args}`.slice(0, 160),
        }),
      );
    }
    if (i.kw === 'RUN' && /\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b/.test(i.args)) {
      out.push(
        makeFinding({
          ...base('docker-curl-pipe-sh', relPath, i.line),
          title: 'Build pipes a download straight into a shell',
          severity: 'warning',
          owasp: 'A03:2025',
          cwe: 'CWE-494',
          description: 'Running `curl ... | sh` executes whatever the remote server returns during the build, with no integrity check. If that host or the connection is compromised, the attacker code runs as root in your build and lands in the image.',
          recommendation: 'Download the script to a file, verify a pinned SHA-256 (or install from a signed package repository), then run it.',
          evidence: i.args.slice(0, 160),
        }),
      );
    }
  }
  return out;
}

function envPairs(i: Instruction): Array<[string, string]> {
  const t = tokens(i.args);
  if (!t.length) return [];
  if (i.kw === 'ARG') {
    const eq = i.args.indexOf('=');
    return eq > 0 ? [[i.args.slice(0, eq).trim(), unq(i.args.slice(eq + 1).trim())]] : [];
  }
  if (!t[0]!.includes('=')) return [[t[0]!, t.slice(1).join(' ')]]; // legacy `ENV KEY value`
  const out: Array<[string, string]> = [];
  const re = /([A-Za-z_][\w.-]*)=("(?:[^"\\]|\\.)*"|'[^']*'|\S*)/g;
  for (let m = re.exec(i.args); m; m = re.exec(i.args)) out.push([m[1]!, unq(m[2]!)]);
  return out;
}

function unq(v: string): string {
  return /^(["']).*\1$/.test(v) ? v.slice(1, -1) : v;
}

// ---- compose ----------------------------------------------------------------------------------

export function composeFindings(relPath: string, source: string): Finding[] {
  if (!/^services\s*:/m.test(source)) return [];
  const out: Finding[] = [];
  const lines = source.split('\n');
  const seen = new Set<string>();
  lines.forEach((raw, n) => {
    const line = raw.replace(/\r$/, '');
    const t = line.replace(/\s+#.*$/, '').trim();
    if (t.startsWith('#')) return;
    let kind: string | null = null;
    if (/^privileged\s*:\s*["']?true["']?$/i.test(t)) kind = 'privileged: true gives the container nearly all host capabilities';
    else if (/^network_mode\s*:\s*["']?host["']?$/i.test(t)) kind = 'network_mode: host removes network isolation from the host';
    else if (/^(?:-\s*|source\s*:\s*)["']?[/.~$][^"'\s]*docker\.sock/.test(t)) kind = 'the Docker socket is mounted, which is root on the host';
    if (!kind) return;
    const key = `${kind}:${n}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(
      makeFinding({
        ...base('compose-privileged', relPath, n + 1),
        title: `Compose service is over-privileged: ${kind}`,
        severity: 'warning',
        owasp: 'A02:2025',
        cwe: 'CWE-250',
        description: 'A process that escapes or is hijacked inside this container can take over the host: privileged mode, host networking and the Docker socket each remove the container boundary that normally limits an attacker.',
        recommendation: 'Drop the setting; grant only the specific capability or port you need (`cap_add`, `ports`), or use a socket proxy with an allowlist if the service must talk to Docker.',
        evidence: t.slice(0, 160),
      }),
    );
  });
  return out;
}
