import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { composeFindings, dockerfileFindings, isComposePath, isDockerfilePath } from '../src/analysis/supplychain/dockerRules';
import { FileWalker } from '../src/utils/FileWalker';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

const df = (src: string, rule: string) => dockerfileFindings('Dockerfile', src).filter((f) => f.rule === rule);

describe('docker-runs-as-root', () => {
  it('flags a final stage without USER', () => {
    const f = df('FROM node:20-alpine\nWORKDIR /app\nCMD ["node","a.js"]\n', 'docker-runs-as-root');
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ severity: 'warning', cwe: 'CWE-250', line: 1 });
  });
  it('flags USER root / USER 0 as the last user', () => {
    expect(df('FROM node:20\nUSER node\nUSER root\n', 'docker-runs-as-root')[0]!.line).toBe(3);
    expect(df('FROM node:20\nUSER 0:0\n', 'docker-runs-as-root')).toHaveLength(1);
  });
  it('flags only the final stage of a multi-stage build', () => {
    const src = 'FROM node:20 AS build\nRUN npm ci\nFROM node:20-slim\nCOPY --from=build /app /app\nUSER node\n';
    expect(df(src, 'docker-runs-as-root')).toHaveLength(0);
    expect(df('FROM node:20 AS build\nUSER node\nFROM node:20-slim\nCMD x\n', 'docker-runs-as-root')).toHaveLength(1);
  });
  it('accepts a non-root USER, inherited USER, scratch and nonroot base images', () => {
    expect(df('FROM node:20\nUSER app\n', 'docker-runs-as-root')).toHaveLength(0);
    expect(df('FROM node:20 AS base\nUSER 1000\nFROM base AS prod\nCMD x\n', 'docker-runs-as-root')).toHaveLength(0);
    expect(df('FROM scratch\nCOPY a /a\n', 'docker-runs-as-root')).toHaveLength(0);
    expect(df('FROM gcr.io/distroless/nodejs20-debian12:nonroot\nCMD x\n', 'docker-runs-as-root')).toHaveLength(0);
    expect(df('FROM nginxinc/nginx-unprivileged:1.25\n', 'docker-runs-as-root')).toHaveLength(0);
  });
  it('ignores heredoc bodies and comments', () => {
    const src = 'FROM node:20\nRUN <<EOF\nUSER root\nEOF\n# USER root\nUSER app\n';
    expect(df(src, 'docker-runs-as-root')).toHaveLength(0);
  });
});

describe('docker-latest-tag', () => {
  it('flags untagged and :latest images', () => {
    expect(df('FROM ubuntu\nUSER a\n', 'docker-latest-tag')).toHaveLength(1);
    expect(df('FROM --platform=linux/amd64 node:latest\n', 'docker-latest-tag')).toHaveLength(1);
    expect(df('FROM ubuntu\nUSER a\n', 'docker-latest-tag')[0]!.severity).toBe('info');
  });
  it('ignores scratch, stage references, pinned tags, digests and ARG images', () => {
    expect(df('FROM scratch\n', 'docker-latest-tag')).toHaveLength(0);
    expect(df('FROM node:20 AS build\nFROM build AS test\n', 'docker-latest-tag')).toHaveLength(0);
    expect(df('FROM node:20.11-alpine\nFROM registry.local:5000/team/app:1.2\n', 'docker-latest-tag')).toHaveLength(0);
    expect(df('FROM node@sha256:' + 'c'.repeat(64) + '\n', 'docker-latest-tag')).toHaveLength(0);
    expect(df('ARG BASE=node:20\nFROM ${BASE}\n', 'docker-latest-tag')).toHaveLength(0);
  });
  it('flags an untagged image on a registry with a port', () => {
    expect(df('FROM registry.local:5000/team/app\n', 'docker-latest-tag')).toHaveLength(1);
  });
});

describe('docker-secret-in-env', () => {
  const pw = 'Xk9' + 'pQ2' + 'mZ7vL4';
  it('flags literal secrets in ENV and ARG, redacting the evidence', () => {
    const f = df(`FROM node:20\nENV NODE_ENV=production DB_PASSWORD=${pw}\nARG API_SECRET=${pw}\nENV JWT_SECRET ${pw}\n`, 'docker-secret-in-env');
    expect(f.map((x) => x.line)).toEqual([2, 3, 4]);
    expect(f[0]).toMatchObject({ severity: 'critical', cwe: 'CWE-798' });
    expect(JSON.stringify(f)).not.toContain(pw);
  });
  it('accepts references, empty values, placeholders and non-secret keys', () => {
    const src = `FROM node:20\nENV DB_PASSWORD=$DB_PASSWORD\nARG API_SECRET\nARG TOKEN=\nENV API_KEY=changeme\nENV SECRET_KEY=your-secret-key-here\nENV NODE_ENV=production PORT=3000\nENV AUTH_URL=https://example.com\nENV TOKEN_TTL=3600\n`;
    expect(df(src, 'docker-secret-in-env')).toHaveLength(0);
  });
});

describe('docker-add-remote / docker-curl-pipe-sh', () => {
  it('flags ADD of a URL but not local ADD', () => {
    expect(df('FROM node:20\nADD https://example.com/a.tar.gz /a\n', 'docker-add-remote')).toHaveLength(1);
    expect(df('FROM node:20\nADD app.tar.gz /a\nCOPY https.txt /b\n', 'docker-add-remote')).toHaveLength(0);
  });
  it('flags curl|sh variants, including across continuation lines', () => {
    expect(df('FROM node:20\nRUN curl -fsSL https://x.io/i.sh | sh\n', 'docker-curl-pipe-sh')).toHaveLength(1);
    expect(df('FROM node:20\nRUN apt-get update && \\\n    wget -qO- https://x.io/i.sh | sudo bash -s -- -y\n', 'docker-curl-pipe-sh')[0]!.line).toBe(2);
    expect(df('FROM node:20\nRUN bash <(curl -s https://x.io/i.sh)\n', 'docker-curl-pipe-sh')).toHaveLength(1);
  });
  it('is silent for download-then-verify', () => {
    const src = 'FROM node:20\nRUN curl -fsSLo /tmp/i.sh https://x.io/i.sh && echo "abc  /tmp/i.sh" | sha256sum -c - && sh /tmp/i.sh\nRUN curl -s https://x.io/data | jq .name > /n\n';
    expect(df(src, 'docker-curl-pipe-sh')).toHaveLength(0);
  });
});

describe('compose-privileged', () => {
  const cf = (s: string) => composeFindings('docker-compose.yml', s).filter((f) => f.rule === 'compose-privileged');
  it('flags privileged, host networking and the docker socket', () => {
    const src = 'services:\n  a:\n    image: x:1\n    privileged: true\n    network_mode: "host"\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n';
    const f = cf(src);
    expect(f.map((x) => x.line)).toEqual([4, 5, 7]);
    expect(f[0]!.severity).toBe('warning');
  });
  it('is silent for safe services, comments and false values', () => {
    const src = 'services:\n  a:\n    image: x:1\n    # privileged: true\n    privileged: false\n    network_mode: bridge\n    environment:\n      - DOCKER_HOST=unix:///var/run/docker.sock\n    volumes:\n      - ./data:/data\n';
    expect(cf(src)).toHaveLength(0);
    expect(cf('privileged: true\n')).toHaveLength(0); // not a compose file (no services:)
  });
});

describe('file name matching and walker', () => {
  it('matches Dockerfile and compose variants', () => {
    for (const n of ['Dockerfile', 'Dockerfile.dev', 'app.dockerfile', 'sub/Dockerfile.prod', 'Containerfile']) expect(isDockerfilePath(n)).toBe(true);
    for (const n of ['Dockerfile.md', 'Dockerfile.txt', 'docs/dockerfile-notes.txt', 'notdockerfile']) expect(isDockerfilePath(n)).toBe(false);
    for (const n of ['docker-compose.yml', 'docker-compose.override.yaml', 'compose.yml', 'compose.prod.yaml', 'infra/docker-compose.dev.yml']) expect(isComposePath(n)).toBe(true);
    for (const n of ['composer.yml', 'my-compose.yml', 'docker-compose.json']) expect(isComposePath(n)).toBe(false);
  });
  it('scans variants end to end through the detector (workflows, Dockerfile variants, compose, secrets unchanged)', async () => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-d-'));
    try {
      fs.mkdirSync(path.join(d, '.github', 'workflows'), { recursive: true });
      fs.writeFileSync(path.join(d, '.github', 'workflows', 'ci.yml'), 'on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n');
      fs.writeFileSync(path.join(d, 'Dockerfile.dev'), 'FROM node:20\nCMD x\n');
      fs.writeFileSync(path.join(d, 'api.dockerfile'), 'FROM node:20\nRUN curl -fsSL https://x.io/i.sh | sh\nUSER app\n');
      fs.writeFileSync(path.join(d, 'compose.prod.yaml'), 'services:\n  a:\n    image: x:1\n    privileged: true\n');
      fs.writeFileSync(path.join(d, 'main.tf'), 'resource "null_resource" "a" {}\n');
      const walked = await FileWalker.walkWithStats(d);
      expect(walked.files.map((f) => f.relPath).sort()).toEqual(['.github/workflows/ci.yml', 'Dockerfile.dev', 'api.dockerfile']);
      expect(walked.secretFiles.map((f) => f.relPath).sort()).toEqual(['compose.prod.yaml', 'main.tf']);
      const rules = (await VulnerabilityDetector.scan(d)).map((f) => `${f.rule}@${f.file}`);
      expect(rules).toEqual(expect.arrayContaining(['gha-pull-request-target-checkout@.github/workflows/ci.yml', 'docker-runs-as-root@Dockerfile.dev', 'docker-curl-pipe-sh@api.dockerfile', 'compose-privileged@compose.prod.yaml']));
    } finally {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });
});
