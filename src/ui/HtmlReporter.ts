/**
 * Renders a scan report as a self-contained HTML/CSS dashboard, branded to
 * match deployready.dev (permanent dark theme, accent #00ff88).
 *
 * - Zero external resources (no CDN, no fonts, no network requests) — safe to
 *   open offline and never phones home. The only outbound URL is an <a> link to
 *   the DeployReady site, which loads nothing on its own.
 * - Every dynamic value is HTML-escaped. Findings come from user code, so the
 *   report itself must not become an XSS vector when opened in a browser.
 */
import { createHash } from 'crypto';
import type { Finding, Proof, ScanReport, Severity } from '../types';
import { SCORE_DISCLAIMER } from '../core/releaseState';
import { coverageSymbol } from '../core/coverage';
import { contextFromReport, explainFinding, fixSegments } from '../analysis/explain';
import type { ExplainContext } from '../analysis/explain';
import { sanitizeReport } from './sanitize';
import { AUTHZ_CSS, authzHtml } from '../active/authzReport';
import { PlatformRecommender, type PlatformPick } from '../deploy/PlatformRecommender';
import { isNote, isUnverified } from '../analysis/ScoreCalculator';
import { buildFixPrompt } from '../agent/fixPrompt';
import { COMMON_PATH_TITLE, OUTCOME_LABEL, capLine, commonPathReport, controlLine, guessedFindings, normalFindings } from './commonPathSection';

const SITE = 'https://www.deployready.dev/';
const ACCENT = '#00ff88';

const COLORS: Record<Severity, string> = {
  critical: '#ef4444',
  warning: '#f59e0b',
  info: '#3b82f6',
};
const UNVERIFIED_COLOR = '#a78bfa';
const NOTE_COLOR = '#9ca3af';

/** The one inline script of the report (copy buttons and severity filter). Hashed into the CSP at render time. */
const SCRIPT = `
(function(){
  document.querySelectorAll('.copy-prompt').forEach(function(b){b.addEventListener('click',function(){
    var t=b.getAttribute('data-prompt')||'';
    var done=function(){var o=b.textContent;b.textContent='Copied';setTimeout(function(){b.textContent=o},1500)};
    var fallback=function(){
      var a=document.createElement('textarea');a.value=t;a.setAttribute('readonly','');
      a.style.position='fixed';a.style.opacity='0';document.body.appendChild(a);a.select();
      var ok=false;try{ok=document.execCommand('copy')}catch(e){}
      document.body.removeChild(a);
      if(ok){done()}else{window.prompt('Copy this fix prompt:',t)}
    };
    if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(t).then(done,fallback)}else{fallback()}
  })});
  var btns=document.querySelectorAll('.f');
  btns.forEach(function(b){b.addEventListener('click',function(){
    btns.forEach(function(x){x.classList.remove('active')});b.classList.add('active');
    var f=b.getAttribute('data-f');
    document.querySelectorAll('.finding').forEach(function(el){
      el.style.display=(f==='all'||el.getAttribute('data-sev')===f)?'':'none';
    });
  })});
})();
`;

/**
 * Content-Security-Policy for the report: no network, no inline handlers, only the exact inline script
 * (by sha256). style-src keeps 'unsafe-inline' for styles only, because the report uses style="..." attributes
 * (score gauge, bars) which a hash cannot cover without 'unsafe-hashes'; styles cannot run script.
 */
function cspMeta(): string {
  const hash = createHash('sha256').update(SCRIPT, 'utf8').digest('base64');
  const policy = `default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${hash}'; img-src data:; base-uri 'none'; form-action 'none'`;
  return `<meta http-equiv="Content-Security-Policy" content="${policy}" />`;
}

/** Stack context of the report being rendered, so every card picks the same fix variant. */
let explainCtx: ExplainContext = {};

export class HtmlReporter {
  static render(raw: ScanReport): string {
    const report = sanitizeReport(raw);
    explainCtx = contextFromReport(report);
    const scoreColor = report.score >= 80 ? ACCENT : report.score >= 50 ? '#f59e0b' : '#ef4444';
    const { critical, warning, info } = report.summary;
    const unverified = report.findings.filter(isUnverified).length;
    const notes = report.findings.filter(isNote).length;
    const deploy = renderDeploy(report);
    const probeSection = renderCommonPaths(report);

    const csp = cspMeta();

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>DeployReady Report — ${esc(report.target)}</title>
${csp}
<style>${CSS}</style>
</head>
<body>
<header class="topbar">
  <a class="brand" href="${SITE}" target="_blank" rel="noopener noreferrer">⚡ <span>Deploy</span>Ready</a>
  <div class="meta">${esc(report.stack.stack)} · ${esc(report.stack.language)} · ${report.graph.fileCount} files · ${report.graph.routes.length} routes</div>
</header>

<main>
  <section class="hero">
    <div class="gauge" style="--p:${report.score};--c:${scoreColor}">
      <div class="gauge-inner"><div class="score">${report.score}</div><div class="score-label">/ 100</div></div>
    </div>
    <div class="hero-side">
      <h1>Production Readiness</h1>
      <p class="target">${esc(report.target)}</p>
      <p class="when">Scanned ${esc(report.startedAt)} · v${esc(report.version)}</p>
      ${report.release ? `<p class="release release-${esc(report.release.state)}">${esc(report.release.line)}</p>` : ''}
      <p class="disclaimer">${esc(SCORE_DISCLAIMER)}</p>
      <div class="cards">
        ${card('Critical', critical, COLORS.critical)}
        ${card('Warning', warning, COLORS.warning)}
        ${card('Info', info, COLORS.info)}
        ${unverified ? card('AI (unverified)', unverified, UNVERIFIED_COLOR) : ''}
        ${notes ? card('Notes', notes, NOTE_COLOR) : ''}
      </div>
    </div>
  </section>

  ${renderCoverage(report)}
  ${authzHtml(report.authz)}

  ${report.aiSummary ? `<section class="ai"><h2>🤖 AI Summary (unverified)</h2><p>${esc(report.aiSummary)}</p></section>` : ''}

  ${deploy}

  <section class="filters">
    <button class="f active" data-f="all">All (${report.findings.length})</button>
    <button class="f" data-f="critical">Critical (${critical})</button>
    <button class="f" data-f="warning">Warning (${warning})</button>
    <button class="f" data-f="info">Info (${info})</button>
    ${unverified ? `<button class="f" data-f="unverified">AI suggestions, unverified (${unverified})</button>` : ''}
    ${notes ? `<button class="f" data-f="note">Notes, not scored (${notes})</button>` : ''}
  </section>

  <section class="findings">
    ${normalFindings(report.findings).map(findingCard).join('\n') || (probeSection ? '' : '<p class="empty">✓ No issues found.</p>')}
  </section>

  ${probeSection}
</main>

<footer>Generated by <a href="${SITE}" target="_blank" rel="noopener noreferrer">DeployReady</a> · local-first production-readiness scanner</footer>

<script>${SCRIPT}</script>
</body>
</html>`;
  }
}

function renderDeploy(report: ScanReport): string {
  let rec;
  try {
    rec = PlatformRecommender.recommend({ stack: report.stack, graph: report.graph });
  } catch {
    return '';
  }
  const pick = (p: PlatformPick): string =>
    `<a class="plat" href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">${esc(p.name)}${p.free ? '<span class="free">free</span>' : ''}</a>`;
  const alts = rec.alternatives.map(pick).join(' ');
  const split = rec.split.recommended
    ? `<p class="split">✂ <strong>Split recommended:</strong> ${esc(rec.split.reason)}${
        rec.split.frontend ? ` <br/>frontend → ${pick(rec.split.frontend)}` : ''
      }${rec.split.backend ? ` · backend → ${pick(rec.split.backend)}` : ''}</p>`
    : '';
  const notes = rec.notes.length
    ? `<ul class="notes">${rec.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>`
    : '';
  return `<section class="deploy">
  <h2>🚀 Recommended deployment <span class="kind">${esc(rec.size)} ${esc(rec.kind)} app</span></h2>
  <p class="primary">${pick(rec.primary)} <span class="why">${esc(rec.primary.reason)}</span></p>
  ${alts ? `<p class="alts"><span class="lbl">Alternatives:</span> ${alts}</p>` : ''}
  ${split}
  ${notes}
</section>`;
}

function renderCommonPaths(report: ScanReport): string {
  const cp = commonPathReport(report);
  if (!cp) return '';
  const guessed = guessedFindings(report.findings);
  const rows = cp.probed
    .map(
      (p) =>
        `<tr class="o-${esc(p.outcome)}"><td><code>${esc(p.path)}</code></td><td>${p.status ?? '-'}</td><td>${esc(OUTCOME_LABEL[p.outcome])}</td><td>${esc(p.reason)}</td></tr>`,
    )
    .join('\n');
  return `<section class="probe">
  <h2>🔎 ${esc(COMMON_PATH_TITLE)}</h2>
  <p class="p-meta">Target <code>${esc(cp.target)}</code> · ${esc(controlLine(cp))} · ${esc(capLine(cp))}. Guessed findings count in the summary and score at their capped severity.</p>
  ${cp.aborted ? `<p class="p-warn">Aborted: ${esc(cp.aborted)}</p>` : ''}
  ${guessed.length ? guessed.map(findingCard).join('\n') : '<p class="p-meta">No guessed path was proven exposed.</p>'}
  <table class="paths"><thead><tr><th>Requested path</th><th>Status</th><th>Outcome</th><th>Reason</th></tr></thead><tbody>
${rows}
  </tbody></table>
  ${cp.covered?.length ? `<p class="p-meta">Covered by the normal scan, not requested again: ${cp.covered.map((c) => `<code>${esc(c)}</code>`).join(', ')}</p>` : ''}
</section>`;
}

/** Per-area coverage table: what ran, what did not, and why. */
function renderCoverage(report: ScanReport): string {
  const areas = report.coverage ?? [];
  if (!areas.length) return '';
  const rows = areas
    .map(
      (a) =>
        `<tr class="cov-${esc(a.state)}"><td>${esc(a.label)}${a.mandatory ? ' <span class="req">required</span>' : ''}</td><td>${esc(coverageSymbol(a.state))}${a.state === 'passed' ? ' passed' : ''}</td><td>${esc(a.reason)}</td></tr>`,
    )
    .join('');
  return `<section class="coverage"><h2>Coverage</h2><table><thead><tr><th>Area</th><th>State</th><th>Why</th></tr></thead><tbody>${rows}</tbody></table></section>`;
}

function card(label: string, n: number, color: string): string {
  return `<div class="stat"><div class="stat-n" style="color:${color}">${n}</div><div class="stat-l">${label}</div></div>`;
}

function findingCard(f: Finding): string {
  const loc = f.endpoint ?? (f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : '');
  const refs = [f.owasp, f.cwe].filter(Boolean).map((r) => `<span class="ref">${esc(r!)}</span>`).join('');
  const unverified = isUnverified(f);
  const note = !unverified && isNote(f);
  const color = unverified ? UNVERIFIED_COLOR : note ? NOTE_COLOR : COLORS[f.severity];
  return `<article class="finding" data-sev="${unverified ? 'unverified' : note ? 'note' : f.severity}" style="--c:${color}">
  <div class="f-head">
    <span class="badge" style="background:${color}">${unverified ? 'UNVERIFIED' : note ? 'NOTE' : f.severity.toUpperCase()}</span>
    <span class="f-title">${esc(f.title)}</span>
    <span class="src">${esc(f.source)}</span>
  </div>
  <div class="f-meta">${loc ? `<code>${esc(loc)}</code>` : ''} ${refs}</div>
  <p class="f-desc">${esc(f.description)}</p>
  ${f.evidence ? `<pre class="f-ev">${esc(f.evidence)}</pre>` : ''}
  ${f.proof ? proofBlock(f.proof) : ''}
  <p class="f-fix"><strong>Fix:</strong> ${esc(f.recommendation)}</p>
  ${explainBlock(f)}
  <button type="button" class="copy-prompt" data-prompt="${esc(buildFixPrompt(f))}">Copy fix prompt</button>
</article>`;
}

/** Plain-English layer: what can happen, the code-level fix (prose and code blocks) and how it is verified. */
function explainBlock(f: Finding): string {
  if (isUnverified(f) || isNote(f)) return '';
  const x = explainFinding(f, explainCtx);
  const fix = fixSegments(x.fix)
    .map((s) => (s.code ? `<pre class="f-code">${esc(s.text)}</pre>` : `<p>${esc(s.text).replace(/\n/g, '<br>')}</p>`))
    .join('');
  return `<p class="f-what"><strong>What can happen:</strong> ${esc(x.whatCanHappen)}</p>
  <details class="f-how"><summary>How to fix it</summary>${fix}<p class="f-verify"><strong>How DeployReady verifies it:</strong> ${esc(x.verify)}</p></details>`;
}

function proofBlock(p: Proof): string {
  const rows = [
    p.status !== undefined ? `<dt>Status</dt><dd>${p.status}</dd>` : '',
    p.response ? `<dt>Response</dt><dd><pre>${esc(p.response)}</pre></dd>` : '',
    p.control ? `<dt>Control</dt><dd>${esc(p.control)}</dd>` : '',
  ].join('');
  return `<details class="f-proof" open><summary>Proof (reproducible; secrets redacted)</summary>
    <pre class="f-curl">${esc(p.request)}</pre>
    <dl>${rows}</dl>
  </details>`;
}

/** Escape the five HTML-significant characters. */
function esc(s: string): string {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const CSS = `
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:#0a0a0a;color:#f0f0f0;line-height:1.5;background-image:radial-gradient(circle,rgba(255,255,255,0.04) 1px,transparent 1px);background-size:32px 32px}
a{color:${ACCENT};text-decoration:none}
.topbar{display:flex;justify-content:space-between;align-items:center;padding:16px 28px;background:#111111;border-bottom:1px solid rgba(255,255,255,0.08)}
.brand{font-weight:700;font-size:20px;color:#f0f0f0;font-family:ui-monospace,"JetBrains Mono",monospace}.brand span{color:${ACCENT}}
.meta{color:#888;font-size:13px;font-family:ui-monospace,monospace}
main{max-width:980px;margin:0 auto;padding:28px}
.hero{display:flex;gap:32px;align-items:center;flex-wrap:wrap;margin-bottom:28px}
.gauge{width:160px;height:160px;border-radius:50%;background:conic-gradient(var(--c) calc(var(--p)*1%),#1a1a1a 0);display:flex;align-items:center;justify-content:center;flex:0 0 auto;box-shadow:0 0 40px rgba(0,255,136,0.12)}
.gauge-inner{width:124px;height:124px;border-radius:50%;background:#0a0a0a;display:flex;flex-direction:column;align-items:center;justify-content:center}
.score{font-size:44px;font-weight:800;line-height:1;font-family:ui-monospace,monospace}.score-label{color:#888;font-size:13px}
.hero-side h1{margin:0 0 4px;font-size:24px;font-family:ui-monospace,"JetBrains Mono",monospace}
.release{margin:8px 0 0;font-weight:700;font-family:ui-monospace,monospace;font-size:13px}.release-ready,.release-ready-with-accepted-risks{color:#00ff88}.release-review-required{color:#f59e0b}.release-not-ready,.release-insufficient-evidence{color:#ef4444}
.disclaimer{margin:4px 0 0;color:#888;font-size:12px}
.coverage table{width:100%;border-collapse:collapse;font-size:13px}.coverage td,.coverage th{text-align:left;padding:4px 8px;border-bottom:1px solid #222}.cov-failed td{color:#ef4444}.cov-untested td,.cov-inconclusive td{color:#f59e0b}.cov-not-applicable td{color:#666}.req{font-size:11px;color:#888}${AUTHZ_CSS}
.target{margin:0;color:#cbd5e1;font-family:ui-monospace,monospace;font-size:13px;word-break:break-all}
.when{margin:2px 0 14px;color:#666;font-size:12px}
.cards{display:flex;gap:12px}
.stat{background:#111111;border:1px solid rgba(255,255,255,0.08);border-radius:10px;padding:10px 18px;text-align:center;min-width:84px}
.stat-n{font-size:26px;font-weight:800;font-family:ui-monospace,monospace}.stat-l{color:#888;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.ai{background:#0c1f15;border:1px solid rgba(0,255,136,0.25);border-radius:12px;padding:16px 20px;margin-bottom:24px}
.ai h2{margin:0 0 6px;font-size:16px;color:${ACCENT}}.ai p{margin:0;color:#cbd5e1}
.deploy{background:#111111;border:1px solid rgba(255,255,255,0.08);border-left:3px solid ${ACCENT};border-radius:12px;padding:16px 20px;margin-bottom:24px}
.deploy h2{margin:0 0 10px;font-size:16px;color:#f0f0f0}
.deploy .kind{color:#888;font-size:12px;text-transform:uppercase;letter-spacing:.04em;margin-left:8px;font-weight:400}
.deploy .primary{margin:0 0 8px;font-size:15px}.deploy .why{color:#888;font-size:13px}
.deploy .alts{margin:8px 0;color:#888;font-size:13px}.deploy .lbl{margin-right:6px}
.plat{display:inline-flex;align-items:center;gap:6px;background:#1a1a1a;border:1px solid rgba(255,255,255,0.1);border-radius:999px;padding:3px 12px;margin:2px 4px 2px 0;font-size:13px;color:#f0f0f0}
.plat .free{background:${ACCENT};color:#0a0a0a;font-weight:700;font-size:10px;border-radius:6px;padding:1px 6px;text-transform:uppercase}
.deploy .split{margin:10px 0 4px;color:#f59e0b;font-size:13px}
.deploy .notes{margin:8px 0 0;padding-left:18px;color:#888;font-size:12px}
.filters{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap}
.f{background:#111111;color:#cbd5e1;border:1px solid rgba(255,255,255,0.1);border-radius:999px;padding:6px 14px;font-size:13px;cursor:pointer}
.f.active{background:${ACCENT};color:#0a0a0a;border-color:${ACCENT};font-weight:600}
.finding{background:#111111;border:1px solid rgba(255,255,255,0.08);border-left:4px solid var(--c);border-radius:10px;padding:14px 18px;margin-bottom:12px}
.f-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.badge{color:#0a0a0a;font-weight:700;font-size:11px;padding:2px 8px;border-radius:6px}
.f-title{font-weight:600}.src{margin-left:auto;color:#666;font-size:12px;text-transform:uppercase}
.f-meta{margin:6px 0;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.f-meta code{background:#0a0a0a;border:1px solid rgba(255,255,255,0.08);border-radius:6px;padding:2px 8px;font-size:12px;color:${ACCENT}}
.ref{background:#1a1a1a;color:#888;border-radius:6px;padding:2px 8px;font-size:11px}
.f-desc{margin:6px 0;color:#cbd5e1}
.f-ev{background:#0a0a0a;border:1px solid rgba(255,255,255,0.08);border-radius:8px;padding:8px 12px;overflow:auto;font-size:12px;color:#fca5a5;margin:8px 0}
.f-proof{margin:8px 0;font-size:13px}.f-proof summary{cursor:pointer;color:${ACCENT}}
.f-curl{background:#0a0a0a;border:1px solid rgba(0,255,136,0.25);border-radius:8px;padding:8px 12px;overflow:auto;font-size:12px;color:#f0f0f0;margin:6px 0}
.f-proof dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 12px;margin:4px 0}.f-proof dt{color:#888}.f-proof dd{margin:0;color:#cbd5e1}
.f-proof dd pre{margin:0;white-space:pre-wrap;word-break:break-all;font-size:12px}
.f-fix{margin:6px 0 0;color:#a7f3d0;font-size:14px}
.f-what{margin:6px 0;color:#fde68a;font-size:14px}
.f-how{margin:6px 0 0;font-size:14px;color:#cbd5e1}
.f-how summary{cursor:pointer;color:#a7f3d0}
.f-code{background:#0b1220;border:1px solid #1e293b;border-radius:6px;padding:8px;overflow:auto;font-size:12px}
.f-verify{color:#94a3b8}
.copy-prompt{margin-top:10px;background:#1a1a1a;color:#cbd5e1;border:1px solid rgba(255,255,255,0.15);border-radius:8px;padding:5px 12px;font-size:12px;cursor:pointer}.copy-prompt:hover{border-color:${ACCENT};color:${ACCENT}}
.probe{margin-top:28px;border-top:1px solid rgba(255,255,255,0.08);padding-top:16px}
.probe h2{margin:0 0 6px;font-size:16px}
.p-meta{color:#888;font-size:13px;margin:4px 0 12px}.p-meta code{color:${ACCENT}}.p-warn{color:#f59e0b;font-size:13px}
.paths{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
.paths th,.paths td{text-align:left;padding:6px 10px;border-bottom:1px solid rgba(255,255,255,0.08);vertical-align:top}
.paths th{color:#888;font-weight:600}.paths code{color:${ACCENT}}
.o-found td{color:#fca5a5}
.empty{color:${ACCENT};font-size:18px;text-align:center;padding:40px}
footer{text-align:center;color:#555;font-size:12px;padding:24px}
`;
