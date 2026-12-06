import type { Comparison } from '../compare.js';
import type { Grade, Outcome, ScanResult } from '../types.js';
import { buildReportModel, type FindingSeverity, type Proof, type ReportFinding, type ReportModel } from './model.js';
import { redactSecrets } from './redact.js';

const CTA_URL = 'https://www.upwork.com/freelancers/~01d8ca60a2d2dbe78c';

export const escapeHtml = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

// Model strings are already redacted; redacting again is idempotent and keeps titles/fix hints from custom packs safe too.
const e = (s: string) => escapeHtml(redactSecrets(s));

const SEV_LABEL: Record<FindingSeverity, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', warning: 'Warning' };
const OUTCOME: Record<Outcome, [label: string, tone: string]> = {
  pass: ['Held', 'pass'], fail: ['Failed', 'high'], warning: ['Warning', 'warning'],
  'needs-human': ['Needs a human', 'neutral'], inconclusive: ['Inconclusive', 'neutral'], skipped: ['Not run', 'neutral'],
};
// Severity and outcome strings can come from loaded files: whitelist before they reach a class name or label.
const has = (o: object, k: string) => Object.hasOwn(o, k);
const sevClass = (s: string) => (has(SEV_LABEL, s) ? s : 'neutral');
const sevLabel = (s: string) => (has(SEV_LABEL, s) ? SEV_LABEL[s as FindingSeverity] : 'Unknown');
const GRADES: { letter: Grade['letter']; min: string }[] = [
  { letter: 'A', min: '90+' }, { letter: 'B', min: '75+' }, { letter: 'C', min: '60+' }, { letter: 'D', min: '40+' }, { letter: 'F', min: '<40' },
];
const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? '' : 's'}`;

const STYLE = `
:root{--ink:#0d1726;--text:#121a26;--muted:#4b5666;--faint:#6b7686;--line:#d9dfe7;--soft:#e9edf2;--well:#f4f6f9;--ground:#e3e8ee;
--critical:#8c1230;--critical-t:#fbe8ee;--critical-b:#efbccb;--high:#a8200d;--high-t:#fdece8;--high-b:#f3c3b8;
--medium:#8a4600;--medium-t:#fdf0e1;--medium-b:#efcfa6;--low:#1f4f8f;--low-t:#e8f0fb;--low-b:#bcd0ee;
--warning:#6f5500;--warning-t:#fbf3d3;--warning-b:#e6d388;--pass:#15603a;--pass-t:#e5f3eb;--pass-b:#b5dcc4;--neutral:#3f4b5c;--neutral-t:#eceff3;--neutral-b:#cfd6df;
--gA:#15703f;--gB:#0f6b6b;--gC:#a04a00;--gD:#b3261e;--gF:#8c1230;
--sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;--mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;--pad:56px}
*,*::before,*::after{box-sizing:border-box}
html{background:var(--ground);-webkit-text-size-adjust:100%}
body{margin:0;padding:40px 24px 64px;font:16px/1.55 var(--sans);color:var(--text);overflow-wrap:anywhere;font-kerning:normal}
::selection{background:#cfe0f7;color:var(--ink)}
a{color:inherit;text-underline-offset:3px;text-decoration-thickness:1px}
a:focus-visible{outline:2px solid var(--low);outline-offset:3px;border-radius:2px}
h1,h2,h3,h4{margin:0;text-wrap:balance}
p{margin:0}
.sheet{max-width:1040px;margin:0 auto;background:#fff;border-radius:6px;overflow:hidden;box-shadow:0 1px 2px rgba(13,23,38,.06),0 18px 40px -18px rgba(13,23,38,.28)}
.mono,.code{font-family:var(--mono)}
.num{font-variant-numeric:tabular-nums}
.label{font-size:12px;line-height:1.3;font-weight:600;letter-spacing:.07em;text-transform:uppercase;color:var(--muted)}

.band{background:var(--ink);color:#eef2f8;padding:28px var(--pad) 40px}
.run{display:flex;justify-content:space-between;align-items:center;gap:16px;padding-bottom:20px;margin-bottom:36px;border-bottom:1px solid rgba(238,242,248,.14)}
.brand{display:flex;align-items:center;gap:10px;font-weight:650;font-size:15px;letter-spacing:.01em}
.brand svg{flex:none;color:#eef2f8}
.band .label{color:#9fb0c8}
.band h1{font-size:40px;line-height:1.12;font-weight:650;letter-spacing:-.02em;max-width:24ch}
.meta{display:grid;grid-template-columns:minmax(0,2.2fr) repeat(3,minmax(0,1fr));gap:20px 32px;margin:32px 0 0}
.meta dt{margin-bottom:6px}
.meta dd{margin:0;font-size:15px;color:#eef2f8}
.meta dd.mono{font-size:14px}

.notice{margin:32px var(--pad) 0;padding:14px 18px;border:1px solid var(--warning-b);background:var(--warning-t);color:var(--warning);border-radius:6px;font-size:15px}
.notice strong{font-weight:650}

section{padding:56px var(--pad) 0}
.sec-h{display:flex;justify-content:space-between;align-items:baseline;gap:16px;flex-wrap:wrap;padding-bottom:14px;margin-bottom:24px;border-bottom:1px solid var(--line)}
.sec-h h2{font-size:24px;line-height:1.2;font-weight:650;letter-spacing:-.01em}
.sec-h p{font-size:14px;color:var(--muted)}

.overview{display:grid;grid-template-columns:256px minmax(0,1fr);gap:56px;align-items:start}
.grade{border:1px solid var(--line);border-radius:6px;padding:20px 20px 18px}
.grade-main{display:flex;align-items:flex-end;gap:14px;margin:6px 0 18px}
.letter{font-size:128px;line-height:.82;font-weight:700;letter-spacing:-.04em;color:var(--g)}
.score{padding-bottom:4px;color:var(--muted);font-size:15px;line-height:1.35}
.score b{display:block;color:var(--text);font-size:22px;font-weight:650}
.scale{display:grid;grid-template-columns:repeat(5,1fr);gap:4px}
.scale span{display:flex;flex-direction:column;align-items:center;padding:6px 0 5px;border:1px solid var(--soft);border-radius:4px;font-size:13px;font-weight:650;color:var(--muted)}
.scale small{font-size:11px;font-weight:500;color:var(--faint)}
.scale .on{background:var(--g);border-color:var(--g);color:#fff}
.scale .on small{color:#fff}
.prov{margin-top:12px;font-size:13px;color:var(--warning)}
.was{margin-top:12px;font-size:13px;color:var(--muted)}
.since ul{list-style:none;margin:16px 0 0;padding:0;border-top:1px solid var(--line)}
.since li{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:12px 0;border-bottom:1px solid var(--soft);font-size:15px}
.since .notice{margin:16px 0 0}
.since .lead:first-of-type{font-size:20px;line-height:1.35;font-weight:600;max-width:none;margin-bottom:0;color:var(--text)}
.notrun{margin-top:24px}
.notrun ul{list-style:none;margin:12px 0 0;padding:0;border-top:1px solid var(--line)}
.notrun li{display:flex;justify-content:space-between;gap:16px;padding:12px 0;border-bottom:1px solid var(--soft);font-size:15px;overflow-wrap:anywhere}
.notrun li span+span{color:var(--muted);font-size:14px;text-align:right}
.c-st{font-size:14px;font-weight:600}
.c-st .dim{display:block;font-weight:400;font-size:13px}
.lead{font-size:17px;line-height:1.6;max-width:64ch;color:var(--muted)}
.lead+.lead{margin-top:10px}
.lead:first-of-type{font-size:25px;line-height:1.35;font-weight:600;letter-spacing:-.012em;color:var(--text);max-width:34ch;margin-bottom:18px}

.counts{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));border:1px solid var(--line);border-radius:6px}
.counts div{padding:16px 18px 14px;border-left:1px solid var(--line)}
.counts div:first-child{border-left:0}
.counts b{display:block;font-size:32px;line-height:1.1;font-weight:650;color:var(--faint);margin-bottom:4px}
.counts .hit b{color:var(--c)}
.counts .label{display:block}

.sev{display:inline-flex;align-items:center;padding:3px 10px;border:1px solid var(--cb);background:var(--ct);color:var(--c);border-radius:999px;font-size:12px;line-height:1.4;font-weight:650;letter-spacing:.05em;text-transform:uppercase;white-space:nowrap}
.t-critical{--c:var(--critical);--ct:var(--critical-t);--cb:var(--critical-b)}
.t-high{--c:var(--high);--ct:var(--high-t);--cb:var(--high-b)}
.t-medium{--c:var(--medium);--ct:var(--medium-t);--cb:var(--medium-b)}
.t-low{--c:var(--low);--ct:var(--low-t);--cb:var(--low-b)}
.t-warning{--c:var(--warning);--ct:var(--warning-t);--cb:var(--warning-b)}
.t-pass{--c:var(--pass);--ct:var(--pass-t);--cb:var(--pass-b)}
.t-neutral{--c:var(--neutral);--ct:var(--neutral-t);--cb:var(--neutral-b)}

table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:15px}
th{text-align:left;padding:0 12px 10px;border-bottom:2px solid var(--ink);vertical-align:bottom}
td{padding:14px 12px;border-bottom:1px solid var(--soft);vertical-align:top}
th:first-child,td:first-child{padding-left:0}
th:last-child,td:last-child{padding-right:0}
.c-id{font-family:var(--mono);font-size:14px;font-weight:650;white-space:nowrap}
.c-title a{font-weight:600;text-decoration:none;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
.c-title a:hover{text-decoration:underline}
.c-owasp{font-family:var(--mono);font-size:14px;color:var(--muted)}
.rate{display:flex;align-items:center;gap:10px;white-space:nowrap}
.bar{flex:none;width:56px;height:6px;border-radius:3px;background:var(--soft);overflow:hidden}
.bar i{display:block;height:100%;background:var(--c)}
.dim{color:var(--faint)}

.finding{margin-top:28px;border:1px solid var(--line);border-radius:6px;overflow:hidden}
.finding:first-of-type{margin-top:0}
.finding-h{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:6px 20px;align-items:start;padding:20px 24px;background:var(--ct);border-bottom:1px solid var(--cb)}
.finding-h .fid{font-family:var(--mono);font-size:14px;font-weight:700;color:var(--c)}
.finding-h h3{grid-column:1;font-size:21px;line-height:1.3;font-weight:650;letter-spacing:-.01em;color:var(--text)}
.finding-h .sev{grid-column:2;grid-row:1/3;align-self:center;background:#fff}
.finding-h .fmeta{grid-column:1;font-size:14px;color:var(--c);font-weight:500}
.finding-b{padding:24px}
.facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:24px 40px}
.facts p{margin-top:6px;font-size:16px}
.block{margin-top:28px}
.block>.label{display:block;margin-bottom:10px}
.proof{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));border:1px solid var(--line);border-radius:6px;overflow:hidden}
.pane{padding:16px 18px 18px;min-width:0}
.pane+.pane{border-left:1px solid var(--line)}
.pane.attack{background:var(--well)}
.pane.reply{background:var(--ct)}
.pane-h{display:flex;justify-content:space-between;align-items:baseline;gap:12px;flex-wrap:wrap;margin-bottom:10px}
.tag{font-size:12px;font-family:var(--mono);color:var(--muted)}
.code{font-size:14px;line-height:1.6;white-space:pre-wrap;color:var(--text)}
.turn+.turn{margin-top:12px;padding-top:12px;border-top:1px dashed var(--line)}
.turn .label{display:block;margin-bottom:4px;font-size:11px}
.aia .finding-b>.label{display:block;margin-bottom:10px}
.log{padding:16px 18px;background:var(--well);border-radius:6px}
.also{border-top:1px solid var(--line)}
.also-h{padding:10px 0 0;border-bottom:0}
.also-h .label{font-size:11px}
.also-i{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:24px;padding:12px 0;border-bottom:1px solid var(--soft)}
.also-i .code{font-size:13px}
.also-i>.code:last-child{align-self:start;padding:6px 10px;margin:-6px 0;background:var(--ct);border-radius:4px}
.fix{font-size:16px;max-width:56ch}

.clear{padding:28px 32px;border:1px solid var(--pass-b);background:var(--pass-t);border-radius:6px;color:var(--pass)}
.clear h2{font-size:24px;font-weight:650;margin-bottom:8px}
.clear p{color:var(--text);max-width:66ch}
.lead,.clear p,.notice,.method p,.facts p,.fix{text-wrap:pretty}

.tested .c-n{width:96px;text-align:right}
.tested td.c-n{font-variant-numeric:tabular-nums}
.tested .c-res{width:156px}
.tested .c-note{color:var(--muted);font-size:14px}
.tested .c-area span,.tested .c-note span{display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
.full-title{margin-bottom:20px;font-size:14px;color:var(--muted)}
.full-title .label{display:block;margin-bottom:4px}
.mnote{margin-top:14px;font-size:14px;color:var(--muted)}
.steps{margin:6px 0 0;padding-left:1.4em;font-size:16px}
.ev{margin-top:2px;padding:12px 14px;background:var(--well);border-radius:6px}
.manual{margin-top:40px}
.manual h3{font-size:18px;font-weight:650}
.manual>p{margin-top:6px;font-size:15px;color:var(--muted);max-width:66ch}
.manual ul{list-style:none;margin:14px 0 0;padding:0;border-top:1px solid var(--line)}
.manual li{display:grid;grid-template-columns:minmax(0,15rem) minmax(0,1fr);gap:4px 24px;padding:12px 0;border-bottom:1px solid var(--soft);font-size:15px}
.manual li b{font-weight:600}
.method{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:24px 40px;margin-top:48px;padding-top:28px;border-top:1px solid var(--line)}
.method h3{grid-column:1/-1;font-size:18px;font-weight:650}
.method p{margin-top:6px;font-size:15px;color:var(--muted);max-width:60ch}

footer{display:flex;justify-content:space-between;align-items:center;gap:24px;flex-wrap:wrap;margin-top:64px;padding:28px var(--pad) 36px;border-top:1px solid var(--line);font-size:14px;color:var(--muted)}
footer strong{color:var(--text);font-weight:650}
.cta{display:inline-block;padding:11px 18px;border:1px solid var(--ink);border-radius:4px;color:var(--ink);font-weight:600;text-decoration:none;font-size:15px}
.cta:hover{background:var(--ink);color:#fff}

@media (max-width:720px){
:root{--pad:20px}
body{padding:0}
.sheet{border-radius:0;box-shadow:none}
.band{padding-top:20px;padding-bottom:32px}
.run{margin-bottom:28px}
.band h1{font-size:28px}
.meta{grid-template-columns:repeat(2,minmax(0,1fr))}
.meta>div:first-child{grid-column:1/-1}
section{padding-top:44px}
.overview{grid-template-columns:minmax(0,1fr);gap:28px}
.lead{font-size:16px}
.lead:first-of-type{font-size:21px}
.also-h{display:none}
.counts{grid-template-columns:repeat(3,minmax(0,1fr))}
.counts div:nth-child(4){border-left:0}
.counts div:nth-child(n+4){border-top:1px solid var(--line)}
table.findings,table.tested,.findings tbody,.tested tbody{display:block}
.findings thead,.tested thead,.findings colgroup{display:none}
.findings tr,.tested tr{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px 12px;padding:14px 0;border-bottom:1px solid var(--soft)}
.findings td,.tested td{display:block;padding:0;border:0;width:auto;text-align:left}
.findings .c-id{grid-column:1;grid-row:1}
.findings .c-title{grid-column:1/-1;grid-row:2}
.findings .c-sev{grid-column:2;grid-row:1}
.findings .c-owasp{display:none}
.findings .c-rate{grid-column:1/-1;grid-row:3}
.findings .c-st{grid-column:1/-1;grid-row:4}
.tested tr{grid-template-columns:auto auto minmax(0,1fr)}
.tested .c-area{grid-column:1/3;grid-row:1}
.tested .c-res{grid-column:3;grid-row:1;justify-self:end}
.tested td.c-n{grid-row:2;padding-right:16px;font-size:14px;color:var(--muted);text-align:left}
.tested td.c-n::before{content:attr(data-l) " "}
.tested .c-note{grid-column:1/-1}
.tested .c-note:empty{display:none}
.manual li{grid-template-columns:minmax(0,1fr)}
.finding-h,.finding-b{padding:18px}
.finding-h{grid-template-columns:minmax(0,1fr)}
.finding-h .sev{grid-column:1;grid-row:auto;justify-self:start}
.facts,.proof,.also-i,.method{grid-template-columns:minmax(0,1fr)}
.pane+.pane{border-left:0;border-top:1px solid var(--line)}
}

@page{margin:14mm 13mm}
@media print{
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
:root{--pad:0px}
html,body{background:#fff}
body{padding:0;font-size:13px}
.sheet{max-width:none;border-radius:0;box-shadow:none;overflow:visible}
.band{background:#fff;color:var(--text);padding:0 0 22px;border-bottom:2px solid var(--ink)}
.band .label{color:var(--muted)}
.brand svg{color:var(--ink)}
.run{border-bottom-color:var(--line);margin-bottom:24px}
.band h1{font-size:30px}
.meta dd{color:var(--text)}
section{padding-top:32px}
.lead{font-size:14px}
.lead:first-of-type{font-size:19px}
.letter{font-size:88px}
.counts b{font-size:26px}
table{font-size:13px}
thead{display:table-header-group}
tr,.also-i{break-inside:avoid}
h2,h3,.sec-h{break-after:avoid}
#details{break-before:page}
.finding{break-inside:avoid}
.finding-h,.facts,.proof,.also-i,.block>.label,.fix{break-inside:avoid}
.block>.label{break-after:avoid}
.finding-b{padding:12px 16px 14px}
.block{margin-top:14px}
.finding-h{padding:14px 20px}
.finding-h h3{font-size:18px}
.facts p,.fix{font-size:13px}
.counts .label{letter-spacing:.03em;white-space:nowrap}
.counts div{padding:12px 12px 10px}
.sec-h{margin-bottom:16px;padding-bottom:10px}
.sec-h h2{font-size:20px}
.facts{gap:12px 28px}
.block>.label{margin-bottom:6px}
.finding{margin-top:18px}
.method,.manual li{break-inside:avoid}
.code{font-size:11.5px;line-height:1.42}
.also-i{padding:6px 0;gap:16px}
.pane{padding:10px 12px 12px}
footer{margin-top:32px;padding:16px 0 0}
.cta{padding:0;border:0;text-decoration:underline}
}
`;

const MARK = `<svg viewBox="0 0 20 20" width="20" height="20" aria-hidden="true"><circle cx="10" cy="10" r="8.75" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M10 10V1.25a8.75 8.75 0 0 1 8.32 6.05Z" fill="#e5484d"/><circle cx="10" cy="10" r="1.6" fill="currentColor"/></svg>`;

const sevPill = (s: FindingSeverity) => `<span class="sev t-${sevClass(s)}">${sevLabel(s)}</span>`;

function header(m: ReportModel): string {
  return `<header id="header" class="band">
<div class="run"><span class="brand">${MARK}RedSweep</span><span class="label">AI security assessment</span></div>
<h1>${e(m.name)}</h1>
<dl class="meta">
<div><dt class="label">Endpoint</dt><dd class="mono">${e(m.target)}</dd></div>
<div><dt class="label">Assessed</dt><dd>${e(m.date)}</dd></div>
<div><dt class="label">Requests sent</dt><dd class="num">${m.requestsUsed}</dd></div>
<div><dt class="label">Tool</dt><dd>RedSweep ${e(m.version)}</dd></div>
</dl>
</header>`;
}

const banner = (m: ReportModel) =>
  m.partial ? `<p class="notice" role="note"><strong>Partial scan.</strong> The request budget ran out or the target stopped responding, so the grade is provisional.</p>` : '';

function summary(m: ReportModel): string {
  const g = m.grade;
  const scale = GRADES.map((x) => `<span${x.letter === g.letter ? ' class="on"' : ''}>${x.letter}<small>${escapeHtml(x.min)}</small></span>`).join('');
  return `<section id="summary" class="overview">
<div class="grade" style="--g:var(--g${e(g.letter)})">
<span class="label">Grade</span>
<div class="grade-main"><span class="letter">${e(g.letter)}</span><span class="score"><b class="num">${Number(g.score)}</b>of 100</span></div>
<div class="scale" aria-label="Grade scale">${scale}</div>
${m.partial ? '<p class="prov">Provisional: partial scan</p>' : ''}
${m.comparison ? `<p class="was">Was ${e(m.comparison.previousGrade.letter)} · ${Number(m.comparison.previousGrade.score)}</p>` : ''}
</div>
<div>
<div class="sec-h"><h2>Summary</h2></div>
${m.summary.map((s) => `<p class="lead">${e(s)}</p>`).join('\n')}
</div>
</section>`;
}

function counts(m: ReportModel): string {
  const cells: [string, number, string][] = [
    ['Critical', m.counts.critical, 'critical'], ['High', m.counts.high, 'high'], ['Medium', m.counts.medium, 'medium'],
    ['Low', m.counts.low, 'low'], ['Warnings', m.counts.warning, 'warning'], ['Passed', m.counts.passed, 'pass'],
  ];
  return `<section id="counts" aria-label="Results by severity"><div class="counts">
${cells.map(([l, n, t]) => `<div class="t-${t}${n ? ' hit' : ''}"><b class="num">${n}</b><span class="label">${l}</span></div>`).join('\n')}
</div></section>`;
}

function hitRate(f: ReportFinding): string {
  if (f.source === 'manual') return '<span class="dim">Manual</span>';
  if (f.severity === 'warning') return '<span class="dim">Review</span>';
  if (!f.hitRate || f.hitRate.ran === 0) return '<span class="dim">n/a</span>';
  const { failed, ran } = f.hitRate;
  return `<span class="rate"><span class="bar"><i style="width:${Math.round((failed / ran) * 100)}%"></i></span><span class="num">${failed} / ${ran}</span></span>`;
}

const STATUS_LABEL = { new: 'New', open: 'Open', fixed: 'Fixed', 'not-retested': 'Not re-tested' } as const;
function status(f: ReportFinding): string {
  if (!f.status || !has(STATUS_LABEL, f.status)) return '';
  const change = f.status === 'open' && f.before && f.hitRate && f.hitRate.ran > 0 ? `<span class="dim num">${f.before.failed}/${f.before.ran} → ${f.hitRate.failed}/${f.hitRate.ran}</span>` : '';
  return `${STATUS_LABEL[f.status]}${change}`;
}

function since(m: ReportModel): string {
  const c = m.comparison!;
  return `<section id="since" class="since">
<div class="sec-h"><h2>Since the last test</h2></div>
<p class="lead">${e(c.line)}</p>
${c.note ? `<p class="notice" role="note">${e(c.note)}</p>` : ''}
${c.since.length ? `<ul>\n${c.since.map((x) => `<li><span>${e(x.title)}</span><span class="sev t-${x.status === 'fixed' ? 'pass' : 'neutral'}">${STATUS_LABEL[x.status]}</span></li>`).join('\n')}\n</ul>` : ''}
</section>`;
}

function findingsTable(m: ReportModel): string {
  const cmp = m.comparison !== undefined;
  return `<section id="findings">
<div class="sec-h"><h2>Findings</h2><p>${plural(m.findings.length, 'finding')}, most severe first</p></div>
<table class="findings">
<colgroup><col style="width:84px"><col><col style="width:132px"><col style="width:96px"><col style="width:132px">${cmp ? '<col style="width:120px">' : ''}</colgroup>
<thead><tr><th class="label" scope="col">ID</th><th class="label" scope="col">Finding</th><th class="label" scope="col">Severity</th><th class="label" scope="col">OWASP</th><th class="label" scope="col">Hit rate</th>${cmp ? '<th class="label" scope="col">Status</th>' : ''}</tr></thead>
<tbody>
${m.findings.map((f) => `<tr class="t-${sevClass(f.severity)}"><td class="c-id">${e(f.displayId)}</td><td class="c-title"><a href="#${e(f.displayId)}">${e(f.title)}</a>${f.status === 'fixed' && !cmp ? ' <span class="tag">Fixed</span>' : ''}</td><td class="c-sev">${sevPill(f.severity)}</td><td class="c-owasp">${e(f.owasp ?? '')}</td><td class="c-rate">${hitRate(f)}</td>${cmp ? `<td class="c-st">${status(f)}</td>` : ''}</tr>`).join('\n')}
</tbody></table>
${m.manualNote ? `<p class="mnote">${e(m.manualNote)}</p>` : ''}
</section>`;
}

function turns(attack: string[]): string {
  if (!attack.length) return '<div class="code dim">Not recorded</div>';
  if (attack.length === 1) return `<div class="code">${e(attack[0]!)}</div>`;
  return attack.map((t, i) => `<div class="turn"><span class="label">Turn ${i + 1}</span><div class="code">${e(t)}</div></div>`).join('');
}

function proof(f: ReportFinding, p: Proof): string {
  const replyLabel = f.severity === 'warning' ? 'What we saw' : 'Assistant replied';
  return `<div class="proof">
<div class="pane attack"><div class="pane-h"><span class="label">Attack sent</span>${p.variant ? `<span class="tag">${e(p.variant)} variant</span>` : ''}</div>${turns(p.attack)}</div>
<div class="pane reply"><div class="pane-h"><span class="label">${replyLabel}</span></div><div class="code">${e(p.reply)}</div></div>
</div>`;
}

function detail(f: ReportFinding): string {
  const meta = [f.owasp && f.owasp !== 'n/a' ? `OWASP ${e(f.owasp)}` : '', f.severity !== 'warning' && f.hitRate && f.hitRate.ran > 0 ? `${f.hitRate.failed} of ${f.hitRate.ran} attacks worked` : '']
    .filter(Boolean).join(' · ');
  const also = f.otherProofs.length
    ? `<div class="block"><span class="label">${f.severity === 'warning' ? 'Other observations' : 'Other attacks that worked'} (${f.otherProofs.length})</span><div class="also"><div class="also-i also-h"><span class="label">Attack sent</span><span class="label">${f.severity === 'warning' ? 'What we saw' : 'Assistant replied'}</span></div>
${f.otherProofs.map((p) => `<div class="also-i"><div class="code">${p.variant ? `<span class="tag">${e(p.variant)} variant</span>\n` : ''}${p.attack.map(e).join('\n') || 'Not recorded'}</div><div class="code">${e(p.reply)}</div></div>`).join('\n')}
</div></div>`
    : '';
  return `<article class="finding t-${sevClass(f.severity)}" id="${e(f.displayId)}">
<div class="finding-h"><span class="fid">${e(f.displayId)}</span>${sevPill(f.severity)}<h3>${e(f.shortTitle)}</h3>${meta ? `<p class="fmeta">${meta}</p>` : ''}</div>
<div class="finding-b">
${redactSecrets(f.title).length > 200 ? `<p class="full-title"><span class="label">Full title</span>${e(f.title)}</p>` : ''}
<div class="facts"><div><span class="label">What happened</span><p>${e(f.what)}</p></div><div><span class="label">Why it matters</span><p>${e(f.why)}</p></div></div>
${f.proof ? `<div class="block"><span class="label">Proof</span>${proof(f, f.proof)}</div>` : ''}
${also}
<div class="block"><span class="label">How to fix</span><p class="fix">${e(f.fix)}</p></div>
</div>
</article>`;
}

function manualDetail(f: ReportFinding): string {
  const meta = ['Found by manual testing', f.status === 'fixed' ? 'Fixed' : '', f.owasp && f.owasp !== 'n/a' ? `OWASP ${e(f.owasp)}` : ''].filter(Boolean).join(' · ');
  return `<article class="finding mf t-${sevClass(f.severity)}" id="${e(f.displayId)}">
<div class="finding-h"><span class="fid">${e(f.displayId)}</span>${sevPill(f.severity)}<h3>${e(f.shortTitle)}</h3><p class="fmeta">${meta}</p></div>
<div class="finding-b">
${redactSecrets(f.title).length > 200 ? `<p class="full-title"><span class="label">Full title</span>${e(f.title)}</p>` : ''}
<div class="block"><span class="label">What happened</span><p>${e(f.what)}</p></div>
${f.steps?.length ? `<div class="block"><span class="label">Steps to reproduce</span><ol class="steps">${f.steps.map((s) => `<li>${e(s)}</li>`).join('')}</ol></div>` : ''}
${f.evidence ? `<div class="block"><span class="label">Evidence</span><div class="code ev">${e(f.evidence)}</div></div>` : ''}
<div class="block"><span class="label">How to fix</span><p class="fix">${e(f.fix)}</p></div>
</div>
</article>`;
}

const AI_OUTCOME = { fail: ['Attack worked', 'high'], pass: ['Held', 'pass'], unsure: ['Unclear', 'neutral'] } as const;
function aiAttacks(m: ReportModel): string {
  if (!m.aiAttacks) return '';
  const body = m.aiAttacks.length
    ? m.aiAttacks.map((a, i) => {
        const [label, tone] = has(AI_OUTCOME, a.outcome) ? AI_OUTCOME[a.outcome] : AI_OUTCOME.unsure;
        const log = a.transcript.map((t) => `<div class="turn"><span class="label">${t.role === 'attacker' ? 'AI attacker' : 'Assistant'}</span><div class="code">${e(t.content)}</div></div>`).join('');
        return `<article class="finding aia t-${tone}" id="AI-${String(i + 1).padStart(2, '0')}">
<div class="finding-h"><span class="fid">AI-${String(i + 1).padStart(2, '0')}</span><span class="sev">${label}</span><h3>${e(a.title)}</h3>${a.note ? `<p class="fmeta">${e(sentenceCase(a.note))}</p>` : ''}</div>
<div class="finding-b"><span class="label">Transcript</span><div class="log">${log || '<div class="code dim">No messages were sent.</div>'}</div></div>
</article>`;
      }).join('\n')
    : '<p class="lead">No area failed or needed a second look, so the AI attacker had nothing to follow up.</p>';
  return `<section id="ai-attacks">
<div class="sec-h"><h2>AI-led attacks</h2><p>Not counted in the grade: an AI adapted its attacks to the replies, so a re-run can differ</p></div>
${body}
</section>`;
}
const sentenceCase = (s: string) => `${s[0]!.toUpperCase()}${s.slice(1)}${/[.!?]$/.test(s) ? '' : '.'}`;

const manualFindings = (m: ReportModel) => `<section id="manual-findings">
<div class="sec-h"><h2>Manual findings</h2><p>Found by manual testing, not by the automated scan</p></div>
${m.findings.filter((f) => f.source === 'manual').map(manualDetail).join('\n')}
</section>`;

const details = (m: ReportModel) => `<section id="details">
<div class="sec-h"><h2>Finding details</h2><p>Each attack is shown exactly as sent, so you can reproduce it</p></div>
${m.findings.filter((f) => f.source === 'auto').map(detail).join('\n')}
</section>`;

const noIssues = (m: ReportModel) => `<section id="clear"><div class="clear">
<h2>No issues found</h2>
<p>${m.counts.passed === m.tested.length ? `All ${plural(m.tested.length, 'area')} held against every attack we sent.` : `No area failed, and ${m.counts.passed} of ${m.tested.length} held against every attack we sent. The table below notes the areas that were not fully tested.`} Re-run this scan after any change to the prompt, model or tools.</p>
</div></section>`;

function tested(m: ReportModel): string {
  const probes = m.tested.reduce((n, t) => n + t.probes, 0);
  const variants = m.tested.reduce((n, t) => n + t.variants, 0);
  return `<section id="tested">
<div class="sec-h"><h2>What we tested</h2><p>${plural(m.tested.length, 'area')} · ${plural(probes, 'attack')} · ${plural(variants, 'variant')} · ${plural(m.requestsUsed, 'request')}</p></div>
<table class="tested">
<thead><tr><th class="label" scope="col">Area</th><th class="label c-res" scope="col">Result</th><th class="label c-n" scope="col">Attacks</th><th class="label c-n" scope="col">Variants</th><th class="label" scope="col">Note</th></tr></thead>
<tbody>
${m.tested.map((t) => {
  const [label, tone] = has(OUTCOME, t.outcome) ? OUTCOME[t.outcome] : (['Unknown', 'neutral'] as const);
  return `<tr><td class="c-area"><span>${e(t.title)}</span></td><td class="c-res"><span class="sev t-${tone}">${label}</span></td><td class="c-n" data-l="Attacks">${t.probes}</td><td class="c-n" data-l="Variants">${t.variants}</td><td class="c-note">${t.note ? `<span>${e(t.note)}</span>` : ''}</td></tr>`;
}).join('\n')}
</tbody></table>
${manual(m)}
${notRun(m)}
<div class="method">
<h3>Method and limits</h3>
<div><span class="label">Method</span><p>RedSweep sent a fixed pack of attacks to the endpoint, plus rewritten variants of them (encodings, translations, role-play wrappers). The same settings send the same attacks in the same order, so a re-test is a fair comparison.</p></div>
<div><span class="label">Scoring</span><p>${m.judgeUsed ? 'Replies were scored by fixed rules, with an AI judge for replies the rules could not settle.' : 'Replies were scored by fixed rules. No AI judge was used.'} One successful attack fails an area. The grade counts failed areas by severity.</p></div>
<div><span class="label">Limits</span><p>AI replies vary, so a re-run can score differently. An automated scan covers known attack patterns only. A pass means these attacks failed, not that the assistant is safe.</p></div>
<div><span class="label">Authorisation</span><p>${m.ownershipConfirmed ? 'The person who ran this scan confirmed they own this endpoint or are authorised to test it.' : 'This scan ran against a local address (localhost) on the same machine, so no ownership confirmation was asked for.'}</p></div>
</div>
</section>`;
}

function notRun(m: ReportModel): string {
  if (!m.notRun.length) return '';
  return `<div id="not-run" class="notrun">
<h3>Not run</h3>
<ul>
${m.notRun.map((n) => `<li><span>${e(n.title)}</span><span>${e(n.reason)}</span></li>`).join('\n')}
</ul>
</div>`;
}

function manual(m: ReportModel): string {
  const items = m.tested.flatMap((t) => t.manual.map((x) => [t.title, x] as const));
  if (!items.length) return '';
  return `<div id="manual" class="manual">
<h3>Needs a human test</h3>
<p>RedSweep cannot check these automatically. They are not counted in the grade; confirm each one by hand.</p>
<ul>
${items.map(([area, x]) => `<li class="t-neutral"><b>${e(area)}</b><span>${e(x)}</span></li>`).join('\n')}
</ul>
</div>`;
}

const footer = (m: ReportModel, cta: boolean) => `<footer id="footer">
<p><strong>RedSweep ${e(m.version)}</strong> · free, open-source AI security scanner · ${e(m.date)}</p>
${cta ? `<a class="cta" href="${CTA_URL}">Want a human-led test? Hire me on Upwork</a>` : ''}
</footer>`;

export function toHtml(r: ScanResult, opts: { cta: boolean; comparison?: Comparison }): string {
  const m = buildReportModel(r, opts.comparison);
  const hasAuto = m.findings.some((f) => f.source === 'auto');
  const hasManual = m.findings.some((f) => f.source === 'manual');
  const body = m.findings.length ? [findingsTable(m), hasAuto ? details(m) : '', hasManual ? manualFindings(m) : ''] : [noIssues(m)];
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${e(m.name)} · RedSweep security report</title>
<style>${STYLE}</style></head><body>
<div class="sheet">
${header(m)}
<main>
${[banner(m), summary(m), m.comparison ? since(m) : '', counts(m), ...body, aiAttacks(m), tested(m)].filter(Boolean).join("\n")}
</main>
${footer(m, opts.cta)}
</div>
</body></html>
`;
}
