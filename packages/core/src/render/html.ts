// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * Self-contained HTML report. No scripts and no external resources: a Content-Security-Policy forbids both, and
 * every string from the records is escaped. On the condition map, what the memory demonstrates today is solid;
 * what it only remembers is a ghost outline; what was never tested is empty.
 */
import { STATUS_SYMBOL } from '../catalog.js';
import { categoryLabel, cellLabel, criticalityLabel, lessonLabel, nextLabel, resultLabel, severityLabel, statusLabel, ui, verdictLabel } from '../i18n.js';
import type { Cell, CellState, Lang, Report } from '../types.js';
import { pct } from '../util.js';
import { esc, location, matrices, SEVERITY_ORDER } from './common.js';

const CSS = `
:root{--bg:#06080b;--panel:#0c1015;--panel2:#10161d;--line:#1b232d;--text:#e7edf3;--muted:#8d9aab;--faint:#4b5767;
--held:#34d3b4;--fail:#ff5468;--partial:#e879f9;--inc:#f5b942;--ghost:#7dd3fc;--accent:#34d3b4;--amber:#f5b942;
--critical:#ff5468;--high:#ff8a4c;--medium:#f5b942;--low:#6b7a8c}
*{box-sizing:border-box}html{background:var(--bg)}
body{margin:0;color:var(--text);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:
radial-gradient(1100px 480px at 90% -10%,rgba(52,211,180,.08),transparent 60%),radial-gradient(800px 380px at -10% 0%,rgba(245,185,66,.05),transparent 60%),var(--bg)}
main{max-width:1180px;margin:0 auto;padding:40px 28px 64px}
.mono,.num{font-family:ui-monospace,"Cascadia Mono","SF Mono",Consolas,monospace}
header{display:flex;align-items:center;gap:18px;margin-bottom:28px}
header .brand{font:700 12.5px/1 ui-monospace,Consolas,monospace;letter-spacing:.3em;color:var(--accent)}
header h1{margin:5px 0 0;font-size:26px;font-weight:650;letter-spacing:-.01em}
header .meta{color:var(--muted);font-size:13px}
.hero{display:grid;grid-template-columns:auto auto 1fr;gap:28px;align-items:center;background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:18px;padding:26px 30px}
.gauge{--v:0;--c:var(--accent);width:132px;height:132px;border-radius:50%;display:grid;place-items:center;background:conic-gradient(var(--c) calc(var(--v)*1%),#18202a 0)}
.gauge>div{width:104px;height:104px;border-radius:50%;background:var(--panel);display:grid;place-items:center;text-align:center}
.gauge b{font:700 30px/1 ui-monospace,Consolas,monospace}.gauge span{display:block;color:var(--muted);font-size:10.5px;letter-spacing:.06em;text-transform:uppercase;margin:5px auto 0;max-width:92px}
.headline{font-size:18px;line-height:1.5}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.chip{border:1px solid var(--line);border-radius:999px;padding:3px 10px;font-size:12px;color:var(--muted);background:#090d12}
.chip i{font-style:normal;color:var(--text)}
section{margin-top:42px}
h2{font-size:13px;letter-spacing:.22em;text-transform:uppercase;color:var(--muted);font-weight:600;margin:0 0 4px}
.hint{color:var(--faint);font-size:13px;margin:0 0 16px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin-bottom:12px}
.verdict{display:inline-block;font:700 11px/1 ui-monospace,Consolas,monospace;letter-spacing:.14em;padding:6px 9px;border-radius:6px;border:1px solid}
.v-supported{color:var(--held);border-color:rgba(52,211,180,.5);background:rgba(52,211,180,.08)}
.v-weak,.v-stale{color:var(--amber);border-color:rgba(245,185,66,.5);background:rgba(245,185,66,.08)}
.v-overreaching{color:var(--partial);border-color:rgba(232,121,249,.5);background:rgba(232,121,249,.08)}
.v-unsupported,.v-contradicted{color:var(--fail);border-color:rgba(255,84,104,.5);background:rgba(255,84,104,.08)}
.claim{font-size:18px;font-weight:600;margin:10px 0 4px}
.claim small{color:var(--muted);font-weight:400;font-size:13px;margin-left:8px}
.meter{height:10px;border-radius:5px;background:#18202a;margin:12px 0 6px;overflow:hidden;display:flex}
.meter>span{display:block;height:100%}
.meter .m-held{background:var(--held)}.meter .m-old{background:repeating-linear-gradient(45deg,rgba(125,211,252,.55) 0 3px,transparent 3px 6px)}.meter .m-bad{background:var(--fail)}
.meter-legend{display:flex;flex-wrap:wrap;gap:14px;font-size:12px;color:var(--muted)}
.statement{margin:12px 0 0;font-size:15.5px}
ul.gaps{margin:10px 0 0;padding-left:18px;color:#c9d3de;font-size:14px}ul.gaps li{margin:3px 0}
.used{margin-top:10px;font-size:13px;color:var(--amber)}
.backed{margin-top:4px;font-size:12.5px;color:var(--faint)}
.defense{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin-bottom:14px}
.defense h3{margin:0;font-size:16.5px;font-weight:620}
.defense .sub{color:var(--muted);font-size:13px;margin:2px 0 12px}
.threat{font:600 12px ui-monospace,Consolas,monospace;color:var(--ghost);margin:14px 0 6px;letter-spacing:.04em}
.mx{overflow-x:auto}
table.mx{border-collapse:separate;border-spacing:4px;font-size:12.5px}
.mx th{font:500 11.5px/1.2 ui-monospace,Consolas,monospace;color:var(--muted);text-align:center;padding:2px 4px;white-space:nowrap}
.mx th.row{text-align:right;padding-right:10px;color:#b7c2cf}
.mx th.axis{color:var(--faint);text-align:left}
.c{display:inline-grid;place-items:center;width:30px;height:30px;border-radius:7px;font:700 13px ui-monospace,Consolas,monospace;vertical-align:middle}
.c.held{background:var(--held);color:#04221c}
.c.held.weak{background:repeating-linear-gradient(45deg,rgba(52,211,180,.8) 0 4px,rgba(52,211,180,.25) 4px 8px);color:#04221c}
.c.failed{background:var(--fail);color:#2a0409}
.c.contradictory{background:linear-gradient(45deg,var(--held) 50%,var(--fail) 50%);color:#140306}
.c.partial{background:linear-gradient(90deg,var(--partial) 50%,rgba(232,121,249,.18) 50%);color:#1e0524}
.c.inconclusive{border:1.5px dotted var(--inc);color:var(--inc)}
.c.outdated-held{border:1.5px dashed rgba(125,211,252,.75);color:rgba(125,211,252,.9);background:rgba(125,211,252,.05)}
.c.outdated-failed{border:1.5px dashed rgba(255,84,104,.75);color:rgba(255,84,104,.9)}
.c.untested{background:#121921;color:#2d3946}
.legend{display:flex;flex-wrap:wrap;gap:14px;margin:12px 2px 0;color:var(--muted);font-size:12.5px;align-items:center}
.legend .c{width:18px;height:18px;border-radius:5px;font-size:10px;margin-right:6px}
.stats{display:flex;flex-wrap:wrap;gap:16px;font-size:12.5px;color:var(--muted)}
.stats b{color:var(--text);font-family:ui-monospace,Consolas,monospace}
table.exp{width:100%;border-collapse:collapse;font-size:13.5px}
.exp th{text-align:left;font:600 11px ui-monospace,Consolas,monospace;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);padding:8px 10px;border-bottom:1px solid var(--line)}
.exp td{padding:9px 10px;border-bottom:1px solid #121a23;vertical-align:top}
.exp td.why{color:#c3cdd8}
.st{font:700 10.5px/1 ui-monospace,Consolas,monospace;letter-spacing:.1em;text-transform:uppercase;padding:5px 7px;border-radius:5px;white-space:nowrap}
.s-valid{background:rgba(52,211,180,.14);color:var(--held)}.s-drifted,.s-expired{background:rgba(245,185,66,.13);color:var(--amber)}
.s-invalidated{background:rgba(255,84,104,.15);color:var(--fail)}.s-context-lost{background:rgba(232,121,249,.13);color:var(--partial)}.s-superseded{background:#151c25;color:var(--faint)}
.conf{display:inline-block;width:60px;height:5px;border-radius:3px;background:#18202a;overflow:hidden;vertical-align:middle;margin-right:6px}.conf span{display:block;height:100%;background:var(--accent)}
.lesson{border-left:2px solid var(--amber);padding:10px 14px;margin-bottom:10px;background:rgba(245,185,66,.04);border-radius:0 10px 10px 0}
.lesson b{display:block}.lesson p{margin:4px 0 0;color:#c9d3de;font-size:14px}.lesson .ids{color:var(--faint);font-size:12px;margin-top:4px}
.tag{font:600 10.5px ui-monospace,Consolas,monospace;letter-spacing:.08em;text-transform:uppercase;color:var(--amber);margin-right:8px}
ol.next{list-style:none;margin:0;padding:0;counter-reset:n}
ol.next li{counter-increment:n;display:grid;grid-template-columns:44px 1fr;gap:14px;padding:14px 18px;border:1px solid var(--line);border-radius:14px;background:var(--panel);margin-bottom:10px}
ol.next li::before{content:counter(n);font:700 20px/1 ui-monospace,Consolas,monospace;color:var(--accent);padding-top:3px}
ol.next p{margin:4px 0 0;color:#c9d3de;font-size:14px}ol.next .why{color:var(--faint);font-size:12.5px}
.prio{font:700 10.5px/1 ui-monospace,Consolas,monospace;letter-spacing:.14em;padding:5px 8px;border-radius:5px;text-transform:uppercase}
.p-critical{background:rgba(255,84,104,.16);color:var(--critical)}.p-high{background:rgba(255,138,76,.14);color:var(--high)}.p-medium{background:rgba(245,185,66,.12);color:var(--medium)}.p-low{background:rgba(107,122,140,.16);color:#9aa7b6}
details.f{border:1px solid var(--line);border-radius:12px;background:var(--panel);margin-bottom:8px}
details.f summary{cursor:pointer;padding:12px 16px;display:flex;gap:12px;align-items:center;list-style:none}
details.f summary::-webkit-details-marker{display:none}
details.f .body{padding:0 16px 14px 16px;color:#c9d3de;font-size:14px}
details.f .loc{color:var(--muted);font:12px ui-monospace,Consolas,monospace}
.accepted{opacity:.55}
.warn{color:var(--amber);font-size:13.5px}
footer{margin-top:56px;color:var(--faint);font-size:12.5px;border-top:1px solid var(--line);padding-top:18px}
@media (max-width:760px){.hero{grid-template-columns:1fr 1fr;padding:22px 20px;gap:20px}.hero>div:last-child{grid-column:1/-1}.gauge{width:116px;height:116px;margin:0 auto}.gauge>div{width:92px;height:92px}.gauge b{font-size:26px}.gauge span{font-size:8.5px;letter-spacing:.03em;max-width:74px;margin:4px auto 0}table.exp td.why{min-width:220px}.exp-wrap{overflow-x:auto}}
@media (max-width:380px){main{padding:28px 14px 48px}.hero{padding:18px 14px;gap:14px}}
@media print{body{background:#fff;color:#111}.card,.defense,ol.next li,.hero,details.f{background:#fff;border-color:#ccc}}
`;

const LOGO = `<svg width="46" height="46" viewBox="0 0 64 64" aria-hidden="true"><circle cx="32" cy="32" r="25" fill="none" stroke="#34d3b4" stroke-width="2.5"/><circle cx="32" cy="32" r="16" fill="none" stroke="#7dd3fc" stroke-width="2" stroke-dasharray="4 3" opacity=".8"/><circle cx="32" cy="32" r="7" fill="none" stroke="#f5b942" stroke-width="2"/><path d="M32 3v10M32 51v10M3 32h10M51 32h10" stroke="#ff5468" stroke-width="2.5" stroke-linecap="round"/><circle cx="32" cy="32" r="2.6" fill="#e7edf3"/></svg>`;

const SYMBOL: Record<CellState, string> = {
  held: '',
  failed: '✕',
  contradictory: '≠',
  partial: '',
  inconclusive: '?',
  'outdated-held': '○',
  'outdated-failed': '✕',
  untested: '·',
};

function cellHtml(l: Lang, cell: Cell | undefined, dims: string[], minConfidence: number): string {
  if (!cell) return '<span class="c untested">·</span>';
  const weak = cell.state === 'held' && cell.confidence < minConfidence;
  const tip = [
    `${dims.map((d, i) => `${d}=${cell.values[i]}`).join(', ') || cell.threat}`,
    weak ? ui(l, 'weakHeld') : cellLabel(l, cell.state),
    cell.confidence > 0 ? `${ui(l, 'confidence')} ${pct(cell.confidence)}` : '',
    cell.experiments.length ? cell.experiments.slice(0, 6).join(', ') : '',
  ]
    .filter(Boolean)
    .join(' · ');
  return `<span class="c ${cell.state}${weak ? ' weak' : ''}" title="${esc(tip)}">${SYMBOL[cell.state]}</span>`;
}

function legendItem(cls: string, symbol: string, label: string): string {
  return `<span><span class="c ${cls}">${symbol}</span>${esc(label)}</span>`;
}

export function toHtml(report: Report): string {
  const l = report.lang;
  const s = report.summary;
  const parts: string[] = [];
  const chip = (label: string, value: string | number): string => `<span class="chip">${esc(label)} <i>${esc(String(value))}</i></span>`;

  // Hero
  const claimsGauge = s.claimsScore === null ? '<b>—</b>' : `<b>${s.claimsScore}</b>`;
  const statusChips = (['valid', 'drifted', 'expired', 'invalidated', 'context-lost', 'superseded'] as const).filter((x) => s.experiments[x] > 0).map((x) => chip(statusLabel(l, x), s.experiments[x]));
  parts.push(`<div class="hero">
<div class="gauge" style="--v:${s.claimsScore ?? 0};--c:var(--accent)"><div><div>${claimsGauge}<span>${esc(ui(l, 'claimsScore'))}</span></div></div></div>
<div class="gauge" style="--v:${s.memoryScore};--c:var(--ghost)"><div><div><b>${s.memoryScore}</b><span>${esc(ui(l, 'memoryScore'))}</span></div></div></div>
<div><div class="headline">${esc(s.headline)}</div><div class="chips">${chip(ui(l, 'experiments'), s.experiments.total)}${statusChips.join('')}${chip(ui(l, 'pairwise'), pct(s.pairwise))}${chip(ui(l, 'openFailures'), s.openFailures)}</div></div>
</div>`);

  // Claims
  parts.push(`<section><h2>${esc(ui(l, 'claims'))}</h2><p class="hint">${esc(ui(l, 'claimsHint'))}</p>`);
  if (report.claims.length === 0) parts.push(`<div class="card">${esc(ui(l, 'noClaims'))}</div>`);
  for (const c of report.claims) {
    const n = Math.max(1, c.cells);
    const held = (c.counts.held / n) * 100;
    const old = ((c.counts['outdated-held'] + c.counts['outdated-failed']) / n) * 100;
    const bad = ((c.counts.failed + c.counts.partial + c.counts.contradictory) / n) * 100;
    parts.push(`<div class="card"><span class="verdict v-${c.verdict}">${esc(verdictLabel(l, c.verdict))}</span>
<div class="claim">“${esc(c.text)}”<small>${esc(c.id)} · ${esc(c.defense)}</small></div>
<div class="meter" role="img" aria-label="${esc(`${pct(c.support)}`)}"><span class="m-held" style="width:${held.toFixed(1)}%"></span><span class="m-old" style="width:${old.toFixed(1)}%"></span><span class="m-bad" style="width:${bad.toFixed(1)}%"></span></div>
<div class="meter-legend"><span>${esc(ui(l, 'support'))} <b class="num">${pct(c.support)}</b> (${c.counts.held}/${c.cells})</span><span>${esc(cellLabel(l, 'outdated-held'))} <b class="num">${c.counts['outdated-held']}</b></span><span>${esc(cellLabel(l, 'untested'))} <b class="num">${c.counts.untested}</b></span><span>${esc(cellLabel(l, 'failed'))} <b class="num">${c.counts.failed + c.counts.partial + c.counts.contradictory}</b></span></div>
<p class="statement">${esc(c.statement)}</p>${c.gaps.length ? `<ul class="gaps">${c.gaps.map((g) => `<li>${esc(g.text)}</li>`).join('')}</ul>` : ''}${c.usedIn.length ? `<div class="used">↳ ${esc(ui(l, 'usedIn'))}: ${esc(c.usedIn.join(' · '))}</div>` : ''}${c.backedBy.length ? `<div class="backed">${esc(ui(l, 'backedBy'))}: ${esc(c.backedBy.join(', '))}</div>` : ''}</div>`);
  }
  parts.push('</section>');

  // Condition map
  parts.push(`<section><h2>${esc(ui(l, 'map'))}</h2><p class="hint">${esc(ui(l, 'mapHint'))}</p>`);
  for (const map of report.defenses) {
    parts.push(`<div class="defense"><h3>${esc(map.name)}</h3><div class="sub">${esc(map.id)} · ${esc(criticalityLabel(l, map.criticality))}</div>
<div class="stats"><span>${esc(ui(l, 'coverage'))} <b>${pct(map.coverage)}</b></span><span>${esc(cellLabel(l, 'held'))} <b>${map.counts.held}</b></span><span>${esc(cellLabel(l, 'failed'))} <b>${map.counts.failed + map.counts.partial}</b></span><span>${esc(cellLabel(l, 'outdated-held'))} <b>${map.counts['outdated-held']}</b></span><span>${esc(cellLabel(l, 'untested'))} <b>${map.counts.untested}</b></span><span>${esc(ui(l, 'pairwise'))} <b>${map.pairwise.covered}/${map.pairwise.total}</b></span></div>`);
    for (const m of matrices(map, report)) {
      const head = `<tr><th class="axis">${esc(m.rowDims.join(' × '))}${m.colDim ? ` ╲ ${esc(m.colDim)}` : ''}</th>${m.cols.map((c) => `<th>${esc(c)}</th>`).join('')}</tr>`;
      const rows = m.rows.map((r) => `<tr><th class="row">${esc(r.label || '—')}</th>${r.cells.map((c) => `<td>${cellHtml(l, c, map.dims, report.policy.minConfidence)}</td>`).join('')}</tr>`).join('');
      parts.push(`<div class="threat">${esc(ui(l, 'threat'))}: ${esc(m.threat)}</div><div class="mx"><table class="mx">${head}${rows}</table></div>`);
    }
    parts.push('</div>');
  }
  parts.push(`<div class="legend">${legendItem('held', '', cellLabel(l, 'held'))}${legendItem('held weak', '', ui(l, 'weakHeld'))}${legendItem('failed', '✕', cellLabel(l, 'failed'))}${legendItem('contradictory', '≠', cellLabel(l, 'contradictory'))}${legendItem('partial', '', cellLabel(l, 'partial'))}${legendItem('inconclusive', '?', cellLabel(l, 'inconclusive'))}${legendItem('outdated-held', '○', cellLabel(l, 'outdated-held'))}${legendItem('outdated-failed', '✕', cellLabel(l, 'outdated-failed'))}${legendItem('untested', '·', cellLabel(l, 'untested'))}</div></section>`);

  // Experiments
  parts.push(`<section><h2>${esc(ui(l, 'experiments'))}</h2><p class="hint">${esc(ui(l, 'experimentsHint'))}</p><div class="card exp-wrap" style="padding:6px 8px"><table class="exp"><thead><tr><th></th><th>id</th><th>${esc(ui(l, 'defense'))}</th><th>${esc(l === 'es' ? 'resultado' : 'result')}</th><th>${esc(ui(l, 'confidence'))}</th><th>${esc(l === 'es' ? 'por qué' : 'why')}</th></tr></thead><tbody>`);
  for (const v of report.experiments) {
    parts.push(`<tr><td><span class="st s-${v.status}">${STATUS_SYMBOL[v.status]} ${esc(statusLabel(l, v.status))}</span></td><td class="mono">${esc(v.id)}<br><span style="color:var(--faint)">${esc(v.date)}</span></td><td>${esc(v.defense)}</td><td>${esc(resultLabel(l, v.result))}</td><td class="num"><span class="conf"><span style="width:${Math.round(v.confidence * 100)}%"></span></span>${pct(v.confidence)}</td><td class="why">${esc(v.summary)}</td></tr>`);
  }
  parts.push('</tbody></table></div></section>');

  // Lessons
  if (report.lessons.length) {
    parts.push(`<section><h2>${esc(ui(l, 'lessons'))}</h2><p class="hint">${esc(ui(l, 'lessonsHint'))}</p>`);
    for (const x of report.lessons.slice(0, 30)) parts.push(`<div class="lesson"><b><span class="tag">${esc(lessonLabel(l, x.kind))}</span>${esc(x.title)}</b><p>${esc(x.detail)}</p><div class="ids">${esc(x.experiments.join(', '))}</div></div>`);
    parts.push('</section>');
  }

  // Next
  if (report.next.length) {
    parts.push(`<section><h2>${esc(ui(l, 'next'))}</h2><p class="hint">${esc(ui(l, 'nextHint'))}</p><ol class="next">`);
    for (const st of report.next.slice(0, 12)) {
      parts.push(`<li><div><b>${esc(st.title)}</b> <span class="tag" style="margin-left:6px">${esc(nextLabel(l, st.kind))}</span><p>${esc(st.action)}</p><div class="why">${esc(st.reason)}${st.claims.length ? ` · ${esc(st.claims.join(', '))}` : ''}</div></div></li>`);
    }
    parts.push('</ol></section>');
  }

  // Findings
  if (report.findings.length) {
    parts.push(`<section><h2>${esc(ui(l, 'findings'))}</h2><p class="hint">${SEVERITY_ORDER.map((x) => `${esc(severityLabel(l, x))} ${s.findings[x]}`).join(' · ')}</p>`);
    for (const f of report.findings) {
      parts.push(`<details class="f${f.accepted ? ' accepted' : ''}"><summary><span class="prio p-${f.severity}">${esc(severityLabel(l, f.severity))}</span><span>${esc(f.title)}</span></summary><div class="body"><p>${esc(f.explanation)}</p><p>→ ${esc(f.suggestion)}</p><div class="loc">${esc(categoryLabel(l, f.category))} · ${esc(f.id)}${f.locations[0] ? ` · ${esc(location(f.locations[0]))}` : ''}${f.accepted ? ` · ${esc(ui(l, 'accepted'))}: ${esc(f.accepted.reason)}` : ''}</div></div></details>`);
    }
    parts.push('</section>');
  }

  if (report.warnings.length) parts.push(`<section><h2>${esc(ui(l, 'warnings'))}</h2>${report.warnings.map((w) => `<p class="warn">! ${esc(w)}</p>`).join('')}</section>`);

  return `<!DOCTYPE html>
<html lang="${l}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="referrer" content="no-referrer">
<title>${esc(ui(l, 'title'))} — ${esc(report.lab.name)}</title>
<style>${CSS}</style>
</head>
<body><main>
<header>${LOGO}<div><div class="brand">ADVERSARY MEMORY LAB</div><h1>${esc(report.lab.name)}</h1><div class="meta">${esc(ui(l, 'title'))} · ${esc(ui(l, 'environment'))} “${esc(report.lab.environment.name)}” · ${esc(ui(l, 'asOf'))} ${esc(report.asOf)}</div></div></header>
${parts.join('\n')}
<footer>${esc(ui(l, 'generated'))} Adversary Memory Lab ${esc(report.version)} — ${esc(ui(l, 'tagline'))}</footer>
</main></body>
</html>
`;
}
