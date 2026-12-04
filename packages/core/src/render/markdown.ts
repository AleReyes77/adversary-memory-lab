// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/** Markdown for pull request comments and wikis. Every string from the records is escaped. */
import { STATUS_SYMBOL } from '../catalog.js';
import { nextLabel, resultLabel, severityLabel, statusLabel, ui, verdictLabel } from '../i18n.js';
import type { ImpactReport } from '../reuse.js';
import type { Lang, Report } from '../types.js';
import { pct } from '../util.js';
import { escMd, location } from './common.js';

const t = (l: Lang, en: string, es: string): string => (l === 'es' ? es : en);

export function toMarkdown(report: Report, limit = 15): string {
  const l = report.lang;
  const s = report.summary;
  const out: string[] = [];
  out.push(`## ${t(l, 'Adversary memory', 'Memoria adversaria')} — ${escMd(report.lab.name)}`);
  out.push('');
  out.push(`${ui(l, 'environment')} “${escMd(report.lab.environment.name)}” · ${ui(l, 'asOf')} ${report.asOf}`);
  out.push('');
  out.push(`> ${escMd(s.headline)}`);
  out.push('');
  out.push(`| ${ui(l, 'claimsScore')} | ${ui(l, 'memoryScore')} | ${ui(l, 'pairwise')} | ${ui(l, 'openFailures')} |`);
  out.push('| ---: | ---: | ---: | ---: |');
  out.push(`| ${s.claimsScore === null ? '—' : `${s.claimsScore}%`} | ${s.memoryScore}% | ${Math.round(s.pairwise * 100)}% | ${s.openFailures} |`);
  out.push('');
  if (report.claims.length) {
    out.push(`### ${ui(l, 'claims')}`);
    out.push('');
    out.push(`| ${t(l, 'Verdict', 'Veredicto')} | ${t(l, 'Claim', 'Conclusión')} | ${ui(l, 'support')} | ${ui(l, 'usedIn')} |`);
    out.push('| --- | --- | ---: | --- |');
    for (const c of report.claims) out.push(`| **${verdictLabel(l, c.verdict)}** | ${escMd(c.text)} | ${pct(c.support)} (${c.counts.held}/${c.cells}) | ${c.usedIn.map(escMd).join(', ') || '—'} |`);
    out.push('');
    for (const c of report.claims.filter((x) => x.verdict !== 'supported')) {
      out.push(`<details><summary>${escMd(c.id)}: ${escMd(c.text)}</summary>`);
      out.push('');
      out.push(escMd(c.statement));
      out.push('');
      for (const g of c.gaps) out.push(`- ${escMd(g.text)}`);
      out.push('');
      out.push('</details>');
      out.push('');
    }
  }
  const notValid = report.experiments.filter((v) => v.status !== 'valid' && v.status !== 'superseded');
  if (notValid.length) {
    out.push(`### ${t(l, 'Experiments that no longer fully count', 'Experimentos que ya no cuentan del todo')}`);
    out.push('');
    out.push(`| | ${t(l, 'Experiment', 'Experimento')} | ${t(l, 'Result', 'Resultado')} | ${t(l, 'Status', 'Estado')} | ${t(l, 'Why', 'Por qué')} |`);
    out.push('| --- | --- | --- | --- | --- |');
    for (const v of notValid.slice(0, limit)) out.push(`| ${STATUS_SYMBOL[v.status]} | ${escMd(v.id)} | ${resultLabel(l, v.result)} | ${statusLabel(l, v.status)} | ${escMd(v.summary)} |`);
    out.push('');
  }
  if (report.next.length) {
    out.push(`### ${ui(l, 'next')}`);
    out.push('');
    report.next.slice(0, Math.min(limit, 8)).forEach((n, i) => out.push(`${i + 1}. **${escMd(n.title)}** (${nextLabel(l, n.kind)}) — ${escMd(n.action)}`));
    out.push('');
  }
  const open = report.findings.filter((f) => !f.accepted);
  if (open.length) {
    out.push(`### ${ui(l, 'findings')} (${open.length})`);
    out.push('');
    for (const f of open.slice(0, limit)) out.push(`- **${severityLabel(l, f.severity)}** ${escMd(f.title)}${f.locations[0] ? ` — \`${escMd(location(f.locations[0]))}\`` : ''}`);
    if (open.length > limit) out.push(`- … ${open.length - limit} ${ui(l, 'more')}`);
    out.push('');
  }
  out.push(`<sub>${ui(l, 'generated')} Adversary Memory Lab ${report.version} — ${ui(l, 'tagline')}</sub>`);
  return `${out.join('\n')}\n`;
}

export function impactToMarkdown(r: ImpactReport): string {
  const l = r.lang;
  const out: string[] = [];
  out.push(`## ${t(l, 'Change impact on the adversary memory', 'Impacto del cambio en la memoria adversaria')}`);
  out.push('');
  out.push(`> ${escMd(r.statement)}`);
  out.push('');
  if (r.changes.length) {
    out.push(`| ${t(l, 'Fact', 'Hecho')} | ${t(l, 'Before', 'Antes')} | ${t(l, 'After', 'Después')} |`);
    out.push('| --- | --- | --- |');
    for (const c of r.changes.slice(0, 30)) out.push(`| \`${escMd(c.fact)}\` | ${escMd(c.before ?? '∅')} | ${escMd(c.after ?? '∅')} |`);
    out.push('');
  }
  if (r.claims.length) {
    out.push(`| ${t(l, 'Claim', 'Conclusión')} | ${t(l, 'Before', 'Antes')} | ${t(l, 'After', 'Después')} | ${ui(l, 'usedIn')} |`);
    out.push('| --- | --- | --- | --- |');
    for (const c of r.claims) out.push(`| ${escMd(c.text)} | ${verdictLabel(l, c.before)} ${pct(c.beforeSupport)} | **${verdictLabel(l, c.after)} ${pct(c.afterSupport)}** | ${c.usedIn.map(escMd).join(', ') || '—'} |`);
    out.push('');
  }
  if (r.experiments.length) {
    for (const e of r.experiments) out.push(`- ${e.worse ? '🔻' : '🔺'} \`${escMd(e.id)}\`: ${statusLabel(l, e.before)} → **${statusLabel(l, e.after)}** — ${escMd(e.reason)}`);
    out.push('');
  }
  if (r.retest.length) out.push(`**${t(l, 'Re-run after the change', 'Repetir después del cambio')}:** ${r.retest.map((x) => `\`${escMd(x)}\``).join(', ')}`);
  return `${out.join('\n')}\n`;
}
