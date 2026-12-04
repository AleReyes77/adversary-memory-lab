// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/** Terminal reports. Colors are optional; every string from the records was cleaned of control characters. */
import { CELL_SYMBOL, STATUS_SYMBOL, WEAK_HELD_SYMBOL } from '../catalog.js';
import {
  categoryLabel,
  cellLabel,
  criticalityLabel,
  lessonLabel,
  nextLabel,
  resultLabel,
  reuseLabel,
  severityLabel,
  statusLabel,
  ui,
  verdictLabel,
} from '../i18n.js';
import type { ImpactReport, ReuseReport } from '../reuse.js';
import type { CellState, ClaimVerdict, Lang, Report, Severity, ValidityStatus } from '../types.js';
import { pct } from '../util.js';
import { bar, cellSymbol, location, matrices, pad, padStart, SEVERITY_ORDER, wrap } from './common.js';

export interface TextOptions {
  color?: boolean;
  width?: number;
  limit?: number;
  verbose?: boolean;
  /** Only this defense in the map. */
  defense?: string;
}

const CODES = { red: 31, green: 32, yellow: 33, blue: 34, magenta: 35, cyan: 36, gray: 90, bold: 1, dim: 2 } as const;
type Paint = (code: keyof typeof CODES, text: string) => string;
const painter = (on: boolean): Paint => (code, text) => (on ? `\u001b[${CODES[code]}m${text}\u001b[0m` : text);

const SEV_COLOR: Record<Severity, keyof typeof CODES> = { critical: 'red', high: 'magenta', medium: 'yellow', low: 'gray' };
const STATUS_COLOR: Record<ValidityStatus, keyof typeof CODES> = { valid: 'green', drifted: 'yellow', expired: 'yellow', invalidated: 'red', 'context-lost': 'magenta', superseded: 'gray' };
const VERDICT_COLOR: Record<ClaimVerdict, keyof typeof CODES> = { supported: 'green', weak: 'yellow', overreaching: 'magenta', stale: 'yellow', contradicted: 'red', unsupported: 'red' };
const CELL_COLOR: Record<CellState, keyof typeof CODES> = {
  held: 'green',
  failed: 'red',
  contradictory: 'red',
  partial: 'magenta',
  inconclusive: 'yellow',
  'outdated-held': 'cyan',
  'outdated-failed': 'magenta',
  untested: 'gray',
};

const t = (l: Lang, en: string, es: string): string => (l === 'es' ? es : en);

function heading(p: Paint, text: string): string {
  return `\n${p('bold', text.toUpperCase())}\n`;
}

export function legend(l: Lang, p: Paint): string {
  const states: CellState[] = ['held', 'failed', 'contradictory', 'partial', 'inconclusive', 'outdated-held', 'outdated-failed', 'untested'];
  const items = states.map((s) => `${p(CELL_COLOR[s], CELL_SYMBOL[s])} ${cellLabel(l, s)}`);
  items.splice(1, 0, `${p('green', WEAK_HELD_SYMBOL)} ${ui(l, 'weakHeld')}`);
  return items.join('  ');
}

export function mapToText(report: Report, options: TextOptions = {}): string {
  const l = report.lang;
  const p = painter(options.color ?? false);
  const out: string[] = [];
  for (const map of report.defenses) {
    if (options.defense && map.id !== options.defense) continue;
    out.push(`${p('bold', map.name)} ${p('gray', `(${map.id} · ${criticalityLabel(l, map.criticality)})`)}  ${ui(l, 'coverage')} ${pct(map.coverage)} · ${ui(l, 'pairwise')} ${map.pairwise.covered}/${map.pairwise.total}`);
    for (const m of matrices(map, report)) {
      const labelWidth = Math.max(12, ...m.rows.map((r) => r.label.length));
      const colWidth = Math.max(3, ...m.cols.map((c) => c.length));
      out.push(`  ${p('cyan', `${ui(l, 'threat')}: ${m.threat}`)}`);
      if (m.colDim) out.push(`  ${pad('', labelWidth)}  ${p('gray', `${m.colDim} →`)}`);
      out.push(`  ${pad('', labelWidth)}  ${m.cols.map((c) => p('gray', padStart(c, colWidth))).join(' ')}`);
      for (const row of m.rows) {
        out.push(`  ${pad(row.label || '—', labelWidth)}  ${row.cells.map((c) => padStart(p(CELL_COLOR[c.state], cellSymbol(c, report.policy.minConfidence)), colWidth + (options.color ? 9 : 0))).join(' ')}`);
      }
    }
    if (options.verbose || options.defense) {
      out.push(`  ${p('gray', ui(l, 'timeline'))}`);
      for (const e of map.timeline) out.push(`    ${e.date}  ${pad(e.id, 16)} ${pad(resultLabel(l, e.result), 14)} ${p(STATUS_COLOR[e.status], pad(statusLabel(l, e.status), 13))} ${e.version ? `v${e.version}  ` : ''}${p('gray', e.conditions)}`);
    }
    out.push('');
  }
  if (out.length === 0) return t(l, 'No such defense.\n', 'No existe esa defensa.\n');
  out.push(p('gray', legend(l, p)));
  return `${out.join('\n')}\n`;
}

export function auditToText(report: Report, options: TextOptions = {}): string {
  const l = report.lang;
  const p = painter(options.color ?? false);
  const width = options.width ?? 100;
  const out: string[] = [];
  if (report.claims.length === 0) return `${ui(l, 'noClaims')}\n`;
  for (const c of report.claims) {
    out.push(`${p(VERDICT_COLOR[c.verdict], p('bold', verdictLabel(l, c.verdict)))}  “${c.text}”  ${p('gray', `[${c.id}]`)}`);
    out.push(`  ${bar(c.support, 20)} ${pct(c.support)} ${t(l, 'demonstrated', 'demostrado')} (${c.counts.held}/${c.cells})${c.usedIn.length ? ` · ${ui(l, 'usedIn')}: ${c.usedIn.join(', ')}` : ''}`);
    out.push(wrap(c.statement, width, '  '));
    for (const g of c.gaps.slice(0, options.verbose ? 20 : 5)) out.push(wrap(`· ${g.text}`, width, '    '));
    if (c.backedBy.length) out.push(p('gray', `  ${ui(l, 'backedBy')}: ${c.backedBy.slice(0, 8).join(', ')}${c.backedBy.length > 8 ? '…' : ''}`));
    out.push('');
  }
  return `${out.join('\n')}`;
}

export function experimentsToText(report: Report, options: TextOptions = {}): string {
  const l = report.lang;
  const p = painter(options.color ?? false);
  const width = options.width ?? 100;
  const out: string[] = [];
  for (const v of report.experiments) {
    out.push(`${p(STATUS_COLOR[v.status], STATUS_SYMBOL[v.status])} ${pad(v.id, 16)} ${v.date}  ${pad(resultLabel(l, v.result), 14)} ${p(STATUS_COLOR[v.status], pad(statusLabel(l, v.status), 13))} ${padStart(pct(v.confidence), 4)}`);
    out.push(p('gray', wrap(v.summary, width, '    ')));
    if (options.verbose) out.push(p('gray', `    ${v.factors.map((f) => `${f.label} ×${f.value}`).join(' · ')}`));
  }
  return `${out.join('\n')}\n`;
}

export function lessonsToText(report: Report, options: TextOptions = {}): string {
  const l = report.lang;
  const p = painter(options.color ?? false);
  const width = options.width ?? 100;
  if (report.lessons.length === 0) return `${t(l, 'Nothing learned yet: patterns need at least two failures.', 'Todavía no hay aprendizajes: los patrones necesitan al menos dos fallas.')}\n`;
  const out: string[] = [p('gray', ui(l, 'lessonsHint')), ''];
  for (const x of report.lessons.slice(0, options.limit ?? 50)) {
    out.push(`${p('yellow', `[${lessonLabel(l, x.kind)}]`)} ${p('bold', x.title)}`);
    out.push(wrap(x.detail, width, '    '));
    out.push(p('gray', `    ${x.experiments.join(', ')}`));
  }
  return `${out.join('\n')}\n`;
}

export function nextToText(report: Report, options: TextOptions = {}): string {
  const l = report.lang;
  const p = painter(options.color ?? false);
  const width = options.width ?? 100;
  if (report.next.length === 0) return `${t(l, 'Nothing to run: every claimed condition is demonstrated today.', 'Nada que ejecutar: cada condición declarada está demostrada hoy.')}\n`;
  const out: string[] = [p('gray', ui(l, 'nextHint')), ''];
  report.next.slice(0, options.limit ?? 10).forEach((s, i) => {
    out.push(`${p('cyan', padStart(String(i + 1), 2))}. ${p('bold', s.title)} ${p('gray', `[${nextLabel(l, s.kind)}${s.claims.length ? ` · ${s.claims.join(', ')}` : ''}]`)}`);
    out.push(wrap(s.action, width, '    '));
    out.push(p('gray', wrap(`${s.reason}`, width, '    ')));
  });
  if (report.next.length > (options.limit ?? 10)) out.push(p('gray', `\n… ${report.next.length - (options.limit ?? 10)} ${ui(l, 'more')}`));
  return `${out.join('\n')}\n`;
}

export function findingsToText(report: Report, options: TextOptions = {}): string {
  const l = report.lang;
  const p = painter(options.color ?? false);
  const width = options.width ?? 100;
  const out: string[] = [];
  const list = report.findings.filter((f) => options.verbose || !f.accepted);
  for (const f of list.slice(0, options.verbose ? list.length : (options.limit ?? 25))) {
    out.push(`${p(SEV_COLOR[f.severity], pad(`[${severityLabel(l, f.severity).toUpperCase()}]`, 11))}${f.accepted ? p('gray', `(${ui(l, 'accepted')}) `) : ''}${p('bold', f.title)}`);
    out.push(wrap(f.explanation, width, '           '));
    out.push(wrap(`→ ${f.suggestion}`, width, '           '));
    out.push(p('gray', `           ${categoryLabel(l, f.category)} · ${f.id}${f.locations[0] ? ` · ${location(f.locations[0])}` : ''}`));
  }
  const hidden = list.length - (options.verbose ? list.length : (options.limit ?? 25));
  if (hidden > 0) out.push(p('gray', `… ${hidden} ${ui(l, 'more')} (--all)`));
  return `${out.join('\n')}\n`;
}

export function toText(report: Report, options: TextOptions = {}): string {
  const l = report.lang;
  const p = painter(options.color ?? false);
  const width = options.width ?? 100;
  const s = report.summary;
  const out: string[] = [];
  out.push(`${p('cyan', p('bold', 'ADVERSARY MEMORY LAB'))}  ·  ${p('bold', report.lab.name)}`);
  out.push(p('gray', `${ui(l, 'environment')} “${report.lab.environment.name}” · ${ui(l, 'asOf')} ${report.asOf} · ${report.lab.files.length} ${t(l, report.lab.files.length === 1 ? 'file' : 'files', report.lab.files.length === 1 ? 'archivo' : 'archivos')}`));
  out.push('');
  const gauge = (label: string, value: number | null): string => `  ${pad(label, 26)} ${value === null ? p('gray', '—') : `${bar(value / 100)}  ${value}%`}`;
  out.push(gauge(ui(l, 'claimsScore'), s.claimsScore));
  out.push(gauge(ui(l, 'memoryScore'), s.memoryScore));
  out.push(gauge(ui(l, 'pairwise'), Math.round(s.pairwise * 100)));
  out.push('');
  out.push(wrap(s.headline, width));

  out.push(heading(p, ui(l, 'claims')));
  out.push(auditToText(report, options).trimEnd());

  out.push(heading(p, ui(l, 'map')));
  out.push(mapToText(report, { ...options, defense: undefined }).trimEnd());

  out.push(heading(p, ui(l, 'experiments')));
  out.push(experimentsToText(report, options).trimEnd());

  if (report.lessons.length) {
    out.push(heading(p, ui(l, 'lessons')));
    out.push(lessonsToText(report, { ...options, limit: options.verbose ? 50 : 6 }).trimEnd());
  }

  out.push(heading(p, ui(l, 'next')));
  out.push(nextToText(report, { ...options, limit: options.limit ?? 5 }).trimEnd());

  const open = report.findings.filter((f) => !f.accepted);
  out.push(heading(p, `${ui(l, 'findings')} (${open.length}) — ${SEVERITY_ORDER.map((x) => `${severityLabel(l, x)} ${s.findings[x]}`).join(' · ')}`));
  out.push(findingsToText(report, { ...options, limit: options.limit ?? 12 }).trimEnd());

  if (report.warnings.length) {
    out.push(heading(p, ui(l, 'warnings')));
    for (const w of report.warnings) out.push(p('yellow', `! ${w}`));
  }
  out.push('');
  return `${out.join('\n')}\n`;
}

export function reuseToText(r: ReuseReport, options: TextOptions = {}): string {
  const l = r.lang;
  const p = painter(options.color ?? false);
  const width = options.width ?? 100;
  const color = r.verdict === 'reusable' ? 'green' : r.verdict === 'caution' ? 'yellow' : 'red';
  const out: string[] = [];
  const overrides = Object.entries(r.target.overrides);
  out.push(`${p(color, p('bold', reuseLabel(l, r.verdict)))}  ${r.id} → “${r.target.name}”${overrides.length ? ` + ${overrides.map(([k, v]) => `${k}=${v}`).join(', ')}` : ''}  ${p('gray', `(${ui(l, 'asOf')} ${r.asOf})`)}`);
  out.push(wrap(r.statement, width));
  if (r.reasons.length) {
    out.push('');
    for (const reason of r.reasons) out.push(wrap(`· ${reason}`, width, '  '));
  }
  if (r.envelope) {
    const e = r.envelope;
    out.push('');
    out.push(p('bold', ui(l, 'validOnlyFor')));
    out.push(`  ${ui(l, 'defense')}: ${e.defense}${e.threat ? ` · ${ui(l, 'threat')}: ${e.threat}` : ''}${e.technique ? ` · ${e.technique}` : ''} · ${e.date} · ${resultLabel(l, e.result)}`);
    const conds = Object.entries(e.conditions);
    out.push(`  ${t(l, 'conditions', 'condiciones')}: ${conds.length ? conds.map(([d, v]) => `${d}=${v.join('|')}`).join(', ') : t(l, '(none recorded)', '(ninguna registrada)')}`);
    const snap = Object.entries(e.snapshot);
    out.push(`  ${t(l, 'context', 'contexto')}: ${snap.length ? '' : t(l, '(none recorded)', '(ninguno registrado)')}`);
    for (const [k, v] of snap.slice(0, 20)) out.push(p('gray', `    ${k} = ${v}`));
    if (e.assumptions.length) out.push(`  ${t(l, 'assumptions', 'supuestos')}: ${e.assumptions.join('; ')}`);
    out.push(`  ${ui(l, 'limitations')}: ${e.limitations.length ? e.limitations.join('; ') : p('yellow', ui(l, 'noLimitations'))}`);
    out.push(`  ${t(l, 'reproducibility', 'reproducibilidad')}: ${e.reproducibility}`);
  }
  if (r.after && r.before) {
    out.push('');
    out.push(`  ${verdictLabel(l, r.before.verdict)} ${pct(r.before.support)} → ${p(color, `${verdictLabel(l, r.after.verdict)} ${pct(r.after.support)}`)}`);
  }
  return `${out.join('\n')}\n`;
}

export function impactToText(r: ImpactReport, options: TextOptions = {}): string {
  const l = r.lang;
  const p = painter(options.color ?? false);
  const width = options.width ?? 100;
  const out: string[] = [];
  const set = Object.entries(r.target.overrides).map(([k, v]) => `${k} = ${v}`).join(', ');
  const same = r.base.environment === r.target.environment;
  const title = same
    ? t(l, `What changes in “${r.base.name}” if ${set}`, `Qué cambia en “${r.base.name}” si ${set}`)
    : t(l, `What changes if “${r.base.name}” becomes “${r.target.name}”${set ? ` with ${set}` : ''}`, `Qué cambia si “${r.base.name}” pasa a ser “${r.target.name}”${set ? ` con ${set}` : ''}`);
  out.push(p('bold', title));
  out.push(wrap(r.statement, width));
  out.push('');
  out.push(p('bold', t(l, 'Facts', 'Hechos')));
  if (r.changes.length === 0) out.push(p('gray', t(l, '  (no fact changes)', '  (ningún hecho cambia)')));
  for (const c of r.changes.slice(0, 30)) out.push(`  ${c.fact}: ${c.before ?? '∅'} → ${c.after ?? '∅'}`);
  if (r.experiments.length) {
    out.push('');
    out.push(p('bold', ui(l, 'experiments')));
    for (const e of r.experiments) {
      out.push(`  ${e.worse ? p('red', '▼') : p('green', '▲')} ${pad(e.id, 16)} ${statusLabel(l, e.before)} → ${p(STATUS_COLOR[e.after], statusLabel(l, e.after))}`);
      out.push(p('gray', wrap(e.reason, width, '      ')));
    }
  }
  if (r.claims.length) {
    out.push('');
    out.push(p('bold', ui(l, 'claims')));
    for (const c of r.claims) {
      out.push(`  ${c.worse ? p('red', '▼') : p('green', '▲')} “${c.text}”: ${verdictLabel(l, c.before)} ${pct(c.beforeSupport)} → ${p(VERDICT_COLOR[c.after], `${verdictLabel(l, c.after)} ${pct(c.afterSupport)}`)}${c.usedIn.length ? p('gray', ` · ${ui(l, 'usedIn')}: ${c.usedIn.join(', ')}`) : ''}`);
    }
  }
  if (r.cells.length) {
    out.push('');
    for (const c of r.cells) out.push(`  ${c.defense}: ${t(l, `${c.lost} demonstrated combinations lost, ${c.gained} gained`, `${c.lost} combinaciones demostradas perdidas, ${c.gained} ganadas`)}`);
  }
  if (r.retest.length) {
    out.push('');
    out.push(`${p('bold', t(l, 'Re-run after the change:', 'Repetir después del cambio:'))} ${r.retest.join(', ')}`);
  }
  return `${out.join('\n')}\n`;
}
