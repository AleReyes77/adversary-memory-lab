// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * Judges one experiment against an environment and a date: is its conclusion still true *here and now*?
 *
 * The order of the checks is the order of their weight: an explicit replacement, a declared invalidating change
 * or a false assumption, a missing context, an expired window, and finally undeclared drift. The confidence is a
 * product of transparent factors (status, age, reproducibility, evidence), each reported with its value.
 */
import { AGING, DRIFT_FLOOR, DRIFT_STEP, EVIDENCE_FACTOR, FLAKY_FACTOR, REPRO_FACTOR, STATUS_BASE } from './catalog.js';
import { checkAssumptions, checkInvalidators, drift } from './facts.js';
import { reproLabel, statusLabel } from './i18n.js';
import type { Defense, Experiment, ExperimentValidity, Facts, Factor, Lang, LabModel, ValidityStatus } from './types.js';
import { daysBetween, listJoin, parseDate, round } from './util.js';

const t = (l: Lang, en: string, es: string): string => (l === 'es' ? es : en);

function addDays(date: string, days: number): string {
  const ms = parseDate(date);
  if (ms === undefined) return date;
  return new Date(ms + days * 86_400_000).toISOString().slice(0, 10);
}

/** Validity window of an experiment in days. */
export function windowOf(exp: Experiment, defense: Defense | undefined, model: LabModel): number {
  return exp.validFor ?? defense?.validFor ?? model.policy.validFor;
}

const change = (before: string | undefined, after: string | undefined, l: Lang): string =>
  `${before ?? t(l, '(absent)', '(ausente)')} → ${after ?? t(l, '(absent)', '(ausente)')}`;

export interface JudgeInput {
  exp: Experiment;
  defense: Defense | undefined;
  model: LabModel;
  facts: Facts;
  asOf: string;
  lang: Lang;
  supersededBy?: string;
}

export function judgeExperiment({ exp, defense, model, facts, asOf, lang: l, supersededBy }: JudgeInput): ExperimentValidity {
  const age = Math.max(0, daysBetween(exp.date, asOf) ?? 0);
  const window = windowOf(exp, defense, model);
  const expiry = exp.validUntil ?? addDays(exp.date, window);
  const expired = (parseDate(asOf) ?? 0) > (parseDate(expiry) ?? Number.POSITIVE_INFINITY);
  const snapshotEmpty = Object.keys(exp.snapshot).length === 0;

  const inv = checkInvalidators(exp.invalidatedBy, exp.snapshot, facts);
  const asm = checkAssumptions(exp.assumptions, facts);
  const dr = snapshotEmpty ? { changes: [], unknown: [] } : drift(exp.snapshot, facts, exp.invalidatedBy);
  const unknown = snapshotEmpty ? [] : [...new Set([...inv.unknown, ...asm.unknown, ...dr.unknown])];

  let status: ValidityStatus;
  if (supersededBy) status = 'superseded';
  else if (inv.triggered.length > 0 || asm.broken.length > 0) status = 'invalidated';
  else if (snapshotEmpty) status = 'context-lost';
  else if (expired) status = 'expired';
  else if (dr.changes.length > 0 || unknown.length > 0) status = 'drifted';
  else status = 'valid';

  const factors: Factor[] = [];
  let base = STATUS_BASE[status];
  if (status === 'drifted') base = Math.max(DRIFT_FLOOR, STATUS_BASE.drifted * DRIFT_STEP ** Math.max(0, dr.changes.length + unknown.length - 1));
  factors.push({ label: `${t(l, 'status', 'estado')} ${statusLabel(l, status)}`, value: round(base) });
  if (status === 'valid' || status === 'drifted') {
    const fresh = 1 - AGING * Math.min(1, age / Math.max(1, window));
    factors.push({ label: t(l, `age ${age}/${window} days`, `antigüedad ${age}/${window} días`), value: round(fresh) });
  }
  const repro = REPRO_FACTOR[exp.reproducibility.level] * (exp.reproducibility.consistent === false ? FLAKY_FACTOR : 1);
  factors.push({
    label: `${t(l, 'reproducibility', 'reproducibilidad')} ${reproLabel(l, exp.reproducibility.level)}${exp.reproducibility.consistent === false ? t(l, ', inconsistent reruns', ', repeticiones inconsistentes') : ''}`,
    value: round(repro),
  });
  const ev = exp.evidence.length === 0 ? EVIDENCE_FACTOR.none : exp.evidence.every((e) => e.sha256) ? EVIDENCE_FACTOR.hashed : EVIDENCE_FACTOR.unhashed;
  factors.push({
    label: exp.evidence.length === 0 ? t(l, 'no evidence', 'sin evidencia') : exp.evidence.every((e) => e.sha256) ? t(l, 'evidence with hash', 'evidencia con hash') : t(l, 'evidence without hash', 'evidencia sin hash'),
    value: ev,
  });
  const confidence = status === 'invalidated' || status === 'superseded' ? 0 : round(factors.reduce((p, f) => p * f.value, 1));

  let summary: string;
  switch (status) {
    case 'superseded':
      summary = t(l, `Superseded by ${supersededBy}.`, `Reemplazado por ${supersededBy}.`);
      break;
    case 'invalidated': {
      const parts = inv.triggered.slice(0, 3).map((c) => `${c.fact} ${change(c.before, c.after, l)}`);
      const broken = asm.broken.slice(0, 2).map((b) => t(l, `assumption “${b.text}” is false now (${b.fact} = ${b.actual ?? '?'}, expected ${b.expected})`, `el supuesto “${b.text}” ya no se cumple (${b.fact} = ${b.actual ?? '?'}, se esperaba ${b.expected})`));
      summary = t(l, 'Invalidated: ', 'Invalidado: ') + listJoin([...parts, ...broken], t(l, 'and', 'y')) + '.';
      break;
    }
    case 'context-lost':
      summary = t(l, 'No environment was recorded when it ran: nobody can tell whether it still applies.', 'No se registró el entorno cuando se ejecutó: nadie puede saber si todavía aplica.');
      break;
    case 'expired':
      summary = t(l, `Expired on ${expiry} (${age} days old, window ${window}).`, `Venció el ${expiry} (${age} días, vigencia ${window}).`);
      break;
    case 'drifted': {
      const parts = dr.changes.slice(0, 3).map((c) => `${c.fact} ${change(c.before, c.after, l)}`);
      if (parts.length > 0) {
        summary = t(l, 'Changed since it ran, and nobody declared whether it matters: ', 'Cambió desde que se ejecutó y nadie declaró si importa: ') + listJoin(parts, t(l, 'and', 'y')) + (dr.changes.length > 3 ? ` (+${dr.changes.length - 3})` : '') + '.';
      } else {
        summary = t(l, `Cannot be checked: the environment does not tell ${listJoin(unknown.slice(0, 3), 'or')}.`, `No se puede comprobar: el entorno no informa ${listJoin(unknown.slice(0, 3), 'ni')}.`);
      }
      break;
    }
    case 'valid':
      summary = t(l, `Still valid: nothing it recorded has changed (${age} of ${window} days).`, `Sigue vigente: nada de lo que registró ha cambiado (${age} de ${window} días).`);
      break;
  }

  return {
    id: exp.id,
    defense: exp.defense,
    date: exp.date,
    result: exp.result,
    status,
    confidence,
    factors,
    invalidated: inv.triggered,
    brokenAssumptions: asm.broken,
    drift: dr.changes,
    unknown,
    ageDays: age,
    window,
    ...(expired ? { expiredOn: expiry } : {}),
    ...(supersededBy ? { supersededBy } : {}),
    summary,
  };
}

/** Which experiment replaces which (the newest replacement wins). */
export function supersessions(model: LabModel): Map<string, string> {
  const out = new Map<string, string>();
  for (const e of model.experiments) for (const s of e.supersedes) out.set(s, e.id);
  return out;
}
