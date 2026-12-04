// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * "Can I reuse this result here?" and "what does this change invalidate?".
 *
 * Reuse compares a past experiment (or a claim) with a target environment — another environment of the lab, the
 * current one with some facts changed, or both — and answers with the exact conditions under which the result
 * was demonstrated. Impact runs the whole memory under the current and the target environment and lists what a
 * change would invalidate before it is made.
 */
import { CURRENT_STATUSES } from './catalog.js';
import { evaluateLab, type EvaluateOptions } from './evaluate.js';
import { ModelError } from './errors.js';
import { describeExpectation } from './facts.js';
import { reproLabel, statusLabel, verdictLabel } from './i18n.js';
import type { ClaimAudit, ClaimVerdict, Conditions, ExperimentValidity, FactChange, Facts, Lang, LabModel, Result, ReuseVerdict, ValidityStatus } from './types.js';
import { closest, listJoin } from './util.js';

const t = (l: Lang, en: string, es: string): string => (l === 'es' ? es : en);

export interface ReuseTarget extends EvaluateOptions {
  /** Environment of the lab to compare with (default: the current one). */
  environment?: string;
}

export interface ValidityEnvelope {
  defense: string;
  threat?: string;
  technique?: string;
  date: string;
  result: Result;
  conditions: Conditions;
  snapshot: Facts;
  assumptions: string[];
  limitations: string[];
  reproducibility: string;
}

export interface ReuseReport {
  kind: 'experiment' | 'claim';
  id: string;
  lang: Lang;
  asOf: string;
  target: { environment: string; name: string; overrides: Facts };
  verdict: ReuseVerdict;
  reasons: string[];
  statement: string;
  validity?: ExperimentValidity;
  envelope?: ValidityEnvelope;
  before?: ClaimAudit;
  after?: ClaimAudit;
}

const arrow = (c: FactChange): string => `${c.fact}: ${c.before ?? '∅'} → ${c.after ?? '∅'}`;

function reasonsOf(v: ExperimentValidity, l: Lang, result: Result, repro: string): string[] {
  const out: string[] = [];
  for (const c of v.invalidated) out.push(t(l, `declared invalidating change — ${arrow(c)} (rule “${c.declared}”${c.reason ? `: ${c.reason}` : ''})`, `cambio invalidante declarado — ${arrow(c)} (regla “${c.declared}”${c.reason ? `: ${c.reason}` : ''})`));
  for (const b of v.brokenAssumptions) out.push(t(l, `assumption no longer true — “${b.text}” (${b.fact} = ${b.actual ?? '∅'}, expected ${b.expected})`, `supuesto que ya no se cumple — “${b.text}” (${b.fact} = ${b.actual ?? '∅'}, se esperaba ${b.expected})`));
  if (v.status === 'context-lost') out.push(t(l, 'no environment was recorded, so nothing can be compared', 'no se registró el entorno, así que no hay nada que comparar'));
  if (v.expiredOn) out.push(t(l, `expired on ${v.expiredOn} (${v.ageDays} days old, window ${v.window})`, `venció el ${v.expiredOn} (${v.ageDays} días, vigencia ${v.window})`));
  for (const c of v.drift) out.push(t(l, `undeclared change — ${arrow(c)} (nobody said whether it matters)`, `cambio no declarado — ${arrow(c)} (nadie dijo si importa)`));
  for (const u of v.unknown) out.push(t(l, `cannot compare ${u}: missing in the record or in the target`, `no se puede comparar ${u}: falta en el registro o en el destino`));
  if (v.supersededBy) out.push(t(l, `superseded by ${v.supersededBy}: use that one`, `reemplazado por ${v.supersededBy}: usa ese`));
  if (result === 'inconclusive') out.push(t(l, 'the experiment itself was inconclusive', 'el experimento mismo fue no concluyente'));
  if (v.confidence > 0 && v.confidence < 0.5) out.push(t(l, `low confidence (${Math.round(v.confidence * 100)}%, reproducibility ${repro})`, `confianza baja (${Math.round(v.confidence * 100)}%, reproducibilidad ${repro})`));
  return out;
}

function verdictFor(status: ValidityStatus, result: Result): ReuseVerdict {
  if (status === 'valid') return result === 'inconclusive' ? 'caution' : 'reusable';
  if (status === 'drifted' || status === 'expired') return 'caution';
  return 'not-reusable';
}

export function reuseExperiment(model: LabModel, id: string, target: ReuseTarget = {}): ReuseReport {
  const exp = model.experiments.find((e) => e.id === id);
  if (!exp) {
    const hint = closest(id, model.experiments.map((e) => e.id));
    throw new ModelError([{ message: `unknown experiment "${id}"${hint ? ` (did you mean "${hint}"?)` : ''}` }]);
  }
  const state = evaluateLab(model, target);
  const l = state.lang;
  const v = state.validity.get(id) as ExperimentValidity;
  const verdict = verdictFor(v.status, exp.result);
  const conditions: Conditions = {};
  for (const c of exp.cases) for (const [d, vals] of Object.entries(c.conditions)) conditions[d] = [...new Set([...(conditions[d] ?? []), ...vals])];
  const envelope: ValidityEnvelope = {
    defense: exp.defense,
    ...(exp.threat ? { threat: exp.threat } : {}),
    ...(exp.technique ? { technique: exp.technique } : {}),
    date: exp.date,
    result: exp.result,
    conditions,
    snapshot: exp.snapshot,
    assumptions: exp.assumptions.map((a) => (a.fact && a.expect ? `${a.text} (${a.fact} ${describeExpectation(a.expect)})` : a.text)),
    limitations: exp.limitations,
    reproducibility: reproLabel(l, exp.reproducibility.level),
  };
  const reasons = reasonsOf(v, l, exp.result, envelope.reproducibility);
  const where = `“${state.environment.name}”${target.overrides && Object.keys(target.overrides).length ? t(l, ' with the changes given', ' con los cambios indicados') : ''}`;
  let statement: string;
  if (verdict === 'reusable') statement = t(l, `${id} can be reused in ${where}: everything it recorded still holds. It only speaks about the conditions below.`, `${id} se puede reutilizar en ${where}: todo lo que registró se mantiene. Solo habla de las condiciones de abajo.`);
  else if (verdict === 'caution') statement = t(l, `${id} can only be reused in ${where} with caution: ${statusLabel(l, v.status)}.`, `${id} solo se puede reutilizar en ${where} con cautela: ${statusLabel(l, v.status)}.`);
  else statement = t(l, `${id} cannot be reused in ${where}: ${v.summary.replace(/\.$/, '').replace(/^\w/, (c) => c.toLowerCase())}.`, `${id} no se puede reutilizar en ${where}: ${v.summary.replace(/\.$/, '').replace(/^\w/, (c) => c.toLowerCase())}.`);
  return {
    kind: 'experiment',
    id,
    lang: l,
    asOf: state.asOf,
    target: { environment: state.environment.id, name: state.environment.name, overrides: target.overrides ?? {} },
    verdict,
    reasons,
    statement,
    validity: v,
    envelope,
  };
}

export function reuseClaim(model: LabModel, id: string, target: ReuseTarget = {}): ReuseReport {
  const claim = model.claims.find((c) => c.id === id);
  if (!claim) {
    const hint = closest(id, model.claims.map((c) => c.id));
    throw new ModelError([{ message: `unknown claim "${id}"${hint ? ` (did you mean "${hint}"?)` : ''}` }]);
  }
  const base = evaluateLab(model, { ...(target.lang ? { lang: target.lang } : {}), ...(target.asOf ? { asOf: target.asOf } : {}) });
  const state = evaluateLab(model, target);
  const l = state.lang;
  const before = base.claims.find((c) => c.id === id) as ClaimAudit;
  const after = state.claims.find((c) => c.id === id) as ClaimAudit;
  const verdict: ReuseVerdict = after.verdict === 'supported' ? 'reusable' : after.verdict === 'weak' || after.verdict === 'overreaching' ? 'caution' : 'not-reusable';
  const reasons = after.gaps.map((g) => g.text);
  const where = `“${state.environment.name}”`;
  const statement = t(
    l,
    `In ${where} the claim is ${verdictLabel(l, after.verdict).toLowerCase()} (${Math.round(after.support * 100)}% demonstrated; ${verdictLabel(l, before.verdict).toLowerCase()}, ${Math.round(before.support * 100)}% in “${base.environment.name}”).`,
    `En ${where} la conclusión queda ${verdictLabel(l, after.verdict).toLowerCase()} (${Math.round(after.support * 100)}% demostrada; ${verdictLabel(l, before.verdict).toLowerCase()}, ${Math.round(before.support * 100)}% en “${base.environment.name}”).`,
  );
  return {
    kind: 'claim',
    id,
    lang: l,
    asOf: state.asOf,
    target: { environment: state.environment.id, name: state.environment.name, overrides: target.overrides ?? {} },
    verdict,
    reasons,
    statement,
    before,
    after,
  };
}

// ───────────────────────────── Impact ─────────────────────────────

const STATUS_RANK: Record<ValidityStatus, number> = { valid: 0, drifted: 1, expired: 2, 'context-lost': 3, invalidated: 4, superseded: 5 };
const VERDICT_RANK: Record<ClaimVerdict, number> = { supported: 0, weak: 1, overreaching: 2, stale: 3, unsupported: 4, contradicted: 5 };

export interface ImpactReport {
  lang: Lang;
  asOf: string;
  base: { environment: string; name: string };
  target: { environment: string; name: string; overrides: Facts };
  changes: FactChange[];
  experiments: { id: string; defense: string; before: ValidityStatus; after: ValidityStatus; worse: boolean; reason: string }[];
  claims: { id: string; text: string; before: ClaimVerdict; after: ClaimVerdict; beforeSupport: number; afterSupport: number; usedIn: string[]; worse: boolean }[];
  cells: { defense: string; lost: number; gained: number }[];
  /** Experiments to repeat after the change: they backed a claim and stop counting. */
  retest: string[];
  statement: string;
}

export function impact(model: LabModel, target: ReuseTarget, base: EvaluateOptions = {}): ImpactReport {
  const before = evaluateLab(model, { ...base, ...(target.lang ? { lang: target.lang } : {}), ...(target.asOf ? { asOf: target.asOf } : {}) });
  const after = evaluateLab(model, target);
  const l = after.lang;
  const changes: FactChange[] = [];
  for (const fact of [...new Set([...Object.keys(before.facts), ...Object.keys(after.facts)])].sort()) {
    const b = before.facts[fact];
    const a = after.facts[fact];
    if (b !== a) changes.push({ fact, ...(b !== undefined ? { before: b } : {}), ...(a !== undefined ? { after: a } : {}) });
  }
  const experiments: ImpactReport['experiments'] = [];
  for (const exp of model.experiments) {
    const vb = before.validity.get(exp.id) as ExperimentValidity;
    const va = after.validity.get(exp.id) as ExperimentValidity;
    if (vb.status === va.status) continue;
    experiments.push({ id: exp.id, defense: exp.defense, before: vb.status, after: va.status, worse: STATUS_RANK[va.status] > STATUS_RANK[vb.status], reason: va.summary });
  }
  const claims: ImpactReport['claims'] = [];
  for (const cb of before.claims) {
    const ca = after.claims.find((c) => c.id === cb.id);
    if (!ca || (ca.verdict === cb.verdict && Math.abs(ca.support - cb.support) < 1e-9)) continue;
    claims.push({ id: cb.id, text: cb.text, before: cb.verdict, after: ca.verdict, beforeSupport: cb.support, afterSupport: ca.support, usedIn: cb.usedIn, worse: VERDICT_RANK[ca.verdict] > VERDICT_RANK[cb.verdict] || ca.support < cb.support });
  }
  const cells: ImpactReport['cells'] = [];
  for (const [id, mb] of before.maps) {
    const ma = after.maps.get(id);
    if (!ma) continue;
    let lost = 0;
    let gained = 0;
    mb.cells.forEach((c, i) => {
      const a = ma.cells[i];
      if (!a) return;
      if (c.state === 'held' && a.state !== 'held') lost += 1;
      if (c.state !== 'held' && a.state === 'held') gained += 1;
    });
    if (lost || gained) cells.push({ defense: id, lost, gained });
  }
  const backing = new Set(before.claims.flatMap((c) => c.backedBy));
  const retest = experiments.filter((e) => e.worse && CURRENT_STATUSES.has(e.before) && !CURRENT_STATUSES.has(e.after) && backing.has(e.id)).map((e) => e.id);
  const worseClaims = claims.filter((c) => c.worse);
  const lostExperiments = experiments.filter((e) => e.worse);
  let statement: string;
  if (lostExperiments.length === 0 && worseClaims.length === 0) {
    statement = t(l, 'This change invalidates nothing the lab remembers.', 'Este cambio no invalida nada de lo que el laboratorio recuerda.');
  } else {
    statement = t(
      l,
      `This change would invalidate or weaken ${lostExperiments.length} experiment${lostExperiments.length === 1 ? '' : 's'} and ${worseClaims.length} claim${worseClaims.length === 1 ? '' : 's'}${worseClaims.some((c) => c.usedIn.length) ? ` reused in ${listJoin([...new Set(worseClaims.flatMap((c) => c.usedIn))], 'and')}` : ''}.`,
      `Este cambio invalidaría o debilitaría ${lostExperiments.length} experimento${lostExperiments.length === 1 ? '' : 's'} y ${worseClaims.length} conclusi${worseClaims.length === 1 ? 'ón' : 'ones'}${worseClaims.some((c) => c.usedIn.length) ? ` reutilizada${worseClaims.length === 1 ? '' : 's'} en ${listJoin([...new Set(worseClaims.flatMap((c) => c.usedIn))], 'y')}` : ''}.`,
    );
    if (retest.length) statement += t(l, ` Re-run ${listJoin(retest, 'and')} after it.`, ` Repite ${listJoin(retest, 'y')} después del cambio.`);
  }
  return {
    lang: l,
    asOf: after.asOf,
    base: { environment: before.environment.id, name: before.environment.name },
    target: { environment: after.environment.id, name: after.environment.name, overrides: target.overrides ?? {} },
    changes,
    experiments,
    claims,
    cells,
    retest,
    statement,
  };
}
