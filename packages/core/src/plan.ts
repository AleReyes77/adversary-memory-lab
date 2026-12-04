// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * Next experiments, chosen from memory:
 *
 * 1. Re-runs of experiments that no longer count, ranked by how many claimed combinations they would restore.
 * 2. Contradictions to resolve (record more context and repeat).
 * 3. New experiments that cover the condition pairs nobody tested, picked greedily (a pairwise test design)
 *    inside the scope of the claims. Candidates that share values with learned failure conditions are preferred:
 *    memory-guided probing near known failures.
 */
import { CRITICALITY_WEIGHT, REPRO_FACTOR } from './catalog.js';
import { claimScope, scopeCells } from './claims.js';
import { cellHasUnit, cellKey, covers, type Observation, unitCovered, units } from './conditions.js';
import type { Cell, Claim, DefenseMap, ExperimentValidity, Lang, LabModel, Lesson, NextStep } from './types.js';
import { listJoin } from './util.js';

const t = (l: Lang, en: string, es: string): string => (l === 'es' ? es : en);

/** How many new experiments to propose per defense and threat. */
export const NEW_PER_THREAT = 6;

/** Repeating a known experiment restores evidence at a known cost: it ranks above a new one of equal gain. */
export const RERUN_WEIGHT = 1.5;

interface Scoped {
  claims: Claim[];
  /** Cell key → claims whose scope contains it. */
  cellClaims: Map<string, Claim[]>;
  cells: Cell[];
}

function scopedCells(model: LabModel, map: DefenseMap, obs: Observation[]): Scoped {
  const claims = model.claims.filter((c) => c.defense === map.id);
  const cellClaims = new Map<string, Claim[]>();
  const cells = new Map<string, Cell>();
  if (claims.length === 0) {
    for (const c of map.cells) cells.set(cellKey(c.threat, c.values), c);
  }
  for (const claim of claims) {
    for (const cell of scopeCells(claimScope(claim, map, model), map, obs)) {
      const key = cellKey(cell.threat, cell.values);
      cells.set(key, cell);
      cellClaims.set(key, [...(cellClaims.get(key) ?? []), claim]);
    }
  }
  return { claims, cellClaims, cells: [...cells.values()] };
}

const weightOf = (claims: Claim[]): number => 1 + claims.length + claims.reduce((s, c) => s + c.usedIn.length, 0);

export function plan(
  model: LabModel,
  maps: Map<string, DefenseMap>,
  obsByDefense: Map<string, Observation[]>,
  validity: Map<string, ExperimentValidity>,
  lessons: Lesson[],
  l: Lang,
): NextStep[] {
  const steps: NextStep[] = [];

  for (const defense of model.defenses) {
    const map = maps.get(defense.id);
    if (!map) continue;
    const obs = obsByDefense.get(defense.id) ?? [];
    const crit = CRITICALITY_WEIGHT[defense.criticality];
    const scoped = scopedCells(model, map, obs);
    const claimsOf = (cells: Cell[]): Claim[] => [...new Set(cells.flatMap((c) => scoped.cellClaims.get(cellKey(c.threat, c.values)) ?? []))];

    // 1. Re-runs.
    const planned = new Set<string>();
    for (const exp of model.experiments.filter((e) => e.defense === defense.id)) {
      const v = validity.get(exp.id);
      if (!v || v.status === 'valid' || v.status === 'superseded') continue;
      const restored = scoped.cells.filter((c) => {
        if (!c.experiments.includes(exp.id)) return false;
        if (v.status === 'drifted') return c.state === 'held' && c.experiments[0] === exp.id && !obs.some((o) => o.status === 'valid' && covers(o, c.threat, map.dims, c.values));
        // Only the newest experiment behind an outdated combination is worth repeating.
        return (c.state === 'outdated-held' || c.state === 'outdated-failed') && c.experiments[0] === exp.id;
      });
      if (restored.length === 0) continue;
      for (const c of restored) planned.add(cellKey(c.threat, c.values));
      const claims = claimsOf(restored);
      const effort = REPRO_FACTOR[exp.reproducibility.level];
      const changes = [...v.invalidated.map((c) => `${c.fact} ${c.before ?? '∅'} → ${c.after ?? '∅'}`), ...v.drift.map((c) => `${c.fact} ${c.before ?? '∅'} → ${c.after ?? '∅'}`)].slice(0, 3);
      const how = exp.reproducibility.script ? ` (${exp.reproducibility.script})` : '';
      steps.push({
        kind: 'rerun',
        defense: defense.id,
        ...(exp.threat ? { threat: exp.threat } : {}),
        title: t(l, `Re-run ${exp.id}${exp.title ? ` — ${exp.title}` : ''}`, `Repetir ${exp.id}${exp.title ? ` — ${exp.title}` : ''}`),
        action:
          t(l, `Repeat it${how} under the current environment`, `Repítelo${how} en el entorno actual`) +
          (changes.length ? t(l, `, where ${listJoin(changes, 'and')}`, `, donde ${listJoin(changes, 'y')}`) : '') +
          t(l, ', and record the new snapshot.', ', y registra el nuevo contexto.'),
        experiment: exp.id,
        claims: claims.map((c) => c.id),
        gain: restored.length,
        score: crit * weightOf(claims) * restored.length * effort * RERUN_WEIGHT,
        reason: v.summary,
      });
    }

    // 2. Contradictions.
    const contradictory = scoped.cells.filter((c) => c.state === 'contradictory');
    const byExperiments = new Map<string, Cell[]>();
    for (const c of contradictory) {
      const key = [...c.experiments].sort().join(',');
      byExperiments.set(key, [...(byExperiments.get(key) ?? []), c]);
    }
    for (const [key, cells] of byExperiments) {
      const claims = claimsOf(cells);
      steps.push({
        kind: 'resolve',
        defense: defense.id,
        threat: (cells[0] as Cell).threat,
        title: t(l, `Resolve the contradiction between ${key.split(',').join(' and ')}`, `Resolver la contradicción entre ${key.split(',').join(' y ')}`),
        action: t(
          l,
          'Repeat both under the same conditions recording everything that could differ (input data, configuration, timing, who ran it) until one variable explains the difference.',
          'Repite ambos en las mismas condiciones registrando todo lo que podría diferir (datos de entrada, configuración, tiempos, quién lo ejecuta) hasta que una variable explique la diferencia.',
        ),
        claims: claims.map((c) => c.id),
        gain: cells.length,
        score: crit * weightOf(claims) * cells.length * 1.5,
        reason: t(l, 'Identical recorded conditions gave different results.', 'Condiciones registradas idénticas dieron resultados distintos.'),
      });
    }

    // 3. New experiments: greedy pairwise cover of the scope, steered by the memory of past failures.
    const failing = lessons.filter((x) => x.defense === defense.id && (x.kind === 'condition' || x.kind === 'interaction'));
    const current = obs.filter((o) => o.current);
    for (const threat of map.threats) {
      const cells = scoped.cells.filter((c) => c.threat === threat);
      if (cells.length === 0) continue;
      // Condition values under which this defense has ever failed (outdated experiments included: they are memory).
      const failedValues = new Set<string>();
      for (const o of obs) {
        if (o.threat !== threat || (o.result !== 'failed' && o.result !== 'partial')) continue;
        map.dims.forEach((d, i) => {
          for (const v of o.case.conditions[d] ?? []) failedValues.add(`${i}=${v}`);
        });
      }
      const near = (values: string[]): number => {
        let bonus = 0;
        map.dims.forEach((d, i) => {
          if (failedValues.has(`${i}=${values[i]}`)) bonus += 0.5;
          if (failing.some((x) => x.conditions?.[d] === values[i])) bonus += 0.5;
        });
        return bonus;
      };
      const plannedCells = cells.filter((c) => planned.has(cellKey(c.threat, c.values)));
      // Scope value lists for this threat.
      const valueLists = map.dims.map((_, i) => [...new Set(cells.map((c) => c.values[i] as string))]);
      const open = units(threat, map.dims, valueLists).filter((u) => !current.some((o) => unitCovered(o, threat, map.dims, u)) && !plannedCells.some((c) => cellHasUnit(c.values, u)));
      const candidates = cells.filter((c) => !planned.has(cellKey(c.threat, c.values)) && (c.state === 'untested' || c.state === 'outdated-held' || c.state === 'outdated-failed' || c.state === 'inconclusive'));
      let picks = 0;
      while (open.length > 0 && picks < NEW_PER_THREAT && candidates.length > 0) {
        let best: Cell | undefined;
        let bestGain = 0;
        let bestBonus = 0;
        for (const c of candidates) {
          const gain = open.filter((u) => cellHasUnit(c.values, u)).length;
          const bonus = near(c.values);
          if (gain + bonus > bestGain + bestBonus) {
            best = c;
            bestGain = gain;
            bestBonus = bonus;
          }
        }
        if (!best || bestGain === 0) break;
        const chosen = best;
        for (let k = open.length - 1; k >= 0; k--) if (cellHasUnit(chosen.values, open[k] as (typeof open)[number])) open.splice(k, 1);
        candidates.splice(candidates.indexOf(chosen), 1);
        picks += 1;
        const conditions = Object.fromEntries(map.dims.map((d, i) => [d, chosen.values[i] as string]));
        const claims = claimsOf([chosen]);
        const desc = map.dims.map((d, i) => `${d}=${chosen.values[i]}`).join(', ');
        steps.push({
          kind: bestBonus > 0 ? 'probe' : 'new',
          defense: defense.id,
          threat,
          title: t(l, `Test ${defense.name} against ${threat === '*' ? 'its threat' : threat}${desc ? ` with ${desc}` : ''}`, `Probar ${defense.name} contra ${threat === '*' ? 'su amenaza' : threat}${desc ? ` con ${desc}` : ''}`),
          action: t(
            l,
            `Run a new experiment with exactly these conditions and record its snapshot (adversary-memory record or run). It covers ${bestGain} untested ${map.dims.length >= 2 ? 'condition pair' : map.dims.length === 1 ? 'condition value' : 'threat'}${bestGain === 1 ? '' : 's'}.`,
            `Ejecuta un experimento nuevo con exactamente estas condiciones y registra su contexto (adversary-memory record o run). Cubre ${bestGain} ${map.dims.length >= 2 ? 'par' : map.dims.length === 1 ? 'valor' : 'amenaza'}${bestGain === 1 ? '' : map.dims.length >= 2 ? 'es' : 's'} de condiciones sin probar.`,
          ),
          conditions,
          claims: claims.map((c) => c.id),
          gain: bestGain,
          score: crit * weightOf(claims) * (bestGain + bestBonus) * 0.8,
          reason:
            bestBonus > 0
              ? t(l, 'Probe: it shares conditions with past failures of this defense.', 'Sondeo: comparte condiciones con fallas pasadas de esta defensa.')
              : t(l, 'Nobody has tested these conditions together.', 'Nadie probó estas condiciones juntas.'),
        });
      }
    }
  }
  return steps.sort((a, b) => b.score - a.score || a.title.localeCompare(b.title));
}

