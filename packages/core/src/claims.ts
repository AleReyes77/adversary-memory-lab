// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * Claim audit: a claim ("the WAF blocks SQL injection") speaks about every combination of conditions in its
 * scope. A dimension the claim does not restrict means *every* value of it. The audit checks which of those
 * combinations are demonstrated today, and says exactly where the claim goes beyond its evidence.
 */
import { cellKey, combinations, covers, emptyCounts, type Observation, stateOf } from './conditions.js';
import type { Cell, Claim, ClaimAudit, ClaimGap, ClaimVerdict, DefenseMap, ExperimentValidity, Lang, LabModel } from './types.js';
import { listJoin, pct } from './util.js';

const t = (l: Lang, en: string, es: string): string => (l === 'es' ? es : en);

export interface ClaimScope {
  threats: string[];
  dims: string[];
  valueLists: string[][];
}

/** Threats and condition values a claim speaks about. */
export function claimScope(claim: Claim, map: DefenseMap, model: LabModel): ClaimScope {
  const dimById = new Map(model.dimensions.map((d) => [d.id, d]));
  const threats = claim.threats.length > 0 ? claim.threats : map.threats;
  const valueLists = map.dims.map((d) => claim.scope[d] ?? dimById.get(d)?.values ?? []);
  return { threats, dims: map.dims, valueLists };
}

/** Cells inside a scope, reusing the defense map and computing the ones it does not hold (other threats). */
export function scopeCells(scope: ClaimScope, map: DefenseMap, obs: Observation[]): Cell[] {
  const index = new Map(map.cells.map((c) => [cellKey(c.threat, c.values), c]));
  const out: Cell[] = [];
  for (const threat of scope.threats) {
    for (const values of combinations(scope.valueLists)) {
      const known = index.get(cellKey(threat, values));
      if (known) out.push(known);
      else {
        const s = stateOf(obs.filter((o) => covers(o, threat, scope.dims, values)));
        out.push({ threat, values, state: s.state, confidence: s.confidence, experiments: s.experiments });
      }
    }
  }
  return out;
}

const cond = (dims: string[], values: string[]): string => dims.map((d, i) => `${d}=${values[i]}`).join(', ');

export function auditClaim(
  claim: Claim,
  map: DefenseMap,
  obs: Observation[],
  model: LabModel,
  validity: Map<string, ExperimentValidity>,
  l: Lang,
): ClaimAudit {
  const scope = claimScope(claim, map, model);
  const cells = scopeCells(scope, map, obs);
  const counts = emptyCounts();
  for (const c of cells) counts[c.state] += 1;
  const n = cells.length;
  const held = cells.filter((c) => c.state === 'held');
  const minConfidence = held.length ? Math.min(...held.map((c) => c.confidence)) : 0;
  const bad = counts.failed + counts.partial + counts.contradictory;

  let verdict: ClaimVerdict;
  if (bad > 0) verdict = 'contradicted';
  else if (n > 0 && held.length === n) verdict = minConfidence < model.policy.minConfidence ? 'weak' : 'supported';
  else if (held.length === 0 && counts['outdated-held'] > 0) verdict = 'stale';
  else if (held.length === 0) verdict = 'unsupported';
  else verdict = 'overreaching';

  const gaps: ClaimGap[] = [];
  const multiThreat = scope.threats.length > 1;
  const label = (c: Cell): string => `${multiThreat ? `${c.threat}: ` : ''}${cond(scope.dims, c.values) || c.threat}`;

  // Failures and contradictions inside the scope.
  const failing = cells.filter((c) => c.state === 'failed' || c.state === 'partial');
  if (failing.length > 0) {
    const shown = failing.slice(0, 3).map((c) => `${label(c)} (${c.experiments[0] ?? '?'})`);
    gaps.push({ kind: 'failure', text: t(l, `Fails today under ${listJoin(shown, 'and')}${failing.length > 3 ? ` and ${failing.length - 3} more` : ''}.`, `Falla hoy con ${listJoin(shown, 'y')}${failing.length > 3 ? ` y ${failing.length - 3} más` : ''}.`) });
  }
  const contra = cells.filter((c) => c.state === 'contradictory');
  if (contra.length > 0) {
    gaps.push({ kind: 'contradiction', text: t(l, `Contradictory results under identical recorded conditions: ${label(contra[0] as Cell)} (${(contra[0] as Cell).experiments.join(', ')}).`, `Resultados contradictorios con condiciones registradas idénticas: ${label(contra[0] as Cell)} (${(contra[0] as Cell).experiments.join(', ')}).`) });
  }

  // Values never demonstrated, then pairs never demonstrated together.
  const valueGaps = new Set<string>();
  if (verdict !== 'supported' && verdict !== 'weak') {
    scope.dims.forEach((d, i) => {
      const missing = (scope.valueLists[i] ?? []).filter((v) => !held.some((c) => c.values[i] === v));
      if (missing.length === 0 || held.length === 0) return;
      for (const v of missing) valueGaps.add(`${i}=${v}`);
      gaps.push({ kind: 'value', text: t(l, `Never demonstrated with ${d}=${missing.join(' | ')}.`, `Nunca demostrado con ${d}=${missing.join(' | ')}.`) });
    });
    if (held.length > 0 && scope.dims.length >= 2) {
      const pairs: string[] = [];
      for (let i = 0; i < scope.dims.length; i++) {
        for (let j = i + 1; j < scope.dims.length; j++) {
          for (const a of scope.valueLists[i] ?? []) {
            if (valueGaps.has(`${i}=${a}`)) continue;
            for (const b of scope.valueLists[j] ?? []) {
              if (valueGaps.has(`${j}=${b}`)) continue;
              if (!held.some((c) => c.values[i] === a && c.values[j] === b)) pairs.push(`${scope.dims[i]}=${a} + ${scope.dims[j]}=${b}`);
            }
          }
        }
      }
      if (pairs.length > 0) {
        gaps.push({ kind: 'pair', text: t(l, `Never demonstrated together: ${pairs.slice(0, 4).join('; ')}${pairs.length > 4 ? ` (+${pairs.length - 4})` : ''}.`, `Nunca demostrado en conjunto: ${pairs.slice(0, 4).join('; ')}${pairs.length > 4 ? ` (+${pairs.length - 4})` : ''}.`) });
      }
    }
  }

  // Evidence that once backed the claim and no longer counts.
  const outdated = new Set<string>();
  // The newest experiment behind each outdated combination: the one a reader would quote.
  for (const c of cells) if ((c.state === 'outdated-held' || c.state === 'outdated-failed') && c.experiments[0]) outdated.add(c.experiments[0]);
  for (const id of [...outdated].slice(0, 4)) {
    const v = validity.get(id);
    if (v) gaps.push({ kind: 'outdated', text: `${id} ${t(l, 'no longer counts', 'ya no cuenta')}: ${v.summary}` });
  }

  // Only current experiments that held under a demonstrated combination back the claim.
  const backedBy = [...new Set(held.flatMap((c) => obs.filter((o) => o.current && o.result === 'held' && covers(o, c.threat, scope.dims, c.values)).map((o) => o.exp.id)))];
  const share = n ? held.length / n : 0;
  let statement: string;
  switch (verdict) {
    case 'supported':
      statement = t(l, `Demonstrated today for all ${n} condition combinations it speaks about (weakest evidence ${pct(minConfidence)}).`, `Demostrada hoy para las ${n} combinaciones de condiciones de las que habla (evidencia más débil ${pct(minConfidence)}).`);
      break;
    case 'weak':
      statement = t(l, `Demonstrated for all ${n} combinations, but the weakest evidence has only ${pct(minConfidence)} confidence (policy minimum ${pct(model.policy.minConfidence)}).`, `Demostrada para las ${n} combinaciones, pero la evidencia más débil solo tiene ${pct(minConfidence)} de confianza (mínimo de la política ${pct(model.policy.minConfidence)}).`);
      break;
    case 'overreaching':
      statement = t(l, `Only demonstrated for ${held.length} of the ${n} condition combinations it speaks about (${pct(share)}). The rest were never tested or their tests no longer apply.`, `Solo está demostrada para ${held.length} de las ${n} combinaciones de condiciones de las que habla (${pct(share)}). El resto nunca se probó o sus pruebas ya no aplican.`);
      break;
    case 'stale':
      statement = t(l, 'Every demonstration behind it is outdated: the defense held once, but not under today’s conditions.', 'Toda demostración que la respalda está obsoleta: la defensa resistió alguna vez, pero no en las condiciones de hoy.');
      break;
    case 'contradicted':
      statement = t(l, `Current experiments show the defense failing inside the claim’s scope (${bad} of ${n} combinations).`, `Experimentos vigentes muestran la defensa fallando dentro del alcance de la conclusión (${bad} de ${n} combinaciones).`);
      break;
    case 'unsupported':
      statement = t(l, `No current experiment demonstrates it under any of the ${n} combinations it speaks about.`, `Ningún experimento vigente la demuestra en ninguna de las ${n} combinaciones de las que habla.`);
      break;
  }
  if (claim.usedIn.length > 0 && verdict !== 'supported') {
    statement += t(l, ` It is being reused in: ${listJoin(claim.usedIn, 'and')}.`, ` Se está reutilizando en: ${listJoin(claim.usedIn, 'y')}.`);
  }

  return {
    id: claim.id,
    text: claim.text,
    defense: claim.defense,
    verdict,
    support: share,
    minConfidence,
    cells: n,
    counts,
    usedIn: claim.usedIn,
    backedBy,
    gaps,
    statement,
  };
}
