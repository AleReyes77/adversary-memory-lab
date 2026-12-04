// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * The condition map: for every defense, every combination of threat and condition values, and what the memory
 * says about it today. An experiment only speaks about the combinations it recorded — a condition it did not
 * write down is a condition it cannot vouch for.
 */
import { CELL_STATES, CURRENT_STATUSES } from './catalog.js';
import { defenseThreats, effectiveThreat, relevantDims } from './model.js';
import type { Case, Cell, CellState, Defense, DefenseMap, Experiment, ExperimentValidity, Facts, LabModel, Result, TimelineEntry, ValidityStatus } from './types.js';

/** One case of one experiment, with its validity. */
export interface Observation {
  exp: Experiment;
  case: Case;
  threat: string | undefined;
  result: Result;
  status: ValidityStatus;
  confidence: number;
  current: boolean;
  date: string;
}

export function observations(model: LabModel, validity: Map<string, ExperimentValidity>): Map<string, Observation[]> {
  const byDefense = new Map<string, Observation[]>();
  const defenses = new Map(model.defenses.map((d) => [d.id, d]));
  for (const exp of model.experiments) {
    const v = validity.get(exp.id);
    if (!v || v.status === 'superseded') continue;
    const threat = effectiveThreat(exp, defenses.get(exp.defense));
    const list = byDefense.get(exp.defense) ?? [];
    for (const c of exp.cases) {
      list.push({ exp, case: c, threat, result: c.result, status: v.status, confidence: v.confidence, current: CURRENT_STATUSES.has(v.status), date: exp.date });
    }
    byDefense.set(exp.defense, list);
  }
  return byDefense;
}

/** Does an observation speak about this combination? */
export function covers(o: Observation, threat: string, dims: string[], values: string[]): boolean {
  if (o.threat !== threat) return false;
  for (let i = 0; i < dims.length; i++) {
    const recorded = o.case.conditions[dims[i] as string];
    if (!recorded || !recorded.includes(values[i] as string)) return false;
  }
  return true;
}

function sameContext(a: Facts, b: Facts): boolean {
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const k of keys) if (a[k] !== b[k]) return false;
  return true;
}

const newest = (list: Observation[]): Observation => list.reduce((best, o) => (o.date > best.date ? o : best));
const ids = (list: Observation[]): string[] => [...new Set(list.map((o) => o.exp.id))];
const maxConfidence = (list: Observation[]): number => list.reduce((m, o) => Math.max(m, o.confidence), 0);

/**
 * What the memory says about one combination, from the observations that cover it.
 *
 * When current observations disagree: if they were made under different recorded contexts, the newest one
 * speaks for the present; if their contexts are identical, the combination is contradictory — something that
 * matters is not being recorded.
 */
export function stateOf(covering: Observation[]): { state: CellState; confidence: number; experiments: string[] } {
  if (covering.length === 0) return { state: 'untested', confidence: 0, experiments: [] };
  const current = covering.filter((o) => o.current);
  const decisive = current.filter((o) => o.result !== 'inconclusive');
  if (decisive.length > 0) {
    const held = decisive.filter((o) => o.result === 'held');
    const bad = decisive.filter((o) => o.result !== 'held');
    if (held.length > 0 && bad.length > 0) {
      const h = newest(held);
      const b = newest(bad);
      if (h.date === b.date || sameContext(h.exp.snapshot, b.exp.snapshot)) {
        return { state: 'contradictory', confidence: maxConfidence(decisive), experiments: ids([...bad, ...held]) };
      }
      const winners = h.date > b.date ? held : bad;
      const others = h.date > b.date ? bad : held;
      const state: CellState = winners === held ? 'held' : winners.some((o) => o.result === 'failed') ? 'failed' : 'partial';
      return { state, confidence: maxConfidence(winners), experiments: [...ids(winners), ...ids(others)] };
    }
    if (bad.length > 0) return { state: bad.some((o) => o.result === 'failed') ? 'failed' : 'partial', confidence: maxConfidence(bad), experiments: ids(bad) };
    return { state: 'held', confidence: maxConfidence(held), experiments: ids(held) };
  }
  if (current.length > 0) return { state: 'inconclusive', confidence: maxConfidence(current), experiments: ids(current) };
  const past = covering.filter((o) => o.result !== 'inconclusive');
  if (past.length === 0) return { state: 'untested', confidence: 0, experiments: ids(covering) };
  const last = newest(past);
  return { state: last.result === 'held' ? 'outdated-held' : 'outdated-failed', confidence: maxConfidence(past), experiments: ids([last, ...past]) };
}

/** Every combination of values of the given dimensions. */
export function combinations(valueLists: string[][]): string[][] {
  let out: string[][] = [[]];
  for (const values of valueLists) {
    const next: string[][] = [];
    for (const prefix of out) for (const v of values) next.push([...prefix, v]);
    out = next;
  }
  return out;
}

export const PRESENT_STATES = new Set<CellState>(['held', 'failed', 'contradictory', 'partial', 'inconclusive']);

export function emptyCounts(): Record<CellState, number> {
  return Object.fromEntries(CELL_STATES.map((s) => [s, 0])) as Record<CellState, number>;
}

export const cellKey = (threat: string, values: string[]): string => `${threat}\u0000${values.join('\u0000')}`;

/** Coverage units: value pairs when a defense has two or more dimensions, single values with one, threats with none. */
export function units(threat: string, dims: string[], valueLists: string[][]): { key: string; dims: number[]; values: string[] }[] {
  const out: { key: string; dims: number[]; values: string[] }[] = [];
  if (dims.length >= 2) {
    for (let i = 0; i < dims.length; i++) {
      for (let j = i + 1; j < dims.length; j++) {
        for (const a of valueLists[i] ?? []) for (const b of valueLists[j] ?? []) out.push({ key: `${threat}|${i}=${a}|${j}=${b}`, dims: [i, j], values: [a, b] });
      }
    }
  } else if (dims.length === 1) {
    for (const a of valueLists[0] ?? []) out.push({ key: `${threat}|0=${a}`, dims: [0], values: [a] });
  } else out.push({ key: `${threat}|`, dims: [], values: [] });
  return out;
}

export function unitCovered(o: Observation, threat: string, dims: string[], unit: { dims: number[]; values: string[] }): boolean {
  if (o.threat !== threat) return false;
  return unit.dims.every((d, k) => o.case.conditions[dims[d] as string]?.includes(unit.values[k] as string) ?? false);
}

/** Does a cell contain a unit? */
export function cellHasUnit(values: string[], unit: { dims: number[]; values: string[] }): boolean {
  return unit.dims.every((d, k) => values[d] === unit.values[k]);
}

function describeCase(exp: Experiment, dims: string[]): string {
  const parts: string[] = [];
  for (const d of dims) {
    const vals = [...new Set(exp.cases.flatMap((c) => c.conditions[d] ?? []))];
    parts.push(`${d}=${vals.length ? vals.join('|') : '?'}`);
  }
  return parts.join(', ');
}

export function buildDefenseMap(model: LabModel, defense: Defense, obs: Observation[], validity: Map<string, ExperimentValidity>): DefenseMap {
  const dims = relevantDims(model, defense);
  const dimById = new Map(model.dimensions.map((d) => [d.id, d]));
  const valueLists = dims.map((d) => dimById.get(d)?.values ?? []);
  const threats = defenseThreats(model, defense);
  const cells: Cell[] = [];
  const counts = emptyCounts();
  for (const threat of threats) {
    for (const values of combinations(valueLists)) {
      const s = stateOf(obs.filter((o) => covers(o, threat, dims, values)));
      cells.push({ threat, values, state: s.state, confidence: s.confidence, experiments: s.experiments });
      counts[s.state] += 1;
    }
  }
  let covered = 0;
  let total = 0;
  const current = obs.filter((o) => o.current);
  for (const threat of threats) {
    for (const u of units(threat, dims, valueLists)) {
      total += 1;
      if (current.some((o) => unitCovered(o, threat, dims, u))) covered += 1;
    }
  }
  const present = cells.filter((c) => PRESENT_STATES.has(c.state)).length;
  const version = defense.component ? `${defense.component}.version` : undefined;
  const timeline: TimelineEntry[] = model.experiments
    .filter((e) => e.defense === defense.id)
    .map((e) => {
      const v = validity.get(e.id);
      const ver = version ? e.snapshot[version] : undefined;
      return { id: e.id, date: e.date, result: e.result, status: v?.status ?? 'valid', ...(ver ? { version: ver } : {}), conditions: describeCase(e, dims) };
    });
  return {
    id: defense.id,
    name: defense.name,
    criticality: defense.criticality,
    threats,
    dims,
    cells,
    counts,
    coverage: cells.length ? present / cells.length : 0,
    heldShare: cells.length ? counts.held / cells.length : 0,
    pairwise: { covered, total, ratio: total ? covered / total : 0, unit: dims.length >= 2 ? 'pair' : dims.length === 1 ? 'value' : 'threat' },
    timeline,
  };
}
