// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * Builds a new experiment record with its context captured from the environment, so that the conditions are
 * written down at the moment the experiment runs — not reconstructed months later.
 */
import { ModelError } from './errors.js';
import { captureFacts, withOverrides } from './facts.js';
import { pickEnvironment, relevantDims } from './model.js';
import type { Evidence, Facts, LabModel, Reproducibility, Result } from './types.js';
import { closest, today } from './util.js';

export interface RecordInput {
  id: string;
  defense: string;
  result: Result;
  date?: string;
  title?: string;
  threat?: string;
  technique?: string;
  by?: string;
  conditions: Record<string, string[]>;
  environment?: string;
  overrides?: Facts;
  inputs?: Record<string, string | number>;
  metrics?: Record<string, number>;
  evidence?: Evidence[];
  limitations?: string[];
  assumptions?: string[];
  reproducibility?: Reproducibility;
  notes?: string;
}

export interface RecordOutput {
  record: Record<string, unknown>;
  warnings: string[];
}

/** Fact prefixes worth capturing for a defense: its component, what it depends on and what invalidates it. */
export function capturePrefixes(model: LabModel, defenseId: string): string[] {
  const d = model.defenses.find((x) => x.id === defenseId);
  if (!d) return [];
  const prefixes = new Set<string>();
  if (d.component) prefixes.add(d.component);
  for (const p of d.dependsOn) prefixes.add(p);
  for (const inv of d.invalidatedBy) prefixes.add(inv.fact);
  return [...prefixes];
}

export function buildRecord(model: LabModel, input: RecordInput): RecordOutput {
  const warnings: string[] = [];
  const defense = model.defenses.find((d) => d.id === input.defense);
  if (!defense) {
    const hint = closest(input.defense, model.defenses.map((d) => d.id));
    throw new ModelError([{ message: `unknown defense "${input.defense}"${hint ? ` (did you mean "${hint}"?)` : ''}` }]);
  }
  if (model.experiments.some((e) => e.id === input.id)) throw new ModelError([{ message: `an experiment with id "${input.id}" already exists` }]);
  const env = pickEnvironment(model, input.environment);
  const facts = withOverrides(env.facts, input.overrides);
  const prefixes = capturePrefixes(model, defense.id);
  const snapshot = prefixes.length > 0 ? captureFacts(facts, prefixes) : { ...facts };
  if (prefixes.length === 0) warnings.push(`defense "${defense.id}" declares no component, depends_on or invalidated_by: the whole environment was captured`);
  if (Object.keys(snapshot).length === 0) warnings.push(`the environment "${env.id}" has no facts for ${prefixes.join(', ')}: the record has no context`);

  const dims = relevantDims(model, defense);
  const missing = dims.filter((d) => !input.conditions[d]);
  if (missing.length > 0) warnings.push(`conditions not recorded: ${missing.join(', ')} (the experiment will not count for any value of them)`);
  for (const [d, vals] of Object.entries(input.conditions)) {
    const dim = model.dimensions.find((x) => x.id === d);
    if (!dim) warnings.push(`"${d}" is not a dimension of the lab`);
    else for (const v of vals) if (!dim.values.includes(v)) warnings.push(`"${v}" is not a value of ${d} (${dim.values.join(', ')})`);
  }
  const threat = input.threat ?? (defense.threats.length === 1 ? defense.threats[0] : undefined);
  if (!threat && defense.threats.length > 1) warnings.push(`no threat given; ${defense.id} covers ${defense.threats.join(', ')}`);

  const conditions: Record<string, string | string[]> = {};
  for (const [d, vals] of Object.entries(input.conditions)) conditions[d] = vals.length === 1 ? (vals[0] as string) : vals;

  // Nested snapshot (component: { key: value }) reads better than dotted keys.
  const nested: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(snapshot).sort(([a], [b]) => a.localeCompare(b))) {
    const parts = k.split('.');
    let node = nested;
    for (let i = 0; i < parts.length - 1; i++) {
      const p = parts[i] as string;
      const next = node[p];
      if (typeof next !== 'object' || next === null) node[p] = {};
      node = node[p] as Record<string, unknown>;
    }
    node[parts[parts.length - 1] as string] = v;
  }

  const record: Record<string, unknown> = {
    id: input.id,
    ...(input.title ? { title: input.title } : {}),
    defense: defense.id,
    date: input.date ?? today(),
    ...(input.by ? { by: input.by } : {}),
    environment: env.id,
    ...(threat ? { threat } : {}),
    ...(input.technique ? { technique: input.technique } : {}),
    conditions,
    result: input.result,
    ...(input.metrics && Object.keys(input.metrics).length ? { metrics: input.metrics } : {}),
    snapshot: nested,
    ...(input.inputs && Object.keys(input.inputs).length ? { inputs: input.inputs } : {}),
    assumptions: input.assumptions ?? [],
    evidence: input.evidence ?? [],
    limitations: input.limitations ?? [],
    reproducibility: input.reproducibility ?? { level: 'manual' },
    ...(input.notes ? { notes: input.notes } : {}),
  };
  if (!input.limitations || input.limitations.length === 0) warnings.push('no limitations declared: write down what the experiment did not cover');
  return { record, warnings };
}
