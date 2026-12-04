// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/** Judges the whole memory against one environment and date: validity, condition maps and claims. */
import { auditClaim } from './claims.js';
import { buildDefenseMap, observations, type Observation } from './conditions.js';
import { withOverrides } from './facts.js';
import { pickEnvironment } from './model.js';
import type { ClaimAudit, DefenseMap, Environment, ExperimentValidity, Facts, Lang, LabModel } from './types.js';
import { today } from './util.js';
import { judgeExperiment, supersessions } from './validity.js';

export interface LabState {
  model: LabModel;
  lang: Lang;
  asOf: string;
  environment: Environment;
  facts: Facts;
  validity: Map<string, ExperimentValidity>;
  obs: Map<string, Observation[]>;
  maps: Map<string, DefenseMap>;
  claims: ClaimAudit[];
}

export interface EvaluateOptions {
  lang?: Lang;
  asOf?: string;
  environment?: string;
  overrides?: Facts;
}

export function evaluateLab(model: LabModel, options: EvaluateOptions = {}): LabState {
  const lang = options.lang ?? 'en';
  const asOf = options.asOf ?? model.asOf ?? today();
  const environment = pickEnvironment(model, options.environment);
  const facts = withOverrides(environment.facts, options.overrides);
  const replaced = supersessions(model);
  const defenses = new Map(model.defenses.map((d) => [d.id, d]));
  const validity = new Map<string, ExperimentValidity>();
  for (const exp of model.experiments) {
    const by = replaced.get(exp.id);
    validity.set(exp.id, judgeExperiment({ exp, defense: defenses.get(exp.defense), model, facts, asOf, lang, ...(by ? { supersededBy: by } : {}) }));
  }
  const obs = observations(model, validity);
  const maps = new Map<string, DefenseMap>();
  for (const d of model.defenses) maps.set(d.id, buildDefenseMap(model, d, obs.get(d.id) ?? [], validity));
  const claims: ClaimAudit[] = [];
  for (const c of model.claims) {
    const map = maps.get(c.defense);
    if (map) claims.push(auditClaim(c, map, obs.get(c.defense) ?? [], model, validity, lang));
  }
  return { model, lang, asOf, environment, facts, validity, obs, maps, claims };
}
