// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

import { lower, raise } from '../catalog.js';
import type { ClaimAudit, Defense, DetectorContext, Experiment, Severity, SourceRef } from '../types.js';

/** Experiments that still matter: superseded records are history, not evidence. */
export function liveExperiments(ctx: DetectorContext): Experiment[] {
  return ctx.model.experiments.filter((e) => ctx.validity.get(e.id)?.status !== 'superseded');
}

/**
 * Claims an experiment speaks for: same defense, same threat, and at least one of its cases inside the claim's
 * scope. A dimension the case did not record does not exclude it (it is reported by `unrecorded-condition`).
 */
export function claimsAbout(ctx: DetectorContext, exp: Experiment): ClaimAudit[] {
  const ids = new Set<string>();
  for (const claim of ctx.model.claims) {
    if (claim.defense !== exp.defense) continue;
    if (claim.threats.length > 0 && exp.threat && !claim.threats.includes(exp.threat)) continue;
    const inside = exp.cases.some((c) =>
      Object.entries(claim.scope).every(([dim, allowed]) => {
        const recorded = c.conditions[dim];
        return !recorded || recorded.some((v) => allowed.includes(v));
      }),
    );
    if (inside) ids.add(claim.id);
  }
  return ctx.claims.filter((a) => ids.has(a.id));
}

/**
 * Adjusts a base severity by one step at most: a critical defense or a claim reused in reports raises it; a
 * low-criticality defense lowers it.
 */
export function severityFor(base: Severity, defense: Defense | undefined, claims: ClaimAudit[] = []): Severity {
  let s = base;
  if (defense?.criticality === 'critical' || claims.some((c) => c.usedIn.length > 0)) s = raise(s);
  if (defense?.criticality === 'low') s = lower(s);
  return s;
}

export function refs(...items: (SourceRef | undefined)[]): SourceRef[] {
  return items.filter((r): r is SourceRef => !!r);
}

export function usedInText(ctx: DetectorContext, claims: ClaimAudit[]): string {
  const places = [...new Set(claims.flatMap((c) => c.usedIn))];
  if (places.length === 0) return '';
  return ctx.t(` Claims built on it are reused in: ${places.join(', ')}.`, ` Las conclusiones que se apoyan en él se reutilizan en: ${places.join(', ')}.`);
}
