// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/** Constants of the validity model. Documented in docs/VALIDITY.md: change them there too. */
import type { CellState, ClaimVerdict, Criticality, ReproLevel, Result, Severity, ValidityStatus } from './types.js';

export const RESULTS: Result[] = ['held', 'failed', 'partial', 'inconclusive'];
export const REPRO_LEVELS: ReproLevel[] = ['automated', 'scripted', 'documented', 'manual', 'anecdotal'];
export const CRITICALITIES: Criticality[] = ['critical', 'high', 'medium', 'low'];
export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];
export const STATUSES: ValidityStatus[] = ['valid', 'drifted', 'expired', 'invalidated', 'context-lost', 'superseded'];
export const CELL_STATES: CellState[] = ['held', 'failed', 'contradictory', 'partial', 'inconclusive', 'outdated-held', 'outdated-failed', 'untested'];
export const VERDICTS: ClaimVerdict[] = ['supported', 'weak', 'overreaching', 'stale', 'contradicted', 'unsupported'];

/** Default validity window (days) and minimum confidence of a lab without `policy`. */
export const DEFAULT_VALID_FOR = 180;
export const DEFAULT_MIN_CONFIDENCE = 0.5;

/** Statuses whose experiments speak about the present. */
export const CURRENT_STATUSES = new Set<ValidityStatus>(['valid', 'drifted']);

/** Starting confidence by status. */
export const STATUS_BASE: Record<ValidityStatus, number> = {
  valid: 1,
  drifted: 0.65,
  expired: 0.35,
  'context-lost': 0.25,
  invalidated: 0,
  superseded: 0,
};

/** Each extra undeclared change after the first multiplies confidence by this. */
export const DRIFT_STEP = 0.9;
export const DRIFT_FLOOR = 0.35;

/** A result loses up to this share of its confidence as it approaches the end of its validity window. */
export const AGING = 0.3;

export const REPRO_FACTOR: Record<ReproLevel, number> = {
  automated: 1,
  scripted: 0.95,
  documented: 0.85,
  manual: 0.7,
  anecdotal: 0.4,
};

/** Reruns that did not agree. */
export const FLAKY_FACTOR = 0.5;

export const EVIDENCE_FACTOR = { none: 0.6, unhashed: 0.9, hashed: 1 } as const;

export const CRITICALITY_WEIGHT: Record<Criticality, number> = { critical: 4, high: 3, medium: 2, low: 1 };

/** Upper bound of condition combinations per defense (threats × values of its dimensions). */
export const MAX_CELLS = 5000;

/** Map symbols, also used in the text report legend. */
export const CELL_SYMBOL: Record<CellState, string> = {
  held: '●',
  failed: '✕',
  contradictory: '≠',
  partial: '◒',
  inconclusive: '?',
  'outdated-held': '○',
  'outdated-failed': '⊗',
  untested: '·',
};

/** A held cell whose confidence is under the policy minimum. */
export const WEAK_HELD_SYMBOL = '◐';

export const STATUS_SYMBOL: Record<ValidityStatus, string> = {
  valid: '✓',
  drifted: '~',
  expired: '⌛',
  invalidated: '✗',
  'context-lost': '∅',
  superseded: '↷',
};

/** Severity order for thresholds. */
export const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };

export function raise(severity: Severity, steps = 1): Severity {
  const order: Severity[] = ['low', 'medium', 'high', 'critical'];
  return order[Math.min(order.length - 1, order.indexOf(severity) + steps)] as Severity;
}

export function lower(severity: Severity, steps = 1): Severity {
  const order: Severity[] = ['low', 'medium', 'high', 'critical'];
  return order[Math.max(0, order.indexOf(severity) - steps)] as Severity;
}
