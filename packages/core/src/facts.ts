// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * Environment facts and the rules that compare them: flattening, versions, invalidating changes and
 * checkable assumptions. Everything here is pure and works on plain strings.
 */
import type { Assumption, BrokenAssumption, ChangeRule, Expectation, FactChange, Facts, Invalidator, TriggeredInvalidator } from './types.js';
import { fold } from './util.js';

const NUMBER = /^[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?$/;
const SEMVER = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+.]([0-9A-Za-z.+-]*))?$/;

/** Turns a nested mapping into dotted paths. Lists become `a, b`. */
export function flattenFacts(value: unknown, prefix = '', out: Facts = {}): Facts {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const key = prefix ? `${prefix}.${k}` : k;
      flattenFacts(v, key, out);
    }
    return out;
  }
  if (prefix === '') return out;
  out[prefix] = factText(value);
  return out;
}

export function factText(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (Array.isArray(value)) return value.map(factText).join(', ');
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

/** `5.2.1` → [5, 2, 1]; `v4` → [4, 0, 0]; anything else → undefined. */
export function parseVersion(text: string): [number, number, number, string] | undefined {
  const m = SEMVER.exec(text.trim());
  if (!m) return undefined;
  return [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0), m[4] ?? ''];
}

/** Orders two values: numbers numerically, versions by their parts. Undefined when they are not comparable. */
export function compareValues(a: string, b: string): number | undefined {
  if (NUMBER.test(a) && NUMBER.test(b)) return Math.sign(Number(a) - Number(b));
  const va = parseVersion(a);
  const vb = parseVersion(b);
  if (va && vb) {
    for (let i = 0; i < 3; i++) {
      const d = (va[i] as number) - (vb[i] as number);
      if (d !== 0) return Math.sign(d);
    }
    if (va[3] === vb[3]) return 0;
    // A pre-release sorts before its release.
    if (va[3] === '') return 1;
    if (vb[3] === '') return -1;
    return va[3] < vb[3] ? -1 : 1;
  }
  return undefined;
}

const RULE_ALIASES: Record<string, ChangeRule> = {
  any: 'any',
  change: 'any',
  cualquiera: 'any',
  cambio: 'any',
  major: 'major',
  mayor: 'major',
  minor: 'minor',
  menor: 'minor',
  patch: 'patch',
  parche: 'patch',
  increase: 'increase',
  up: 'increase',
  aumento: 'increase',
  sube: 'increase',
  decrease: 'decrease',
  down: 'decrease',
  disminucion: 'decrease',
  baja: 'decrease',
  removed: 'removed',
  eliminado: 'removed',
  quitado: 'removed',
};

export function parseRule(text: string | undefined): ChangeRule | undefined {
  if (text === undefined || text === '') return 'any';
  return RULE_ALIASES[fold(text)];
}

export const RULES = Object.keys(RULE_ALIASES);

/** `edge-waf.version@major`, `edge-waf.config.*`. Returns undefined when the rule is unknown. */
export function parseInvalidator(raw: string, when?: string, reason?: string): Invalidator | undefined {
  let text = raw.trim();
  let ruleText = when;
  const at = text.lastIndexOf('@');
  if (at > 0) {
    ruleText = ruleText ?? text.slice(at + 1);
    text = text.slice(0, at).trim();
  }
  const rule = parseRule(ruleText);
  if (!rule || text === '') return undefined;
  const prefix = text.endsWith('.*') || text.endsWith('*');
  const fact = text.replace(/\.?\*$/, '');
  return { fact, prefix, when: rule, raw: raw.trim(), ...(reason ? { reason } : {}) };
}

/** Does the invalidator speak about this fact path? */
export function invalidatorCovers(inv: Invalidator, fact: string): boolean {
  if (inv.prefix) return fact === inv.fact || fact.startsWith(`${inv.fact}.`);
  return fact === inv.fact;
}

function ruleTriggered(rule: ChangeRule, before: string, after: string): boolean | undefined {
  switch (rule) {
    case 'any':
      return before !== after;
    case 'removed':
      return false;
    case 'major':
    case 'minor':
    case 'patch': {
      const a = parseVersion(before);
      const b = parseVersion(after);
      if (!a || !b) return before !== after;
      if (a[0] !== b[0]) return true;
      if (rule === 'major') return false;
      if (a[1] !== b[1]) return true;
      if (rule === 'minor') return false;
      return a[2] !== b[2] || a[3] !== b[3];
    }
    case 'increase':
    case 'decrease': {
      if (before === after) return false;
      const c = compareValues(after, before);
      if (c === undefined) return undefined;
      return rule === 'increase' ? c > 0 : c < 0;
    }
  }
}

export interface InvalidatorCheck {
  triggered: TriggeredInvalidator[];
  /** Facts that cannot be compared. */
  unknown: string[];
}

function keysUnder(facts: Facts, prefix: string): string[] {
  return Object.keys(facts).filter((k) => k === prefix || k.startsWith(`${prefix}.`));
}

/** Evaluates declared invalidators between the snapshot of an experiment and a target environment. */
export function checkInvalidators(invalidators: Invalidator[], snapshot: Facts, target: Facts): InvalidatorCheck {
  const triggered: TriggeredInvalidator[] = [];
  const unknown = new Set<string>();
  const seen = new Set<string>();
  const push = (inv: Invalidator, fact: string, before: string | undefined, after: string | undefined): void => {
    const key = `${fact}|${inv.raw}`;
    if (seen.has(key)) return;
    seen.add(key);
    triggered.push({
      fact,
      ...(before !== undefined ? { before } : {}),
      ...(after !== undefined ? { after } : {}),
      rule: inv.when,
      declared: inv.raw,
      ...(inv.reason ? { reason: inv.reason } : {}),
    });
  };
  for (const inv of invalidators) {
    if (!inv.prefix) {
      const before = snapshot[inv.fact];
      const after = target[inv.fact];
      if (before === undefined) {
        unknown.add(inv.fact);
        continue;
      }
      if (after === undefined) {
        if (inv.when === 'removed' || keysUnder(target, inv.fact.split('.')[0] as string).length > 0) push(inv, inv.fact, before, undefined);
        else unknown.add(inv.fact);
        continue;
      }
      const hit = ruleTriggered(inv.when, before, after);
      if (hit === undefined) unknown.add(inv.fact);
      else if (hit) push(inv, inv.fact, before, after);
      continue;
    }
    const before = keysUnder(snapshot, inv.fact);
    const after = keysUnder(target, inv.fact);
    if (before.length === 0) {
      unknown.add(`${inv.fact}.*`);
      continue;
    }
    if (after.length === 0) {
      if (inv.when === 'removed' || inv.when === 'any') push(inv, `${inv.fact}.*`, '…', undefined);
      else unknown.add(`${inv.fact}.*`);
      continue;
    }
    for (const fact of [...new Set([...before, ...after])].sort()) {
      const b = snapshot[fact];
      const a = target[fact];
      if (b === undefined || a === undefined) {
        if (inv.when === 'any' || (inv.when === 'removed' && a === undefined)) push(inv, fact, b, a);
        continue;
      }
      const hit = ruleTriggered(inv.when, b, a);
      if (hit) push(inv, fact, b, a);
    }
  }
  return { triggered, unknown: [...unknown] };
}

/**
 * Undeclared changes: facts of the components the snapshot describes that differ in the target and that no
 * invalidator speaks about. Components the target does not describe at all are returned as unknown.
 */
export function drift(snapshot: Facts, target: Facts, invalidators: Invalidator[]): { changes: FactChange[]; unknown: string[] } {
  const changes: FactChange[] = [];
  const unknown: string[] = [];
  const components = [...new Set(Object.keys(snapshot).map((k) => k.split('.')[0] as string))].sort();
  for (const component of components) {
    const inTarget = keysUnder(target, component);
    if (inTarget.length === 0) {
      unknown.push(`${component}.*`);
      continue;
    }
    for (const fact of [...new Set([...keysUnder(snapshot, component), ...inTarget])].sort()) {
      if (invalidators.some((inv) => invalidatorCovers(inv, fact))) continue;
      const before = snapshot[fact];
      const after = target[fact];
      if (before === after) continue;
      changes.push({ fact, ...(before !== undefined ? { before } : {}), ...(after !== undefined ? { after } : {}) });
    }
  }
  return { changes, unknown };
}

export function describeExpectation(e: Expectation): string {
  const v = Array.isArray(e.value) ? `[${e.value.join(', ')}]` : e.value;
  switch (e.op) {
    case 'equals':
      return `= ${v}`;
    case 'not':
      return `≠ ${v}`;
    case 'in':
      return `∈ ${v}`;
    case 'min':
      return `≥ ${v}`;
    case 'max':
      return `≤ ${v}`;
  }
}

/** True / false, or undefined when the fact is missing or the values cannot be ordered. */
export function expectationHolds(e: Expectation, actual: string | undefined): boolean | undefined {
  if (actual === undefined) return undefined;
  const v = e.value;
  switch (e.op) {
    case 'equals':
      return fold(actual) === fold(String(v));
    case 'not':
      return fold(actual) !== fold(String(v));
    case 'in':
      return (Array.isArray(v) ? v : [v]).some((x) => fold(x) === fold(actual));
    case 'min':
    case 'max': {
      const c = compareValues(actual, String(v));
      if (c === undefined) return undefined;
      return e.op === 'min' ? c >= 0 : c <= 0;
    }
  }
}

export interface AssumptionCheck {
  broken: BrokenAssumption[];
  unknown: string[];
}

export function checkAssumptions(assumptions: Assumption[], target: Facts): AssumptionCheck {
  const broken: BrokenAssumption[] = [];
  const unknown: string[] = [];
  for (const a of assumptions) {
    if (!a.fact || !a.expect) continue;
    const actual = target[a.fact];
    const holds = expectationHolds(a.expect, actual);
    if (holds === undefined) unknown.push(a.fact);
    else if (!holds) broken.push({ text: a.text, fact: a.fact, expected: describeExpectation(a.expect), ...(actual !== undefined ? { actual } : {}) });
  }
  return { broken, unknown };
}

const DURATION = /^(\d+(?:\.\d+)?)\s*([a-zñ]*)$/;
const UNIT_DAYS: Record<string, number> = {
  '': 1,
  d: 1,
  day: 1,
  days: 1,
  dia: 1,
  dias: 1,
  w: 7,
  week: 7,
  weeks: 7,
  semana: 7,
  semanas: 7,
  m: 30,
  mo: 30,
  month: 30,
  months: 30,
  mes: 30,
  meses: 30,
  y: 365,
  year: 365,
  years: 365,
  ano: 365,
  anos: 365,
};

/** `180d`, `26w`, `6m`, `1y`, `90` (days), `6 meses` → days. */
export function parseDuration(value: unknown): number | undefined {
  if (typeof value === 'number') return value > 0 && Number.isFinite(value) ? Math.round(value) : undefined;
  if (typeof value !== 'string') return undefined;
  const m = DURATION.exec(fold(value).replace(/ñ/g, 'n'));
  if (!m) return undefined;
  const unit = UNIT_DAYS[m[2] ?? ''];
  if (unit === undefined) return undefined;
  const days = Math.round(Number(m[1]) * unit);
  return days > 0 ? days : undefined;
}

/** Applies `fact=value` overrides on top of a set of facts. */
export function withOverrides(facts: Facts, overrides: Facts | undefined): Facts {
  if (!overrides || Object.keys(overrides).length === 0) return facts;
  return { ...facts, ...overrides };
}

/** Picks the facts a new experiment should capture: the defense component, its dependencies and invalidators. */
export function captureFacts(env: Facts, prefixes: string[]): Facts {
  const out: Facts = {};
  for (const [k, v] of Object.entries(env)) {
    if (prefixes.some((p) => k === p || k.startsWith(`${p}.`))) out[k] = v;
  }
  return out;
}
