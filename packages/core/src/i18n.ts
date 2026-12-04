// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/** Every user-facing label, in English and Spanish. */
import type { Category, CellState, ClaimVerdict, Criticality, Lang, LessonKind, NextKind, ReproLevel, Result, ReuseVerdict, Severity, ValidityStatus } from './types.js';

type Pair = { en: string; es: string };

export function parseLang(value: string | undefined): Lang {
  if (value === undefined || value === '') return 'en';
  const v = value.toLowerCase().slice(0, 2);
  if (v === 'en' || v === 'es') return v;
  throw new Error(`Unknown language "${value}". Use en or es`);
}

const RESULT: Record<Result, Pair> = {
  held: { en: 'held', es: 'resistió' },
  failed: { en: 'failed', es: 'falló' },
  partial: { en: 'partial', es: 'parcial' },
  inconclusive: { en: 'inconclusive', es: 'no concluyente' },
};

const STATUS: Record<ValidityStatus, Pair> = {
  valid: { en: 'valid', es: 'vigente' },
  drifted: { en: 'drifted', es: 'desviado' },
  expired: { en: 'expired', es: 'vencido' },
  invalidated: { en: 'invalidated', es: 'invalidado' },
  'context-lost': { en: 'context lost', es: 'sin contexto' },
  superseded: { en: 'superseded', es: 'reemplazado' },
};

const CELL: Record<CellState, Pair> = {
  held: { en: 'held', es: 'resistió' },
  failed: { en: 'failed', es: 'falló' },
  contradictory: { en: 'contradictory', es: 'contradictorio' },
  partial: { en: 'partial', es: 'parcial' },
  inconclusive: { en: 'inconclusive', es: 'no concluyente' },
  'outdated-held': { en: 'held once (no longer valid)', es: 'resistió antes (ya no vale)' },
  'outdated-failed': { en: 'failed once (status unknown)', es: 'falló antes (estado desconocido)' },
  untested: { en: 'never tested', es: 'nunca evaluado' },
};

const VERDICT: Record<ClaimVerdict, Pair> = {
  supported: { en: 'SUPPORTED', es: 'RESPALDADA' },
  weak: { en: 'WEAKLY SUPPORTED', es: 'RESPALDO DÉBIL' },
  overreaching: { en: 'OVERREACHING', es: 'EXCEDE LO DEMOSTRADO' },
  stale: { en: 'STALE', es: 'OBSOLETA' },
  contradicted: { en: 'CONTRADICTED', es: 'CONTRADICHA' },
  unsupported: { en: 'UNSUPPORTED', es: 'SIN RESPALDO' },
};

const REUSE: Record<ReuseVerdict, Pair> = {
  reusable: { en: 'REUSABLE', es: 'REUTILIZABLE' },
  caution: { en: 'REUSE WITH CAUTION', es: 'REUTILIZAR CON CAUTELA' },
  'not-reusable': { en: 'NOT REUSABLE', es: 'NO REUTILIZABLE' },
};

const SEVERITY: Record<Severity, Pair> = {
  critical: { en: 'critical', es: 'crítica' },
  high: { en: 'high', es: 'alta' },
  medium: { en: 'medium', es: 'media' },
  low: { en: 'low', es: 'baja' },
};

const CRITICALITY: Record<Criticality, Pair> = {
  critical: { en: 'critical', es: 'crítica' },
  high: { en: 'high', es: 'alta' },
  medium: { en: 'medium', es: 'media' },
  low: { en: 'low', es: 'baja' },
};

const CATEGORY: Record<Category, Pair> = {
  context: { en: 'context', es: 'contexto' },
  conditions: { en: 'conditions', es: 'condiciones' },
  evidence: { en: 'evidence', es: 'evidencia' },
  reproducibility: { en: 'reproducibility', es: 'reproducibilidad' },
  validity: { en: 'validity', es: 'validez' },
  claims: { en: 'claims', es: 'conclusiones' },
  coverage: { en: 'coverage', es: 'cobertura' },
  learning: { en: 'learning', es: 'aprendizaje' },
};

const REPRO: Record<ReproLevel, Pair> = {
  automated: { en: 'automated', es: 'automatizada' },
  scripted: { en: 'scripted', es: 'con script' },
  documented: { en: 'documented', es: 'documentada' },
  manual: { en: 'manual', es: 'manual' },
  anecdotal: { en: 'anecdotal', es: 'anecdótica' },
};

const LESSON: Record<LessonKind, Pair> = {
  condition: { en: 'condition', es: 'condición' },
  interaction: { en: 'interaction', es: 'interacción' },
  fact: { en: 'environment fact', es: 'hecho del entorno' },
  regression: { en: 'regression', es: 'regresión' },
  fix: { en: 'fix', es: 'corrección' },
  'hidden-variable': { en: 'hidden variable', es: 'variable oculta' },
};

const NEXT: Record<NextKind, Pair> = {
  rerun: { en: 're-run', es: 'repetir' },
  new: { en: 'new experiment', es: 'experimento nuevo' },
  resolve: { en: 'resolve', es: 'resolver' },
  probe: { en: 'probe', es: 'sondear' },
};

const UI = {
  title: { en: 'Adversary memory report', es: 'Informe de memoria adversaria' },
  asOf: { en: 'as of', es: 'al' },
  environment: { en: 'environment', es: 'entorno' },
  claims: { en: 'Claims', es: 'Conclusiones' },
  claimsHint: { en: 'Is each claim still demonstrated under the conditions it speaks about?', es: '¿Cada conclusión sigue demostrada en las condiciones de las que habla?' },
  noClaims: { en: 'The lab declares no claims. Add `claims:` to audit what is being reused.', es: 'El laboratorio no declara conclusiones. Agrega `conclusiones:` para auditar lo que se reutiliza.' },
  map: { en: 'Condition map', es: 'Mapa de condiciones' },
  mapHint: { en: 'Where each defense held, failed or was never tested — judged against today.', es: 'Dónde resistió, falló o nunca se evaluó cada defensa, juzgado contra hoy.' },
  experiments: { en: 'Experiments', es: 'Experimentos' },
  experimentsHint: { en: 'Every result judged against the present environment.', es: 'Cada resultado juzgado contra el entorno actual.' },
  lessons: { en: 'What the lab learned', es: 'Lo que aprendió el laboratorio' },
  lessonsHint: { en: 'Patterns in how defenses fail. Observed associations, not proof of causation.', es: 'Patrones de cómo fallan las defensas. Asociaciones observadas, no prueba de causalidad.' },
  next: { en: 'Next experiments', es: 'Próximos experimentos' },
  nextHint: { en: 'Chosen from memory: re-runs that restore claims first, then the condition pairs nobody tested.', es: 'Elegidos desde la memoria: primero repeticiones que recuperan conclusiones, luego los pares de condiciones que nadie probó.' },
  findings: { en: 'Findings', es: 'Hallazgos' },
  warnings: { en: 'Warnings', es: 'Advertencias' },
  none: { en: 'Nothing to report.', es: 'Nada que reportar.' },
  more: { en: 'more', es: 'más' },
  usedIn: { en: 'reused in', es: 'reutilizada en' },
  backedBy: { en: 'backed by', es: 'respaldada por' },
  support: { en: 'Demonstrated', es: 'Demostrado' },
  claimsScore: { en: 'claims demonstrated', es: 'conclusiones demostradas' },
  memoryScore: { en: 'memory still valid', es: 'memoria vigente' },
  pairwise: { en: 'pairwise coverage', es: 'cobertura por pares' },
  coverage: { en: 'coverage', es: 'cobertura' },
  openFailures: { en: 'open failures', es: 'fallas abiertas' },
  confidence: { en: 'confidence', es: 'confianza' },
  defense: { en: 'defense', es: 'defensa' },
  threat: { en: 'threat', es: 'amenaza' },
  timeline: { en: 'timeline', es: 'línea de tiempo' },
  generated: { en: 'Generated by', es: 'Generado por' },
  accepted: { en: 'accepted', es: 'aceptado' },
  tagline: { en: 'a result without its conditions is a rumor.', es: 'un resultado sin sus condiciones es un rumor.' },
  validOnlyFor: { en: 'Demonstrated only for', es: 'Demostrado solo para' },
  limitations: { en: 'Limitations', es: 'Limitaciones' },
  noLimitations: { en: 'none declared', es: 'ninguna declarada' },
  weakHeld: { en: 'held, low confidence', es: 'resistió, confianza baja' },
} satisfies Record<string, Pair>;

export type UiKey = keyof typeof UI;

export const ui = (l: Lang, key: UiKey): string => UI[key][l];
export const resultLabel = (l: Lang, r: Result): string => RESULT[r][l];
export const statusLabel = (l: Lang, s: ValidityStatus): string => STATUS[s][l];
export const cellLabel = (l: Lang, s: CellState): string => CELL[s][l];
export const verdictLabel = (l: Lang, v: ClaimVerdict): string => VERDICT[v][l];
export const reuseLabel = (l: Lang, v: ReuseVerdict): string => REUSE[v][l];
export const severityLabel = (l: Lang, s: Severity): string => SEVERITY[s][l];
export const criticalityLabel = (l: Lang, c: Criticality): string => CRITICALITY[c][l];
export const categoryLabel = (l: Lang, c: Category): string => CATEGORY[c][l];
export const reproLabel = (l: Lang, r: ReproLevel): string => REPRO[r][l];
export const lessonLabel = (l: Lang, k: LessonKind): string => LESSON[k][l];
export const nextLabel = (l: Lang, k: NextKind): string => NEXT[k][l];

/** `a=1, b=2` from aligned dimension ids and values. */
export function describeConditions(dims: string[], values: string[]): string {
  return dims.map((d, i) => `${d}=${values[i] ?? '?'}`).join(', ');
}
