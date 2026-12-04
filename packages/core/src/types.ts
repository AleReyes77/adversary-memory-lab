// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * The vocabulary of Adversary Memory Lab.
 *
 * A *lab* is a memory of security experiments. Every experiment records not only its result but the exact
 * conditions it ran under: the defense and its version, the environment facts at that moment (snapshot), the
 * test conditions, the input data, the assumptions, the evidence, the limitations, how reproducible it is and
 * which changes would invalidate it. The engine judges every experiment against the present, draws a map of
 * the conditions under which each defense held, failed or was never tested, and audits the claims that teams
 * build on those results.
 */

export type Lang = 'en' | 'es';

/** Outcome of an experiment (or of one case of it) from the defense's point of view. */
export type Result = 'held' | 'failed' | 'partial' | 'inconclusive';

export type ReproLevel = 'automated' | 'scripted' | 'documented' | 'manual' | 'anecdotal';

export type Criticality = 'critical' | 'high' | 'medium' | 'low';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

/** Which change of a fact invalidates a result. */
export type ChangeRule = 'any' | 'major' | 'minor' | 'patch' | 'increase' | 'decrease' | 'removed';

/**
 * Validity of an experiment under a given environment and date.
 *
 * - `valid`: every recorded condition still holds.
 * - `drifted`: something it recorded changed, but nobody declared whether that change matters.
 * - `expired`: older than its validity window.
 * - `invalidated`: a declared invalidating change happened, or one of its assumptions is false now.
 * - `context-lost`: it recorded no environment at all, so nobody can tell whether it still applies.
 * - `superseded`: a newer experiment explicitly replaces it.
 */
export type ValidityStatus = 'valid' | 'drifted' | 'expired' | 'invalidated' | 'context-lost' | 'superseded';

/** What the lab knows today about one combination of conditions for one defense. */
export type CellState =
  | 'held'
  | 'failed'
  | 'contradictory'
  | 'partial'
  | 'inconclusive'
  | 'outdated-held'
  | 'outdated-failed'
  | 'untested';

export type ClaimVerdict = 'supported' | 'weak' | 'overreaching' | 'stale' | 'contradicted' | 'unsupported';

export type ReuseVerdict = 'reusable' | 'caution' | 'not-reusable';

export type Category = 'context' | 'conditions' | 'evidence' | 'reproducibility' | 'validity' | 'claims' | 'coverage' | 'learning';

export const CATEGORIES: Category[] = ['context', 'conditions', 'evidence', 'reproducibility', 'validity', 'claims', 'coverage', 'learning'];

export interface SourceRef {
  file: string;
  line?: number;
}

/** Facts are flattened to dotted paths: `edge-waf.config.ruleset` → `crs-4.0`. Values are kept as text. */
export type Facts = Record<string, string>;

export interface Dimension {
  id: string;
  name: string;
  values: string[];
  description?: string;
  ref?: SourceRef;
}

export interface Environment {
  id: string;
  name: string;
  /** The environment the lab is judged against by default. */
  current: boolean;
  facts: Facts;
  ref?: SourceRef;
}

export interface Invalidator {
  /** Fact path, or a prefix when `prefix` is true (`edge-waf.config.*`). */
  fact: string;
  prefix: boolean;
  when: ChangeRule;
  reason?: string;
  /** As written in the record. */
  raw: string;
}

export type ExpectOp = 'equals' | 'not' | 'in' | 'min' | 'max';

export interface Expectation {
  op: ExpectOp;
  value: string | string[];
}

export interface Assumption {
  text: string;
  /** Fact that makes the assumption checkable. */
  fact?: string;
  expect?: Expectation;
  ref?: SourceRef;
}

export interface Defense {
  id: string;
  name: string;
  /** Fact prefix of the component that implements the defense (`edge-waf`). */
  component?: string;
  /** What it protects. */
  protects?: string;
  criticality: Criticality;
  threats: string[];
  /** Condition dimensions that matter for this defense (default: those used by its experiments and claims). */
  dimensions: string[];
  /** Changes that invalidate every experiment of this defense. */
  invalidatedBy: Invalidator[];
  /** Fact prefixes the defense depends on besides its component (parsers, runtimes, upstream services). */
  dependsOn: string[];
  /** Validity window in days for its experiments. */
  validFor?: number;
  owner?: string;
  notes?: string;
  ref?: SourceRef;
}

export interface Evidence {
  kind: string;
  ref: string;
  sha256?: string;
  date?: string;
}

export interface Reproducibility {
  level: ReproLevel;
  script?: string;
  reruns?: number;
  consistent?: boolean;
}

export interface Inputs {
  description?: string;
  dataset?: string;
  size?: number;
  seed?: string;
  sha256?: string;
}

/** Condition values per dimension. A list means the case covered each of those values. */
export type Conditions = Record<string, string[]>;

export interface Case {
  id: string;
  conditions: Conditions;
  result: Result;
  note?: string;
  ref?: SourceRef;
}

export interface Experiment {
  id: string;
  title?: string;
  defense: string;
  date: string;
  by?: string;
  /** Environment it ran in (informational: the snapshot is what gets compared). */
  environment?: string;
  threat?: string;
  /** Technique identifier, e.g. a MITRE ATT&CK id. */
  technique?: string;
  conditions: Conditions;
  /** Always at least one: an experiment without `cases` is a single case with its own conditions and result. */
  cases: Case[];
  result: Result;
  /** Environment facts when it ran. */
  snapshot: Facts;
  inputs?: Inputs;
  assumptions: Assumption[];
  metrics: Record<string, number>;
  evidence: Evidence[];
  limitations: string[];
  reproducibility: Reproducibility;
  /** Own invalidators merged with the defense's. */
  invalidatedBy: Invalidator[];
  validFor?: number;
  validUntil?: string;
  supersedes: string[];
  notes?: string;
  ref?: SourceRef;
}

export interface Claim {
  id: string;
  text: string;
  defense: string;
  /** Threats the claim speaks about (default: every threat of the defense). */
  threats: string[];
  /** Restricted dimensions. A dimension not listed means the claim speaks about every value of it. */
  scope: Conditions;
  /** Where the claim is being reused: reports, audits, sign-offs. */
  usedIn: string[];
  owner?: string;
  date?: string;
  ref?: SourceRef;
}

export interface Accepted {
  /** Finding id or prefix (`no-inputs:` or `no-inputs:EXP-7`). */
  id: string;
  reason: string;
  until?: string;
}

export interface Policy {
  /** Default validity window in days. */
  validFor: number;
  /** Minimum confidence for a demonstrated cell to back a claim fully. */
  minConfidence: number;
}

export interface LabModel {
  name: string;
  description?: string;
  asOf?: string;
  files: string[];
  policy: Policy;
  dimensions: Dimension[];
  environments: Environment[];
  defenses: Defense[];
  experiments: Experiment[];
  claims: Claim[];
  accepted: Accepted[];
}

// ───────────────────────────── Analysis ─────────────────────────────

export interface FactChange {
  fact: string;
  before?: string;
  after?: string;
}

export interface TriggeredInvalidator extends FactChange {
  rule: ChangeRule;
  declared: string;
  reason?: string;
}

export interface BrokenAssumption {
  text: string;
  fact: string;
  expected: string;
  actual?: string;
}

export interface Factor {
  label: string;
  value: number;
}

export interface ExperimentValidity {
  id: string;
  defense: string;
  date: string;
  result: Result;
  status: ValidityStatus;
  /** 0..1: how much this experiment can still be trusted under the environment. */
  confidence: number;
  factors: Factor[];
  invalidated: TriggeredInvalidator[];
  brokenAssumptions: BrokenAssumption[];
  /** Changes nobody declared as relevant or irrelevant. */
  drift: FactChange[];
  /** Invalidating facts that cannot be compared (missing in the snapshot or in the environment). */
  unknown: string[];
  ageDays: number;
  window: number;
  expiredOn?: string;
  supersededBy?: string;
  /** One sentence. */
  summary: string;
}

/** One combination of conditions of one defense. */
export interface Cell {
  threat: string;
  /** Values aligned with `DefenseMap.dims`. */
  values: string[];
  state: CellState;
  confidence: number;
  /** Experiments behind the state (current ones first). */
  experiments: string[];
}

export interface TimelineEntry {
  id: string;
  date: string;
  result: Result;
  status: ValidityStatus;
  version?: string;
  conditions: string;
}

export interface DefenseMap {
  id: string;
  name: string;
  criticality: Criticality;
  threats: string[];
  dims: string[];
  cells: Cell[];
  counts: Record<CellState, number>;
  /** Share of cells with present-tense evidence (held, failed, partial, contradictory, inconclusive). */
  coverage: number;
  /** Share of cells demonstrated to hold today. */
  heldShare: number;
  pairwise: { covered: number; total: number; ratio: number; unit: 'pair' | 'value' | 'threat' };
  timeline: TimelineEntry[];
}

export interface ClaimGap {
  kind: 'value' | 'pair' | 'outdated' | 'failure' | 'contradiction';
  text: string;
}

export interface ClaimAudit {
  id: string;
  text: string;
  defense: string;
  verdict: ClaimVerdict;
  /** Share of the claimed condition combinations demonstrated today. */
  support: number;
  /** Lowest confidence among demonstrated cells. */
  minConfidence: number;
  cells: number;
  counts: Record<CellState, number>;
  usedIn: string[];
  /** Experiments that back the claim today. */
  backedBy: string[];
  gaps: ClaimGap[];
  statement: string;
}

export type LessonKind = 'condition' | 'interaction' | 'fact' | 'regression' | 'fix' | 'hidden-variable';

export interface Lesson {
  id: string;
  kind: LessonKind;
  defense: string;
  threat?: string;
  title: string;
  detail: string;
  failures: number;
  total: number;
  lift?: number;
  /** Condition values the pattern is about. */
  conditions?: Record<string, string>;
  /** Fact path a team should consider declaring as an invalidator. */
  fact?: string;
  experiments: string[];
}

export type NextKind = 'rerun' | 'new' | 'resolve' | 'probe';

export interface NextStep {
  kind: NextKind;
  defense: string;
  threat?: string;
  title: string;
  action: string;
  /** Conditions to run with, when the step is a new experiment. */
  conditions?: Record<string, string>;
  /** Experiment to repeat, when the step is a re-run. */
  experiment?: string;
  claims: string[];
  /** Condition units (pairs or cells) the step would demonstrate. */
  gain: number;
  score: number;
  reason: string;
}

export interface Finding {
  id: string;
  detector: string;
  category: Category;
  severity: Severity;
  title: string;
  explanation: string;
  suggestion: string;
  defense?: string;
  experiment?: string;
  claim?: string;
  locations: SourceRef[];
  accepted?: { reason: string; until?: string };
}

export interface Summary {
  experiments: Record<ValidityStatus, number> & { total: number };
  claims: Record<ClaimVerdict, number> & { total: number };
  defenses: number;
  /** 0..100: weighted share of what is claimed that is still demonstrated today (null without claims). */
  claimsScore: number | null;
  /** 0..100: share of the memory (non-superseded experiments) that is still valid today. */
  memoryScore: number;
  /** Average pairwise coverage of the defenses (0..1). */
  pairwise: number;
  openFailures: number;
  findings: Record<Severity, number>;
  headline: string;
}

export interface Report {
  tool: string;
  version: string;
  lang: Lang;
  asOf: string;
  lab: { name: string; files: string[]; environment: { id: string; name: string } };
  policy: Policy;
  dimensions: Dimension[];
  summary: Summary;
  experiments: ExperimentValidity[];
  defenses: DefenseMap[];
  claims: ClaimAudit[];
  lessons: Lesson[];
  next: NextStep[];
  findings: Finding[];
  warnings: string[];
}

// ───────────────────────────── Plugins ─────────────────────────────

export interface DetectorFinding {
  key: string;
  severity: Severity;
  title: string;
  explanation: string;
  suggestion: string;
  defense?: string;
  experiment?: string;
  claim?: string;
  locations?: SourceRef[];
}

export interface DetectorContext {
  model: LabModel;
  lang: Lang;
  asOf: string;
  environment: Environment;
  validity: Map<string, ExperimentValidity>;
  maps: Map<string, DefenseMap>;
  claims: ClaimAudit[];
  lessons: Lesson[];
  defense(id: string): Defense | undefined;
  experiment(id: string): Experiment | undefined;
  /** Picks the English or the Spanish text. */
  t(en: string, es: string): string;
}

export interface Detector {
  id: string;
  category: Category;
  summary: { en: string; es: string };
  detect(ctx: DetectorContext): DetectorFinding[];
}

export interface AdversaryMemoryPlugin {
  name: string;
  version?: string;
  tier?: 'community' | 'premium';
  detectors?: Detector[];
  transformReport?(report: Report, ctx: DetectorContext): Report;
}

export interface AnalyzeOptions {
  lang?: Lang;
  /** Reference date (default: the lab's `as_of`, else today). */
  asOf?: string;
  /** Environment id to judge against (default: the current one). */
  environment?: string;
  /** Facts that override the environment (`what if`). */
  overrides?: Facts;
  only?: Category[];
  plugins?: AdversaryMemoryPlugin[];
}
