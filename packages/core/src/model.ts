// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * Reads lab records (YAML or JSON, English or Spanish keys) from one or many files and normalizes them into a
 * {@link LabModel}. A lab can be a single file or a folder: `lab.yaml` with the environment, dimensions,
 * defenses and claims, plus one file per experiment — memory grows by adding files.
 *
 * Every string is cleaned of control characters, unknown fields produce warnings with a "did you mean" hint,
 * and every problem is reported with its file and line.
 */
import { CRITICALITIES, DEFAULT_MIN_CONFIDENCE, DEFAULT_VALID_FOR, MAX_CELLS, REPRO_LEVELS, RESULTS } from './catalog.js';
import { ModelError, type ModelIssue } from './errors.js';
import { factText, flattenFacts, parseDuration, parseInvalidator, RULES } from './facts.js';
import type {
  Accepted,
  Assumption,
  Case,
  Claim,
  Conditions,
  Criticality,
  Defense,
  Dimension,
  Environment,
  Evidence,
  Expectation,
  Experiment,
  Facts,
  Inputs,
  Invalidator,
  LabModel,
  Reproducibility,
  ReproLevel,
  Result,
  SourceRef,
} from './types.js';
import { clean, closest, fold, parseDate, slug } from './util.js';
import { parseYaml } from './yaml.js';

export const MODEL_LIMITS = {
  files: 5000,
  experiments: 20000,
  defenses: 500,
  claims: 5000,
  dimensions: 32,
  values: 64,
  cases: 1000,
  facts: 5000,
} as const;

export interface Source {
  file: string;
  text: string;
}

export interface LoadResult {
  model: LabModel;
  warnings: string[];
}

/** Canonical key → accepted spellings (compared after folding accents, case, spaces and dashes). */
const KEYS: Record<string, string[]> = {
  lab: ['laboratorio'],
  name: ['nombre'],
  description: ['descripcion'],
  as_of: ['asof', 'fecha_de_corte', 'al'],
  policy: ['politica'],
  valid_for: ['vigencia', 'valido_por', 'validez'],
  valid_until: ['vigente_hasta', 'valido_hasta'],
  min_confidence: ['confianza_minima'],
  dimensions: ['dimensiones'],
  values: ['valores'],
  environments: ['entornos'],
  current: ['actual'],
  facts: ['hechos'],
  defenses: ['defensas'],
  component: ['componente'],
  protects: ['protege'],
  criticality: ['criticidad'],
  threats: ['amenazas'],
  invalidated_by: ['invalida_si', 'se_invalida_si', 'invalidada_por', 'invalidado_por', 'invalidators', 'invalidadores'],
  depends_on: ['depende_de'],
  owner: ['responsable'],
  notes: ['notas'],
  note: ['nota'],
  experiments: ['experimentos'],
  experiment: ['experimento'],
  title: ['titulo'],
  defense: ['defensa'],
  date: ['fecha'],
  by: ['por', 'autor'],
  environment: ['entorno'],
  threat: ['amenaza'],
  technique: ['tecnica'],
  conditions: ['condiciones'],
  cases: ['casos'],
  result: ['resultado'],
  snapshot: ['contexto', 'instantanea'],
  inputs: ['entradas', 'datos_de_entrada'],
  dataset: ['conjunto', 'conjunto_de_datos'],
  size: ['tamano', 'cantidad'],
  seed: ['semilla'],
  assumptions: ['supuestos'],
  text: ['texto'],
  fact: ['hecho'],
  expect: ['espera', 'esperado'],
  metrics: ['metricas'],
  evidence: ['evidencia'],
  kind: ['tipo'],
  ref: ['referencia'],
  sha256: [],
  limitations: ['limitaciones'],
  reproducibility: ['reproducibilidad'],
  level: ['nivel'],
  script: [],
  reruns: ['repeticiones'],
  consistent: ['consistente'],
  supersedes: ['reemplaza'],
  claims: ['conclusiones', 'afirmaciones'],
  scope: ['alcance'],
  used_in: ['usada_en', 'usado_en', 'reutilizada_en'],
  accepted: ['aceptados', 'aceptado'],
  reason: ['motivo', 'razon'],
  until: ['hasta'],
  when: ['cuando'],
  id: [],
  finding: ['hallazgo'],
};

const ALIAS = new Map<string, string>();
for (const [canon, aliases] of Object.entries(KEYS)) {
  ALIAS.set(canon, canon);
  for (const a of aliases) ALIAS.set(a, canon);
}

const foldKey = (key: string): string => fold(key).replace(/[\s-]+/g, '_');

/** Canonical name of a key, or undefined when it is not part of the format. */
export function canonicalKey(key: string): string | undefined {
  return ALIAS.get(foldKey(key));
}

const RESULT_ALIASES: Record<string, Result> = {
  held: 'held',
  hold: 'held',
  blocked: 'held',
  detected: 'held',
  pass: 'held',
  passed: 'held',
  prevented: 'held',
  resistio: 'held',
  resiste: 'held',
  bloqueado: 'held',
  bloqueada: 'held',
  detectado: 'held',
  detectada: 'held',
  paso: 'held',
  failed: 'failed',
  fail: 'failed',
  bypassed: 'failed',
  missed: 'failed',
  fallo: 'failed',
  evadido: 'failed',
  evadida: 'failed',
  no_detectado: 'failed',
  partial: 'partial',
  parcial: 'partial',
  inconclusive: 'inconclusive',
  unknown: 'inconclusive',
  no_concluyente: 'inconclusive',
  inconcluso: 'inconclusive',
};

const REPRO_ALIASES: Record<string, ReproLevel> = {
  automated: 'automated',
  automatic: 'automated',
  automatizada: 'automated',
  automatizado: 'automated',
  scripted: 'scripted',
  script: 'scripted',
  con_script: 'scripted',
  documented: 'documented',
  documentada: 'documented',
  documentado: 'documented',
  manual: 'manual',
  anecdotal: 'anecdotal',
  anecdotica: 'anecdotal',
  anecdotico: 'anecdotal',
};

const CRITICALITY_ALIASES: Record<string, Criticality> = {
  critical: 'critical',
  critica: 'critical',
  critico: 'critical',
  high: 'high',
  alta: 'high',
  alto: 'high',
  medium: 'medium',
  media: 'medium',
  medio: 'medium',
  low: 'low',
  baja: 'low',
  bajo: 'low',
};

const EXPECT_OPS: Record<string, Expectation['op']> = {
  equals: 'equals',
  is: 'equals',
  igual: 'equals',
  es: 'equals',
  not: 'not',
  no: 'not',
  distinto: 'not',
  in: 'in',
  one_of: 'in',
  en: 'in',
  uno_de: 'in',
  min: 'min',
  minimo: 'min',
  at_least: 'min',
  max: 'max',
  maximo: 'max',
  at_most: 'max',
};

const ALL_VALUES = new Set(['any', 'all', '*', 'todos', 'todas', 'cualquiera']);

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

class Reader {
  readonly issues: ModelIssue[] = [];
  readonly warnings: string[];
  file = '';
  private lines = new Map<string, number>();

  constructor(warnings: string[]) {
    this.warnings = warnings;
  }

  use(file: string, lines: Map<string, number>): void {
    this.file = file;
    this.lines = lines;
  }

  line(path: string): number | undefined {
    let p = path;
    for (;;) {
      const l = this.lines.get(p);
      if (l !== undefined) return l;
      const cut = Math.max(p.lastIndexOf('.'), p.lastIndexOf('['));
      if (cut <= 0) return this.lines.get(p.slice(0, Math.max(0, cut))) ?? undefined;
      p = p.slice(0, cut);
    }
  }

  ref(path: string): SourceRef {
    const line = this.line(path);
    return line !== undefined ? { file: this.file, line } : { file: this.file };
  }

  error(path: string, message: string): void {
    const line = this.line(path);
    this.issues.push({ message: `${this.file}: ${message}`, path, ...(line !== undefined ? { line } : {}) });
  }

  warn(path: string, message: string): void {
    const line = this.line(path);
    this.warnings.push(`${this.file}${line !== undefined ? `:${line}` : ''}: ${message}`);
  }

  /** Value of a canonical field and its path, accepting every alias. */
  get(o: Obj, path: string, canon: string): { value: unknown; path: string } {
    for (const [k, v] of Object.entries(o)) {
      if (canonicalKey(k) === canon) return { value: v, path: path ? `${path}.${k}` : k };
    }
    return { value: undefined, path: path ? `${path}.${canon}` : canon };
  }

  /** Warns about keys that are not part of the format. */
  keys(o: Obj, path: string, allowed: string[]): void {
    const known = new Set(allowed);
    for (const k of Object.keys(o)) {
      const canon = canonicalKey(k);
      if (canon && known.has(canon)) continue;
      const hint = closest(foldKey(k), [...known, ...allowed.flatMap((a) => KEYS[a] ?? [])]);
      this.warn(path ? `${path}.${k}` : k, `unknown field "${k}" ignored${hint ? ` (did you mean "${hint}"?)` : ''}`);
    }
  }

  str(o: Obj, path: string, canon: string, required = false): string | undefined {
    const { value, path: p } = this.get(o, path, canon);
    if (value === undefined || value === null || value === '') {
      if (required) this.error(p, `"${canon}" is required`);
      return undefined;
    }
    if (typeof value === 'object') {
      this.error(p, `"${canon}" must be text`);
      return undefined;
    }
    return clean(String(value)).trim();
  }

  list(o: Obj, path: string, canon: string): { items: unknown[]; path: string } {
    const { value, path: p } = this.get(o, path, canon);
    if (value === undefined || value === null) return { items: [], path: p };
    if (Array.isArray(value)) return { items: value, path: p };
    return { items: [value], path: p };
  }

  strings(o: Obj, path: string, canon: string): string[] {
    const { items, path: p } = this.list(o, path, canon);
    const out: string[] = [];
    items.forEach((v, i) => {
      if (v === null || v === undefined || v === '') return;
      if (typeof v === 'object') this.error(`${p}[${i}]`, `"${canon}" must be a list of text`);
      else out.push(clean(String(v)).trim());
    });
    return out;
  }

  date(o: Obj, path: string, canon: string, required = false): string | undefined {
    const { value, path: p } = this.get(o, path, canon);
    if (value === undefined || value === null || value === '') {
      if (required) this.error(p, `"${canon}" is required (YYYY-MM-DD)`);
      return undefined;
    }
    const text = String(value).slice(0, 10);
    if (parseDate(text) === undefined) {
      this.error(p, `"${String(value)}" is not a valid date (YYYY-MM-DD)`);
      return undefined;
    }
    return text;
  }

  duration(o: Obj, path: string, canon: string): number | undefined {
    const { value, path: p } = this.get(o, path, canon);
    if (value === undefined || value === null || value === '') return undefined;
    const days = parseDuration(value);
    if (days === undefined) this.error(p, `"${String(value)}" is not a duration (use 180d, 26w, 6m or 1y)`);
    return days;
  }
}

// ───────────────────────────── Pieces ─────────────────────────────

/** Paths of version facts written as bare numbers. */
function numericVersions(value: unknown, prefix = ''): string[] {
  if (!isObj(value)) return [];
  const out: string[] = [];
  for (const [k, v] of Object.entries(value)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (typeof v === 'number' && /^(version|versi[oó]n)$/i.test(k)) out.push(key);
    else out.push(...numericVersions(v, key));
  }
  return out;
}

function readFacts(r: Reader, value: unknown, path: string): Facts {
  if (value === undefined || value === null) return {};
  if (!isObj(value)) {
    r.error(path, 'facts must be a mapping (component: { version: …, config: … })');
    return {};
  }
  for (const k of numericVersions(value)) r.warn(path, `"${k}" is written as a number; quote versions ("4.10") so 4.10 is not read as 4.1`);
  const facts = flattenFacts(value);
  const out: Facts = {};
  for (const [k, v] of Object.entries(facts)) out[clean(k)] = clean(v);
  if (Object.keys(out).length > MODEL_LIMITS.facts) r.error(path, `too many facts (limit ${MODEL_LIMITS.facts})`);
  return out;
}

function readInvalidators(r: Reader, o: Obj, path: string): Invalidator[] {
  const { items, path: p } = r.list(o, path, 'invalidated_by');
  const out: Invalidator[] = [];
  items.forEach((item, i) => {
    const ip = `${p}[${i}]`;
    let inv: Invalidator | undefined;
    if (isObj(item)) {
      r.keys(item, ip, ['fact', 'when', 'reason']);
      const fact = r.str(item, ip, 'fact', true);
      if (!fact) return;
      inv = parseInvalidator(fact, r.str(item, ip, 'when'), r.str(item, ip, 'reason'));
    } else if (item !== null && item !== undefined) {
      inv = parseInvalidator(clean(String(item)));
    } else return;
    if (!inv) r.error(ip, `unknown change rule in "${factText(isObj(item) ? item['when'] ?? item['cuando'] : item)}" (use ${RULES.slice(0, 8).join(', ')}…)`);
    else out.push(inv);
  });
  return out;
}

function readExpectation(r: Reader, value: unknown, path: string): Expectation | undefined {
  if (value === undefined || value === null) return undefined;
  if (!isObj(value)) return { op: 'equals', value: factText(value) };
  const entries = Object.entries(value);
  if (entries.length !== 1) {
    r.error(path, 'an expectation has one operator: equals, not, in, min or max');
    return undefined;
  }
  const [k, v] = entries[0] as [string, unknown];
  const op = EXPECT_OPS[foldKey(k)];
  if (!op) {
    r.error(path, `unknown operator "${k}" (use equals, not, in, min or max)`);
    return undefined;
  }
  if (op === 'in') return { op, value: (Array.isArray(v) ? v : [v]).map(factText) };
  return { op, value: factText(v) };
}

function readAssumptions(r: Reader, o: Obj, path: string): Assumption[] {
  const { items, path: p } = r.list(o, path, 'assumptions');
  const out: Assumption[] = [];
  items.forEach((item, i) => {
    const ip = `${p}[${i}]`;
    if (isObj(item)) {
      r.keys(item, ip, ['text', 'fact', 'expect']);
      const fact = r.str(item, ip, 'fact');
      const expect = readExpectation(r, r.get(item, ip, 'expect').value, ip);
      const text = r.str(item, ip, 'text') ?? (fact ? `${fact}` : undefined);
      if (!text) {
        r.error(ip, 'an assumption needs "text"');
        return;
      }
      if (fact && !expect) r.warn(ip, `assumption on "${fact}" has no "expect", so it cannot be checked`);
      out.push({ text, ...(fact ? { fact } : {}), ...(fact && expect ? { expect } : {}), ref: r.ref(ip) });
    } else if (item !== null && item !== undefined && item !== '') {
      out.push({ text: clean(String(item)).trim(), ref: r.ref(ip) });
    }
  });
  return out;
}

function readEvidence(r: Reader, o: Obj, path: string): Evidence[] {
  const { items, path: p } = r.list(o, path, 'evidence');
  const out: Evidence[] = [];
  items.forEach((item, i) => {
    const ip = `${p}[${i}]`;
    if (isObj(item)) {
      r.keys(item, ip, ['kind', 'ref', 'sha256', 'date']);
      const ref = r.str(item, ip, 'ref', true);
      if (!ref) return;
      const sha = r.str(item, ip, 'sha256');
      if (sha && !/^[a-f0-9]{64}$/i.test(sha)) r.warn(ip, 'sha256 should be 64 hexadecimal characters');
      const date = r.date(item, ip, 'date');
      out.push({ kind: r.str(item, ip, 'kind') ?? 'reference', ref, ...(sha ? { sha256: sha.toLowerCase() } : {}), ...(date ? { date } : {}) });
    } else if (item !== null && item !== undefined && item !== '') {
      out.push({ kind: 'reference', ref: clean(String(item)).trim() });
    }
  });
  return out;
}

function readReproducibility(r: Reader, o: Obj, path: string): Reproducibility {
  const { value, path: p } = r.get(o, path, 'reproducibility');
  if (value === undefined || value === null) return { level: 'anecdotal' };
  if (!isObj(value)) {
    const level = REPRO_ALIASES[foldKey(String(value))];
    if (!level) r.error(p, `unknown reproducibility "${String(value)}" (use ${REPRO_LEVELS.join(', ')})`);
    return { level: level ?? 'anecdotal' };
  }
  r.keys(value, p, ['level', 'script', 'reruns', 'consistent']);
  const levelText = r.str(value, p, 'level');
  let level: ReproLevel | undefined = levelText ? REPRO_ALIASES[foldKey(levelText)] : undefined;
  if (levelText && !level) r.error(p, `unknown reproducibility level "${levelText}" (use ${REPRO_LEVELS.join(', ')})`);
  const script = r.str(value, p, 'script');
  if (!level) level = script ? 'scripted' : 'anecdotal';
  const rerunsRaw = r.get(value, p, 'reruns').value;
  const reruns = typeof rerunsRaw === 'number' && rerunsRaw >= 0 ? Math.floor(rerunsRaw) : undefined;
  if (rerunsRaw !== undefined && reruns === undefined) r.error(`${p}.reruns`, '"reruns" must be a number');
  const consistentRaw = r.get(value, p, 'consistent').value;
  const consistent = typeof consistentRaw === 'boolean' ? consistentRaw : undefined;
  return { level, ...(script ? { script } : {}), ...(reruns !== undefined ? { reruns } : {}), ...(consistent !== undefined ? { consistent } : {}) };
}

function readInputs(r: Reader, o: Obj, path: string): Inputs | undefined {
  const { value, path: p } = r.get(o, path, 'inputs');
  if (value === undefined || value === null) return undefined;
  if (!isObj(value)) return { description: clean(String(value)) };
  r.keys(value, p, ['description', 'dataset', 'size', 'seed', 'sha256']);
  const size = r.get(value, p, 'size').value;
  const out: Inputs = {};
  const description = r.str(value, p, 'description');
  const dataset = r.str(value, p, 'dataset');
  const seed = r.str(value, p, 'seed');
  const sha = r.str(value, p, 'sha256');
  if (description) out.description = description;
  if (dataset) out.dataset = dataset;
  if (typeof size === 'number') out.size = size;
  if (seed) out.seed = seed;
  if (sha) out.sha256 = sha.toLowerCase();
  return out;
}

function readResult(r: Reader, value: unknown, path: string): Result | undefined {
  if (value === undefined || value === null || value === '') return undefined;
  const result = RESULT_ALIASES[foldKey(String(value))];
  if (!result) r.error(path, `unknown result "${String(value)}" (use ${RESULTS.join(', ')})`);
  return result;
}

function readConditions(r: Reader, value: unknown, path: string, skip: Set<string> = new Set()): Conditions {
  const out: Conditions = {};
  if (value === undefined || value === null) return out;
  if (!isObj(value)) {
    r.error(path, 'conditions must be a mapping (dimension: value)');
    return out;
  }
  for (const [k, v] of Object.entries(value)) {
    if (skip.has(canonicalKey(k) ?? '')) continue;
    const dim = clean(k).trim();
    const values = (Array.isArray(v) ? v : [v]).filter((x) => x !== null && x !== undefined && x !== '').map((x) => clean(factText(x)).trim());
    if (values.length === 0) continue;
    out[dim] = values;
  }
  return out;
}

function deriveResult(cases: Case[]): Result {
  const set = new Set(cases.map((c) => c.result));
  if (set.size === 1) return cases[0]?.result ?? 'inconclusive';
  return 'partial';
}

// ───────────────────────────── Sections ─────────────────────────────

interface Draft {
  name?: string;
  description?: string;
  asOf?: string;
  policy: { validFor?: number; minConfidence?: number };
  dimensions: Dimension[];
  environments: Environment[];
  defenses: (Defense & { file: string })[];
  experiments: Experiment[];
  claims: Claim[];
  accepted: Accepted[];
  /** Defense id per experiment as written, to resolve after every file is read. */
  pending: { exp: Experiment; path: string; file: string }[];
}

function readDimensions(r: Reader, value: unknown, path: string, draft: Draft): void {
  const add = (id: string, o: Obj | undefined, values: unknown, p: string): void => {
    const vals = (Array.isArray(values) ? values : values === undefined || values === null ? [] : [values]).map((v) => clean(factText(v)).trim()).filter(Boolean);
    if (vals.length === 0) r.error(p, `dimension "${id}" needs values`);
    if (vals.length > MODEL_LIMITS.values) r.error(p, `dimension "${id}" has too many values (limit ${MODEL_LIMITS.values})`);
    if (draft.dimensions.some((d) => d.id === id)) {
      r.error(p, `duplicate dimension "${id}"`);
      return;
    }
    const name = o ? r.str(o, p, 'name') : undefined;
    const description = o ? r.str(o, p, 'description') : undefined;
    draft.dimensions.push({ id, name: name ?? id, values: [...new Set(vals)], ...(description ? { description } : {}), ref: r.ref(p) });
  };
  if (Array.isArray(value)) {
    value.forEach((item, i) => {
      const p = `${path}[${i}]`;
      if (!isObj(item)) return r.error(p, 'a dimension is a mapping with "id" and "values"');
      r.keys(item, p, ['id', 'name', 'values', 'description']);
      const id = r.str(item, p, 'id', true);
      if (id) add(id, item, r.get(item, p, 'values').value, p);
    });
  } else if (isObj(value)) {
    for (const [k, v] of Object.entries(value)) {
      const p = `${path}.${k}`;
      if (isObj(v)) {
        r.keys(v, p, ['name', 'values', 'description']);
        add(clean(k), v, r.get(v, p, 'values').value, p);
      } else add(clean(k), undefined, v, p);
    }
  } else if (value !== undefined && value !== null) r.error(path, 'dimensions must be a list or a mapping');
}

function readEnvironments(r: Reader, value: unknown, path: string, draft: Draft): void {
  const add = (id: string, o: Obj, p: string): void => {
    r.keys(o, p, ['id', 'name', 'current', 'facts']);
    if (draft.environments.some((e) => e.id === id)) return r.error(p, `duplicate environment "${id}"`);
    const current = r.get(o, p, 'current').value === true;
    const facts = r.get(o, p, 'facts');
    draft.environments.push({ id, name: r.str(o, p, 'name') ?? id, current, facts: readFacts(r, facts.value, facts.path), ref: r.ref(p) });
  };
  if (Array.isArray(value)) {
    value.forEach((item, i) => {
      const p = `${path}[${i}]`;
      if (!isObj(item)) return r.error(p, 'an environment is a mapping with "id" and "facts"');
      const id = r.str(item, p, 'id', true);
      if (id) add(id, item, p);
    });
  } else if (isObj(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (!isObj(v)) r.error(`${path}.${k}`, 'an environment is a mapping with "facts"');
      else add(clean(k), v, `${path}.${k}`);
    }
  } else if (value !== undefined && value !== null) r.error(path, 'environments must be a list or a mapping');
}

function readDefense(r: Reader, o: Obj, p: string, idHint: string | undefined, draft: Draft): void {
  r.keys(o, p, ['id', 'name', 'component', 'protects', 'criticality', 'threats', 'dimensions', 'invalidated_by', 'depends_on', 'valid_for', 'owner', 'notes']);
  const id = idHint ?? r.str(o, p, 'id', true);
  if (!id) return;
  if (draft.defenses.some((d) => d.id === id)) return r.error(p, `duplicate defense "${id}"`);
  const critText = r.str(o, p, 'criticality');
  let criticality: Criticality = 'medium';
  if (critText) {
    const c = CRITICALITY_ALIASES[foldKey(critText)];
    if (!c) r.error(`${p}.criticality`, `unknown criticality "${critText}" (use ${CRITICALITIES.join(', ')})`);
    else criticality = c;
  }
  const component = r.str(o, p, 'component');
  const protects = r.str(o, p, 'protects');
  const validFor = r.duration(o, p, 'valid_for');
  const owner = r.str(o, p, 'owner');
  const notes = r.str(o, p, 'notes');
  draft.defenses.push({
    id,
    name: r.str(o, p, 'name') ?? id,
    ...(component ? { component } : {}),
    ...(protects ? { protects } : {}),
    criticality,
    threats: [...new Set(r.strings(o, p, 'threats'))],
    dimensions: [...new Set(r.strings(o, p, 'dimensions'))],
    invalidatedBy: readInvalidators(r, o, p),
    dependsOn: [...new Set(r.strings(o, p, 'depends_on'))],
    ...(validFor ? { validFor } : {}),
    ...(owner ? { owner } : {}),
    ...(notes ? { notes } : {}),
    ref: r.ref(p),
    file: r.file,
  });
}

const EXPERIMENT_KEYS = [
  'id',
  'title',
  'defense',
  'date',
  'by',
  'environment',
  'threat',
  'technique',
  'conditions',
  'cases',
  'result',
  'snapshot',
  'inputs',
  'assumptions',
  'metrics',
  'evidence',
  'limitations',
  'reproducibility',
  'invalidated_by',
  'valid_for',
  'valid_until',
  'supersedes',
  'notes',
];

function readExperiment(r: Reader, o: Obj, p: string, index: number, draft: Draft): void {
  r.keys(o, p, EXPERIMENT_KEYS);
  let id = r.str(o, p, 'id');
  if (!id) {
    id = `${slug(r.file.replace(/\.(ya?ml|json)$/i, '')) || 'exp'}-${index + 1}`;
    r.warn(p, `experiment without "id"; using "${id}"`);
  }
  const defense = r.str(o, p, 'defense', true) ?? '';
  const date = r.date(o, p, 'date', true) ?? '1970-01-01';
  const cond = r.get(o, p, 'conditions');
  const conditions = readConditions(r, cond.value, cond.path);
  const casesRaw = r.list(o, p, 'cases');
  const resultField = r.get(o, p, 'result');
  const declared = readResult(r, resultField.value, resultField.path);
  const cases: Case[] = [];
  if (casesRaw.items.length > MODEL_LIMITS.cases) r.error(casesRaw.path, `too many cases (limit ${MODEL_LIMITS.cases})`);
  casesRaw.items.slice(0, MODEL_LIMITS.cases).forEach((item, i) => {
    const cp = `${casesRaw.path}[${i}]`;
    if (!isObj(item)) return r.error(cp, 'a case is a mapping: { <dimension>: <value>, result: held|failed|… }');
    const rf = r.get(item, cp, 'result');
    const result = readResult(r, rf.value, rf.path);
    if (!result) {
      if (rf.value === undefined) r.error(cp, 'a case needs a "result"');
      return;
    }
    const inner = r.get(item, cp, 'conditions');
    const own = { ...readConditions(r, item, cp, new Set(['result', 'id', 'note', 'name', 'conditions'])), ...readConditions(r, inner.value, inner.path) };
    const caseId = r.str(item, cp, 'id') ?? `${id}#${i + 1}`;
    const note = r.str(item, cp, 'note');
    cases.push({ id: caseId, conditions: { ...conditions, ...own }, result, ...(note ? { note } : {}), ref: r.ref(cp) });
  });
  if (cases.length === 0) {
    if (!declared) r.error(resultField.path, `experiment "${id}" needs a "result" (or "cases")`);
    cases.push({ id, conditions, result: declared ?? 'inconclusive', ref: r.ref(p) });
  }
  const result = declared ?? deriveResult(cases);
  const snap = r.get(o, p, 'snapshot');
  const metricsRaw = r.get(o, p, 'metrics');
  const metrics: Record<string, number> = {};
  if (isObj(metricsRaw.value)) {
    for (const [k, v] of Object.entries(metricsRaw.value)) {
      if (typeof v === 'number' && Number.isFinite(v)) metrics[clean(k)] = v;
      else r.warn(`${metricsRaw.path}.${k}`, `metric "${k}" is not a number and was ignored`);
    }
  } else if (metricsRaw.value !== undefined && metricsRaw.value !== null) r.error(metricsRaw.path, 'metrics must be a mapping of numbers');
  const title = r.str(o, p, 'title');
  const by = r.str(o, p, 'by');
  const environment = r.str(o, p, 'environment');
  const threat = r.str(o, p, 'threat');
  const technique = r.str(o, p, 'technique');
  const inputs = readInputs(r, o, p);
  const validFor = r.duration(o, p, 'valid_for');
  const validUntil = r.date(o, p, 'valid_until');
  const notes = r.str(o, p, 'notes');
  const exp: Experiment = {
    id,
    ...(title ? { title } : {}),
    defense,
    date,
    ...(by ? { by } : {}),
    ...(environment ? { environment } : {}),
    ...(threat ? { threat } : {}),
    ...(technique ? { technique } : {}),
    conditions,
    cases,
    result,
    snapshot: readFacts(r, snap.value, snap.path),
    ...(inputs ? { inputs } : {}),
    assumptions: readAssumptions(r, o, p),
    metrics,
    evidence: readEvidence(r, o, p),
    limitations: r.strings(o, p, 'limitations'),
    reproducibility: readReproducibility(r, o, p),
    invalidatedBy: readInvalidators(r, o, p),
    ...(validFor ? { validFor } : {}),
    ...(validUntil ? { validUntil } : {}),
    supersedes: r.strings(o, p, 'supersedes'),
    ...(notes ? { notes } : {}),
    ref: r.ref(p),
  };
  draft.experiments.push(exp);
  draft.pending.push({ exp, path: p, file: r.file });
}

function readClaim(r: Reader, o: Obj, p: string, index: number, draft: Draft): void {
  r.keys(o, p, ['id', 'text', 'defense', 'threat', 'threats', 'scope', 'used_in', 'owner', 'date']);
  const text = r.str(o, p, 'text', true);
  if (!text) return;
  const id = r.str(o, p, 'id') ?? `claim-${draft.claims.length + index + 1}`;
  if (draft.claims.some((c) => c.id === id)) return r.error(p, `duplicate claim "${id}"`);
  const scopeField = r.get(o, p, 'scope');
  const scope = readConditions(r, scopeField.value, scopeField.path);
  for (const [k, v] of Object.entries(scope)) if (v.some((x) => ALL_VALUES.has(fold(x)))) delete scope[k];
  const owner = r.str(o, p, 'owner');
  const date = r.date(o, p, 'date');
  draft.claims.push({
    id,
    text,
    defense: r.str(o, p, 'defense', true) ?? '',
    threats: [...new Set([...r.strings(o, p, 'threat'), ...r.strings(o, p, 'threats')])],
    scope,
    usedIn: r.strings(o, p, 'used_in'),
    ...(owner ? { owner } : {}),
    ...(date ? { date } : {}),
    ref: r.ref(p),
  });
}

function readAccepted(r: Reader, value: unknown, path: string, draft: Draft): void {
  const items = Array.isArray(value) ? value : value === undefined || value === null ? [] : [value];
  items.forEach((item, i) => {
    const p = `${path}[${i}]`;
    if (!isObj(item)) return r.error(p, 'an accepted finding is { finding: <id>, reason: <why> }');
    r.keys(item, p, ['id', 'finding', 'reason', 'until']);
    const id = r.str(item, p, 'finding') ?? r.str(item, p, 'id');
    const reason = r.str(item, p, 'reason', true);
    if (!id || !reason) {
      if (!id) r.error(p, 'an accepted finding needs "finding"');
      return;
    }
    const until = r.date(item, p, 'until');
    draft.accepted.push({ id, reason, ...(until ? { until } : {}) });
  });
}

const TOP_KEYS = ['lab', 'name', 'description', 'as_of', 'policy', 'dimensions', 'environments', 'current', 'defenses', 'experiments', 'experiment', 'claims', 'accepted'];

function readDocument(r: Reader, doc: unknown, draft: Draft): void {
  if (doc === null || doc === undefined) return;
  if (Array.isArray(doc)) {
    doc.forEach((item, i) => (isObj(item) ? readExperiment(r, item, `[${i}]`, i, draft) : r.error(`[${i}]`, 'expected an experiment')));
    return;
  }
  if (!isObj(doc)) return r.error('', 'the file must contain a mapping');
  // A file that is a single experiment record.
  const isExperiment = Object.keys(doc).some((k) => canonicalKey(k) === 'defense') && Object.keys(doc).some((k) => ['result', 'cases'].includes(canonicalKey(k) ?? ''));
  if (isExperiment) {
    readExperiment(r, doc, '', draft.experiments.length, draft);
    return;
  }
  r.keys(doc, '', TOP_KEYS);
  const lab = r.get(doc, '', 'lab');
  const header: Obj = isObj(lab.value) ? lab.value : doc;
  const hp = isObj(lab.value) ? lab.path : '';
  if (isObj(lab.value)) r.keys(lab.value, lab.path, ['name', 'description', 'as_of', 'policy']);
  const name = typeof lab.value === 'string' ? clean(lab.value) : r.str(header, hp, 'name');
  if (name) {
    if (draft.name && draft.name !== name) r.warn(hp, `lab name "${name}" ignored; already named "${draft.name}"`);
    draft.name = draft.name ?? name;
  }
  const description = r.str(header, hp, 'description');
  if (description) draft.description = description;
  const asOf = r.date(header, hp, 'as_of');
  if (asOf) draft.asOf = asOf;
  const policy = r.get(header, hp, 'policy');
  if (isObj(policy.value)) {
    r.keys(policy.value, policy.path, ['valid_for', 'min_confidence']);
    const validFor = r.duration(policy.value, policy.path, 'valid_for');
    if (validFor) draft.policy.validFor = validFor;
    const mc = r.get(policy.value, policy.path, 'min_confidence').value;
    if (mc !== undefined) {
      if (typeof mc === 'number' && mc >= 0 && mc <= 1) draft.policy.minConfidence = mc;
      else r.error(`${policy.path}.min_confidence`, '"min_confidence" must be a number between 0 and 1');
    }
  }
  const dims = r.get(doc, '', 'dimensions');
  readDimensions(r, dims.value, dims.path, draft);
  const envs = r.get(doc, '', 'environments');
  readEnvironments(r, envs.value, envs.path, draft);
  const current = r.get(doc, '', 'current');
  if (current.value !== undefined && current.value !== null) {
    if (draft.environments.some((e) => e.id === 'current')) r.error(current.path, 'duplicate environment "current"');
    else draft.environments.push({ id: 'current', name: 'current', current: true, facts: readFacts(r, current.value, current.path), ref: r.ref(current.path) });
  }
  const defenses = r.get(doc, '', 'defenses');
  if (Array.isArray(defenses.value)) {
    defenses.value.forEach((d, i) => (isObj(d) ? readDefense(r, d, `${defenses.path}[${i}]`, undefined, draft) : r.error(`${defenses.path}[${i}]`, 'a defense is a mapping')));
  } else if (isObj(defenses.value)) {
    for (const [k, v] of Object.entries(defenses.value)) {
      if (isObj(v)) readDefense(r, v, `${defenses.path}.${k}`, clean(k), draft);
      else r.error(`${defenses.path}.${k}`, 'a defense is a mapping');
    }
  } else if (defenses.value !== undefined && defenses.value !== null) r.error(defenses.path, 'defenses must be a list or a mapping');
  for (const canon of ['experiments', 'experiment']) {
    const exps = r.list(doc, '', canon);
    exps.items.forEach((e, i) => {
      const ep = canon === 'experiment' && !Array.isArray(r.get(doc, '', canon).value) ? exps.path : `${exps.path}[${i}]`;
      if (isObj(e)) readExperiment(r, e, ep, i, draft);
      else r.error(ep, 'an experiment is a mapping');
    });
  }
  const claims = r.list(doc, '', 'claims');
  claims.items.forEach((c, i) => (isObj(c) ? readClaim(r, c, `${claims.path}[${i}]`, i, draft) : r.error(`${claims.path}[${i}]`, 'a claim is a mapping with "text" and "defense"')));
  const accepted = r.get(doc, '', 'accepted');
  readAccepted(r, accepted.value, accepted.path, draft);
}

// ───────────────────────────── Resolution ─────────────────────────────

/** Dimensions that matter for a defense: declared, else those its experiments and claims use. */
export function relevantDims(model: Pick<LabModel, 'dimensions' | 'experiments' | 'claims'>, defense: Defense): string[] {
  const known = model.dimensions.map((d) => d.id);
  if (defense.dimensions.length > 0) return defense.dimensions.filter((d) => known.includes(d));
  const used = new Set<string>();
  for (const e of model.experiments) if (e.defense === defense.id) for (const c of e.cases) for (const d of Object.keys(c.conditions)) used.add(d);
  for (const c of model.claims) if (c.defense === defense.id) for (const d of Object.keys(c.scope)) used.add(d);
  return known.filter((d) => used.has(d));
}

/** Threat an experiment speaks about: its own, or the only threat of its defense. */
export function effectiveThreat(exp: Experiment, defense: Defense | undefined): string | undefined {
  if (exp.threat) return exp.threat;
  if (!defense) return undefined;
  if (defense.threats.length === 1) return defense.threats[0];
  if (defense.threats.length === 0) return '*';
  return undefined;
}

/** Threats of a defense: declared ones plus those its experiments tested. */
export function defenseThreats(model: Pick<LabModel, 'experiments'>, defense: Defense): string[] {
  const out = [...defense.threats];
  for (const e of model.experiments) if (e.defense === defense.id && e.threat && !out.includes(e.threat)) out.push(e.threat);
  return out.length > 0 ? out : ['*'];
}

function resolve(r: Reader, draft: Draft): LabModel {
  // Undeclared dimensions are created from the values experiments and claims use.
  const declared = new Set(draft.dimensions.map((d) => d.id));
  const implicit = new Map<string, string[]>();
  const note = (dim: string, values: string[]): void => {
    if (declared.has(dim)) return;
    const list = implicit.get(dim) ?? [];
    for (const v of values) if (!ALL_VALUES.has(fold(v)) && !list.includes(v)) list.push(v);
    implicit.set(dim, list);
  };
  for (const e of draft.experiments) for (const c of e.cases) for (const [d, v] of Object.entries(c.conditions)) note(d, v);
  for (const c of draft.claims) for (const [d, v] of Object.entries(c.scope)) note(d, v);
  for (const [id, values] of implicit) {
    draft.dimensions.push({ id, name: id, values: values.slice(0, MODEL_LIMITS.values) });
    r.warnings.push(`dimension "${id}" is not declared; using the values the records mention (${values.join(', ')})`);
  }
  if (draft.dimensions.length > MODEL_LIMITS.dimensions) r.issues.push({ message: `too many dimensions (limit ${MODEL_LIMITS.dimensions})` });

  // Normalize condition values to the declared spelling; `all` means every value.
  const dimById = new Map(draft.dimensions.map((d) => [d.id, d]));
  const canonical = (dim: string, values: string[], where: string): string[] => {
    const d = dimById.get(dim);
    if (!d) return values;
    const out: string[] = [];
    for (const v of values) {
      if (ALL_VALUES.has(fold(v))) {
        out.push(...d.values);
        continue;
      }
      const match = d.values.find((x) => fold(x) === fold(v));
      if (match) out.push(match);
      else {
        out.push(v);
        const hint = closest(v, d.values);
        r.warnings.push(`${where}: "${v}" is not a value of dimension "${dim}"${hint ? ` (did you mean "${hint}"?)` : ''}`);
      }
    }
    return [...new Set(out)];
  };
  for (const e of draft.experiments) {
    for (const c of e.cases) for (const d of Object.keys(c.conditions)) c.conditions[d] = canonical(d, c.conditions[d] as string[], `experiment ${e.id}`);
    for (const d of Object.keys(e.conditions)) e.conditions[d] = canonical(d, e.conditions[d] as string[], `experiment ${e.id}`);
  }
  for (const c of draft.claims) for (const d of Object.keys(c.scope)) c.scope[d] = canonical(d, c.scope[d] as string[], `claim ${c.id}`);

  // Defenses referenced by experiments and claims must exist.
  const defenseIds = draft.defenses.map((d) => d.id);
  for (const { exp, path, file } of draft.pending) {
    if (exp.defense && !defenseIds.includes(exp.defense)) {
      const hint = closest(exp.defense, defenseIds);
      r.issues.push({ message: `${file}: experiment "${exp.id}" refers to unknown defense "${exp.defense}"${hint ? ` (did you mean "${hint}"?)` : ''}`, path, ...(exp.ref?.line ? { line: exp.ref.line } : {}) });
    }
  }
  for (const c of draft.claims) {
    if (c.defense && !defenseIds.includes(c.defense)) {
      const hint = closest(c.defense, defenseIds);
      r.issues.push({ message: `${c.ref?.file ?? ''}: claim "${c.id}" refers to unknown defense "${c.defense}"${hint ? ` (did you mean "${hint}"?)` : ''}`, ...(c.ref?.line ? { line: c.ref.line } : {}) });
    }
  }
  for (const d of draft.defenses) {
    for (const dim of d.dimensions) if (!dimById.has(dim)) r.issues.push({ message: `${d.file}: defense "${d.id}" lists unknown dimension "${dim}"`, ...(d.ref?.line ? { line: d.ref.line } : {}) });
  }

  // Unique experiment ids; supersedes must point to experiments.
  const seen = new Map<string, Experiment>();
  for (const e of draft.experiments) {
    const prev = seen.get(e.id);
    if (prev) r.issues.push({ message: `duplicate experiment id "${e.id}" (${prev.ref?.file ?? ''} and ${e.ref?.file ?? ''})`, ...(e.ref?.line ? { line: e.ref.line } : {}) });
    seen.set(e.id, e);
  }
  for (const e of draft.experiments) {
    for (const s of e.supersedes) if (!seen.has(s)) r.warnings.push(`experiment ${e.id} supersedes unknown experiment "${s}"`);
  }

  // Experiments inherit their defense's invalidators.
  const defenseById = new Map(draft.defenses.map((d) => [d.id, d]));
  for (const e of draft.experiments) {
    const d = defenseById.get(e.defense);
    if (!d) continue;
    const own = new Set(e.invalidatedBy.map((i) => `${i.fact}|${i.prefix}|${i.when}`));
    for (const inv of d.invalidatedBy) if (!own.has(`${inv.fact}|${inv.prefix}|${inv.when}`)) e.invalidatedBy.push(inv);
  }

  // Environments: exactly one is current.
  const currents = draft.environments.filter((e) => e.current);
  if (currents.length > 1) r.issues.push({ message: `only one environment can be current (${currents.map((e) => e.id).join(', ')})` });
  if (currents.length === 0 && draft.environments[0]) draft.environments[0].current = true;
  if (draft.environments.length === 0) r.warnings.push('the lab describes no environment; every experiment will be judged against an empty present');

  if (draft.experiments.length > MODEL_LIMITS.experiments) r.issues.push({ message: `too many experiments (limit ${MODEL_LIMITS.experiments})` });
  if (draft.defenses.length > MODEL_LIMITS.defenses) r.issues.push({ message: `too many defenses (limit ${MODEL_LIMITS.defenses})` });
  if (draft.claims.length > MODEL_LIMITS.claims) r.issues.push({ message: `too many claims (limit ${MODEL_LIMITS.claims})` });
  if (draft.defenses.length === 0 && r.issues.length === 0) r.issues.push({ message: 'the lab declares no defenses (add "defenses:")' });

  const model: LabModel = {
    name: draft.name ?? 'Unnamed lab',
    ...(draft.description ? { description: draft.description } : {}),
    ...(draft.asOf ? { asOf: draft.asOf } : {}),
    files: [],
    policy: { validFor: draft.policy.validFor ?? DEFAULT_VALID_FOR, minConfidence: draft.policy.minConfidence ?? DEFAULT_MIN_CONFIDENCE },
    dimensions: draft.dimensions,
    environments: draft.environments,
    defenses: draft.defenses.map(({ file: _file, ...d }) => d),
    experiments: draft.experiments.sort((a, b) => (a.date === b.date ? a.id.localeCompare(b.id) : a.date.localeCompare(b.date))),
    claims: draft.claims,
    accepted: draft.accepted,
  };

  // Bounded condition space per defense.
  for (const d of model.defenses) {
    const dims = relevantDims(model, d);
    let cells = defenseThreats(model, d).length;
    for (const dim of dims) cells *= dimById.get(dim)?.values.length ?? 1;
    if (cells > MAX_CELLS) {
      r.issues.push({ message: `defense "${d.id}" has ${cells} condition combinations (limit ${MAX_CELLS}); list fewer "dimensions" for it or fewer values` });
    }
  }
  return model;
}

/** Reads one or many record files into a lab. Throws {@link ModelError} with every problem found. */
export function loadLab(sources: Source[]): LoadResult {
  const warnings: string[] = [];
  const r = new Reader(warnings);
  if (sources.length === 0) throw new ModelError([{ message: 'no record files to read' }]);
  if (sources.length > MODEL_LIMITS.files) throw new ModelError([{ message: `too many files (limit ${MODEL_LIMITS.files})` }]);
  const draft: Draft = { policy: {}, dimensions: [], environments: [], defenses: [], experiments: [], claims: [], accepted: [], pending: [] };
  for (const source of sources) {
    try {
      const { value, lines } = parseYaml(source.text);
      r.use(source.file, lines);
      readDocument(r, value, draft);
    } catch (error) {
      if (error instanceof ModelError) {
        for (const issue of error.issues) r.issues.push({ ...issue, message: `${source.file}: ${issue.message}` });
      } else throw error;
    }
  }
  if (r.issues.length > 0) throw new ModelError(r.issues);
  const model = resolve(r, draft);
  if (r.issues.length > 0) throw new ModelError(r.issues);
  model.files = sources.map((s) => s.file);
  return { model, warnings };
}

/** Convenience for a single document. */
export function loadLabText(text: string, file = 'lab.yaml'): LoadResult {
  return loadLab([{ file, text }]);
}

/** The environment to judge against. */
export function pickEnvironment(model: LabModel, id?: string): Environment {
  if (id) {
    const env = model.environments.find((e) => e.id === id);
    if (!env) {
      const hint = closest(id, model.environments.map((e) => e.id));
      throw new ModelError([{ message: `unknown environment "${id}"${hint ? ` (did you mean "${hint}"?)` : ''}` }]);
    }
    return env;
  }
  return model.environments.find((e) => e.current) ?? { id: 'current', name: 'current', current: true, facts: {} };
}
