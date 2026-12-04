// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/** Full analysis: judge the memory, learn from it, plan the next experiments and run the detectors. */
import { CRITICALITY_WEIGHT, SEVERITIES, SEVERITY_RANK, STATUSES, VERDICTS } from './catalog.js';
import { BUILT_IN_DETECTORS } from './detectors/index.js';
import { evaluateLab, type LabState } from './evaluate.js';
import { learn } from './lessons.js';
import { loadLab, type Source } from './model.js';
import { plan } from './plan.js';
import { CATEGORIES as ALL_CATEGORIES, type AnalyzeOptions, type Category, type DetectorContext, type Finding, type Lang, type LabModel, type Report, type Severity, type Summary } from './types.js';
import { listJoin, parseDate } from './util.js';
import { TOOL_NAME, VERSION } from './version.js';

const t = (l: Lang, en: string, es: string): string => (l === 'es' ? es : en);

export function parseSeverity(text: string): Severity {
  const v = text.toLowerCase();
  const map: Record<string, Severity> = { critical: 'critical', critica: 'critical', crítica: 'critical', high: 'high', alta: 'high', medium: 'medium', media: 'medium', low: 'low', baja: 'low' };
  const s = map[v];
  if (!s) throw new Error(`Unknown severity "${text}". Use ${SEVERITIES.join(', ')}`);
  return s;
}

export function parseCategories(text: string): Category[] {
  const out: Category[] = [];
  for (const part of text.split(',').map((p) => p.trim()).filter(Boolean)) {
    if (!(ALL_CATEGORIES as string[]).includes(part)) throw new Error(`Unknown category "${part}". Use ${ALL_CATEGORIES.join(', ')}`);
    out.push(part as Category);
  }
  return out;
}

export const atOrAbove = (severity: Severity, threshold: Severity): boolean => SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];

function contextOf(state: LabState, lessons: Report['lessons']): DetectorContext {
  const defenses = new Map(state.model.defenses.map((d) => [d.id, d]));
  const experiments = new Map(state.model.experiments.map((e) => [e.id, e]));
  return {
    model: state.model,
    lang: state.lang,
    asOf: state.asOf,
    environment: state.environment,
    validity: state.validity,
    maps: state.maps,
    claims: state.claims,
    lessons,
    defense: (id) => defenses.get(id),
    experiment: (id) => experiments.get(id),
    t: (en, es) => (state.lang === 'es' ? es : en),
  };
}

function isAccepted(model: LabModel, id: string, asOf: string): { reason: string; until?: string } | undefined {
  for (const a of model.accepted) {
    const match = a.id === id || (a.id.endsWith(':') && id.startsWith(a.id)) || id.startsWith(`${a.id}:`);
    if (!match) continue;
    if (a.until && (parseDate(a.until) ?? 0) < (parseDate(asOf) ?? 0)) continue;
    return { reason: a.reason, ...(a.until ? { until: a.until } : {}) };
  }
  return undefined;
}

function summarize(state: LabState, report: Omit<Report, 'summary'>): Summary {
  const l = state.lang;
  const experiments = Object.fromEntries(STATUSES.map((s) => [s, 0])) as Summary['experiments'];
  experiments.total = report.experiments.length;
  for (const v of report.experiments) experiments[v.status] += 1;
  const claims = Object.fromEntries(VERDICTS.map((v) => [v, 0])) as Summary['claims'];
  claims.total = report.claims.length;
  for (const c of report.claims) claims[c.verdict] += 1;

  let claimsScore: number | null = null;
  if (report.claims.length > 0) {
    let num = 0;
    let den = 0;
    for (const c of report.claims) {
      const d = state.model.defenses.find((x) => x.id === c.defense);
      const w = CRITICALITY_WEIGHT[d?.criticality ?? 'medium'] * (1 + c.usedIn.length);
      const value = c.verdict === 'contradicted' ? 0 : c.verdict === 'weak' ? c.support * 0.7 : c.support;
      num += w * value;
      den += w;
    }
    claimsScore = den ? Math.round((num / den) * 100) : 0;
  }
  const live = report.experiments.filter((v) => v.status !== 'superseded');
  const memoryScore = live.length ? Math.round(((experiments.valid + 0.5 * experiments.drifted) / live.length) * 100) : 0;
  const tested = report.defenses.filter((d) => d.timeline.length > 0);
  const pairwise = tested.length ? tested.reduce((s, d) => s + d.pairwise.ratio, 0) / tested.length : 0;
  const openFailures = report.defenses.reduce((s, d) => s + d.counts.failed + d.counts.partial + d.counts.contradictory, 0);
  const findings = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of report.findings) if (!f.accepted) findings[f.severity] += 1;

  const env = `“${state.environment.name}”`;
  const parts: string[] = [];
  if (report.claims.length > 0) {
    const notBacked = report.claims.length - claims.supported;
    if (notBacked === 0) parts.push(t(l, `Every claim is demonstrated under today’s conditions in ${env}.`, `Cada conclusión está demostrada en las condiciones de hoy en ${env}.`));
    else {
      const used = report.claims.filter((c) => c.verdict !== 'supported' && c.usedIn.length > 0).length;
      parts.push(
        t(
          l,
          `${notBacked} of ${report.claims.length} claim${report.claims.length === 1 ? " goes" : "s go"} beyond what is demonstrated today${used ? ` (${used} of them reused in reports or sign-offs)` : ''}${claims.contradicted ? `; ${claims.contradicted} contradicted by current failures` : ''}.`,
          `${notBacked} de ${report.claims.length} conclusi${report.claims.length === 1 ? "ón va" : "ones van"} más allá de lo demostrado hoy${used ? ` (${used} reutilizada${used === 1 ? '' : 's'} en informes o aprobaciones)` : ''}${claims.contradicted ? `; ${claims.contradicted} contradicha${claims.contradicted === 1 ? '' : 's'} por fallas vigentes` : ''}.`,
        ),
      );
    }
  }
  if (live.length > 0) {
    if (experiments.valid === live.length) parts.push(live.length === 1 ? t(l, `The only experiment is still valid in ${env}.`, `El único experimento sigue vigente en ${env}.`) : t(l, `All ${live.length} experiments are still valid in ${env}.`, `Los ${live.length} experimentos siguen vigentes en ${env}.`));
    else {
      const lostWhy: string[] = [];
      if (experiments.invalidated) lostWhy.push(t(l, `${experiments.invalidated} invalidated`, `${experiments.invalidated} invalidado${experiments.invalidated === 1 ? '' : 's'}`));
      if (experiments.expired) lostWhy.push(t(l, `${experiments.expired} expired`, `${experiments.expired} vencido${experiments.expired === 1 ? '' : 's'}`));
      if (experiments.drifted) lostWhy.push(t(l, `${experiments.drifted} drifted`, `${experiments.drifted} desviado${experiments.drifted === 1 ? '' : 's'}`));
      if (experiments['context-lost']) lostWhy.push(t(l, `${experiments['context-lost']} without context`, `${experiments['context-lost']} sin contexto`));
      parts.push(t(l, `Only ${experiments.valid} of ${live.length} experiments are still valid in ${env} (${listJoin(lostWhy, 'and')}).`, `Solo ${experiments.valid} de ${live.length} experimentos siguen vigentes en ${env} (${listJoin(lostWhy, 'y')}).`));
    }
  } else parts.push(t(l, 'The memory holds no experiments yet.', 'La memoria todavía no tiene experimentos.'));

  return {
    experiments,
    claims,
    defenses: report.defenses.length,
    claimsScore,
    memoryScore,
    pairwise,
    openFailures,
    findings,
    headline: parts.join(' '),
  };
}

export function analyze(model: LabModel, options: AnalyzeOptions = {}, warnings: string[] = []): Report {
  const state = evaluateLab(model, {
    ...(options.lang ? { lang: options.lang } : {}),
    ...(options.asOf ? { asOf: options.asOf } : {}),
    ...(options.environment ? { environment: options.environment } : {}),
    ...(options.overrides ? { overrides: options.overrides } : {}),
  });
  const l = state.lang;
  const lessons = learn(model, state.maps, state.obs, l);
  const next = plan(model, state.maps, state.obs, state.validity, lessons, l);
  const ctx = contextOf(state, lessons);
  const allWarnings = [...warnings];

  const detectors = [...BUILT_IN_DETECTORS, ...(options.plugins ?? []).flatMap((p) => p.detectors ?? [])];
  const only = options.only && options.only.length > 0 ? new Set(options.only) : undefined;
  const findings: Finding[] = [];
  const seen = new Set<string>();
  for (const detector of detectors) {
    if (only && !only.has(detector.category)) continue;
    let produced: unknown;
    try {
      produced = detector.detect(ctx);
    } catch (error) {
      allWarnings.push(t(l, `detector "${detector.id}" failed: ${(error as Error).message}`, `el detector "${detector.id}" falló: ${(error as Error).message}`));
      continue;
    }
    if (!Array.isArray(produced)) {
      allWarnings.push(t(l, `detector "${detector.id}" did not return a list`, `el detector "${detector.id}" no devolvió una lista`));
      continue;
    }
    for (const f of produced) {
      if (!f || typeof f.key !== 'string' || typeof f.title !== 'string' || !SEVERITIES.includes(f.severity)) {
        allWarnings.push(t(l, `detector "${detector.id}" returned a malformed finding`, `el detector "${detector.id}" devolvió un hallazgo mal formado`));
        continue;
      }
      const id = `${detector.id}:${f.key}`;
      if (seen.has(id)) continue;
      seen.add(id);
      const accepted = isAccepted(model, id, state.asOf);
      findings.push({
        id,
        detector: detector.id,
        category: detector.category,
        severity: f.severity,
        title: String(f.title),
        explanation: String(f.explanation ?? ''),
        suggestion: String(f.suggestion ?? ''),
        ...(f.defense ? { defense: f.defense } : {}),
        ...(f.experiment ? { experiment: f.experiment } : {}),
        ...(f.claim ? { claim: f.claim } : {}),
        locations: Array.isArray(f.locations) ? f.locations : [],
        ...(accepted ? { accepted } : {}),
      });
    }
  }
  findings.sort((a, b) => Number(!!a.accepted) - Number(!!b.accepted) || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || ALL_CATEGORIES.indexOf(a.category) - ALL_CATEGORIES.indexOf(b.category) || a.id.localeCompare(b.id));

  const partial: Omit<Report, 'summary'> = {
    tool: TOOL_NAME,
    version: VERSION,
    lang: l,
    asOf: state.asOf,
    lab: { name: model.name, files: model.files, environment: { id: state.environment.id, name: state.environment.name } },
    policy: model.policy,
    dimensions: model.dimensions,
    experiments: model.experiments.map((e) => state.validity.get(e.id)).filter((v): v is NonNullable<typeof v> => !!v),
    defenses: model.defenses.map((d) => state.maps.get(d.id)).filter((m): m is NonNullable<typeof m> => !!m),
    claims: state.claims,
    lessons,
    next,
    findings,
    warnings: allWarnings,
  };
  let report: Report = { ...partial, summary: summarize(state, partial) };
  for (const plugin of options.plugins ?? []) {
    if (!plugin.transformReport) continue;
    try {
      report = plugin.transformReport(report, ctx) ?? report;
    } catch (error) {
      report.warnings.push(t(l, `plugin "${plugin.name}" failed: ${(error as Error).message}`, `el plugin "${plugin.name}" falló: ${(error as Error).message}`));
    }
  }
  return report;
}

/** Reads the sources and analyzes them in one call. */
export function analyzeSources(sources: Source[], options: AnalyzeOptions = {}): Report {
  const { model, warnings } = loadLab(sources);
  return analyze(model, options, warnings);
}
