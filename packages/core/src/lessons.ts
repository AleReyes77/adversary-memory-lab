// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * What the lab learns from its own memory: under which conditions each defense tends to fail, which environment
 * facts its failures concentrate on, where a version introduced or fixed a failure, and where identical recorded
 * conditions gave different results (something that matters is not being recorded).
 *
 * These are observed associations over the whole history (outdated experiments included: they are memory),
 * never proof of causation. Thresholds are deliberately conservative: at least two failures.
 */
import { cellKey, combinations, covers, type Observation } from './conditions.js';
import type { DefenseMap, Experiment, Lang, LabModel, Lesson } from './types.js';
import { listJoin, pct, shortHash } from './util.js';

const t = (l: Lang, en: string, es: string): string => (l === 'es' ? es : en);

/** Failure weight of a result: failed 1, partial ½, held 0. */
const failure = (o: Observation): number => (o.result === 'failed' ? 1 : o.result === 'partial' ? 0.5 : 0);

interface Stat {
  n: number;
  f: number;
  ids: Set<string>;
}

const stat = (list: Observation[]): Stat => ({ n: list.length, f: list.reduce((s, o) => s + failure(o), 0), ids: new Set(list.filter((o) => failure(o) > 0).map((o) => o.exp.id)) });
const rate = (s: Stat): number => (s.n ? s.f / s.n : 0);
const fmt = (x: number): string => (Number.isInteger(x) ? String(x) : x.toFixed(1));

export const LESSON_THRESHOLDS = {
  /** Minimum failures (partial counts half) behind a pattern. */
  failures: 2,
  /** Minimum failure rate under the pattern. */
  rate: 0.5,
  /** Minimum ratio between the failure rate under the pattern and outside it. */
  lift: 1.5,
} as const;

export function learn(model: LabModel, maps: Map<string, DefenseMap>, obsByDefense: Map<string, Observation[]>, l: Lang): Lesson[] {
  const lessons: Lesson[] = [];
  const add = (lesson: Omit<Lesson, 'id'>): void => {
    lessons.push({ id: `${lesson.kind}:${lesson.defense}:${shortHash(lesson.title)}`, ...lesson });
  };

  for (const defense of model.defenses) {
    const map = maps.get(defense.id);
    const all = (obsByDefense.get(defense.id) ?? []).filter((o) => o.result !== 'inconclusive' && o.threat !== undefined);
    if (!map || all.length < 2) continue;

    for (const threat of map.threats) {
      const obs = all.filter((o) => o.threat === threat);
      if (obs.length < 2) continue;
      const base = stat(obs);
      if (base.f < LESSON_THRESHOLDS.failures) continue;
      const tag = map.threats.length > 1 ? ` (${threat})` : '';

      // 1. Single condition values.
      const singles = new Set<string>();
      map.dims.forEach((d, i) => {
        const values = model.dimensions.find((x) => x.id === d)?.values ?? [];
        for (const v of values) {
          const inside = obs.filter((o) => o.case.conditions[d]?.includes(v));
          const outside = obs.filter((o) => !o.case.conditions[d]?.includes(v));
          const si = stat(inside);
          const so = stat(outside);
          const ri = rate(si);
          const ro = rate(so);
          if (si.f < LESSON_THRESHOLDS.failures || ri < LESSON_THRESHOLDS.rate) continue;
          if (ro > 0 && ri / ro < LESSON_THRESHOLDS.lift) continue;
          singles.add(`${i}=${v}`);
          add({
            kind: 'condition',
            defense: defense.id,
            threat,
            title: t(l, `${defense.name} fails when ${d}=${v}${tag}`, `${defense.name} falla cuando ${d}=${v}${tag}`),
            detail: t(
              l,
              `${fmt(si.f)} failures in ${si.n} cases with ${d}=${v} (${pct(ri)}), against ${fmt(so.f)} in ${so.n} otherwise (${pct(ro)}).`,
              `${fmt(si.f)} fallas en ${si.n} casos con ${d}=${v} (${pct(ri)}), contra ${fmt(so.f)} en ${so.n} en los demás (${pct(ro)}).`,
            ),
            failures: si.f,
            total: si.n,
            ...(ro > 0 ? { lift: ri / ro } : {}),
            conditions: { [d]: v },
            experiments: [...si.ids],
          });
        }
      });

      // 2. Interactions: two values that fail together but not apart.
      for (let i = 0; i < map.dims.length; i++) {
        for (let j = i + 1; j < map.dims.length; j++) {
          const di = map.dims[i] as string;
          const dj = map.dims[j] as string;
          const vi = model.dimensions.find((x) => x.id === di)?.values ?? [];
          const vj = model.dimensions.find((x) => x.id === dj)?.values ?? [];
          for (const a of vi) {
            for (const b of vj) {
              if (singles.has(`${i}=${a}`) || singles.has(`${j}=${b}`)) continue;
              const both = obs.filter((o) => o.case.conditions[di]?.includes(a) && o.case.conditions[dj]?.includes(b));
              const sb = stat(both);
              const rb = rate(sb);
              if (sb.f < LESSON_THRESHOLDS.failures || rb < 0.6) continue;
              const ra = rate(stat(obs.filter((o) => o.case.conditions[di]?.includes(a) && !o.case.conditions[dj]?.includes(b))));
              const rbb = rate(stat(obs.filter((o) => o.case.conditions[dj]?.includes(b) && !o.case.conditions[di]?.includes(a))));
              if (rb - Math.max(ra, rbb) < 0.4) continue;
              add({
                kind: 'interaction',
                defense: defense.id,
                threat,
                title: t(l, `${defense.name} fails when ${di}=${a} and ${dj}=${b} meet${tag}`, `${defense.name} falla cuando coinciden ${di}=${a} y ${dj}=${b}${tag}`),
                detail: t(
                  l,
                  `${fmt(sb.f)} failures in ${sb.n} cases with both (${pct(rb)}), while each value alone fails ${pct(ra)} and ${pct(rbb)} of the time. Pairwise testing exists for this.`,
                  `${fmt(sb.f)} fallas en ${sb.n} casos con ambos (${pct(rb)}), mientras que cada valor por separado falla ${pct(ra)} y ${pct(rbb)} de las veces. Para esto existen las pruebas por pares.`,
                ),
                failures: sb.f,
                total: sb.n,
                conditions: { [di]: a, [dj]: b },
                experiments: [...sb.ids],
              });
            }
          }
        }
      }

      // 3. Environment facts the failures concentrate on (facts that changed together are reported together).
      const facts = new Set<string>();
      for (const o of obs) for (const k of Object.keys(o.exp.snapshot)) facts.add(k);
      const groups = new Map<string, { facts: string[]; value: string[]; inside: Stat; outside: Stat }>();
      for (const fact of [...facts].sort()) {
        const withFact = obs.filter((o) => o.exp.snapshot[fact] !== undefined);
        const values = [...new Set(withFact.map((o) => o.exp.snapshot[fact] as string))];
        if (values.length < 2) continue;
        for (const v of values) {
          const inside = withFact.filter((o) => o.exp.snapshot[fact] === v);
          const outside = withFact.filter((o) => o.exp.snapshot[fact] !== v);
          const si = stat(inside);
          const so = stat(outside);
          if (si.f < LESSON_THRESHOLDS.failures || rate(si) < 0.6 || so.n < 2 || rate(so) > 0.2) continue;
          const key = inside.map((o) => `${o.exp.id}#${o.case.id}`).sort().join(',');
          const g = groups.get(key);
          if (g) {
            g.facts.push(fact);
            g.value.push(v);
          } else groups.set(key, { facts: [fact], value: [v], inside: si, outside: so });
        }
      }
      const declared = (fact: string): boolean =>
        model.experiments.some((e) => e.defense === defense.id && e.invalidatedBy.some((inv) => (inv.prefix ? fact === inv.fact || fact.startsWith(`${inv.fact}.`) : inv.fact === fact)));
      for (const g of groups.values()) {
        // Facts someone already declared as invalidating come first: they are the known explanation.
        const order = g.facts.map((_, k) => k).sort((a, b) => Number(declared(g.facts[b] as string)) - Number(declared(g.facts[a] as string)) || a - b);
        g.facts = order.map((k) => g.facts[k] as string);
        g.value = order.map((k) => g.value[k] as string);
        const pairs = g.facts.map((f, k) => `${f} = ${g.value[k]}`);
        add({
          kind: 'fact',
          defense: defense.id,
          threat,
          title: t(l, `${defense.name} fails when ${pairs[0]}${pairs.length > 1 ? ` (+${pairs.length - 1})` : ''}${tag}`, `${defense.name} falla cuando ${pairs[0]}${pairs.length > 1 ? ` (+${pairs.length - 1})` : ''}${tag}`),
          detail: t(
            l,
            `${fmt(g.inside.f)} failures in ${g.inside.n} cases with ${listJoin(pairs, 'and')}${g.facts.length > 1 ? ' (they changed together, so the data cannot tell them apart)' : ''}, against ${fmt(g.outside.f)} in ${g.outside.n} with other values.`,
            `${fmt(g.inside.f)} fallas en ${g.inside.n} casos con ${listJoin(pairs, 'y')}${g.facts.length > 1 ? ' (cambiaron juntos, así que los datos no los distinguen)' : ''}, contra ${fmt(g.outside.f)} en ${g.outside.n} con otros valores.`,
          ),
          failures: g.inside.f,
          total: g.inside.n,
          fact: g.facts[0] as string,
          experiments: [...g.inside.ids],
        });
      }
    }

    // 4. Regressions and fixes: the same combination, a different result after a change.
    const dimValues = map.dims.map((d) => model.dimensions.find((x) => x.id === d)?.values ?? []);
    const transitions = new Map<string, { kind: 'regression' | 'fix'; from: Experiment; to: Experiment; cells: Set<string>; changed: string[] }>();
    for (const threat of map.threats) {
      for (const values of combinations(dimValues)) {
        const history = all.filter((o) => covers(o, threat, map.dims, values)).sort((a, b) => (a.date === b.date ? a.exp.id.localeCompare(b.exp.id) : a.date.localeCompare(b.date)));
        for (let k = 1; k < history.length; k++) {
          const prev = history[k - 1] as Observation;
          const next = history[k] as Observation;
          const kind = prev.result === 'held' && next.result !== 'held' ? 'regression' : prev.result !== 'held' && next.result === 'held' ? 'fix' : undefined;
          if (!kind) continue;
          // Without both contexts there is nothing to compare: a change cannot be named.
          if (Object.keys(prev.exp.snapshot).length === 0 || Object.keys(next.exp.snapshot).length === 0) continue;
          const changed = [...new Set([...Object.keys(prev.exp.snapshot), ...Object.keys(next.exp.snapshot)])].filter((f) => prev.exp.snapshot[f] !== next.exp.snapshot[f]);
          if (changed.length === 0) continue; // same context: that is a contradiction, not a change
          const key = `${kind}|${prev.exp.id}|${next.exp.id}`;
          const entry = transitions.get(key) ?? { kind, from: prev.exp, to: next.exp, cells: new Set<string>(), changed };
          entry.cells.add(cellKey(threat, values));
          transitions.set(key, entry);
        }
      }
    }
    const version = defense.component ? `${defense.component}.version` : undefined;
    for (const tr of transitions.values()) {
      const vf = version && tr.from.snapshot[version] && tr.to.snapshot[version] && tr.from.snapshot[version] !== tr.to.snapshot[version] ? version : undefined;
      const what = vf
        ? `${tr.from.snapshot[vf]} → ${tr.to.snapshot[vf]}`
        : tr.changed.slice(0, 3).map((f) => `${f} ${tr.from.snapshot[f] ?? '∅'} → ${tr.to.snapshot[f] ?? '∅'}`).join('; ');
      const n = tr.cells.size;
      add({
        kind: tr.kind,
        defense: defense.id,
        title:
          tr.kind === 'regression'
            ? t(l, `Regression in ${defense.name}: ${what}`, `Regresión en ${defense.name}: ${what}`)
            : t(l, `${defense.name} fixed by ${what}`, `${defense.name} corregida con ${what}`),
        detail:
          tr.kind === 'regression'
            ? t(l, `Held in ${tr.from.id} (${tr.from.date}) and failed in ${tr.to.id} (${tr.to.date}) under ${n} identical condition combination${n === 1 ? '' : 's'}.`, `Resistió en ${tr.from.id} (${tr.from.date}) y falló en ${tr.to.id} (${tr.to.date}) con ${n} combinaci${n === 1 ? 'ón' : 'ones'} de condiciones idénticas.`)
            : t(l, `Failed in ${tr.from.id} (${tr.from.date}) and held in ${tr.to.id} (${tr.to.date}) under ${n} identical condition combination${n === 1 ? '' : 's'}.`, `Falló en ${tr.from.id} (${tr.from.date}) y resistió en ${tr.to.id} (${tr.to.date}) con ${n} combinaci${n === 1 ? 'ón' : 'ones'} de condiciones idénticas.`),
        failures: tr.kind === 'regression' ? n : 0,
        total: n,
        ...(vf ? { fact: vf } : tr.changed[0] ? { fact: tr.changed[0] } : {}),
        experiments: [tr.from.id, tr.to.id],
      });
    }

    // 5. Hidden variables: same recorded conditions and context, different results today.
    const seen = new Set<string>();
    for (const cell of map.cells) {
      if (cell.state !== 'contradictory') continue;
      const key = [...cell.experiments].sort().join(',');
      if (seen.has(key)) continue;
      seen.add(key);
      const exps = cell.experiments.map((id) => model.experiments.find((e) => e.id === id)).filter((e): e is Experiment => !!e);
      const candidates = hiddenCandidates(exps, map.dims, l);
      add({
        kind: 'hidden-variable',
        defense: defense.id,
        threat: cell.threat,
        title: t(l, `${defense.name}: same conditions, different results`, `${defense.name}: mismas condiciones, resultados distintos`),
        detail: t(
          l,
          `${listJoin(cell.experiments, 'and')} recorded identical conditions (${map.dims.map((d, i) => `${d}=${cell.values[i]}`).join(', ') || cell.threat}) and context but disagree. Something that matters is not being recorded. ${candidates}`,
          `${listJoin(cell.experiments, 'y')} registraron condiciones (${map.dims.map((d, i) => `${d}=${cell.values[i]}`).join(', ') || cell.threat}) y contexto idénticos, pero no coinciden. Algo que importa no se está registrando. ${candidates}`,
        ),
        failures: 1,
        total: cell.experiments.length,
        experiments: cell.experiments,
      });
    }
  }
  const order: Record<Lesson['kind'], number> = { regression: 0, 'hidden-variable': 1, interaction: 2, condition: 3, fact: 4, fix: 5 };
  return lessons.sort((a, b) => order[a.kind] - order[b.kind] || b.failures - a.failures || a.id.localeCompare(b.id));
}

/** What differs between experiments that should have agreed. */
function hiddenCandidates(exps: Experiment[], dims: string[], l: Lang): string {
  const diffs: string[] = [];
  const inputs = (e: Experiment): string => [e.inputs?.dataset, e.inputs?.size, e.inputs?.seed].filter((x) => x !== undefined).join('/');
  if (new Set(exps.map(inputs)).size > 1) diffs.push(t(l, `input data (${exps.map((e) => inputs(e) || '—').join(' vs ')})`, `datos de entrada (${exps.map((e) => inputs(e) || '—').join(' vs ')})`));
  const extra = new Set<string>();
  for (const e of exps) for (const c of e.cases) for (const d of Object.keys(c.conditions)) if (!dims.includes(d)) extra.add(d);
  for (const d of extra) {
    const values = exps.map((e) => [...new Set(e.cases.flatMap((c) => c.conditions[d] ?? []))].join('|') || '—');
    if (new Set(values).size > 1) diffs.push(`${d} (${values.join(' vs ')})`);
  }
  if (new Set(exps.map((e) => e.by ?? '')).size > 1) diffs.push(t(l, `who ran it (${exps.map((e) => e.by ?? '—').join(' vs ')})`, `quién lo ejecutó (${exps.map((e) => e.by ?? '—').join(' vs ')})`));
  if (new Set(exps.map((e) => e.technique ?? '')).size > 1) diffs.push(t(l, `technique (${exps.map((e) => e.technique ?? '—').join(' vs ')})`, `técnica (${exps.map((e) => e.technique ?? '—').join(' vs ')})`));
  if (diffs.length === 0) return t(l, 'Nothing else they recorded differs: record more (input data, configuration, timing).', 'Nada más de lo que registraron difiere: registra más (datos de entrada, configuración, tiempos).');
  return t(l, `Candidates: ${listJoin(diffs, 'and')}.`, `Candidatos: ${listJoin(diffs, 'y')}.`);
}
