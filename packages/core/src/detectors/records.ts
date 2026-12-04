// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/** Record quality: is enough context written down for the result to be judged later? */
import { resultLabel } from '../i18n.js';
import { relevantDims } from '../model.js';
import type { Detector, DetectorFinding } from '../types.js';
import { claimsAbout, liveExperiments, refs, severityFor, usedInText } from './helpers.js';

export const noSnapshot: Detector = {
  id: 'no-snapshot',
  category: 'context',
  summary: { en: 'The experiment recorded no environment facts (versions, configuration, dependencies).', es: 'El experimento no registró hechos del entorno (versiones, configuración, dependencias).' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => Object.keys(e.snapshot).length === 0)
      .map((e): DetectorFinding => {
        const d = ctx.defense(e.defense);
        const claims = claimsAbout(ctx, e);
        return {
          key: e.id,
          severity: severityFor('high', d, claims),
          title: ctx.t(`${e.id} recorded no environment`, `${e.id} no registró el entorno`),
          explanation:
            ctx.t(
              `“${resultLabel(ctx.lang, e.result)}” is all that is left of ${e.id}: without the versions and configuration it ran under, nobody can tell whether the result still applies. It can only be trusted on faith.`,
              `De ${e.id} solo queda “${resultLabel(ctx.lang, e.result)}”: sin las versiones y la configuración con que se ejecutó, nadie puede saber si el resultado todavía aplica. Solo se puede creer por fe.`,
            ) + usedInText(ctx, claims),
          suggestion: ctx.t(
            `Add a snapshot with the facts of ${d?.component ?? 'the defense'}${d?.dependsOn.length ? ` and ${d.dependsOn.join(', ')}` : ''}. "adversary-memory record" and "run" capture it automatically.`,
            `Agrega un contexto con los hechos de ${d?.component ?? 'la defensa'}${d?.dependsOn.length ? ` y ${d.dependsOn.join(', ')}` : ''}. "adversary-memory record" y "run" lo capturan solos.`,
          ),
          defense: e.defense,
          experiment: e.id,
          locations: refs(e.ref),
        };
      });
  },
};

export const noDefenseVersion: Detector = {
  id: 'no-defense-version',
  category: 'context',
  summary: { en: 'The snapshot does not say which version of the defense was tested.', es: 'El contexto no dice qué versión de la defensa se probó.' },
  detect(ctx) {
    const out: DetectorFinding[] = [];
    for (const e of liveExperiments(ctx)) {
      const d = ctx.defense(e.defense);
      if (!d?.component || Object.keys(e.snapshot).length === 0) continue;
      if (e.snapshot[`${d.component}.version`] !== undefined) continue;
      out.push({
        key: e.id,
        severity: severityFor('medium', d),
        title: ctx.t(`${e.id} does not record the version of ${d.component}`, `${e.id} no registra la versión de ${d.component}`),
        explanation: ctx.t(
          `Upgrades are the most common reason a past result stops being true, and ${e.id} cannot be compared against one.`,
          `Las actualizaciones son la razón más común por la que un resultado deja de ser cierto, y ${e.id} no se puede comparar contra ninguna.`,
        ),
        suggestion: ctx.t(`Record ${d.component}.version in the snapshot.`, `Registra ${d.component}.version en el contexto.`),
        defense: d.id,
        experiment: e.id,
        locations: refs(e.ref),
      });
    }
    return out;
  },
};

export const missingDependencyFacts: Detector = {
  id: 'missing-dependency-facts',
  category: 'context',
  summary: { en: 'The snapshot omits components the defense depends on.', es: 'El contexto omite componentes de los que depende la defensa.' },
  detect(ctx) {
    const out: DetectorFinding[] = [];
    for (const e of liveExperiments(ctx)) {
      const d = ctx.defense(e.defense);
      if (!d || d.dependsOn.length === 0 || Object.keys(e.snapshot).length === 0) continue;
      const missing = d.dependsOn.filter((p) => !Object.keys(e.snapshot).some((k) => k === p || k.startsWith(`${p}.`)));
      if (missing.length === 0) continue;
      out.push({
        key: e.id,
        severity: severityFor('medium', d),
        title: ctx.t(`${e.id} does not record ${missing.join(', ')}`, `${e.id} no registra ${missing.join(', ')}`),
        explanation: ctx.t(
          `${d.name} depends on ${missing.join(', ')}, but the experiment did not write down their state. A change there would go unnoticed.`,
          `${d.name} depende de ${missing.join(', ')}, pero el experimento no anotó su estado. Un cambio ahí pasaría inadvertido.`,
        ),
        suggestion: ctx.t('Capture those facts in the snapshot.', 'Captura esos hechos en el contexto.'),
        defense: d.id,
        experiment: e.id,
        locations: refs(e.ref),
      });
    }
    return out;
  },
};

export const noInvalidators: Detector = {
  id: 'no-invalidators',
  category: 'context',
  summary: { en: 'Nobody declared which changes would make the conclusion false.', es: 'Nadie declaró qué cambios harían falsa la conclusión.' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => e.invalidatedBy.length === 0)
      .map((e): DetectorFinding => {
        const d = ctx.defense(e.defense);
        const c = d?.component ?? 'component';
        return {
          key: e.id,
          severity: severityFor('medium', d),
          title: ctx.t(`${e.id} does not say what would invalidate it`, `${e.id} no dice qué lo invalidaría`),
          explanation: ctx.t(
            'Every change to its context will show as drift whose effect is unknown, and a change that truly matters cannot be told apart from noise.',
            'Todo cambio en su contexto aparecerá como una desviación de efecto desconocido, y un cambio que de verdad importa no se distingue del ruido.',
          ),
          suggestion: ctx.t(
            `Declare invalidated_by on the experiment or on its defense, e.g. ${c}.version@minor and ${c}.config.*.`,
            `Declara invalidated_by en el experimento o en su defensa, p. ej. ${c}.version@minor y ${c}.config.*.`,
          ),
          defense: e.defense,
          experiment: e.id,
          locations: refs(e.ref, d?.ref),
        };
      });
  },
};

export const invalidatorNotCaptured: Detector = {
  id: 'invalidator-not-captured',
  category: 'context',
  summary: { en: 'An invalidating fact was declared but not recorded in the snapshot.', es: 'Se declaró un hecho invalidante pero no se registró en el contexto.' },
  detect(ctx) {
    const out: DetectorFinding[] = [];
    for (const e of liveExperiments(ctx)) {
      const keys = Object.keys(e.snapshot);
      if (keys.length === 0) continue;
      const missing = e.invalidatedBy.filter((inv) => (inv.prefix ? !keys.some((k) => k === inv.fact || k.startsWith(`${inv.fact}.`)) : e.snapshot[inv.fact] === undefined)).map((inv) => inv.raw);
      if (missing.length === 0) continue;
      out.push({
        key: e.id,
        severity: severityFor('medium', ctx.defense(e.defense)),
        title: ctx.t(`${e.id} cannot be checked against ${missing.join(', ')}`, `${e.id} no se puede comprobar contra ${missing.join(', ')}`),
        explanation: ctx.t(
          'The rule says a change there would invalidate the result, but the value at test time was never recorded, so a change cannot be detected.',
          'La regla dice que un cambio ahí invalidaría el resultado, pero el valor al momento de la prueba nunca se registró, así que no se puede detectar el cambio.',
        ),
        suggestion: ctx.t('Record those facts when the experiment runs.', 'Registra esos hechos cuando se ejecute el experimento.'),
        defense: e.defense,
        experiment: e.id,
        locations: refs(e.ref),
      });
    }
    return out;
  },
};

export const unrecordedCondition: Detector = {
  id: 'unrecorded-condition',
  category: 'conditions',
  summary: { en: 'A condition that matters for the defense was not recorded.', es: 'No se registró una condición que importa para la defensa.' },
  detect(ctx) {
    const out: DetectorFinding[] = [];
    for (const e of liveExperiments(ctx)) {
      const d = ctx.defense(e.defense);
      if (!d) continue;
      const dims = relevantDims(ctx.model, d);
      const missing = dims.filter((dim) => e.cases.some((c) => !c.conditions[dim] || c.conditions[dim].length === 0));
      if (missing.length === 0) continue;
      const claims = claimsAbout(ctx, e);
      out.push({
        key: e.id,
        severity: severityFor('medium', d, claims),
        title: ctx.t(`${e.id} does not record ${missing.join(', ')}`, `${e.id} no registra ${missing.join(', ')}`),
        explanation: ctx.t(
          `Other experiments of ${d.name} show these conditions matter. Without them, ${e.id} cannot vouch for any particular value and does not count for any combination on the map.`,
          `Otros experimentos de ${d.name} muestran que estas condiciones importan. Sin ellas, ${e.id} no respalda ningún valor concreto y no cuenta para ninguna combinación del mapa.`,
        ),
        suggestion: ctx.t(`Record ${missing.map((m) => `${m}: <value>`).join(', ')} (or a list when the experiment swept several values).`, `Registra ${missing.map((m) => `${m}: <valor>`).join(', ')} (o una lista si el experimento recorrió varios valores).`),
        defense: d.id,
        experiment: e.id,
        locations: refs(e.ref),
      });
    }
    return out;
  },
};

export const unknownConditionValue: Detector = {
  id: 'unknown-condition-value',
  category: 'conditions',
  summary: { en: 'A recorded condition value is not one of the declared values of its dimension.', es: 'Un valor de condición registrado no es uno de los valores declarados de su dimensión.' },
  detect(ctx) {
    const out: DetectorFinding[] = [];
    const dims = new Map(ctx.model.dimensions.map((d) => [d.id, d]));
    for (const e of liveExperiments(ctx)) {
      const bad = new Set<string>();
      for (const c of e.cases) for (const [d, vals] of Object.entries(c.conditions)) for (const v of vals) if (dims.get(d) && !dims.get(d)?.values.includes(v)) bad.add(`${d}=${v}`);
      if (bad.size === 0) continue;
      out.push({
        key: e.id,
        severity: 'low',
        title: ctx.t(`${e.id} uses undeclared values: ${[...bad].join(', ')}`, `${e.id} usa valores no declarados: ${[...bad].join(', ')}`),
        explanation: ctx.t('Undeclared values never appear on the map, so this part of the experiment is invisible.', 'Los valores no declarados nunca aparecen en el mapa, así que esta parte del experimento es invisible.'),
        suggestion: ctx.t('Fix the spelling or add the value to the dimension.', 'Corrige la escritura o agrega el valor a la dimensión.'),
        defense: e.defense,
        experiment: e.id,
        locations: refs(e.ref),
      });
    }
    return out;
  },
};

export const noThreat: Detector = {
  id: 'no-threat',
  category: 'conditions',
  summary: { en: 'The experiment does not say which threat it simulated.', es: 'El experimento no dice qué amenaza simuló.' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => !e.threat && (ctx.defense(e.defense)?.threats.length ?? 0) > 1)
      .map((e) => ({
        key: e.id,
        severity: severityFor('medium', ctx.defense(e.defense)),
        title: ctx.t(`${e.id} does not say which threat it simulated`, `${e.id} no dice qué amenaza simuló`),
        explanation: ctx.t(
          `${ctx.defense(e.defense)?.name ?? e.defense} covers several threats (${ctx.defense(e.defense)?.threats.join(', ')}); a result without its threat cannot be placed on the map.`,
          `${ctx.defense(e.defense)?.name ?? e.defense} cubre varias amenazas (${ctx.defense(e.defense)?.threats.join(', ')}); un resultado sin su amenaza no se puede ubicar en el mapa.`,
        ),
        suggestion: ctx.t('Add "threat:" to the experiment.', 'Agrega "amenaza:" al experimento.'),
        defense: e.defense,
        experiment: e.id,
        locations: refs(e.ref),
      }));
  },
};

export const noInputs: Detector = {
  id: 'no-inputs',
  category: 'conditions',
  summary: { en: 'The input data of the experiment (payloads, dataset, corpus) is not described.', es: 'No se describen los datos de entrada del experimento (cargas, conjunto de datos, corpus).' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => !e.inputs || Object.keys(e.inputs).length === 0)
      .map((e) => ({
        key: e.id,
        severity: 'low' as const,
        title: ctx.t(`${e.id} does not describe its input data`, `${e.id} no describe sus datos de entrada`),
        explanation: ctx.t('“Held” against 12 payloads and “held” against 12,000 are different conclusions.', '“Resistió” ante 12 cargas y “resistió” ante 12 000 son conclusiones distintas.'),
        suggestion: ctx.t('Add inputs: { dataset, size, seed, sha256 }.', 'Agrega entradas: { conjunto, cantidad, semilla, sha256 }.'),
        defense: e.defense,
        experiment: e.id,
        locations: refs(e.ref),
      }));
  },
};

export const noEvidence: Detector = {
  id: 'no-evidence',
  category: 'evidence',
  summary: { en: 'The result has no evidence attached.', es: 'El resultado no tiene evidencia adjunta.' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => e.evidence.length === 0)
      .map((e) => {
        const claims = claimsAbout(ctx, e);
        return {
          key: e.id,
          severity: severityFor('medium', ctx.defense(e.defense), claims),
          title: ctx.t(`${e.id} has no evidence`, `${e.id} no tiene evidencia`),
          explanation: ctx.t('The result is a statement nobody can check: no report, log or capture backs it.', 'El resultado es una afirmación que nadie puede comprobar: ningún informe, registro o captura lo respalda.') + usedInText(ctx, claims),
          suggestion: ctx.t('Attach the report, logs or captures, with their sha256.', 'Adjunta el informe, los registros o las capturas, con su sha256.'),
          defense: e.defense,
          experiment: e.id,
          locations: refs(e.ref),
        };
      });
  },
};

export const evidenceWithoutHash: Detector = {
  id: 'evidence-without-hash',
  category: 'evidence',
  summary: { en: 'Evidence is referenced without a hash, so it can change silently.', es: 'La evidencia se referencia sin hash, así que puede cambiar sin que nadie lo note.' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => e.evidence.length > 0 && e.evidence.some((x) => !x.sha256))
      .map((e) => ({
        key: e.id,
        severity: 'low' as const,
        title: ctx.t(`${e.id} references evidence without a hash`, `${e.id} referencia evidencia sin hash`),
        explanation: ctx.t('A file or link without a fingerprint can be replaced or edited after the fact.', 'Un archivo o enlace sin huella puede reemplazarse o editarse después.'),
        suggestion: ctx.t('Add sha256 to each evidence item.', 'Agrega sha256 a cada evidencia.'),
        defense: e.defense,
        experiment: e.id,
        locations: refs(e.ref),
      }));
  },
};

export const noLimitations: Detector = {
  id: 'no-limitations',
  category: 'evidence',
  summary: { en: 'The experiment declares no limitations.', es: 'El experimento no declara limitaciones.' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => e.limitations.length === 0)
      .map((e) => ({
        key: e.id,
        severity: 'low' as const,
        title: ctx.t(`${e.id} declares no limitations`, `${e.id} no declara limitaciones`),
        explanation: ctx.t('Every test has limits. None declared usually means nobody thought about them, and readers will assume none exist.', 'Toda prueba tiene límites. Que no se declare ninguno suele significar que nadie pensó en ellos, y quien lo lea supondrá que no existen.'),
        suggestion: ctx.t('List what was not covered (parameters, protocols, paths, data).', 'Enumera lo que no se cubrió (parámetros, protocolos, rutas, datos).'),
        defense: e.defense,
        experiment: e.id,
        locations: refs(e.ref),
      }));
  },
};

export const noMetrics: Detector = {
  id: 'no-metrics',
  category: 'evidence',
  summary: { en: 'A decisive result without numbers.', es: 'Un resultado decisivo sin números.' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => (e.result === 'held' || e.result === 'failed') && Object.keys(e.metrics).length === 0 && e.cases.length === 1)
      .map((e) => ({
        key: e.id,
        severity: 'low' as const,
        title: ctx.t(`${e.id} says “${resultLabel(ctx.lang, e.result)}” without numbers`, `${e.id} dice “${resultLabel(ctx.lang, e.result)}” sin números`),
        explanation: ctx.t('Held 3 of 3 attempts or 2,998 of 3,000? Without metrics the strength of the result is unknown.', '¿Resistió 3 de 3 intentos o 2998 de 3000? Sin métricas no se conoce la fuerza del resultado.'),
        suggestion: ctx.t('Add metrics: { attempts, blocked, detected, bypassed, … }.', 'Agrega métricas: { intentos, bloqueados, detectados, evadidos, … }.'),
        defense: e.defense,
        experiment: e.id,
        locations: refs(e.ref),
      }));
  },
};

export const weakReproducibility: Detector = {
  id: 'weak-reproducibility',
  category: 'reproducibility',
  summary: { en: 'The experiment cannot be repeated the same way.', es: 'El experimento no se puede repetir de la misma forma.' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => (e.reproducibility.level === 'manual' || e.reproducibility.level === 'anecdotal') && !e.reproducibility.script)
      .map((e) => {
        const claims = claimsAbout(ctx, e);
        return {
          key: e.id,
          severity: severityFor('medium', ctx.defense(e.defense), claims),
          title: ctx.t(`${e.id} cannot be repeated the same way`, `${e.id} no se puede repetir de la misma forma`),
          explanation: ctx.t(
            `It is ${e.reproducibility.level}: when something changes, nobody can re-run it and compare, so the memory cannot be refreshed.`,
            `Es ${e.reproducibility.level === 'manual' ? 'manual' : 'anecdótico'}: cuando algo cambie, nadie podrá repetirlo y comparar, así que la memoria no se puede actualizar.`,
          ),
          suggestion: ctx.t('Turn it into a script and record it under reproducibility.script.', 'Conviértelo en un script y regístralo en reproducibilidad.script.'),
          defense: e.defense,
          experiment: e.id,
          locations: refs(e.ref),
        };
      });
  },
};

export const flakyResult: Detector = {
  id: 'flaky-result',
  category: 'reproducibility',
  summary: { en: 'Reruns of the experiment did not agree.', es: 'Las repeticiones del experimento no coincidieron.' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => e.reproducibility.consistent === false)
      .map((e) => ({
        key: e.id,
        severity: severityFor('high', ctx.defense(e.defense)),
        title: ctx.t(`${e.id} gave different results when repeated`, `${e.id} dio resultados distintos al repetirlo`),
        explanation: ctx.t('A defense that holds only sometimes is not holding: a condition that matters is changing between runs.', 'Una defensa que resiste solo a veces no está resistiendo: una condición que importa cambia entre ejecuciones.'),
        suggestion: ctx.t('Record every run as a case and look for what differs (timing, load, data, node).', 'Registra cada ejecución como un caso y busca qué difiere (tiempos, carga, datos, nodo).'),
        defense: e.defense,
        experiment: e.id,
        locations: refs(e.ref),
      }));
  },
};

export const singleRun: Detector = {
  id: 'single-run',
  category: 'reproducibility',
  summary: { en: 'A result about an important defense that ran only once.', es: 'Un resultado sobre una defensa importante que se ejecutó una sola vez.' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => {
        const d = ctx.defense(e.defense);
        return (d?.criticality === 'critical' || d?.criticality === 'high') && e.reproducibility.level !== 'automated' && (e.reproducibility.reruns ?? 0) < 2;
      })
      .map((e) => ({
        key: e.id,
        severity: 'low' as const,
        title: ctx.t(`${e.id} ran once`, `${e.id} se ejecutó una sola vez`),
        explanation: ctx.t('One run cannot tell a stable defense from a lucky one.', 'Una sola ejecución no distingue una defensa estable de una con suerte.'),
        suggestion: ctx.t('Repeat it and record reruns and whether they were consistent.', 'Repítelo y registra las repeticiones y si fueron consistentes.'),
        defense: e.defense,
        experiment: e.id,
        locations: refs(e.ref),
      }));
  },
};

export const RECORD_DETECTORS: Detector[] = [
  noSnapshot,
  noDefenseVersion,
  missingDependencyFacts,
  noInvalidators,
  invalidatorNotCaptured,
  unrecordedCondition,
  unknownConditionValue,
  noThreat,
  noInputs,
  noEvidence,
  evidenceWithoutHash,
  noLimitations,
  noMetrics,
  weakReproducibility,
  flakyResult,
  singleRun,
];
