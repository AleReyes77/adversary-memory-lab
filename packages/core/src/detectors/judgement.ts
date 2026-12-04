// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/** Validity, claims, coverage and learning: what the memory means today. */
import { verdictLabel } from '../i18n.js';
import type { Detector, DetectorFinding } from '../types.js';
import { claimsAbout, liveExperiments, refs, severityFor, usedInText } from './helpers.js';

// ───────────────────────────── Validity ─────────────────────────────

export const invalidatedEvidence: Detector = {
  id: 'invalidated-evidence',
  category: 'validity',
  summary: { en: 'A declared invalidating change happened after the experiment.', es: 'Ocurrió un cambio invalidante declarado después del experimento.' },
  detect(ctx) {
    const out: DetectorFinding[] = [];
    for (const e of liveExperiments(ctx)) {
      const v = ctx.validity.get(e.id);
      if (!v || v.invalidated.length === 0) continue;
      const claims = claimsAbout(ctx, e);
      // An experiment that newer ones already replace on every combination is history: report it, quietly.
      const newest = [...ctx.maps.values()].some((m) => m.id === e.defense && m.cells.some((c) => c.experiments[0] === e.id));
      out.push({
        key: e.id,
        severity: newest ? severityFor('high', ctx.defense(e.defense), claims) : 'medium',
        title: ctx.t(`${e.id} no longer applies: ${v.invalidated.map((c) => c.fact).join(', ')} changed`, `${e.id} ya no aplica: cambió ${v.invalidated.map((c) => c.fact).join(', ')}`),
        explanation:
          v.summary +
          (newest ? usedInText(ctx, claims) : ctx.t(' Newer experiments already speak for every condition it covered.', ' Experimentos más nuevos ya hablan por todas las condiciones que cubría.')),
        suggestion: ctx.t(`Re-run ${e.id} under the current environment before reusing its result.`, `Repite ${e.id} en el entorno actual antes de reutilizar su resultado.`),
        defense: e.defense,
        experiment: e.id,
        locations: refs(e.ref),
      });
    }
    return out;
  },
};

export const brokenAssumption: Detector = {
  id: 'broken-assumption',
  category: 'validity',
  summary: { en: 'An assumption of the experiment is false in the environment now.', es: 'Un supuesto del experimento es falso ahora en el entorno.' },
  detect(ctx) {
    const out: DetectorFinding[] = [];
    for (const e of liveExperiments(ctx)) {
      const v = ctx.validity.get(e.id);
      if (!v || v.brokenAssumptions.length === 0) continue;
      const claims = claimsAbout(ctx, e);
      for (const b of v.brokenAssumptions) {
        const a = e.assumptions.find((x) => x.text === b.text);
        out.push({
          key: `${e.id}:${b.fact}`,
          severity: severityFor('high', ctx.defense(e.defense), claims),
          title: ctx.t(`${e.id} assumed “${b.text}”, which is no longer true`, `${e.id} supuso “${b.text}”, y ya no es cierto`),
          explanation:
            ctx.t(`${b.fact} is ${b.actual ?? '(absent)'} now; the experiment relied on it being ${b.expected}. Its result says nothing about the new situation.`, `${b.fact} vale ${b.actual ?? '(ausente)'} ahora; el experimento dependía de que fuera ${b.expected}. Su resultado no dice nada sobre la nueva situación.`) +
            usedInText(ctx, claims),
          suggestion: ctx.t('Re-run the experiment under the new situation, or restore the assumption.', 'Repite el experimento en la nueva situación, o restablece el supuesto.'),
          defense: e.defense,
          experiment: e.id,
          locations: refs(a?.ref, e.ref),
        });
      }
    }
    return out;
  },
};

export const expiredEvidence: Detector = {
  id: 'expired-evidence',
  category: 'validity',
  summary: { en: 'The experiment is older than its validity window.', es: 'El experimento es más antiguo que su vigencia.' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => ctx.validity.get(e.id)?.status === 'expired')
      .map((e) => {
        const v = ctx.validity.get(e.id);
        return {
          key: e.id,
          severity: severityFor('medium', ctx.defense(e.defense), claimsAbout(ctx, e)),
          title: ctx.t(`${e.id} expired on ${v?.expiredOn}`, `${e.id} venció el ${v?.expiredOn}`),
          explanation: ctx.t('The world changes in ways no snapshot captures (new techniques, new traffic, new code paths). Past its window the result is history.', 'El mundo cambia de formas que ningún contexto captura (técnicas nuevas, tráfico nuevo, rutas de código nuevas). Pasada su vigencia, el resultado es historia.'),
          suggestion: ctx.t(`Re-run ${e.id}, or extend valid_for if there is a reason to trust it longer.`, `Repite ${e.id}, o amplía la vigencia si hay una razón para confiar más tiempo.`),
          defense: e.defense,
          experiment: e.id,
          locations: refs(e.ref),
        };
      });
  },
};

export const undeclaredDrift: Detector = {
  id: 'undeclared-drift',
  category: 'validity',
  summary: { en: 'The context changed and nobody declared whether the change matters.', es: 'El contexto cambió y nadie declaró si el cambio importa.' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => ctx.validity.get(e.id)?.status === 'drifted')
      .map((e) => {
        const v = ctx.validity.get(e.id);
        const onlyUnknown = (v?.drift.length ?? 0) === 0;
        return {
          key: e.id,
          severity: onlyUnknown ? 'low' as const : severityFor('medium', ctx.defense(e.defense), claimsAbout(ctx, e)),
          title: onlyUnknown ? ctx.t(`${e.id} cannot be fully checked`, `${e.id} no se puede comprobar por completo`) : ctx.t(`${e.id} ran under a context that has changed`, `${e.id} se ejecutó en un contexto que cambió`),
          explanation: v?.summary ?? '',
          suggestion: onlyUnknown
            ? ctx.t('Describe the missing facts in the environment, or record them in the experiment.', 'Describe los hechos que faltan en el entorno, o regístralos en el experimento.')
            : ctx.t('Decide: declare the change as invalidating (and re-run), or re-run once and record the new snapshot.', 'Decide: declara el cambio como invalidante (y repite), o repite una vez y registra el nuevo contexto.'),
          defense: e.defense,
          experiment: e.id,
          locations: refs(e.ref),
        };
      });
  },
};

export const uncheckedAssumption: Detector = {
  id: 'unchecked-assumption',
  category: 'validity',
  summary: { en: 'Assumptions written as prose that no fact can check.', es: 'Supuestos escritos en prosa que ningún hecho puede comprobar.' },
  detect(ctx) {
    return liveExperiments(ctx)
      .filter((e) => e.assumptions.some((a) => !a.fact || !a.expect))
      .map((e) => {
        const n = e.assumptions.filter((a) => !a.fact || !a.expect).length;
        return {
          key: e.id,
          severity: 'low' as const,
          title: ctx.t(`${e.id} has ${n} assumption${n === 1 ? '' : 's'} nobody can check`, `${e.id} tiene ${n} supuesto${n === 1 ? '' : 's'} que nadie puede comprobar`),
          explanation: ctx.t('If an assumption silently stops being true, the result stays “valid” on paper.', 'Si un supuesto deja de cumplirse en silencio, el resultado sigue “vigente” en el papel.'),
          suggestion: ctx.t('Tie each assumption to a fact: { text, fact, expect }.', 'Ata cada supuesto a un hecho: { texto, hecho, espera }.'),
          defense: e.defense,
          experiment: e.id,
          locations: refs(e.ref),
        };
      });
  },
};

// ───────────────────────────── Claims ─────────────────────────────

function claimDetector(id: string, verdict: 'contradicted' | 'overreaching' | 'stale' | 'unsupported' | 'weak', base: 'critical' | 'high' | 'medium', summary: { en: string; es: string }): Detector {
  return {
    id,
    category: 'claims',
    summary,
    detect(ctx) {
      return ctx.claims
        .filter((c) => c.verdict === verdict)
        .map((c) => {
          const claim = ctx.model.claims.find((x) => x.id === c.id);
          const d = ctx.defense(c.defense);
          return {
            key: c.id,
            severity: severityFor(base, d, [c]),
            title: `${verdictLabel(ctx.lang, c.verdict)}: “${c.text}”`,
            explanation: [c.statement, ...c.gaps.slice(0, 4).map((g) => g.text)].join(' '),
            suggestion:
              verdict === 'contradicted'
                ? ctx.t('Stop reusing the claim; fix the defense or narrow the claim to the conditions where it holds.', 'Deja de reutilizar la conclusión; corrige la defensa o limita la conclusión a las condiciones donde se cumple.')
                : verdict === 'weak'
                  ? ctx.t('Strengthen the weakest evidence (repeat it scripted, attach hashed evidence).', 'Refuerza la evidencia más débil (repítela con script, adjunta evidencia con hash).')
                  : ctx.t('Narrow the claim’s scope to what is demonstrated, or run the experiments in "next".', 'Limita el alcance de la conclusión a lo demostrado, o ejecuta los experimentos de "next".'),
            defense: c.defense,
            claim: c.id,
            locations: refs(claim?.ref),
          };
        });
    },
  };
}

export const claimContradicted = claimDetector('claim-contradicted', 'contradicted', 'critical', { en: 'A current experiment shows the defense failing inside the claim.', es: 'Un experimento vigente muestra la defensa fallando dentro de la conclusión.' });
export const claimOverreach = claimDetector('claim-overreach', 'overreaching', 'high', { en: 'The claim speaks about conditions where it was never demonstrated.', es: 'La conclusión habla de condiciones donde nunca se demostró.' });
export const claimStale = claimDetector('claim-stale', 'stale', 'high', { en: 'Every demonstration behind the claim is outdated.', es: 'Toda demostración detrás de la conclusión está obsoleta.' });
export const claimUnsupported = claimDetector('claim-unsupported', 'unsupported', 'high', { en: 'No current experiment demonstrates the claim.', es: 'Ningún experimento vigente demuestra la conclusión.' });
export const claimWeak = claimDetector('claim-weak', 'weak', 'medium', { en: 'The claim rests on low-confidence evidence.', es: 'La conclusión se apoya en evidencia de baja confianza.' });

// ───────────────────────────── Coverage ─────────────────────────────

export const openFailure: Detector = {
  id: 'open-failure',
  category: 'coverage',
  summary: { en: 'The defense fails today under some conditions.', es: 'La defensa falla hoy en algunas condiciones.' },
  detect(ctx) {
    const out: DetectorFinding[] = [];
    for (const map of ctx.maps.values()) {
      for (const threat of map.threats) {
        const cells = map.cells.filter((c) => c.threat === threat && (c.state === 'failed' || c.state === 'partial'));
        if (cells.length === 0) continue;
        const d = ctx.defense(map.id);
        const shown = cells.slice(0, 3).map((c) => map.dims.map((dim, i) => `${dim}=${c.values[i]}`).join(', ') || threat);
        out.push({
          key: `${map.id}:${threat}`,
          severity: severityFor('high', d),
          title: ctx.t(`${map.name} fails today against ${threat} under ${cells.length} condition combination${cells.length === 1 ? '' : 's'}`, `${map.name} falla hoy ante ${threat} en ${cells.length} combinaci${cells.length === 1 ? 'ón' : 'ones'} de condiciones`),
          explanation: ctx.t(`Current experiments (${[...new Set(cells.flatMap((c) => c.experiments.slice(0, 1)))].join(', ')}) show it failing under ${shown.join('; ')}${cells.length > 3 ? '…' : ''}.`, `Experimentos vigentes (${[...new Set(cells.flatMap((c) => c.experiments.slice(0, 1)))].join(', ')}) la muestran fallando con ${shown.join('; ')}${cells.length > 3 ? '…' : ''}.`),
          suggestion: ctx.t('Treat it as a known weakness: fix it, compensate it, or accept it explicitly.', 'Trátala como una debilidad conocida: corrígela, compénsala o acéptala explícitamente.'),
          defense: map.id,
          locations: refs(d?.ref),
        });
      }
    }
    return out;
  },
};

export const contradictoryResults: Detector = {
  id: 'contradictory-results',
  category: 'coverage',
  summary: { en: 'Identical recorded conditions gave different results.', es: 'Condiciones registradas idénticas dieron resultados distintos.' },
  detect(ctx) {
    const out: DetectorFinding[] = [];
    for (const map of ctx.maps.values()) {
      const cells = map.cells.filter((c) => c.state === 'contradictory');
      if (cells.length === 0) continue;
      const d = ctx.defense(map.id);
      out.push({
        key: map.id,
        severity: severityFor('high', d),
        title: ctx.t(`${map.name}: same conditions, different results (${cells.length})`, `${map.name}: mismas condiciones, resultados distintos (${cells.length})`),
        explanation: ctx.t(
          `${[...new Set(cells.flatMap((c) => c.experiments))].join(', ')} recorded the same conditions and context but disagree. A variable that decides the outcome is not being recorded.`,
          `${[...new Set(cells.flatMap((c) => c.experiments))].join(', ')} registraron las mismas condiciones y contexto, pero no coinciden. No se está registrando una variable que decide el resultado.`,
        ),
        suggestion: ctx.t('See "lessons" for candidates, record more context and repeat.', 'Mira "lessons" para ver candidatos, registra más contexto y repite.'),
        defense: map.id,
        locations: refs(d?.ref),
      });
    }
    return out;
  },
};

export const untestedThreat: Detector = {
  id: 'untested-threat',
  category: 'coverage',
  summary: { en: 'A threat the defense is meant to stop was never tested.', es: 'Nunca se probó una amenaza que la defensa debería detener.' },
  detect(ctx) {
    const out: DetectorFinding[] = [];
    for (const d of ctx.model.defenses) {
      const map = ctx.maps.get(d.id);
      if (!map) continue;
      for (const threat of d.threats) {
        const cells = map.cells.filter((c) => c.threat === threat);
        if (cells.length === 0 || cells.some((c) => c.state !== 'untested')) continue;
        out.push({
          key: `${d.id}:${threat}`,
          severity: severityFor('high', d),
          title: ctx.t(`${d.name} was never tested against ${threat}`, `${d.name} nunca se probó ante ${threat}`),
          explanation: ctx.t(`The defense lists ${threat} as a threat it stops, but the memory holds no experiment about it.`, `La defensa declara que detiene ${threat}, pero la memoria no tiene ningún experimento al respecto.`),
          suggestion: ctx.t('Run a first experiment (see "next").', 'Ejecuta un primer experimento (mira "next").'),
          defense: d.id,
          locations: refs(d.ref),
        });
      }
    }
    return out;
  },
};

export const lowPairwiseCoverage: Detector = {
  id: 'low-pairwise-coverage',
  category: 'coverage',
  summary: { en: 'Most pairs of condition values were never tested together.', es: 'La mayoría de los pares de valores de condiciones nunca se probaron juntos.' },
  detect(ctx) {
    const out: DetectorFinding[] = [];
    for (const map of ctx.maps.values()) {
      if (map.pairwise.total < 4 || map.pairwise.ratio >= 0.5) continue;
      const d = ctx.defense(map.id);
      out.push({
        key: map.id,
        severity: severityFor(map.pairwise.ratio < 0.25 ? 'high' : 'medium', d),
        title: ctx.t(`${map.name}: only ${map.pairwise.covered} of ${map.pairwise.total} condition ${map.pairwise.unit}s tested today`, `${map.name}: solo ${map.pairwise.covered} de ${map.pairwise.total} ${map.pairwise.unit === 'pair' ? 'pares' : map.pairwise.unit === 'value' ? 'valores' : 'amenazas'} de condiciones probados hoy`),
        explanation: ctx.t(
          'Most defense failures appear when two conditions meet. Untested pairs are where the next surprise usually is.',
          'La mayoría de las fallas de una defensa aparecen cuando coinciden dos condiciones. Los pares sin probar son donde suele estar la próxima sorpresa.',
        ),
        suggestion: ctx.t('Run the pairwise plan in "next": it covers the open pairs with the fewest experiments.', 'Ejecuta el plan por pares de "next": cubre los pares abiertos con la menor cantidad de experimentos.'),
        defense: map.id,
        locations: refs(d?.ref),
      });
    }
    return out;
  },
};

// ───────────────────────────── Learning ─────────────────────────────

export const regression: Detector = {
  id: 'regression',
  category: 'learning',
  summary: { en: 'A change turned a defense that held into one that fails.', es: 'Un cambio convirtió una defensa que resistía en una que falla.' },
  detect(ctx) {
    return ctx.lessons
      .filter((x) => x.kind === 'regression')
      .map((x) => ({
        key: x.id.split(':').slice(1).join(':'),
        severity: severityFor('high', ctx.defense(x.defense)),
        title: x.title,
        explanation: x.detail,
        suggestion: x.fact
          ? ctx.t(`Make sure ${x.fact} is declared as an invalidator, and add the failing case to the regression suite.`, `Asegúrate de que ${x.fact} esté declarado como invalidante, y agrega el caso que falla a la batería de regresión.`)
          : ctx.t('Add the failing case to the regression suite.', 'Agrega el caso que falla a la batería de regresión.'),
        defense: x.defense,
        experiment: x.experiments[1] as string,
        locations: refs(ctx.experiment(x.experiments[1] as string)?.ref),
      }));
  },
};

export const learnedSensitivity: Detector = {
  id: 'learned-sensitivity',
  category: 'learning',
  summary: { en: 'Failures concentrate on a fact nobody declared as invalidating.', es: 'Las fallas se concentran en un hecho que nadie declaró como invalidante.' },
  detect(ctx) {
    const out: DetectorFinding[] = [];
    for (const x of ctx.lessons) {
      if (x.kind !== 'fact' || !x.fact) continue;
      const fact = x.fact;
      const declared = ctx.model.experiments.some((e) => e.defense === x.defense && e.invalidatedBy.some((inv) => (inv.prefix ? fact === inv.fact || fact.startsWith(`${inv.fact}.`) : inv.fact === fact)));
      if (declared) continue;
      out.push({
        key: `${x.defense}:${fact}`,
        severity: severityFor('medium', ctx.defense(x.defense)),
        title: ctx.t(`${fact} seems to decide whether ${ctx.defense(x.defense)?.name ?? x.defense} holds`, `${fact} parece decidir si ${ctx.defense(x.defense)?.name ?? x.defense} resiste`),
        explanation: `${x.detail} ${ctx.t('Yet no experiment declares it as an invalidating change, so a future change there will not invalidate anything.', 'Sin embargo, ningún experimento lo declara como cambio invalidante, así que un cambio futuro ahí no invalidará nada.')}`,
        suggestion: ctx.t(`Add "${fact}" to invalidated_by of the defense.`, `Agrega "${fact}" a invalidated_by de la defensa.`),
        defense: x.defense,
        locations: refs(ctx.defense(x.defense)?.ref),
      });
    }
    return out;
  },
};

export const JUDGEMENT_DETECTORS: Detector[] = [
  invalidatedEvidence,
  brokenAssumption,
  expiredEvidence,
  undeclaredDrift,
  uncheckedAssumption,
  claimContradicted,
  claimOverreach,
  claimStale,
  claimUnsupported,
  claimWeak,
  openFailure,
  contradictoryResults,
  untestedThreat,
  lowPairwiseCoverage,
  regression,
  learnedSensitivity,
];

