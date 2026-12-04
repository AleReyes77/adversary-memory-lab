// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.
/**
 * Example plugin: "audit-grade evidence".
 *
 * A claim that is reused in an external audit (PCI, SOC 2, ISO 27001…) should rest only on experiments that can
 * be repeated by script and whose evidence is fingerprinted. This plugin reports every claim used in an audit
 * whose current backing does not meet that bar.
 *
 *   adversary-memory analyze examples/checkout --plugin ./examples/plugins/audit-grade.mjs
 */
const AUDIT = /\b(pci|soc ?2|iso ?27001|audit|auditor[ií]a|hipaa|dora|nis2)\b/i;
const STRONG = new Set(['automated', 'scripted']);

export default {
  name: 'audit-grade',
  version: '1.0.0',
  tier: 'community',
  detectors: [
    {
      id: 'audit-grade-evidence',
      category: 'claims',
      summary: {
        en: 'A claim used in an audit rests on evidence that cannot be repeated or verified.',
        es: 'Una conclusión usada en una auditoría se apoya en evidencia que no se puede repetir ni verificar.',
      },
      detect(ctx) {
        const findings = [];
        for (const claim of ctx.claims) {
          const audits = claim.usedIn.filter((u) => AUDIT.test(u));
          if (audits.length === 0) continue;
          // The evidence trail an auditor would be shown: every live experiment of the defense where it held.
          const trail = ctx.model.experiments.filter((e) => e.defense === claim.defense && e.result === 'held' && ctx.validity.get(e.id)?.status !== 'superseded');
          const weak = trail.filter((e) => !STRONG.has(e.reproducibility.level) || e.evidence.length === 0 || e.evidence.some((x) => !x.sha256) || (e.reproducibility.reruns ?? 0) < 2);
          if (weak.length === 0) continue;
          findings.push({
            key: claim.id,
            severity: 'high',
            title: ctx.t(`“${claim.text}” is in ${audits.join(', ')} without audit-grade evidence`, `“${claim.text}” está en ${audits.join(', ')} sin evidencia de nivel de auditoría`),
            explanation: ctx.t(
              `${weak.map((e) => e.id).join(', ')} cannot be repeated by script, ran once, or have evidence without a fingerprint.`,
              `${weak.map((e) => e.id).join(', ')} no se pueden repetir con un script, se ejecutaron una sola vez o tienen evidencia sin huella.`,
            ),
            suggestion: ctx.t('Re-run them scripted at least twice and attach hashed evidence before the audit.', 'Repítelos con script al menos dos veces y adjunta evidencia con hash antes de la auditoría.'),
            defense: claim.defense,
            claim: claim.id,
          });
        }
        return findings;
      },
    },
  ],
};
