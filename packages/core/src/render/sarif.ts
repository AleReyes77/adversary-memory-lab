// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/** SARIF 2.1.0, so findings show up in code scanning next to the lab records. */
import { BUILT_IN_DETECTORS } from '../detectors/index.js';
import type { Report, Severity } from '../types.js';
import { HOMEPAGE } from '../version.js';

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };

export function toSarif(report: Report): string {
  const ids = [...new Set(report.findings.map((f) => f.detector))];
  const rules = ids.map((id) => {
    const d = BUILT_IN_DETECTORS.find((x) => x.id === id);
    return {
      id,
      name: id,
      shortDescription: { text: d ? d.summary[report.lang] : id },
      helpUri: `${HOMEPAGE}/blob/main/docs/DETECTORS.md#${id}`,
      properties: { category: d?.category ?? report.findings.find((f) => f.detector === id)?.category },
    };
  });
  const results = report.findings
    .filter((f) => !f.accepted)
    .map((f) => ({
      ruleId: f.detector,
      ruleIndex: ids.indexOf(f.detector),
      level: LEVEL[f.severity],
      message: { text: `${f.title}. ${f.explanation} → ${f.suggestion}` },
      partialFingerprints: { adversaryMemoryFinding: f.id },
      properties: { severity: f.severity, ...(f.defense ? { defense: f.defense } : {}), ...(f.experiment ? { experiment: f.experiment } : {}), ...(f.claim ? { claim: f.claim } : {}) },
      locations: (f.locations.length ? f.locations : [{ file: report.lab.files[0] ?? 'lab.yaml' }]).slice(0, 1).map((loc) => ({
        physicalLocation: {
          artifactLocation: { uri: loc.file.replace(/\\/g, '/') },
          ...(loc.line ? { region: { startLine: loc.line } } : {}),
        },
      })),
    }));
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'adversary-memory-lab', informationUri: HOMEPAGE, version: report.version, rules } },
        results,
        properties: { headline: report.summary.headline, claimsScore: report.summary.claimsScore, memoryScore: report.summary.memoryScore },
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}
