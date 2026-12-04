// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * Adversary Memory Lab — remembers the exact conditions under which a security defense held or failed, judges
 * every past result against the present, and stops teams from reusing a conclusion outside the conditions it was
 * demonstrated in. Zero dependencies; runs in Node.js and in the browser.
 */
export { analyze, analyzeSources, atOrAbove, parseCategories, parseSeverity } from './analyze.js';
export {
  CELL_STATES,
  CELL_SYMBOL,
  CRITICALITY_WEIGHT,
  DEFAULT_MIN_CONFIDENCE,
  DEFAULT_VALID_FOR,
  MAX_CELLS,
  REPRO_FACTOR,
  RESULTS,
  STATUS_BASE,
  STATUSES,
  VERDICTS,
} from './catalog.js';
export { auditClaim, claimScope } from './claims.js';
export { buildDefenseMap, observations, stateOf, type Observation } from './conditions.js';
export { BUILT_IN_DETECTORS } from './detectors/index.js';
export { ModelError, formatIssue, type ModelIssue } from './errors.js';
export { evaluateLab, type EvaluateOptions, type LabState } from './evaluate.js';
export { captureFacts, checkAssumptions, checkInvalidators, compareValues, drift, flattenFacts, parseDuration, parseInvalidator, parseVersion } from './facts.js';
export { categoryLabel, cellLabel, parseLang, resultLabel, reuseLabel, severityLabel, statusLabel, verdictLabel } from './i18n.js';
export { learn, LESSON_THRESHOLDS } from './lessons.js';
export { canonicalKey, defenseThreats, effectiveThreat, loadLab, loadLabText, MODEL_LIMITS, pickEnvironment, relevantDims, type LoadResult, type Source } from './model.js';
export { plan } from './plan.js';
export { buildRecord, capturePrefixes, type RecordInput, type RecordOutput } from './record.js';
export { toHtml } from './render/html.js';
export { impactToMarkdown, toMarkdown } from './render/markdown.js';
export { toSarif } from './render/sarif.js';
export { auditToText, experimentsToText, findingsToText, impactToText, lessonsToText, mapToText, nextToText, reuseToText, toText, type TextOptions } from './render/text.js';
export { impact, reuseClaim, reuseExperiment, type ImpactReport, type ReuseReport, type ReuseTarget, type ValidityEnvelope } from './reuse.js';
export { clean, daysBetween, fold, parseDate, slug, today } from './util.js';
export { judgeExperiment, supersessions, windowOf } from './validity.js';
export { HOMEPAGE, TOOL_NAME, VERSION } from './version.js';
export { parseYaml, toYaml, YAML_LIMITS } from './yaml.js';
export * from './types.js';
