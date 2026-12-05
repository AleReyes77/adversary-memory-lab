# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/) and
the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- HTML report on phones: the gauge labels ("MEMORIA VIGENTE" in Spanish) wrap inside the ring instead of
  spilling outside it, and very narrow screens (≤ 380 px) get tighter margins.

## [0.1.0] - 2026-12-03

### Added

- Lab records in YAML or JSON, English or Spanish keys, in one file or a folder with one file per experiment:
  environments (the present), condition dimensions, defenses, experiments and claims.
- Experiment records with the full context of a result: defense and version (snapshot of environment facts), test
  conditions, cases, input data, checkable assumptions, metrics, evidence with SHA-256, limitations,
  reproducibility and the changes that would invalidate it (`invalidated_by` with rules: any, major, minor, patch,
  increase, decrease, removed, and prefixes).
- Validity engine: every experiment judged against an environment and a date — valid, drifted, expired,
  invalidated, context lost or superseded — with a transparent confidence (status × age × reproducibility ×
  evidence).
- Condition map per defense: held, failed, contradictory, partial, inconclusive, held once, failed once or never
  tested, with coverage and pairwise coverage.
- Claim audit: supported, weakly supported, overreaching, stale, contradicted or unsupported, with the exact
  conditions where a claim goes beyond its evidence and where it is being reused.
- `reuse`: can this result (or claim) be reused in another environment or after a change? With the conditions it
  was demonstrated under.
- `impact`: what a change would invalidate before it is made, and what to re-run after it.
- Lessons: failure conditions, interactions, environment facts failures concentrate on, regressions, fixes and
  hidden variables behind contradictory results.
- Next experiments: re-runs that restore claims, contradictions to resolve and a greedy pairwise plan steered by
  past failures.
- `record` and `run`: write new experiments with the environment captured automatically; run your own test command,
  map its exit code to a result and keep its output as hashed evidence.
- 32 detectors in 8 categories; reports in text, Markdown, JSON, SARIF 2.1.0 and self-contained HTML.
- Open-core boundary guard, secret scanner and copyright evidence bundle.
