# Architecture

```
records (YAML/JSON, one file or a folder, English or Spanish keys)
   │  packages/cli/src/files.ts — reads a file or a folder (no symlinks, size-checked)
   ▼
model.ts ── yaml.ts (bounded reader, no anchors, line numbers)
   │  normalize: aliases, conditions, cases, facts (flattened), invalidators, assumptions, refs (file:line)
   ▼
LabModel ─────────────────────────────────────────────────────────────────────────────┐
   │                                                                                   │
   ▼                                                                                   │
evaluate.ts  (environment + overrides + date)                                          │
   ├─ validity.ts    every experiment → status, confidence factors, invalidators,      │
   │                 broken assumptions, drift            (facts.ts: rules, versions)  │
   ├─ conditions.ts  observations (experiment cases) → defense maps: cells, states,    │
   │                 coverage, pairwise coverage, timeline                             │
   └─ claims.ts      claim scope → cells → verdict, support, gaps, backing              │
   │                                                                                   │
   ├─ lessons.ts     history → conditions, interactions, facts, regressions, fixes,    │
   │                 hidden variables                                                  │
   ├─ plan.ts        re-runs, contradictions, greedy pairwise plan steered by failures │
   ├─ detectors/     32 detectors (records.ts, judgement.ts) + plugins                 │
   ▼                                                                                   │
analyze.ts → Report ── render/ text · markdown · html · sarif · JSON                   │
                                                                                       │
reuse.ts   reuseExperiment / reuseClaim (another environment, overrides) ◄─────────────┤
           impact (current vs target: experiments, claims, cells, re-run list)         │
record.ts  buildRecord: a new experiment with its snapshot captured ◄──────────────────┘
```

## Packages

| Package | Role | Depends on |
| --- | --- | --- |
| `@adversary-memory/core` | Everything above. Pure functions over plain data; no file system, no network, no Node-only APIs — it runs in browsers too. | nothing |
| `@adversary-memory/cli` | `adversary-memory` / `aml`: reads labs from disk, loads plugins, writes reports and records, runs the user's test command for `run`. | core |

## Design decisions

- **A result only speaks for what it recorded.** Conditions not written down never count for any value; snapshots
  are compared fact by fact; drift is limited to the components a snapshot describes.
- **Declared beats guessed.** `invalidated_by` turns "something changed" into "this conclusion is false now".
  Undeclared changes still lower confidence (drift) but never silently invalidate.
- **Memory is kept, evidence is judged.** Outdated experiments never back a claim, but they appear on the map as
  ghosts (held once / failed once), feed the lessons and steer the plan.
- **Identical context + different result = missing variable.** The engine refuses to average contradictory results;
  it reports them and lists what differed.
- **Explainable numbers.** Every confidence is a product of named factors; every verdict lists its gaps.
- **Safe by default.** Records are untrusted input (escaping, CSP, control characters stripped, bounded reader);
  `run` only executes the command typed after `--`, without a shell.
