# How validity is judged

Every number in a report comes from the rules below. They live in `packages/core/src/catalog.ts`,
`validity.ts`, `conditions.ts`, `claims.ts` and `plan.ts`; change them there and here together.

## 1. Status of an experiment

An experiment is judged against an **environment** (the current one, another one with `--env`, or either with
`--set fact=value` overrides) and a **date** (`as_of`, `--as-of` or today). The first rule that applies wins:

| Status | When | Counts for the present? |
| --- | --- | --- |
| `superseded` | A newer experiment lists it under `supersedes`. | No (excluded) |
| `invalidated` | A declared invalidating change happened between its `snapshot` and the environment, or a checkable assumption is false now. | No |
| `context-lost` | It recorded no snapshot at all: nothing can be compared. | No |
| `expired` | Older than `valid_until`, or `date + valid_for` (experiment → defense → policy). | No |
| `drifted` | A fact of a component its snapshot describes changed and no invalidator speaks about it — or a fact needed to check it is missing. | Yes, with less confidence |
| `valid` | Everything it recorded still holds. | Yes |

Drift is computed only for the components the snapshot describes (the first segment of each fact path), so an
unrelated system changing never touches a result.

## 2. Confidence

```
confidence = status × age × reproducibility × evidence
```

| Factor | Values |
| --- | --- |
| status | valid 1 · drifted 0.65 (×0.9 per extra change, floor 0.35) · expired 0.35 · context lost 0.25 · invalidated / superseded 0 |
| age (valid and drifted only) | 1 − 0.3 × age / window — a result loses up to 30% as its window ends |
| reproducibility | automated 1 · scripted 0.95 · documented 0.85 · manual 0.7 · anecdotal 0.4; ×0.5 when reruns were inconsistent |
| evidence | none 0.6 · without hash 0.9 · every item hashed 1 |

Every factor is listed in the JSON report and with `--verbose`.

## 3. Condition map

For each defense, every combination of threat × values of its dimensions is a **cell**. An experiment case covers a
cell only if it recorded the threat and a value for every dimension of the defense: *a condition that was not
written down is a condition the experiment cannot vouch for.*

| Cell state | Meaning |
| --- | --- |
| held / failed / partial | Current (valid or drifted) experiments say so. |
| contradictory | Current experiments disagree **under identical recorded context**: a variable that decides the outcome is not being recorded. If their contexts differ, the newest one speaks for the present instead. |
| inconclusive | Only inconclusive current results. |
| held once / failed once | Only outdated experiments (invalidated, expired, context lost) cover it — memory, not evidence. |
| never tested | Nothing covers it. |

**Pairwise coverage** counts the pairs of values of two dimensions (per threat) that some current experiment covers.
Most defense failures appear when two conditions meet, so untested pairs are where the next surprise usually is.
With one dimension the unit is a value; with none, the threat.

## 4. Claims

A claim covers every cell of its threats × its scope (a dimension it does not restrict means every value).

| Verdict | When |
| --- | --- |
| contradicted | A cell in scope is failed, partial or contradictory today. |
| supported | Every cell is held today and the weakest confidence reaches `policy.min_confidence`. |
| weak | Every cell is held today, but some evidence is below `min_confidence`. |
| stale | No cell is held today, but some held once. |
| unsupported | No cell is held, today or before. |
| overreaching | Some cells are held, others never were or no longer are. |

The audit says which values were never demonstrated, which pairs were never demonstrated together, which
experiments no longer count and why, and where the claim is being reused.

**Claims score** = Σ w × support / Σ w, with w = defense criticality (4/3/2/1) × (1 + places it is reused);
contradicted claims count 0 and weak ones 70%. **Memory score** = (valid + ½ drifted) / experiments not superseded.

## 5. Lessons

Patterns over the whole history (outdated experiments included), never proof of causation:

- **condition** — a value with ≥ 2 failures, a failure rate ≥ 50% and ≥ 1.5× the rate without it;
- **interaction** — two values that fail together (≥ 2 failures, ≥ 60%) at least 40 points more than either alone;
- **environment fact** — a fact value with ≥ 2 failures and ≥ 60% failure rate while other values fail ≤ 20%; facts
  that changed together are reported together, declared invalidators first;
- **regression / fix** — the same combination held then failed (or the reverse) after a recorded change;
- **hidden variable** — a contradictory cell, with the recorded differences (input data, unlisted conditions, who
  ran it, technique) as candidates.

## 6. Next experiments

1. **Re-runs** of the newest experiment behind each outdated claimed combination; score = criticality × claim
   weight × combinations restored × reproducibility factor × 1.5.
2. **Contradictions** to resolve; score = criticality × claim weight × cells × 1.5.
3. **New experiments**: a greedy pairwise cover of the open pairs inside the claims' scopes (or the whole defense
   without claims), at most 6 per defense and threat. Cells sharing values with past failures get a bonus and are
   marked **probe**: memory steers the next test toward where the defense already broke.
